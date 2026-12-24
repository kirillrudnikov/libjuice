/**
 * Copyright (c) 2020 Paul-Louis Ageneau
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */

#include "agent.h"
#include "ice.h"
#include "juice.h"
#include "log.h"
#include "random.h"
#include "stun.h"
#include "turn.h"
#include "udp.h"

#include <assert.h>
#include <inttypes.h>
#include <math.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#ifdef _WIN32
#include <windows.h>
#endif

// RFC 8656: The Permission Lifetime MUST be 300 seconds (= 5 minutes)
#define PERMISSION_LIFETIME 300000 // ms

// RFC 8656: Channel bindings last for 10 minutes unless refreshed
#define BIND_LIFETIME 600000 // ms

#define BUFFER_SIZE 4096

// A Send indication needs at most 71 bytes beyond the payload: STUN header (20),
// IPv6 XOR-PEER-ADDRESS (24), DATA header and padding (4 + 3), SOFTWARE (12)
// and FINGERPRINT (8). Leave room for optional attributes.
#define TURN_SEND_INDICATION_RESERVE 128
#define DEFAULT_MAX_RECORDS_COUNT 8

static char *alloc_string_copy(const char *orig, bool *alloc_failed) {
	if (!orig)
		return NULL;

	char *copy = malloc(strlen(orig) + 1);
	if (!copy) {
		if (alloc_failed)
			*alloc_failed = true;

		return NULL;
	}
	strcpy(copy, orig);
	return copy;
}

static int copy_turn_server(juice_turn_server_t *dst, const juice_turn_server_t *src) {
	bool alloc_failed = false;
	dst->host = alloc_string_copy(src->host, &alloc_failed);
	dst->username = alloc_string_copy(src->username, &alloc_failed);
	dst->password = alloc_string_copy(src->password, &alloc_failed);
	dst->port = src->port;

	if (alloc_failed) {
		JLOG_FATAL("Memory allocation for TURN server configuration copy failed");
		free((void *)dst->host);
		free((void *)dst->username);
		free((void *)dst->password);
		dst->host = NULL;
		dst->username = NULL;
		dst->password = NULL;
		return -1;
	}

	return 0;
}

static bool entry_is_tcp(agent_stun_entry_t *entry) {
	return (entry->pair && entry->pair->remote->transport != ICE_CANDIDATE_TRANSPORT_UDP);
}

juice_agent_t *agent_create(const juice_config_t *config) {
	JLOG_VERBOSE("Creating agent");

#ifdef _WIN32
	WSADATA wsaData;
	if (WSAStartup(MAKEWORD(2, 2), &wsaData)) {
		JLOG_FATAL("WSAStartup failed");
		return NULL;
	}
#endif

	juice_agent_t *agent = calloc(1, sizeof(juice_agent_t));
	if (!agent) {
		JLOG_FATAL("Memory allocation for agent failed");
		return NULL;
	}

	bool alloc_failed = false;
	if (mutex_init(&agent->route_mutex, MUTEX_PLAIN)) {
		free(agent);
#ifdef _WIN32
		WSACleanup();
#endif
		return NULL;
	}
	agent->ice_tcp_mode = JUICE_ICE_TCP_MODE_NONE;
	agent->config.concurrency_mode = config->concurrency_mode;
	agent->config.stun_server_host = alloc_string_copy(config->stun_server_host, &alloc_failed);
	agent->config.stun_server_port = config->stun_server_port;
	agent->config.bind_address = alloc_string_copy(config->bind_address, &alloc_failed);
	agent->config.local_port_range_begin = config->local_port_range_begin;
	agent->config.local_port_range_end = config->local_port_range_end;
	agent->config.cb_state_changed = config->cb_state_changed;
	agent->config.cb_candidate = config->cb_candidate;
	agent->config.cb_gathering_done = config->cb_gathering_done;
	agent->config.cb_recv = config->cb_recv;
	agent->config.user_ptr = config->user_ptr;
	if (alloc_failed) {
		JLOG_FATAL("Memory allocation for configuration copy failed");
		goto error;
	}

	agent->config.turn_servers_count = 0;
	if (config->turn_servers_count > 0) {
		agent->config.turn_servers =
		    calloc(config->turn_servers_count, sizeof(juice_turn_server_t));
		if (!agent->config.turn_servers) {
			JLOG_FATAL("Memory allocation for TURN servers copy failed");
			goto error;
		}
		agent->config.turn_servers_count = config->turn_servers_count;
		for (int i = 0; i < config->turn_servers_count; ++i) {
			if (copy_turn_server(agent->config.turn_servers + i, config->turn_servers + i) < 0) {
				goto error;
			}
		}
	}

	agent->state = JUICE_STATE_DISCONNECTED;
	agent->mode = AGENT_MODE_UNKNOWN;
	agent->selected_entry = NULL;

	agent->conn_index = -1;
	agent->conn_impl = NULL;

	ice_create_local_description(&agent->local);

	// RFC 8445: 16.1. Attributes
	// The content of the [ICE-CONTROLLED/ICE-CONTROLLING] attribute is a 64-bit
	// unsigned integer in network byte order, which contains a random number.
	// The number is used for solving role conflicts, when it is referred to as
	// the "tiebreaker value".  An ICE agent MUST use the same number for
	// all Binding requests, for all streams, within an ICE session, unless
	// it has received a 487 response, in which case it MUST change the
	// number.
	juice_random(&agent->ice_tiebreaker, sizeof(agent->ice_tiebreaker));

	return agent;

error:
	agent_destroy(agent);
	return NULL;
}

static void destroy_turn_state(agent_stun_entry_t *entry) {
	if (entry->turn) {
		turn_destroy_map(&entry->turn->map);
		free(entry->turn);
		entry->turn = NULL;
	}
}

static agent_turn_state_t *create_turn_state(const char *username, const char *password) {
	agent_turn_state_t *turn = calloc(1, sizeof(*turn));
	if (!turn)
		return NULL;
	if (turn_init_map(&turn->map, AGENT_TURN_MAP_SIZE) < 0) {
		free(turn);
		return NULL;
	}
	snprintf(turn->credentials.username, STUN_MAX_USERNAME_LEN, "%s", username);
	turn->password = password;
	return turn;
}

void agent_destroy(juice_agent_t *agent) {
	JLOG_DEBUG("Destroying agent");

	if (agent->resolver_thread_started) {
		JLOG_VERBOSE("Waiting for resolver thread");
		thread_join(agent->resolver_thread, NULL);
	}

	if (agent->conn_impl) {
		conn_destroy(agent);
	}

	// Free credentials in entries
	for (int i = 0; i < agent->entries_count; ++i)
		destroy_turn_state(&agent->entries[i]);

	// Free strings in config
	free((void *)agent->config.stun_server_host);
	for (int i = 0; i < agent->config.turn_servers_count; ++i) {
		juice_turn_server_t *turn_server = agent->config.turn_servers + i;
		free((void *)turn_server->host);
		free((void *)turn_server->username);
		free((void *)turn_server->password);
	}
	free(agent->pending_local);
	free(agent->early_checks);
	free(agent->config.turn_servers);
	free((void *)agent->config.bind_address);
	mutex_destroy(&agent->route_mutex);
	free(agent);

#ifdef _WIN32
	WSACleanup();
#endif

	JLOG_VERBOSE("Destroyed agent");
}

static bool has_nonnumeric_server_hostnames(const juice_config_t *config) {
	if (config->stun_server_host && !addr_is_numeric_hostname(config->stun_server_host))
		return true;

	for (int i = 0; i < config->turn_servers_count; ++i) {
		juice_turn_server_t *turn_server = config->turn_servers + i;
		if (turn_server->host && !addr_is_numeric_hostname(turn_server->host))
			return true;
	}

	return false;
}

static thread_return_t THREAD_CALL resolver_thread_entry(void *arg) {
	thread_set_name_self("juice resolver");
	agent_resolve_servers((juice_agent_t *)arg);
	return (thread_return_t)0;
}

static void add_host_candidates(ice_description_t *description, addr_record_t *records,
                                int records_count) {
	JLOG_VERBOSE("Adding %d local host candidates", records_count);
	for (int i = 0; i < records_count; ++i) {
		ice_candidate_t candidate;
		if (ice_create_local_candidate(ICE_CANDIDATE_TYPE_HOST, 1, description->candidates_count,
		                               records + i, &candidate, ICE_CANDIDATE_TRANSPORT_UDP)) {
			JLOG_ERROR("Failed to create host candidate");
			continue;
		}
		if (description->candidates_count >= MAX_HOST_CANDIDATES_COUNT) {
			JLOG_WARN("Local description already has the maximum number of host candidates");
			break;
		}
		if (ice_add_candidate(&candidate, description)) {
			JLOG_ERROR("Failed to add candidate to local description");
			continue;
		}
	}
}

static bool entry_is_server(const agent_stun_entry_t *entry) {
	return entry->type == AGENT_STUN_ENTRY_TYPE_SERVER ||
	       entry->type == AGENT_STUN_ENTRY_TYPE_RELAY;
}

int agent_gather_candidates(juice_agent_t *agent) {
	JLOG_VERBOSE("Gathering candidates");
	if (agent->conn_impl) {
		// The application has installed the new local SDP. Now callbacks can safely
		// report additional candidates without appending them to the previous SDP.
		conn_lock(agent);
		bool start = agent->regather_pending;
		if (start) {
			agent->regather_pending = false;
			int n = 0;
			for (int i = 0; i < agent->entries_count; ++i) {
				agent_stun_entry_t *entry = &agent->entries[i];
				if (entry_is_server(entry) && entry->staged == agent->pending_network_change)
					agent_arm_transmission(agent, entry, STUN_PACING_TIME * n++);
			}
			agent_update_gathering_done(agent);
		}
		conn_unlock(agent);
		if (start)
			conn_interrupt(agent);
		return 0;
	}

	if (agent->mode == AGENT_MODE_UNKNOWN) {
		JLOG_DEBUG("Assuming controlling mode");
		agent->mode = AGENT_MODE_CONTROLLING;
	}

	agent_change_state(agent, JUICE_STATE_GATHERING);

	udp_socket_config_t socket_config;
	memset(&socket_config, 0, sizeof(socket_config));
	socket_config.bind_address = agent->config.bind_address;
	socket_config.port_begin = agent->config.local_port_range_begin;
	socket_config.port_end = agent->config.local_port_range_end;

	if (conn_create(agent, &socket_config)) {
		JLOG_FATAL("Connection creation for agent failed");
		return -1;
	}

	addr_record_t records[ICE_MAX_CANDIDATES_COUNT - 1];
	int records_count = conn_get_addrs(agent, records, ICE_MAX_CANDIDATES_COUNT - 1);
	if (records_count < 0) {
		JLOG_ERROR("Failed to gather local host candidates");
		records_count = 0;
	} else if (records_count == 0) {
		JLOG_WARN("No local host candidates gathered");
	} else if (records_count > ICE_MAX_CANDIDATES_COUNT - 1)
		records_count = ICE_MAX_CANDIDATES_COUNT - 1;

	conn_lock(agent);

	add_host_candidates(&agent->local, records, records_count);

	if (agent->ice_tcp_mode == JUICE_ICE_TCP_MODE_ACTIVE) {
		if (records_count > 0) {
			// RFC 6544: The connection-address encoded into the candidate-attribute for
			// active candidates MUST be set to the IP address that will be used for the
			// attempt, but the port(s) MUST be set to 9 (i.e., Discard).
			// Add only two TCP candidates, one for IPv6 and one for IPv4
			const int families[2] = {AF_INET6, AF_INET};
			for (int i = 0; i < 2; ++i) {
				int family = families[i];
				for (int j = 0; j < records_count; ++j) {
					addr_record_t *record = records + j;
					if (record->addr.ss_family == family) {
						addr_record_t tcp_record;
						memcpy(&tcp_record, record, sizeof(addr_record_t));
						tcp_record.socktype = SOCK_STREAM;
						addr_set_port((struct sockaddr *)&tcp_record.addr, 9);
						agent_add_local_tcp_active_candidate(agent, &tcp_record);
						break;
					}
				}
			}
		} else {
			JLOG_WARN("No local host candidates gathered, unable to add TCP candidates");
		}
	}

	ice_sort_candidates(&agent->local);

	for (int i = 0; i < agent->entries_count; ++i)
		agent_translate_host_candidate_entry(agent, agent->entries + i);

	char buffer[BUFFER_SIZE];
	for (int i = 0; i < agent->local.candidates_count; ++i) {
		ice_candidate_t *candidate = agent->local.candidates + i;
		if (candidate->type != ICE_CANDIDATE_TYPE_HOST)
			continue;

		if (ice_generate_candidate_sdp(candidate, buffer, BUFFER_SIZE) < 0) {
			JLOG_ERROR("Failed to generate SDP for local candidate");
			continue;
		}

		JLOG_DEBUG("Gathered host candidate: %s", buffer);

		if (agent->config.cb_candidate)
			agent->config.cb_candidate(agent, buffer, agent->config.user_ptr);
	}

	agent->resolving_servers = true;
	agent_change_state(agent, JUICE_STATE_CONNECTING);
	conn_unlock(agent);
	conn_interrupt(agent);

	if (has_nonnumeric_server_hostnames(&agent->config)) {
		// Resolve server hostnames in a separate thread as it may block
		JLOG_DEBUG("Starting resolver thread for servers");
		int ret = thread_init(&agent->resolver_thread, resolver_thread_entry, agent);
		if (ret) {
			JLOG_FATAL("Thread creation failed, error=%d", ret);
			conn_lock(agent);
			agent->resolving_servers = false;
			agent_update_gathering_done(agent);
			conn_unlock(agent);
			return -1;
		}
		agent->resolver_thread_started = true;
	} else {
		JLOG_DEBUG("Resolving servers synchronously");
		if (agent_resolve_servers(agent) < 0)
			return -1;
	}

	return 0;
}

int agent_resolve_servers(juice_agent_t *agent) {
	conn_lock(agent);

	// TURN server resolution
	juice_concurrency_mode_t mode = agent->config.concurrency_mode;
	if (mode == JUICE_CONCURRENCY_MODE_MUX) {
		if (agent->config.turn_servers_count > 0)
			JLOG_WARN("TURN servers are not supported in mux mode");

	} else if (agent->config.turn_servers_count > 0) {
		int count = 0;
		for (int i = 0; i < agent->config.turn_servers_count; ++i) {
			if (count >= MAX_RELAY_ENTRIES_COUNT)
				break;

			juice_turn_server_t *turn_server = agent->config.turn_servers + i;
			if (!turn_server->host)
				continue;

			if (!turn_server->port)
				turn_server->port = 3478; // default TURN port

			char hostname[256];
			char service[8];
			snprintf(hostname, 256, "%s", turn_server->host);
			snprintf(service, 8, "%hu", turn_server->port);

			conn_unlock(agent);

			addr_record_t records[DEFAULT_MAX_RECORDS_COUNT];
			int records_count =
			    addr_resolve(hostname, service, SOCK_DGRAM, records, DEFAULT_MAX_RECORDS_COUNT);

			conn_lock(agent);

			if (records_count > 0) {
				if (records_count > DEFAULT_MAX_RECORDS_COUNT)
					records_count = DEFAULT_MAX_RECORDS_COUNT;

				JLOG_INFO("Using TURN server %s:%s", hostname, service);

				addr_record_t *record = NULL;
				for (int j = 0; j < records_count; ++j) {
					int family = records[j].addr.ss_family;
					// Prefer IPv4 for TURN
					if (family == AF_INET) {
						record = records + j;
						break;
					}
					if (family == AF_INET6 && !record)
						record = records + j;
				}
				if (record) {
					// Ignore duplicate TURN servers as they will cause conflicts
					bool is_duplicate = false;
					for (int i = 0; i < agent->entries_count; ++i) {
						agent_stun_entry_t *entry = agent->entries + i;
						if (entry->type == AGENT_STUN_ENTRY_TYPE_RELAY &&
						    addr_record_is_equal(&entry->record, record, true)) {
							is_duplicate = true;
							break;
						}
					}
					if (is_duplicate) {
						JLOG_INFO("Duplicate TURN server, ignoring");
						continue;
					}

					JLOG_VERBOSE("Registering STUN entry %d for relay request",
					             agent->entries_count);
					agent_stun_entry_t *entry = agent->entries + agent->entries_count;
					entry->type = AGENT_STUN_ENTRY_TYPE_RELAY;
					entry->state = AGENT_STUN_ENTRY_STATE_PENDING;
					entry->pair = NULL;
					entry->record = *record;
					entry->turn_redirections = 0;
					entry->turn = create_turn_state(turn_server->username, turn_server->password);
					if (!entry->turn)
						break;
					juice_random(entry->transaction_id, STUN_TRANSACTION_ID_SIZE);
					entry->transaction_id_expired = false;
					++agent->entries_count;

					agent_arm_transmission(agent, entry, STUN_PACING_TIME * i);

					++count;
				}
			} else {
				JLOG_ERROR("TURN address resolution failed");
			}
		}
	}

	// STUN server resolution
	// The entry is added after so the TURN server address will be matched in priority
	if (agent->config.stun_server_host) {
		if (!agent->config.stun_server_port)
			agent->config.stun_server_port = 3478; // default STUN port

		char hostname[256];
		char service[8];
		snprintf(hostname, 256, "%s", agent->config.stun_server_host);
		snprintf(service, 8, "%hu", agent->config.stun_server_port);

		conn_unlock(agent);

		addr_record_t records[MAX_STUN_SERVER_RECORDS_COUNT];
		int records_count =
		    addr_resolve(hostname, service, SOCK_DGRAM, records, MAX_STUN_SERVER_RECORDS_COUNT);

		conn_lock(agent);

		if (records_count > 0) {
			if (records_count > MAX_STUN_SERVER_RECORDS_COUNT)
				records_count = MAX_STUN_SERVER_RECORDS_COUNT;

			JLOG_INFO("Using STUN server %s:%s", agent->config.stun_server_host, service);

			for (int i = 0; i < records_count; ++i) {
				if (i >= MAX_SERVER_ENTRIES_COUNT)
					break;
				JLOG_VERBOSE("Registering STUN entry %d for server request", agent->entries_count);
				agent_stun_entry_t *entry = agent->entries + agent->entries_count;
				entry->type = AGENT_STUN_ENTRY_TYPE_SERVER;
				entry->state = AGENT_STUN_ENTRY_STATE_PENDING;
				entry->pair = NULL;
				entry->record = records[i];
				juice_random(entry->transaction_id, STUN_TRANSACTION_ID_SIZE);
				entry->transaction_id_expired = false;
				++agent->entries_count;

				agent_arm_transmission(agent, entry, STUN_PACING_TIME * i);
			}
		} else {
			JLOG_ERROR("STUN server address resolution failed");
		}
	}

	agent->resolving_servers = false;
	agent_update_gathering_done(agent);
	conn_unlock(agent);
	conn_interrupt(agent);
	return 0;
}

int agent_get_local_description(juice_agent_t *agent, char *buffer, size_t size) {
	conn_lock(agent);
	// A pending offer must not change the credentials used by consent checks.
	const ice_description_t *local = agent->pending_local ? agent->pending_local : &agent->local;
	int len = ice_generate_sdp(local, buffer, size);
	if (len < 0) {
		JLOG_ERROR("Failed to generate local SDP description");
		conn_unlock(agent);
		return -1;
	}
	if ((size_t)len >= size) {
		JLOG_DEBUG("Local SDP buffer is too small");
		conn_unlock(agent);
		return -1;
	}
	JLOG_VERBOSE("Generated local SDP description");

	if (agent->mode == AGENT_MODE_UNKNOWN) {
		JLOG_DEBUG("Assuming controlling mode");
		agent->mode = AGENT_MODE_CONTROLLING;
	}

	conn_unlock(agent);
	return 0;
}

static bool credentials_are_valid(const char *ufrag, const char *pwd, size_t max_ufrag_len) {
	size_t ufrag_len = strlen(ufrag);
	size_t pwd_len = strlen(pwd);
	return ufrag_len >= 4 && ufrag_len <= max_ufrag_len && pwd_len >= 22 &&
	       pwd_len <= ICE_MAX_CREDENTIAL_LEN && ice_is_valid_string(ufrag) &&
	       ice_is_valid_string(pwd);
}

static bool can_restart(const juice_agent_t *agent) {
	// A state callback may run in the middle of iterating the old checklist.
	return !agent->preparing_restart && !agent->notifying_callback &&
	       agent->ice_tcp_mode == JUICE_ICE_TCP_MODE_NONE &&
	       (agent->gathering_done || agent->pending_local) &&
	       (agent->state == JUICE_STATE_COMPLETED || agent->state == JUICE_STATE_FAILED ||
	        agent->state == JUICE_STATE_CONNECTED || agent->state == JUICE_STATE_CONNECTING);
}

int agent_request_regather(juice_agent_t *agent) {
	conn_lock(agent);
	int ret = JUICE_ERR_FAILED;
	if (can_restart(agent) && !agent->pending_local && *agent->remote.ice_ufrag &&
	    (agent->config.stun_server_host || agent->config.turn_servers_count)) {
		agent->force_regather = true;
		ret = JUICE_ERR_SUCCESS;
	}
	conn_unlock(agent);
	return ret;
}

static bool same_host_candidates(const ice_description_t *current, ice_description_t *next) {
	int count = 0;
	for (int i = 0; i < current->candidates_count; ++i) {
		const ice_candidate_t *candidate = &current->candidates[i];
		if (candidate->type != ICE_CANDIDATE_TYPE_HOST)
			continue;
		if (!ice_find_candidate_from_addr(next, &candidate->resolved, ICE_CANDIDATE_TYPE_HOST))
			return false;
		++count;
	}
	return count == next->candidates_count;
}

// Never move active entries on rollback: selected_entry and relay_entry point into this array.
static void discard_staged_servers(juice_agent_t *agent) {
	for (int i = 0; i < agent->entries_count; ++i) {
		agent_stun_entry_t *entry = &agent->entries[i];
		if (entry->staged) {
			destroy_turn_state(entry);
			memset(entry, 0, sizeof(*entry));
		}
	}
	while (agent->entries_count &&
	       agent->entries[agent->entries_count - 1].type == AGENT_STUN_ENTRY_TYPE_EMPTY)
		--agent->entries_count;
	agent->pending_network_change = false;
	agent->regather_pending = false;
	agent->gathering_done = agent->local.finished;
}

// Reuse resolved server endpoints only. No nonce, channel, permission, transaction ID
// or relayed address is valid for a different client transport address.
static int stage_server_entries(juice_agent_t *agent) {
	int original_count = agent->entries_count;
	int n = 0;
	for (int i = 0; i < original_count; ++i) {
		const agent_stun_entry_t *old = &agent->entries[i];
		if (old->staged || !entry_is_server(old))
			continue;

		int slot = 0;
		while (slot < agent->entries_count &&
		       agent->entries[slot].type != AGENT_STUN_ENTRY_TYPE_EMPTY)
			++slot;
		if (slot == MAX_STUN_ENTRIES_COUNT)
			goto failed;
		if (slot == agent->entries_count)
			++agent->entries_count;
		agent_stun_entry_t *entry = &agent->entries[slot];
		memset(entry, 0, sizeof(*entry));
		entry->type = old->type;
		entry->state = AGENT_STUN_ENTRY_STATE_IDLE;
		entry->record = old->record;
		entry->staged = true;
		juice_random(entry->transaction_id, STUN_TRANSACTION_ID_SIZE);
		if (old->turn) {
			entry->turn = create_turn_state(old->turn->credentials.username, old->turn->password);
			if (!entry->turn)
				goto failed;
		}
		++n;
	}
	if (!n)
		goto failed;
	agent->pending_network_change = true;
	agent->regather_pending = true;
	agent->gathering_done = false;
	return 0;

failed:
	discard_staged_servers(agent);
	return -1;
}

// Stage a whole generation before touching the active checklist. Its pairs still point
// into agent->local. Do not hold the shared poll/mux lock during interface discovery.
static int prepare_restart(juice_agent_t *agent, const char *ufrag, const char *pwd) {
	ice_description_t *next = calloc(1, sizeof(*next));
	if (!next)
		return JUICE_ERR_FAILED;

	agent->preparing_restart = true;
	conn_unlock(agent);
	addr_record_t records[MAX_HOST_CANDIDATES_COUNT];
	int count = conn_get_addrs(agent, records, MAX_HOST_CANDIDATES_COUNT);
	if (count > MAX_HOST_CANDIDATES_COUNT)
		count = MAX_HOST_CANDIDATES_COUNT;
	if (count > 0) {
		add_host_candidates(next, records, count);
		ice_sort_candidates(next);
	}
	conn_lock(agent);
	agent->preparing_restart = false;

	if (!can_restart(agent) || !next->candidates_count)
		goto failed;

	next->finished = true;
	if (agent->config.turn_servers_count || agent->config.stun_server_host) {
		if (!agent->force_regather && same_host_candidates(&agent->local, next)) {
			*next = agent->local;
		} else {
			if (stage_server_entries(agent))
				goto failed;
			next->finished = false;
		}
	} else if (!same_host_candidates(&agent->local, next)) {
		// A direct socket can also move without configured STUN/TURN servers.
		agent->pending_network_change = true;
	}
	if (ufrag) {
		strcpy(next->ice_ufrag, ufrag);
		strcpy(next->ice_pwd, pwd);
	} else {
		// An ICE restart requires a new username fragment and a new password.
		// See https://www.rfc-editor.org/rfc/rfc8445.html#section-9
		do {
			ice_generate_credentials(next);
		} while (!strcmp(agent->local.ice_ufrag, next->ice_ufrag) ||
		         !strcmp(agent->local.ice_pwd, next->ice_pwd));
	}
	agent->force_regather = false;
	agent->pending_local = next;
	agent->pending_mode = agent->mode;
	juice_random(&agent->pending_tiebreaker, sizeof(agent->pending_tiebreaker));
	return JUICE_ERR_SUCCESS;

failed:
	free(next);
	return JUICE_ERR_FAILED;
}

static timediff_t consent_period(void) {
#if defined(JUICE_DISABLE_CONSENT_FRESHNESS) && JUICE_DISABLE_CONSENT_FRESHNESS
	return STUN_KEEPALIVE_PERIOD;
#else
	return MIN_CONSENT_CHECK_PERIOD +
	       juice_rand32() % (MAX_CONSENT_CHECK_PERIOD - MIN_CONSENT_CHECK_PERIOD + 1);
#endif
}

static void save_previous_consent(juice_agent_t *agent, const agent_stun_entry_t *selected) {
	agent_previous_consent_t *consent = &agent->previous.consent;
	memset(consent, 0, sizeof(*consent));
	snprintf(consent->request_user, sizeof(consent->request_user), "%s:%s", agent->remote.ice_ufrag,
	         agent->local.ice_ufrag);
	snprintf(consent->response_user, sizeof(consent->response_user), "%s:%s",
	         agent->local.ice_ufrag, agent->remote.ice_ufrag);
	strcpy(consent->local_pwd, agent->local.ice_pwd);
	strcpy(consent->remote_pwd, agent->remote.ice_pwd);
	consent->mode = agent->mode;
	consent->tiebreaker = agent->ice_tiebreaker;
	// Keep the existing schedule. Repeated restarts must not postpone consent.
	consent->next = selected->next_transmission;
	if (!consent->next)
		consent->next = current_timestamp() + consent_period();
}

// Called under conn_lock. Preserve the UDP socket and independent server transactions.
static void commit_restart(juice_agent_t *agent) {
	agent_previous_route_t *previous = &agent->previous;
	mutex_lock(&agent->route_mutex);
	agent_stun_entry_t *selected = atomic_load(&agent->selected_entry);
	if (selected && selected->pair->nominated) {
		ice_candidate_pair_t *pair = selected->pair;
		previous->local = pair->local ? *pair->local : agent->local.candidates[0];
		previous->remote = *pair->remote;
		previous->record = selected->record;
		previous->relay = selected->relay_entry;
		previous->expiry = pair->consent_expiry;
		previous->receive_until = 0;
		agent->awaiting_nomination = true;
		save_previous_consent(agent, selected);
	}
	if (agent->pending_network_change)
		memset(previous, 0, sizeof(*previous));
	atomic_store(&agent->selected_entry, NULL);
	mutex_unlock(&agent->route_mutex);

	agent->selected_pair = NULL;
	agent->candidate_pairs_count = 0;
	agent->pac_timestamp = 0;
	agent->nomination_started = 0;
	memset(&agent->remote, 0, sizeof(agent->remote));

	int kept = 0;
	for (int i = 0; i < agent->entries_count; ++i) {
		agent_stun_entry_t *entry = &agent->entries[i];
		if (entry->type == AGENT_STUN_ENTRY_TYPE_EMPTY ||
		    entry->type == AGENT_STUN_ENTRY_TYPE_CHECK)
			continue;
		if (entry->staged != agent->pending_network_change) {
			destroy_turn_state(entry);
			continue;
		}
		entry->staged = false;
		if (previous->relay == entry)
			previous->relay = &agent->entries[kept];
		agent->entries[kept++] = *entry;
	}
	memset(agent->entries + kept, 0, (agent->entries_count - kept) * sizeof(agent->entries[0]));
	agent->entries_count = kept;

	agent->network_changed = agent->pending_network_change;
	agent->pending_network_change = false;
	agent->local = *agent->pending_local;
	free(agent->pending_local);
	agent->pending_local = NULL;
	agent->mode = agent->pending_mode;
	agent->ice_tiebreaker = agent->pending_tiebreaker;
}

static void clear_early_checks(juice_agent_t *agent) {
	free(agent->early_checks);
	agent->early_checks = NULL;
	agent->early_checks_count = 0;
}

static void apply_early_checks(juice_agent_t *agent) {
	for (int i = 0; i < agent->early_checks_count; ++i) {
		const agent_early_check_t *check = &agent->early_checks[i];
		if (strcmp(check->remote_ufrag, agent->remote.ice_ufrag))
			continue;
		if (agent_add_remote_reflexive_candidate(agent, ICE_CANDIDATE_TYPE_PEER_REFLEXIVE,
		                                         check->priority, &check->src))
			continue;
		agent_stun_entry_t *entry = agent_find_entry_from_record(
		    agent, &check->src, check->relayed.len ? &check->relayed : NULL);
		if (!entry || !entry->pair)
			continue;
		if (check->use_candidate && agent->mode == AGENT_MODE_CONTROLLED)
			entry->pair->nomination_requested = true;
		entry->pair->state = ICE_CANDIDATE_PAIR_STATE_PENDING;
		agent_arm_transmission(agent, entry, 0);
	}
	clear_early_checks(agent);
}

int agent_set_remote_description(juice_agent_t *agent, const char *sdp) {
	conn_lock(agent);
	JLOG_VERBOSE("Setting remote SDP description");

	ice_description_t remote;
	int ret = ice_parse_sdp(sdp, &remote);
	if (ret < 0) {
		switch (ret) {
		case ICE_PARSE_MISSING_UFRAG:
			JLOG_ERROR("Missing ICE user fragment in remote description");
			break;
		case ICE_PARSE_MISSING_PWD:
			JLOG_ERROR("Missing ICE password in remote description");
			break;
		default:
			JLOG_ERROR("Failed to parse remote SDP description");
			break;
		}
		conn_unlock(agent);
		return JUICE_ERR_INVALID;
	}

	bool restart = *agent->remote.ice_ufrag != 0;
	if (restart) {
		bool same_ufrag = strcmp(agent->remote.ice_ufrag, remote.ice_ufrag) == 0;
		bool same_pwd = strcmp(agent->remote.ice_pwd, remote.ice_pwd) == 0;
		if (same_ufrag && same_pwd) {
			int status = agent->pending_local ? JUICE_ERR_INVALID : JUICE_ERR_SUCCESS;
			conn_unlock(agent);
			return status;
		}
		if (same_ufrag || same_pwd ||
		    !credentials_are_valid(remote.ice_ufrag, remote.ice_pwd, ICE_MAX_CREDENTIAL_LEN)) {
			conn_unlock(agent);
			return JUICE_ERR_INVALID;
		}
		if (!can_restart(agent) ||
		    (!agent->pending_local && prepare_restart(agent, NULL, NULL) != JUICE_ERR_SUCCESS)) {
			conn_unlock(agent);
			return JUICE_ERR_FAILED;
		}
		commit_restart(agent);
	}

	// Preserve existing candidates referenced by existing pairs.
	ice_copy_description_parameters(&remote, &agent->remote);

	agent_update_pac_timer(agent);

	if (agent->remote.ice_lite && agent->mode != AGENT_MODE_CONTROLLING) {
		// RFC 8445 6.1.1. Determining Role:
		// The full agent MUST take the controlling role, and the lite agent MUST take the
		// controlled role.
		JLOG_DEBUG("Remote ICE agent is lite, assuming controlling mode");
		agent->mode = AGENT_MODE_CONTROLLING;
	} else if (agent->mode == AGENT_MODE_UNKNOWN) {
		JLOG_DEBUG("Assuming controlled mode");
		agent->mode = AGENT_MODE_CONTROLLED;
	}

	// There is only one component, therefore we can unfreeze already existing pairs now
	JLOG_DEBUG("Unfreezing %d existing candidate pairs", (int)agent->candidate_pairs_count);
	for (int i = 0; i < agent->candidate_pairs_count; ++i) {
		agent_unfreeze_candidate_pair(agent, agent->candidate_pairs + i);
	}
	JLOG_DEBUG("Adding %d candidates from remote description", (int)remote.candidates_count);
	for (int i = 0; i < remote.candidates_count; ++i) {
		if (ice_add_candidate(remote.candidates + i, &agent->remote)) {
			JLOG_WARN("Failed to add candidate from remote description");
			continue;
		}
		ice_candidate_t *remote = agent->remote.candidates + agent->remote.candidates_count - 1;
		if (agent_add_candidate_pairs_for_remote(agent, remote))
			JLOG_WARN("Failed to add candidate pair");
	}

	if (restart) {
		apply_early_checks(agent);
		agent_change_state(agent, agent->previous.expiry > current_timestamp()
		                              ? JUICE_STATE_CONNECTED
		                              : JUICE_STATE_CONNECTING);
	}

	conn_unlock(agent);
	conn_interrupt(agent);
	return JUICE_ERR_SUCCESS;
}

int agent_add_remote_candidate(juice_agent_t *agent, const char *sdp) {
	conn_lock(agent);
	JLOG_VERBOSE("Adding remote candidate: %s", sdp);
	if (agent->remote.finished) {
		JLOG_ERROR("Remote candidate added after remote gathering done");
		conn_unlock(agent);
		return JUICE_ERR_FAILED;
	}
	ice_candidate_t candidate;
	int ret = ice_parse_candidate_sdp(sdp, &candidate);
	if (ret < 0) {
		if (ret == ICE_PARSE_IGNORED) {
			JLOG_DEBUG("Ignored SDP candidate: %s", sdp);
			conn_unlock(agent);
			return JUICE_ERR_IGNORED;
		}

		JLOG_ERROR("Failed to parse remote SDP candidate: %s", sdp);
		conn_unlock(agent);
		return JUICE_ERR_INVALID;
	}
	if (ice_add_candidate(&candidate, &agent->remote)) {
		JLOG_ERROR("Failed to add candidate to remote description");
		conn_unlock(agent);
		return JUICE_ERR_FAILED;
	}
	ice_candidate_t *remote = agent->remote.candidates + agent->remote.candidates_count - 1;
	if (agent_add_candidate_pairs_for_remote(agent, remote)) {
		JLOG_WARN("Failed to add candidate pair");
		conn_unlock(agent);
		return JUICE_ERR_FAILED;
	}

	conn_unlock(agent);
	conn_interrupt(agent);
	return JUICE_ERR_SUCCESS;
}

int agent_set_local_ice_attributes(juice_agent_t *agent, const char *ufrag, const char *pwd) {
	if (!credentials_are_valid(ufrag, pwd, ICE_MAX_LOCAL_UFRAG_LEN))
		return JUICE_ERR_INVALID;

	conn_lock(agent);
	int ret = JUICE_ERR_SUCCESS;
	if (!agent->conn_impl) {
		strcpy(agent->local.ice_ufrag, ufrag);
		strcpy(agent->local.ice_pwd, pwd);
	} else if (!can_restart(agent) || !*agent->remote.ice_ufrag) {
		ret = JUICE_ERR_FAILED;
	} else if (!strcmp(ufrag, agent->local.ice_ufrag) && !strcmp(pwd, agent->local.ice_pwd)) {
		// Restoring the active credentials cancels an uncommitted local offer.
		bool cancelled =
		    agent->pending_network_change && !agent->gathering_done && !agent->regather_pending;
		if (agent->pending_network_change)
			discard_staged_servers(agent);
		free(agent->pending_local);
		agent->pending_local = NULL;
		clear_early_checks(agent);
		if (cancelled && agent->config.cb_gathering_done)
			agent->config.cb_gathering_done(agent, agent->config.user_ptr);
	} else if (!strcmp(ufrag, agent->local.ice_ufrag) || !strcmp(pwd, agent->local.ice_pwd)) {
		ret = JUICE_ERR_INVALID;
	} else if (agent->pending_local) {
		if (strcmp(ufrag, agent->pending_local->ice_ufrag) ||
		    strcmp(pwd, agent->pending_local->ice_pwd))
			ret = JUICE_ERR_FAILED;
	} else {
		ret = prepare_restart(agent, ufrag, pwd);
	}
	conn_unlock(agent);
	return ret;
}

int agent_add_turn_server(juice_agent_t *agent, const juice_turn_server_t *turn_server) {
	if (agent->conn_impl) {
		// The array must no be reallocated anymore after gathering started
		JLOG_WARN("Unable to add TURN server, candidates gathering already started");
		return -1;
	}

	juice_turn_server_t *new_turn_servers =
	    realloc(agent->config.turn_servers,
	            (agent->config.turn_servers_count + 1) * sizeof(juice_turn_server_t));
	if (!new_turn_servers) {
		JLOG_FATAL("Memory allocation for TURN servers failed");
		return -1;
	}
	memset(new_turn_servers + agent->config.turn_servers_count, 0, sizeof(juice_turn_server_t));
	agent->config.turn_servers = new_turn_servers;
	if (copy_turn_server(new_turn_servers + agent->config.turn_servers_count, turn_server) < 0) {
		return -1;
	}
	agent->config.turn_servers_count++;
	return 0;
}

int agent_set_remote_gathering_done(juice_agent_t *agent) {
	conn_lock(agent);
	agent->remote.finished = true;
	conn_unlock(agent);
	conn_interrupt(agent);
	return 0;
}

int agent_send(juice_agent_t *agent, const char *data, size_t size, int ds) {
	// Snapshot the destination before a concurrent restart can recycle its entry.
	// Never acquire the connection/registry lock while holding route_mutex.
	mutex_lock(&agent->route_mutex);
	agent_stun_entry_t *entry = atomic_load(&agent->selected_entry);
	if (entry && !entry->relay_entry) {
		addr_record_t dst = entry->record;
		mutex_unlock(&agent->route_mutex);
		return agent_direct_send(agent, &dst, data, size, ds);
	}
	mutex_unlock(&agent->route_mutex);

	conn_lock(agent);
	entry = atomic_load(&agent->selected_entry);
	int ret = -1;
	if (entry || agent->previous.expiry > current_timestamp()) {
		agent_stun_entry_t *relay = entry ? entry->relay_entry : agent->previous.relay;
		addr_record_t dst = entry ? entry->record : agent->previous.record;
		ret = relay ? agent_channel_send(agent, relay, &dst, data, size, ds)
		            : agent_direct_send(agent, &dst, data, size, ds);
	}
	conn_unlock(agent);
	return ret;
}

int agent_direct_send(juice_agent_t *agent, const addr_record_t *dst, const char *data, size_t size,
                      int ds) {
	return conn_send(agent, dst, data, size, ds);
}

int agent_relay_send(juice_agent_t *agent, agent_stun_entry_t *entry, const addr_record_t *dst,
                     const char *data, size_t size, int ds) {
	if (!entry->turn) {
		JLOG_ERROR("Missing TURN state on relay entry");
		return -1;
	}

	JLOG_VERBOSE("Sending datagram via TURN Send Indication, size=%d", size);

	// Send CreatePermission if necessary
	if (!turn_has_permission(&entry->turn->map, dst))
		if (agent_send_turn_create_permission_request(agent, entry, dst, ds))
			return -1;

	// Send the data in a TURN Send indication
	stun_message_t msg;
	memset(&msg, 0, sizeof(msg));
	msg.msg_class = STUN_CLASS_INDICATION;
	msg.msg_method = STUN_METHOD_SEND;
	juice_random(msg.transaction_id, STUN_TRANSACTION_ID_SIZE);
	msg.peers_size = 1;
	msg.peers[0] = *dst;
	msg.data = data;
	msg.data_size = size;

	char buffer[BUFFER_SIZE];
	int len = stun_write(buffer, BUFFER_SIZE, &msg, NULL); // no password
	if (len <= 0) {
		JLOG_ERROR("STUN message write failed");
		return -1;
	}

	return agent_direct_send(agent, &entry->record, buffer, len, ds);
}

int agent_channel_send(juice_agent_t *agent, agent_stun_entry_t *entry, const addr_record_t *record,
                       const char *data, size_t size, int ds) {
	if (!entry->turn) {
		JLOG_ERROR("Missing TURN state on relay entry");
		return -1;
	}

	turn_map_t *map = &entry->turn->map;
	uint16_t channel;
	if (!turn_get_bound_channel(map, record, &channel)) {
		// Use Send indications only with permission for the peer IP address.
		// See https://www.rfc-editor.org/rfc/rfc8656.html#section-11.1
		// Allow for STUN framing. Large packets still use the compact ChannelData.
		bool can_indicate =
		    size <= BUFFER_SIZE - TURN_SEND_INDICATION_RESERVE && turn_has_permission(map, record);
		if (!turn_get_pending_channel(map, record, &channel) &&
		    agent_send_turn_channel_bind_request(agent, entry, record, ds, &channel) < 0 &&
		    !can_indicate)
			return -1;
		if (can_indicate)
			return agent_relay_send(agent, entry, record, data, size, ds);
	}

	JLOG_VERBOSE("Sending datagram via TURN ChannelData, channel=0x%hX, size=%d", channel, size);

	// Send the data wrapped as ChannelData
	char buffer[BUFFER_SIZE];
	int len = turn_wrap_channel_data(buffer, BUFFER_SIZE, data, size, channel);
	if (len <= 0) {
		JLOG_ERROR("TURN ChannelData wrapping failed");
		return -1;
	}

	return agent_direct_send(agent, &entry->record, buffer, len, ds);
}

juice_state_t agent_get_state(juice_agent_t *agent) {
	conn_lock(agent);
	juice_state_t state = agent->state;
	conn_unlock(agent);
	return state;
}

int agent_get_selected_candidate_pair(juice_agent_t *agent, ice_candidate_t *local,
                                      ice_candidate_t *remote) {
	conn_lock(agent);
	if (agent->previous.expiry && agent->previous.expiry > current_timestamp()) {
		if (local)
			*local = agent->previous.local;
		if (remote)
			*remote = agent->previous.remote;
		conn_unlock(agent);
		return 0;
	}
	ice_candidate_pair_t *pair = agent->selected_pair;
	if (!pair || agent->awaiting_nomination || agent->state == JUICE_STATE_FAILED) {
		conn_unlock(agent);
		return -1;
	}

	if (local)
		*local = pair->local ? *pair->local : agent->local.candidates[0];
	if (remote)
		*remote = *pair->remote;

	conn_unlock(agent);
	return 0;
}

int agent_conn_update(juice_agent_t *agent, timestamp_t *next_timestamp) {
	return agent_bookkeeping(agent, next_timestamp);
}

int agent_conn_recv(juice_agent_t *agent, char *buf, size_t len, const addr_record_t *src) {
	agent_input(agent, buf, len, src, NULL);
	return 0; // ignore errors
}

int agent_conn_fail(juice_agent_t *agent) {
	agent_change_state(agent, JUICE_STATE_FAILED);
	return 0;
}

static bool previous_path_matches(const agent_previous_route_t *previous, const addr_record_t *src,
                                  const addr_record_t *relayed) {
	return addr_record_is_equal(&previous->record, src, true) &&
	       ((!relayed && !previous->relay) ||
	        (relayed && previous->relay &&
	         addr_record_is_equal(&previous->local.resolved, relayed, true)));
}

// Use only the previous generation's credentials and transport. These messages
// must not generate peer-reflexive candidates or change the new ICE role.
static int send_previous_binding(juice_agent_t *agent, const uint8_t *response_id) {
	agent_previous_route_t *path = &agent->previous;
	agent_previous_consent_t *consent = &path->consent;
	stun_message_t msg = {0};
	msg.msg_method = STUN_METHOD_BINDING;
	const char *password = NULL;
	if (response_id) {
		msg.msg_class = STUN_CLASS_RESP_SUCCESS;
		memcpy(msg.transaction_id, response_id, sizeof(msg.transaction_id));
		msg.mapped = path->record;
		password = consent->local_pwd;
	} else {
		juice_random(msg.transaction_id, sizeof(msg.transaction_id));
#if defined(JUICE_DISABLE_CONSENT_FRESHNESS) && JUICE_DISABLE_CONSENT_FRESHNESS
		msg.msg_class = STUN_CLASS_INDICATION;
#else
		msg.msg_class = STUN_CLASS_REQUEST;
		strcpy(msg.credentials.username, consent->request_user);
		password = consent->remote_pwd;
		msg.priority = ice_compute_priority(ICE_CANDIDATE_TYPE_PEER_REFLEXIVE,
		                                    path->record.addr.ss_family, 1, 0, false);
		msg.has_ice_controlling = consent->mode == AGENT_MODE_CONTROLLING;
		msg.has_ice_controlled = !msg.has_ice_controlling;
		msg.ice_controlling = msg.ice_controlled = consent->tiebreaker;
		agent_consent_probe_t *probe = &consent->probes[consent->index];
		consent->index = (consent->index + 1) % MAX_CONSENT_PROBES;
		memcpy(probe->id, msg.transaction_id, sizeof(probe->id));
		probe->expires = current_timestamp() + CONSENT_TIMEOUT;
#endif
	}
	char buffer[BUFFER_SIZE];
	int len = stun_write(buffer, sizeof(buffer), &msg, password);
	if (len < 1)
		return -1;
	return path->relay
	           ? agent_channel_send(agent, path->relay, &path->record, buffer, (size_t)len, 0)
	           : agent_direct_send(agent, &path->record, buffer, (size_t)len, 0);
}

static bool handle_previous_binding(juice_agent_t *agent, void *buf, size_t size,
                                    const stun_message_t *msg, const addr_record_t *src,
                                    const addr_record_t *relayed) {
	agent_previous_route_t *path = &agent->previous;
	agent_previous_consent_t *consent = &path->consent;
	timestamp_t now = current_timestamp();
	if (path->expiry <= now || !previous_path_matches(path, src, relayed))
		return false;
	if (msg->msg_class == STUN_CLASS_REQUEST) {
		if (strcmp(msg->credentials.username, consent->response_user))
			return false;
		if (stun_check_integrity(buf, size, msg, consent->local_pwd))
			send_previous_binding(agent, msg->transaction_id);
		return true;
	}
	if (!STUN_IS_RESPONSE(msg->msg_class))
		return false;
	for (int i = 0; i < MAX_CONSENT_PROBES; ++i) {
		agent_consent_probe_t *probe = &consent->probes[i];
		if (probe->expires <= now || memcmp(probe->id, msg->transaction_id, sizeof(probe->id)))
			continue;
		if (!stun_check_integrity(buf, size, msg, consent->remote_pwd))
			return true;
		probe->expires = 0;
		if (msg->msg_class == STUN_CLASS_RESP_SUCCESS)
			path->expiry = now + CONSENT_TIMEOUT;
		else if (msg->error_code == 403)
			// An authenticated STUN 403 response revokes consent immediately.
			// See https://www.rfc-editor.org/rfc/rfc7675.html#section-5.2
			path->expiry = now;
		return true;
	}
	return false;
}

int agent_input(juice_agent_t *agent, char *buf, size_t len, const addr_record_t *src,
                const addr_record_t *relayed) {
	JLOG_VERBOSE("Received datagram, size=%d", len);

	if (agent->state == JUICE_STATE_DISCONNECTED || agent->state == JUICE_STATE_GATHERING)
		return 0;

	if (is_stun_datagram(buf, len)) {
		if (JLOG_DEBUG_ENABLED) {
			char src_str[ADDR_MAX_STRING_LEN];
			addr_record_to_string(src, src_str, ADDR_MAX_STRING_LEN);
			if (relayed) {
				char relayed_str[ADDR_MAX_STRING_LEN];
				addr_record_to_string(relayed, relayed_str, ADDR_MAX_STRING_LEN);
				JLOG_DEBUG("Received STUN datagram from %s relayed via %s", src_str, relayed_str);
			} else {
				JLOG_DEBUG("Received STUN datagram from %s", src_str);
			}
		}
		stun_message_t msg;
		if (stun_read(buf, len, &msg) < 0) {
			JLOG_ERROR("STUN message reading failed");
			return -1;
		}
		return agent_dispatch_stun(agent, buf, len, &msg, src, relayed);
	}

	if (JLOG_DEBUG_ENABLED) {
		char src_str[ADDR_MAX_STRING_LEN];
		addr_record_to_string(src, src_str, ADDR_MAX_STRING_LEN);
		if (relayed) {
			char relayed_str[ADDR_MAX_STRING_LEN];
			addr_record_to_string(relayed, relayed_str, ADDR_MAX_STRING_LEN);
			JLOG_DEBUG("Received non-STUN datagram from %s relayed via %s", src_str, relayed_str);
		} else {
			JLOG_DEBUG("Received non-STUN datagram from %s", src_str);
		}
	}
	agent_previous_route_t *previous = &agent->previous;
	timestamp_t until = previous->expiry ? previous->expiry : previous->receive_until;
	if (until > current_timestamp() && previous_path_matches(previous, src, relayed)) {
		if (agent->config.cb_recv)
			agent->config.cb_recv(agent, buf, len, agent->config.user_ptr);
		return 0;
	}
	agent_stun_entry_t *entry = agent_find_entry_from_record(agent, src, relayed);
	if (!entry) {
		JLOG_WARN("Received a datagram from unknown address, ignoring");
		return -1;
	}
	switch (entry->type) {
	case AGENT_STUN_ENTRY_TYPE_RELAY:
		if (is_channel_data(buf, len)) {
			JLOG_DEBUG("Received ChannelData datagram");
			return agent_process_channel_data(agent, entry, buf, len);
		}
		break;

	case AGENT_STUN_ENTRY_TYPE_CHECK:
		JLOG_DEBUG("Received application datagram");
		if (agent->config.cb_recv)
			agent->config.cb_recv(agent, buf, len, agent->config.user_ptr);
		return 0;

	default:
		break;
	}

	JLOG_WARN("Received unexpected non-STUN datagram, ignoring");
	return -1;
}

void agent_register_entry_for_candidate_pair(juice_agent_t *agent, ice_candidate_pair_t *pair,
                                             agent_stun_entry_t *relay_entry) {
	JLOG_VERBOSE("Registering STUN entry %d for candidate pair checking", agent->entries_count);
	agent_stun_entry_t *entry = agent->entries + agent->entries_count;
	entry->type = AGENT_STUN_ENTRY_TYPE_CHECK;
	entry->state = AGENT_STUN_ENTRY_STATE_IDLE;
	entry->mode = AGENT_MODE_UNKNOWN;
	entry->pair = pair;
	entry->record = pair->remote->resolved;
	entry->relay_entry = relay_entry;
	entry->permission_deadline = 0;
	juice_random(entry->transaction_id, STUN_TRANSACTION_ID_SIZE);
	entry->transaction_id_expired = false;
	++agent->entries_count;

	if (pair->remote->type == ICE_CANDIDATE_TYPE_HOST)
		agent_translate_host_candidate_entry(agent, entry);
}

int agent_conn_tcp_state(juice_agent_t *agent, const addr_record_t *dst, tcp_state_t state) {
	for (int i = 0; i < agent->entries_count; ++i) {
		agent_stun_entry_t *entry = agent->entries + i;
		if (entry_is_tcp(entry) && addr_record_is_equal(&entry->record, dst, true)) {
			entry->tcp_state = state;
			switch (state) {
			case TCP_STATE_CONNECTED:
				agent_arm_transmission(agent, entry, 0); // transmit now
				break;
			case TCP_STATE_DISCONNECTED:
			case TCP_STATE_FAILED:
				entry->state = AGENT_STUN_ENTRY_STATE_FAILED;
				entry->next_transmission = 0;

				if(entry->pair)
					entry->pair->state = ICE_CANDIDATE_PAIR_STATE_FAILED;

				conn_interrupt(agent);
				break;
			default:
				break;
			}
			return 0;
		}
	}

	JLOG_WARN("No entry found for TCP address");
	return -1;
}

static void update_previous_route(juice_agent_t *agent, bool nominated, timestamp_t now,
                                  timestamp_t *next_timestamp) {
	agent_previous_route_t *previous = &agent->previous;
	if (previous->receive_until && now >= previous->receive_until)
		memset(previous, 0, sizeof(*previous));
	if (!previous->expiry)
		return;

	if (nominated || now >= previous->expiry) {
		// The controlling peer may finish first. Accept in-flight packets only from the old tuple.
		previous->receive_until = previous->expiry;
		if (previous->receive_until > now + NOMINATION_TIMEOUT)
			previous->receive_until = now + NOMINATION_TIMEOUT;
		previous->expiry = 0;
		memset(&previous->consent, 0, sizeof(previous->consent));
		if (!nominated)
			agent_change_state(agent, JUICE_STATE_CONNECTING);
		return;
	}

	agent_previous_consent_t *consent = &previous->consent;
	if (consent->next && now >= consent->next) {
		send_previous_binding(agent, NULL);
		consent->next = now + consent_period();
	}
	if (consent->next && *next_timestamp > consent->next)
		*next_timestamp = consent->next;
	if (*next_timestamp > previous->expiry)
		*next_timestamp = previous->expiry;
}

static inline bool pair_is_relayed(const ice_candidate_pair_t *pair) {
	return pair->local && pair->local->type == ICE_CANDIDATE_TYPE_RELAYED;
}

// A direct local socket can still reach a remote relay.
static bool pair_uses_relay(const ice_candidate_pair_t *pair) {
	return pair_is_relayed(pair) ||
	       (pair->remote && pair->remote->type == ICE_CANDIDATE_TYPE_RELAYED);
}

static bool can_shorten_network_change_delay(const juice_agent_t *agent,
                                             const ice_candidate_pair_t *pair) {
	return agent->network_changed && agent->awaiting_nomination && !agent->previous.expiry &&
	       pair->state == ICE_CANDIDATE_PAIR_STATE_SUCCEEDED &&
	       pair->consent_expiry > agent->nomination_started && pair->remote &&
	       pair->remote->transport == ICE_CANDIDATE_TRANSPORT_UDP;
}

// If the peer replaced its sole UDP relay and we kept our only allocation,
// a pending socket-to-relay check cannot produce a direct path.
static bool can_nominate_replacement_relay(juice_agent_t *agent, const ice_candidate_pair_t *pair) {
	return agent->previous.relay && agent->previous.remote.type == ICE_CANDIDATE_TYPE_RELAYED &&
	       agent->remote.candidates_count == 1 && pair->remote == agent->remote.candidates &&
	       pair->remote->type == ICE_CANDIDATE_TYPE_RELAYED &&
	       pair->remote->transport == ICE_CANDIDATE_TRANSPORT_UDP && pair_is_relayed(pair) &&
	       ice_candidates_count(&agent->local, ICE_CANDIDATE_TYPE_RELAYED) == 1 &&
	       addr_record_is_equal(&pair->local->resolved, &agent->previous.local.resolved, true) &&
	       pair->state == ICE_CANDIDATE_PAIR_STATE_SUCCEEDED &&
	       pair->consent_expiry > agent->nomination_started;
}

// The controlling agent decides how long to wait before nominating a pair.
// See https://www.rfc-editor.org/rfc/rfc8445.html#section-8.1.1
timediff_t agent_nomination_delay(juice_agent_t *agent, const ice_candidate_pair_t *pair,
                                  bool direct_pending) {
	if (!agent->remote.finished || !agent->gathering_done || !pair_uses_relay(pair) ||
	    !pair->check_started || pair->check_started > agent->nomination_started)
		return NOMINATION_TIMEOUT;

	// After a network change the previous nominated route cannot carry data.
	// Nominate a verified relay immediately unless a better direct path is
	// still being checked. Give that path one minimum RTO plus the observed
	// check duration and a pacing interval. Do not change STUN retransmissions.
	timediff_t elapsed = agent->nomination_started - pair->check_started;
	if (can_shorten_network_change_delay(agent, pair)) {
		if (!direct_pending)
			return 0;
		timediff_t grace = MIN_STUN_RETRANSMISSION_TIMEOUT + STUN_PACING_TIME;
		return elapsed >= NOMINATION_TIMEOUT - grace ? NOMINATION_TIMEOUT : grace + elapsed;
	}

	if (!agent->previous.expiry || direct_pending ||
	    ice_find_candidate_from_addr(&agent->remote, &agent->previous.remote.resolved,
	                                 ICE_CANDIDATE_TYPE_UNKNOWN))
		return NOMINATION_TIMEOUT;

	if (can_nominate_replacement_relay(agent, pair))
		return 0;

	// Use elapsed check time rather than an RTT sample. Retries and TURN setup
	// increase the wait. Neither the STUN RTO nor consent timers are changed.
	if (elapsed >= NOMINATION_TIMEOUT / 2)
		return NOMINATION_TIMEOUT;
	timediff_t delay = 2 * elapsed + STUN_PACING_TIME;
	if (delay > NOMINATION_TIMEOUT)
		return NOMINATION_TIMEOUT;
	return delay < MIN_RESTART_NOMINATION_DELAY ? MIN_RESTART_NOMINATION_DELAY : delay;
}

static void prepare_relay_channel(juice_agent_t *agent, agent_stun_entry_t *entry) {
	agent_stun_entry_t *relay = entry->relay_entry;
	if (!agent->previous.expiry || !relay || !relay->turn)
		return;
	turn_map_t *map = &relay->turn->map;
	if (!turn_get_bound_channel(map, &entry->record, NULL) &&
	    !turn_get_pending_channel(map, &entry->record, NULL))
		agent_send_turn_channel_bind_request(agent, relay, &entry->record, 0, NULL);
}

// On a new network, TURN has no permissions from the old allocation. Sending
// CreatePermission and a Binding request back-to-back loses the check if the
// Send indication arrives first. Use the preceding pacing slot for permission
// setup. Do not start the check's RTO until we actually transmit the check.
static void prepare_relay_check(juice_agent_t *agent, agent_stun_entry_t *entry, timestamp_t now,
                                timestamp_t *next_timestamp) {
	agent_stun_entry_t *relay = entry->relay_entry;
	if (!agent->network_changed || !relay || !relay->turn || !entry->pair ||
	    entry->pair->check_started || entry_is_tcp(entry))
		return;

	if (!entry->permission_deadline) {
		timestamp_t start = entry->next_transmission - STUN_PACING_TIME;
		if (start > now) {
			if (*next_timestamp > start)
				*next_timestamp = start;
			return;
		}
		if (turn_has_permission(&relay->turn->map, &entry->record) ||
		    agent_send_turn_create_permission_request(agent, relay, &entry->record, 0))
			return;

		entry->permission_deadline = now + MIN_STUN_RETRANSMISSION_TIMEOUT;
	}

	// A lost permission response must not stall ICE. At the deadline the
	// normal relay send path can retry CreatePermission and run the check.
	if (entry->next_transmission <= now && now < entry->permission_deadline &&
	    !turn_has_permission(&relay->turn->map, &entry->record))
		entry->next_transmission = entry->permission_deadline;
}

int agent_bookkeeping(juice_agent_t *agent, timestamp_t *next_timestamp) {
	JLOG_VERBOSE("Bookkeeping...");

	timestamp_t now = current_timestamp();
	*next_timestamp = now + 6000000;

	if (agent->state == JUICE_STATE_DISCONNECTED || agent->state == JUICE_STATE_GATHERING)
		return 0;

	for (int i = 0; i < agent->entries_count; ++i) {
		agent_stun_entry_t *entry = agent->entries + i;

		// Rollback may leave a hole before checks added to the active generation.
		if (entry->type == AGENT_STUN_ENTRY_TYPE_EMPTY)
			continue;

		if (entry->state == AGENT_STUN_ENTRY_STATE_PENDING) { // STUN transmission or retransmission
			prepare_relay_check(agent, entry, now, next_timestamp);
			if (entry->next_transmission > now)
				continue;

			if (entry_is_tcp(entry)) {
			    if (entry->tcp_state == TCP_STATE_DISCONNECTED)
					conn_tcp_connect(agent, &entry->record); // First attempt a TCP connection

				if (entry->tcp_state != TCP_STATE_CONNECTED) {
					// Still connecting, agent_conn_tcp_state() will arm the entry on success or
					// failure. Leaving the entry overdue would make bookkeeping run again
					// immediately, polling in a loop until the connection times out.
					entry->next_transmission = now + MIN_STUN_RETRANSMISSION_TIMEOUT;
					continue;
				}
			}

			if (entry->retransmissions >= 0) {
				if (JLOG_DEBUG_ENABLED) {
					char record_str[ADDR_MAX_STRING_LEN];
					addr_record_to_string(&entry->record, record_str, ADDR_MAX_STRING_LEN);
					if (entry->retransmissions == 0) {
						JLOG_DEBUG("STUN entry %d: Sending request to %s (no retransmission)", i,
						           record_str);
					} else if (entry->retransmissions == 1) {
						JLOG_DEBUG("STUN entry %d: Sending request to %s (1 retransmission left)",
						           i, record_str);
					} else {
						JLOG_DEBUG("STUN entry %d: Sending request to %s (%d retransmissions left)",
						           i, record_str, entry->retransmissions);
					}
				}
				if (entry->transaction_id_expired) {
					juice_random(entry->transaction_id, STUN_TRANSACTION_ID_SIZE);
					entry->transaction_id_expired = false;
				}
				int ret;
				switch (entry->type) {
				case AGENT_STUN_ENTRY_TYPE_RELAY:
					ret = agent_send_turn_allocate_request(agent, entry, STUN_METHOD_ALLOCATE);
					break;

				default:
					ret = agent_send_stun_binding(agent, entry, STUN_CLASS_REQUEST, 0, NULL, NULL);
					break;
				}

				if (ret >= 0) {
					if (entry->pair && !entry->pair->check_started)
						entry->pair->check_started = now;
					--entry->retransmissions;
					if (entry->retransmissions < 0) {
						entry->next_transmission = now + LAST_STUN_RETRANSMISSION_TIMEOUT;
					} else {
						entry->next_transmission = now + entry->retransmission_timeout;
						entry->retransmission_timeout *= 2;
					}
					continue;
				}
			}

			// Failure sending or end of retransmissions
			JLOG_DEBUG("STUN entry %d: Failed", i);
			entry->state = AGENT_STUN_ENTRY_STATE_FAILED;
			entry->next_transmission = 0;

			switch (entry->type) {
			case AGENT_STUN_ENTRY_TYPE_RELAY:
				JLOG_INFO("TURN allocation failed");
				agent_update_gathering_done(agent);
				break;

			case AGENT_STUN_ENTRY_TYPE_SERVER:
				JLOG_INFO("STUN server binding failed");
				agent_update_gathering_done(agent);
				break;

			default:
				if (entry->pair) {
					JLOG_DEBUG("Candidate pair check failed");
					entry->pair->state = ICE_CANDIDATE_PAIR_STATE_FAILED;
				}
				break;
			}
		}
		// STUN keepalives
		else if (entry->state == AGENT_STUN_ENTRY_STATE_SUCCEEDED_KEEPALIVE) {
#if defined(JUICE_DISABLE_CONSENT_FRESHNESS) && JUICE_DISABLE_CONSENT_FRESHNESS
			// No expiration
#else
			// Consent freshness expiration
			if (entry->pair && entry->pair->consent_expiry <= now) {
				JLOG_INFO("STUN entry %d: Consent expired for candidate pair", i);
				entry->pair->state = ICE_CANDIDATE_PAIR_STATE_FAILED;
				entry->state = AGENT_STUN_ENTRY_STATE_FAILED;
				entry->next_transmission = 0;
				continue;
			}
#endif

			if (entry->next_transmission > now)
				continue;

			JLOG_DEBUG("STUN entry %d: Sending keepalive", i);

			juice_random(entry->transaction_id, STUN_TRANSACTION_ID_SIZE);
			entry->transaction_id_expired = false;

			int ret;
			switch (entry->type) {
			case AGENT_STUN_ENTRY_TYPE_RELAY:
				// RFC 8445 5.1.1.4. Keeping Candidates Alive:
				// Refreshes for allocations are done using the Refresh transaction, as described in
				// [RFC5766]
				ret = agent_send_turn_allocate_request(agent, entry, STUN_METHOD_REFRESH);
				break;
			case AGENT_STUN_ENTRY_TYPE_SERVER:
				// RFC 8445 5.1.1.4. Keeping Candidates Alive:
				// For server-reflexive candidates learned through a Binding request, the bindings
				// MUST be kept alive by additional Binding requests to the server.
				ret = agent_send_stun_binding(agent, entry, STUN_CLASS_REQUEST, 0, NULL, NULL);
				break;
			default:
#if defined(JUICE_DISABLE_CONSENT_FRESHNESS) && JUICE_DISABLE_CONSENT_FRESHNESS
				// RFC 8445 11. Keepalives:
				// All endpoints MUST send keepalives for each data session. [...] STUN keepalives
				// MUST be used when an ICE agent is a full ICE implementation and is communicating
				// with a peer that supports ICE (lite or full). [...] When STUN is being used for
				// keepalives, a STUN Binding Indication is used [RFC5389].
				ret = agent_send_stun_binding(agent, entry, STUN_CLASS_INDICATION, 0, NULL, NULL);
#else
				// RFC 7675 4. Design Considerations:
				// STUN binding requests sent for consent freshness also serve the keepalive purpose
				// (i.e., to keep NAT bindings alive). Because of that, dedicated keepalives (e.g.,
				// STUN Binding Indications) are not sent on candidate pairs where consent requests
				// are sent, in accordance with Section 20.2.3 of [RFC5245].
				ret = agent_send_stun_binding(agent, entry, STUN_CLASS_REQUEST, 0, NULL, NULL);
#endif
				break;
			}

			if (ret < 0) {
				JLOG_WARN("Sending keepalive failed");
				agent_arm_transmission(agent, entry, STUN_KEEPALIVE_PERIOD);
				continue;
			}

			agent_arm_keepalive(agent, entry);

		} else {
			// Entry does not transmit, unset next transmission
			entry->next_transmission = 0;
		}
	}

	int pending_count = 0;
	bool direct_pending = false;
	bool nominating = false;
	ice_candidate_pair_t *nominated_pair = NULL;
	ice_candidate_pair_t *selected_pair = NULL;
	for (int i = 0; i < agent->candidate_pairs_count; ++i) {
		ice_candidate_pair_t *pair = agent->ordered_pairs[i];
		// Do not send a second USE-CANDIDATE while the first is outstanding,
		// even if a better pair succeeds before the nomination response.
		if (pair->nomination_requested && pair->state == ICE_CANDIDATE_PAIR_STATE_SUCCEEDED)
			nominating = true;
		if (pair->nominated) {
			// RFC 8445 8.1.1. Nominating Pairs:
			// If more than one candidate pair is nominated by the controlling agent, and if the
			// controlled agent accepts multiple nominations requests, the agents MUST produce the
			// selected pairs and use the pairs with the highest priority.
			if (!nominated_pair) {
				nominated_pair = pair;
				selected_pair = pair;
			}
		} else if (pair->state == ICE_CANDIDATE_PAIR_STATE_SUCCEEDED) {
			if (!selected_pair)
				selected_pair = pair;
		} else if (pair->state == ICE_CANDIDATE_PAIR_STATE_PENDING) {
			if (agent->mode == AGENT_MODE_CONTROLLING && selected_pair) {
				// A higher-priority pair will be used, we can stop checking.
				// Entries will be synchronized after the current loop.
				JLOG_VERBOSE("Cancelling check for lower-priority pair");
				pair->state = ICE_CANDIDATE_PAIR_STATE_FROZEN;
			} else {
				++pending_count;
				if (!pair_uses_relay(pair))
					direct_pending = true;
			}
		}
	}

	if (agent->mode == AGENT_MODE_CONTROLLING && nominated_pair) {
		// RFC 8445 8.1.1. Nominating Pairs:
		// Once the controlling agent has successfully nominated a candidate pair, the agent MUST
		// NOT nominate another pair for same component of the data stream within the ICE session.
		for (int i = 0; i < agent->candidate_pairs_count; ++i) {
			ice_candidate_pair_t *pair = agent->ordered_pairs[i];
			if (pair != nominated_pair && pair->state == ICE_CANDIDATE_PAIR_STATE_PENDING) {
				// Entries will be synchronized after the current loop.
				JLOG_VERBOSE("Cancelling check for non-nominated pair");
				pair->state = ICE_CANDIDATE_PAIR_STATE_FROZEN;
			}
		}
		pending_count = 0;
	}

	// Cancel entries of frozen pairs
	for (int i = 0; i < agent->entries_count; ++i) {
		agent_stun_entry_t *entry = agent->entries + i;
		if (entry->pair && entry->pair->state == ICE_CANDIDATE_PAIR_STATE_FROZEN &&
		    entry->state != AGENT_STUN_ENTRY_STATE_IDLE &&
		    entry->state != AGENT_STUN_ENTRY_STATE_CANCELLED) {
			JLOG_DEBUG("STUN entry %d: Cancelled", i);
			entry->state = AGENT_STUN_ENTRY_STATE_CANCELLED;
			entry->next_transmission = 0;
		}
	}

	if (nominated_pair && nominated_pair->state == ICE_CANDIDATE_PAIR_STATE_FAILED) {
		JLOG_WARN("Lost connectivity");
		agent_change_state(agent, JUICE_STATE_FAILED);
		return 0;
	}

	update_previous_route(agent, nominated_pair != NULL, now, next_timestamp);

	if (nominated_pair && agent->awaiting_nomination) {
		agent->awaiting_nomination = false;
		agent->selected_pair = NULL; // publish before notifying the caller
	}
	if (selected_pair) {
		// Change selected entry if this is a new selected pair
		if (agent->selected_pair != selected_pair) {
			JLOG_DEBUG(selected_pair->nominated ? "New selected and nominated pair"
			                                    : "New selected pair");
			agent->selected_pair = selected_pair;

			// Start nomination timer if controlling
			if (agent->mode == AGENT_MODE_CONTROLLING)
				agent->nomination_started = now;

			for (int i = 0; i < agent->entries_count; ++i) {
				agent_stun_entry_t *entry = agent->entries + i;
				if (entry->pair == selected_pair && !agent->awaiting_nomination &&
				    !agent->previous.expiry) {
					atomic_store(&agent->selected_entry, entry);
					break;
				}
			}
		}

		if (nominated_pair) {
			// Completed
			// Do not allow direct transition from connecting to completed
			if (agent->state == JUICE_STATE_CONNECTING)
				agent_change_state(agent, JUICE_STATE_CONNECTED);

			agent_change_state(agent, JUICE_STATE_COMPLETED);

			agent_stun_entry_t *nominated_entry = NULL;
			agent_stun_entry_t *relay_entry = NULL;
			for (int i = 0; i < agent->entries_count; ++i) {
				agent_stun_entry_t *entry = agent->entries + i;
				if (entry->pair && entry->pair == nominated_pair) {
					nominated_entry = entry;
					relay_entry = nominated_entry->relay_entry;
					break;
				}
			}

			// Enable keepalive for the entry of the nominated pair
			if (nominated_entry &&
			    nominated_entry->state != AGENT_STUN_ENTRY_STATE_SUCCEEDED_KEEPALIVE) {
				nominated_entry->state = AGENT_STUN_ENTRY_STATE_SUCCEEDED_KEEPALIVE;
				agent_arm_keepalive(agent, nominated_entry);
				atomic_store(&agent->selected_entry, nominated_entry); // for consistency
			}

			// If the entry of the nominated candidate is relayed locally, we need also to
			// refresh the corresponding TURN session regularly
			if (relay_entry && relay_entry->state != AGENT_STUN_ENTRY_STATE_SUCCEEDED_KEEPALIVE) {
				relay_entry->state = AGENT_STUN_ENTRY_STATE_SUCCEEDED_KEEPALIVE;
				agent_arm_keepalive(agent, relay_entry);
			}

			// Disable keepalives for other entries
			for (int i = 0; i < agent->entries_count; ++i) {
				agent_stun_entry_t *entry = agent->entries + i;
				if (entry != nominated_entry && entry != relay_entry &&
				    entry->state == AGENT_STUN_ENTRY_STATE_SUCCEEDED_KEEPALIVE)
					entry->state = AGENT_STUN_ENTRY_STATE_SUCCEEDED;
			}

		} else {
			// While the restart checklist is running, the previous pair remains selected.
			// See https://www.rfc-editor.org/rfc/rfc8445.html#section-12.1
			if (!agent->awaiting_nomination || agent->previous.expiry)
				agent_change_state(agent, JUICE_STATE_CONNECTED);

			if (agent->mode == AGENT_MODE_CONTROLLING && !nominating) {
				if (!agent->nomination_started)
					agent->nomination_started = now;
				timestamp_t deadline = agent->nomination_started +
				                       agent_nomination_delay(agent, selected_pair, direct_pending);
				if (pending_count == 0 || now >= deadline) {
					// Nominate selected
					JLOG_DEBUG("Requesting pair nomination (controlling)");
					selected_pair->nomination_requested = true;
					for (int i = 0; i < agent->entries_count; ++i) {
						agent_stun_entry_t *entry = agent->entries + i;
						if (entry->pair && entry->pair == selected_pair) {
							// Prepare TURN in parallel with USE-CANDIDATE.
							prepare_relay_channel(agent, entry);
							entry->state =
							    AGENT_STUN_ENTRY_STATE_PENDING;      // we don't want keepalives
							entry->transaction_id_expired = true;    // this is a new request
							agent_arm_transmission(agent, entry, 0); // transmit now
							break;
						}
					}
				} else if (*next_timestamp > deadline) {
					*next_timestamp = deadline;
				}
			}
		}

	} else if (pending_count == 0 && agent->pac_timestamp) {
		// RFC 8863: While the timer is still running, the ICE agent MUST NOT update a checklist
		// state from Running to Failed, even if there are no pairs left in the checklist to check.
		if (now >= agent->pac_timestamp) {
			JLOG_INFO("Connectivity timer expired");
			agent_change_state(agent, JUICE_STATE_FAILED);
			return 0;
		} else if (*next_timestamp > agent->pac_timestamp) {
			*next_timestamp = agent->pac_timestamp;
		}
	}

	for (int i = 0; i < agent->entries_count; ++i) {
		agent_stun_entry_t *entry = agent->entries + i;
		if (entry->next_transmission && *next_timestamp > entry->next_transmission)
			*next_timestamp = entry->next_transmission;

#if defined(JUICE_DISABLE_CONSENT_FRESHNESS) && JUICE_DISABLE_CONSENT_FRESHNESS
		// No expiration
#else
		if (entry->state == AGENT_STUN_ENTRY_STATE_SUCCEEDED_KEEPALIVE && entry->pair &&
		    *next_timestamp > entry->pair->consent_expiry)
			*next_timestamp = entry->pair->consent_expiry;
#endif
	}

	return 0;
}

void agent_change_state(juice_agent_t *agent, juice_state_t state) {
	if (state != agent->state) {
		JLOG_INFO("Changing state to %s", juice_state_to_string(state));
		if (state == JUICE_STATE_FAILED) {
			memset(&agent->previous, 0, sizeof(agent->previous));
			atomic_store(&agent->selected_entry, NULL);
		}
		agent->state = state;
		if (agent->config.cb_state_changed) {
			bool notifying = agent->notifying_callback;
			agent->notifying_callback = true;
			agent->config.cb_state_changed(agent, state, agent->config.user_ptr);
			agent->notifying_callback = notifying;
		}
	}
}

int agent_verify_stun_binding(juice_agent_t *agent, void *buf, size_t size,
                              const stun_message_t *msg) {
	if (msg->msg_method != STUN_METHOD_BINDING)
		return -1;

	if (msg->msg_class == STUN_CLASS_INDICATION || msg->msg_class == STUN_CLASS_RESP_ERROR)
		return 0;

	if (!msg->has_integrity) {
		JLOG_WARN("Missing integrity in STUN message");
		return -1;
	}

	// Check username (The USERNAME attribute is not present in responses)
	if (msg->msg_class == STUN_CLASS_REQUEST) {
		char username[STUN_MAX_USERNAME_LEN];
		strcpy(username, msg->credentials.username);
		char *separator = strchr(username, ':');
		if (!separator) {
			JLOG_WARN("STUN username invalid");
			return -1;
		}
		*separator = '\0';
		const char *local_ufrag = username;
		const char *remote_ufrag = separator + 1;
		if (strcmp(local_ufrag, agent->local.ice_ufrag) != 0) {
			JLOG_WARN("STUN local ufrag check failed");
			return -1;
		}
		// RFC 8445 7.3. STUN Server Procedures:
		// It is possible (and in fact very likely) that the initiating agent will receive a Binding
		// request prior to receiving the candidates from its peer.  If this happens, the agent MUST
		// immediately generate a response.
		if (*agent->remote.ice_ufrag != '\0' &&
		    strcmp(remote_ufrag, agent->remote.ice_ufrag) != 0) {
			JLOG_WARN("STUN remote ufrag check failed");
			return -1;
		}
	}
	// Check password
	const char *password =
	    msg->msg_class == STUN_CLASS_REQUEST ? agent->local.ice_pwd : agent->remote.ice_pwd;
	if (*password == '\0') {
		JLOG_WARN("STUN integrity check failed, unknown password");
		return -1;
	}
	if (!stun_check_integrity(buf, size, msg, password)) {
		JLOG_WARN("STUN integrity check failed");
		return -1;
	}
	return 0;
}

int agent_verify_credentials(juice_agent_t *agent, const agent_stun_entry_t *entry, void *buf,
                             size_t size, stun_message_t *msg) {
	(void)agent;

	// RFC 8489: If the response is an error response with an error code of 400 (Bad Request) and
	// does not contain either the MESSAGE-INTEGRITY or MESSAGE-INTEGRITY-SHA256 attribute, then the
	// response MUST be discarded, as if it were never received.  This means that retransmits, if
	// applicable, will continue.
	if (msg->msg_class == STUN_CLASS_INDICATION ||
	    (msg->msg_class == STUN_CLASS_RESP_ERROR && msg->error_code != 400))
		return 0;

	if (!msg->has_integrity) {
		JLOG_WARN("Missing integrity in STUN message");
		return -1;
	}
	if (!entry->turn) {
		JLOG_WARN("No credentials for entry");
		return -1;
	}
	stun_credentials_t *credentials = &entry->turn->credentials;
	const char *password = entry->turn->password;

	// Prepare credentials
	strcpy(msg->credentials.realm, credentials->realm);
	strcpy(msg->credentials.nonce, credentials->nonce);
	strcpy(msg->credentials.username, credentials->username);

	// Check credentials
	if (!stun_check_integrity(buf, size, msg, password)) {
		JLOG_WARN("STUN integrity check failed");
		return -1;
	}
	return 0;
}

static int store_early_check(juice_agent_t *agent, const stun_message_t *msg,
                             const addr_record_t *src, const addr_record_t *relayed,
                             const char *remote_ufrag) {
	if (!agent->early_checks)
		agent->early_checks = calloc(MAX_CANDIDATE_PAIRS_COUNT, sizeof(agent_early_check_t));
	if (!agent->early_checks)
		return -1;
	int i = 0;
	for (; i < agent->early_checks_count; ++i) {
		agent_early_check_t *c = &agent->early_checks[i];
		if (!strcmp(c->remote_ufrag, remote_ufrag) && addr_record_is_equal(&c->src, src, true) &&
		    (relayed ? addr_record_is_equal(&c->relayed, relayed, true) : !c->relayed.len))
			break;
	}
	if (i == MAX_CANDIDATE_PAIRS_COUNT)
		return -1;
	if (i == agent->early_checks_count)
		++agent->early_checks_count;
	agent_early_check_t *check = &agent->early_checks[i];
	check->src = *src;
	if (relayed)
		check->relayed = *relayed;
	strcpy(check->remote_ufrag, remote_ufrag);
	check->priority = msg->priority;
	check->use_candidate |= msg->use_candidate;
	return 0;
}

// The local password is sufficient to respond. Defer pair creation and the
// triggered check until the answer supplies the matching remote credentials.
static int handle_early_check(juice_agent_t *agent, void *buf, size_t size,
                              const stun_message_t *msg, const addr_record_t *src,
                              const addr_record_t *relayed, const char *remote_ufrag) {
	const char *pwd = agent->pending_local->ice_pwd;
	size_t ufrag_len = strlen(remote_ufrag);
	if (ufrag_len < 4 || ufrag_len > ICE_MAX_CREDENTIAL_LEN || !ice_is_valid_string(remote_ufrag) ||
	    !stun_check_integrity(buf, size, msg, pwd))
		return -1;

	agent_stun_entry_t *relay = NULL;
	if (relayed) {
		for (int i = 0; i < agent->entries_count; ++i) {
			agent_stun_entry_t *entry = &agent->entries[i];
			if (entry->type == AGENT_STUN_ENTRY_TYPE_RELAY &&
			    entry->staged == agent->pending_network_change &&
			    addr_record_is_equal(&entry->relayed, relayed, true)) {
				relay = entry;
				break;
			}
		}
		if (!relay)
			return -1;
	}

	unsigned int error = 0;
	if (!msg->priority || msg->has_ice_controlling == msg->has_ice_controlled ||
	    (msg->use_candidate && !msg->has_ice_controlling)) {
		error = 400;
	} else if (agent->pending_mode == AGENT_MODE_CONTROLLING && msg->has_ice_controlling) {
		if (agent->pending_tiebreaker >= msg->ice_controlling)
			error = 487;
		else
			agent->pending_mode = AGENT_MODE_CONTROLLED;
	} else if (agent->pending_mode == AGENT_MODE_CONTROLLED && msg->has_ice_controlled) {
		if (agent->pending_tiebreaker < msg->ice_controlled)
			error = 487;
		else
			agent->pending_mode = AGENT_MODE_CONTROLLING;
	}

	if (!error && store_early_check(agent, msg, src, relayed, remote_ufrag))
		return -1;

	stun_message_t response = {0};
	response.msg_method = STUN_METHOD_BINDING;
	response.msg_class = error ? STUN_CLASS_RESP_ERROR : STUN_CLASS_RESP_SUCCESS;
	response.error_code = error;
	if (!error)
		response.mapped = *src;
	memcpy(response.transaction_id, msg->transaction_id, sizeof(response.transaction_id));
	char buffer[BUFFER_SIZE];
	int len = stun_write(buffer, sizeof(buffer), &response, pwd);
	if (len < 1)
		return -1;
	int ret = relay ? agent_relay_send(agent, relay, src, buffer, (size_t)len, 0)
	                : agent_direct_send(agent, src, buffer, (size_t)len, 0);
	return ret < 0 ? -1 : 0;
}

int agent_dispatch_stun(juice_agent_t *agent, void *buf, size_t size, stun_message_t *msg,
                        const addr_record_t *src, const addr_record_t *relayed) {
	if (msg->msg_method == STUN_METHOD_BINDING && msg->has_integrity) {
		JLOG_VERBOSE("STUN message is from the remote peer");
		if (agent->pending_local && msg->msg_class == STUN_CLASS_REQUEST) {
			const char *ufrag = agent->pending_local->ice_ufrag;
			const char *username = msg->credentials.username;
			size_t len = strlen(ufrag);
			if (!strncmp(username, ufrag, len) && username[len] == ':')
				return handle_early_check(agent, buf, size, msg, src, relayed, username + len + 1);
		}
		if (agent->previous.expiry && handle_previous_binding(agent, buf, size, msg, src, relayed))
			return 0;
		// Verify the message now
		if (agent_verify_stun_binding(agent, buf, size, msg)) {
			JLOG_WARN("STUN message verification failed");
			return -1;
		}
		if (msg->msg_class == STUN_CLASS_REQUEST &&
		    agent_add_remote_reflexive_candidate(agent, ICE_CANDIDATE_TYPE_PEER_REFLEXIVE,
		                                         msg->priority, src)) {
			JLOG_WARN("Failed to add remote peer reflexive candidate from STUN message");
		}
	}

	agent_stun_entry_t *entry = NULL;
	if (STUN_IS_RESPONSE(msg->msg_class)) {
		JLOG_VERBOSE("STUN message is a response, looking for transaction ID");
		entry = agent_find_entry_from_transaction_id(agent, msg->transaction_id);
		if (!entry) {
			JLOG_DEBUG("No STUN entry matching transaction ID, ignoring");
			return -1;
		}
	} else {
		JLOG_VERBOSE("STUN message is a request or indication, looking for remote address");
		entry = agent_find_entry_from_record(agent, src, relayed);
		if (entry) {
			JLOG_VERBOSE("Found STUN entry matching remote address");
		} else {
			// This may happen normally, for instance when there is no space left for reflexive
			// candidates
			JLOG_DEBUG("No STUN entry matching remote address, ignoring");
			return 0;
		}
	}

	switch (msg->msg_method) {
	case STUN_METHOD_BINDING:
		// Message was verified earlier, no need to re-verify
		if (entry->type == AGENT_STUN_ENTRY_TYPE_CHECK && !msg->has_integrity &&
		    (msg->msg_class == STUN_CLASS_REQUEST || msg->msg_class == STUN_CLASS_RESP_SUCCESS)) {
			JLOG_WARN("Missing integrity in STUN Binding message from remote peer, ignoring");
			return -1;
		}
		return agent_process_stun_binding(agent, msg, entry, src, relayed);

	case STUN_METHOD_ALLOCATE:
	case STUN_METHOD_REFRESH:
		if (agent_verify_credentials(agent, entry, buf, size, msg)) {
			JLOG_WARN("Ignoring TURN Allocate message with invalid credentials (Is server "
			          "authentication disabled?)");
			return -1;
		}
		return agent_process_turn_allocate(agent, msg, entry);

	case STUN_METHOD_CREATE_PERMISSION:
		if (agent_verify_credentials(agent, entry, buf, size, msg)) {
			JLOG_WARN("Ignoring TURN CreatePermission message with invalid credentials");
			return -1;
		}
		return agent_process_turn_create_permission(agent, msg, entry);

	case STUN_METHOD_CHANNEL_BIND:
		if (agent_verify_credentials(agent, entry, buf, size, msg)) {
			JLOG_WARN("Ignoring TURN ChannelBind message with invalid credentials");
			return -1;
		}
		return agent_process_turn_channel_bind(agent, msg, entry);

	case STUN_METHOD_DATA:
		return agent_process_turn_data(agent, msg, entry);

	default:
		JLOG_WARN("Unknown STUN method 0x%X, ignoring", msg->msg_method);
		return -1;
	}
}

int agent_process_stun_binding(juice_agent_t *agent, const stun_message_t *msg,
                               agent_stun_entry_t *entry, const addr_record_t *src,
                               const addr_record_t *relayed) {

	switch (msg->msg_class) {
	case STUN_CLASS_REQUEST: {
		JLOG_DEBUG("Received STUN Binding request");
		if (entry->type != AGENT_STUN_ENTRY_TYPE_CHECK)
			return -1;

		ice_candidate_pair_t *pair = entry->pair;
		if (msg->has_ice_controlling == msg->has_ice_controlled) {
			JLOG_WARN("Controlling and controlled attributes mismatch in request");
			agent_send_stun_binding(agent, entry, STUN_CLASS_RESP_ERROR, 400, msg->transaction_id,
			                        NULL);
			return -1;
		}
		// RFC8445 7.3.1.1. Detecting and Repairing Role Conflicts:
		// If the agent is in the controlling role, and the ICE-CONTROLLING attribute is present in
		// the request:
		//  * If the agent's tiebreaker value is larger than or equal to the contents of the
		//  ICE-CONTROLLING attribute, the agent generates a Binding error response and includes an
		//  ERROR-CODE attribute with a value of 487 (Role Conflict) but retains its role.
		//  * If the agent's tiebreaker value is less than the contents of the ICE-CONTROLLING
		//  attribute, the agent switches to the controlled role.
		if (agent->mode == AGENT_MODE_CONTROLLING && msg->has_ice_controlling) {
			JLOG_WARN("ICE role conflict (both controlling)");
			if (agent->ice_tiebreaker >= msg->ice_controlling) {
				JLOG_DEBUG("Asking remote peer to switch roles");
				agent_send_stun_binding(agent, entry, STUN_CLASS_RESP_ERROR, 487,
				                        msg->transaction_id, NULL);
			} else {
				JLOG_DEBUG("Switching to controlled role");
				agent->mode = AGENT_MODE_CONTROLLED;
				agent_update_candidate_pairs(agent);
			}
			break;
		}
		// If the agent is in the controlled role, and the ICE-CONTROLLED attribute is present in
		// the request:
		//  * If the agent's tiebreaker value is larger than or equal to the contents of the
		//  ICE-CONTROLLED attribute, the agent switches to the controlling role.
		//  * If the agent's tiebreaker value is less than the contents of the ICE-CONTROLLED
		//  attribute, the agent generates a Binding error response and includes an ERROR-CODE
		//  attribute with a value of 487 (Role Conflict) but retains its role.
		if (agent->mode == AGENT_MODE_CONTROLLED && msg->has_ice_controlled) {
			JLOG_WARN("ICE role conflict (both controlled)");
			if (agent->ice_tiebreaker >= msg->ice_controlled) {
				JLOG_DEBUG("Switching to controlling role");
				agent->mode = AGENT_MODE_CONTROLLING;
				agent_update_candidate_pairs(agent);
			} else {
				JLOG_DEBUG("Asking remote peer to switch roles");
				agent_send_stun_binding(agent, entry, STUN_CLASS_RESP_ERROR, 487,
				                        msg->transaction_id, NULL);
			}
			break;
		}
		if (msg->use_candidate) {
			if (!msg->has_ice_controlling) {
				JLOG_WARN("STUN message use_candidate missing ice_controlling attribute");
				agent_send_stun_binding(agent, entry, STUN_CLASS_RESP_ERROR, 400,
				                        msg->transaction_id, NULL);
				return -1;
			}
			// RFC 8445 7.3.1.5. Updating the Nominated Flag:
			// If the state of this pair is Succeeded, it means that the check previously sent by
			// this pair produced a successful response and generated a valid pair. The agent sets
			// the nominated flag value of the valid pair to true.
			if (pair->state == ICE_CANDIDATE_PAIR_STATE_SUCCEEDED) {
				JLOG_DEBUG("Got a nominated pair (controlled)");
				pair->nominated = true;
			} else if (!pair->nomination_requested) {
				JLOG_DEBUG("Pair nomination requested (controlled)");
				pair->nomination_requested = true;
			}
		}
		// Response
		if (agent_send_stun_binding(agent, entry, STUN_CLASS_RESP_SUCCESS, 0, msg->transaction_id,
		                            src)) {
			JLOG_ERROR("Failed to send STUN Binding response");
			return -1;
		}
		// Triggered check
		// RFC 8445: If the state of that pair is Succeeded, nothing further is done. If the state
		// of that pair is In-Progress, [...] the agent MUST [...] trigger a new connectivity check
		// of the pair. [...] If the state of that pair is Waiting, Frozen, or Failed, the agent
		// MUST [...] trigger a new connectivity check of the pair.
		if (pair->state != ICE_CANDIDATE_PAIR_STATE_SUCCEEDED && *agent->remote.ice_ufrag != '\0') {
			JLOG_DEBUG("Triggered pair check");
			pair->state = ICE_CANDIDATE_PAIR_STATE_PENDING;
			entry->state = AGENT_STUN_ENTRY_STATE_PENDING;
			agent_arm_transmission(agent, entry, STUN_PACING_TIME);
		}
		break;
	}
	case STUN_CLASS_RESP_SUCCESS: {
		JLOG_DEBUG("Received STUN Binding success response from %s",
		           entry->type == AGENT_STUN_ENTRY_TYPE_CHECK ? "peer" : "server");

		if (entry->type == AGENT_STUN_ENTRY_TYPE_SERVER)
			JLOG_INFO("STUN server binding successful");

		if (entry->state != AGENT_STUN_ENTRY_STATE_SUCCEEDED_KEEPALIVE) {
			entry->state = AGENT_STUN_ENTRY_STATE_SUCCEEDED;
			entry->next_transmission = 0;
		}

		if (!agent->selected_pair || !agent->selected_pair->nominated) {
			// We want to send keepalives now
			entry->state = AGENT_STUN_ENTRY_STATE_SUCCEEDED_KEEPALIVE;
			agent_arm_keepalive(agent, entry);
		}

		if (msg->mapped.len && !relayed &&
		    (entry->type == AGENT_STUN_ENTRY_TYPE_CHECK ||
		     entry->staged == agent->pending_network_change)) {
			JLOG_VERBOSE("Response has mapped address");

			if (JLOG_INFO_ENABLED && entry->type != AGENT_STUN_ENTRY_TYPE_CHECK) {
				char mapped_str[ADDR_MAX_STRING_LEN];
				addr_record_to_string(&msg->mapped, mapped_str, ADDR_MAX_STRING_LEN);
				JLOG_INFO("Got STUN mapped address %s from server", mapped_str);
			}

			ice_candidate_type_t type = (entry->type == AGENT_STUN_ENTRY_TYPE_CHECK)
			                                ? ICE_CANDIDATE_TYPE_PEER_REFLEXIVE
			                                : ICE_CANDIDATE_TYPE_SERVER_REFLEXIVE;
			ice_description_t *local = entry->staged ? agent->pending_local : &agent->local;
			if (agent_add_local_reflexive_candidate(agent, local, type, &msg->mapped)) {
				JLOG_WARN("Failed to add local peer reflexive candidate from STUN mapped address");
			}
		}

		if (entry->type == AGENT_STUN_ENTRY_TYPE_CHECK) {
			ice_candidate_pair_t *pair = entry->pair;
			if (!pair) {
				JLOG_ERROR("STUN entry for candidate pair checking has no candidate pair");
				return -1;
			}

			if (pair->state != ICE_CANDIDATE_PAIR_STATE_SUCCEEDED) {
				// 7.2.5.2.1. Non-Symmetric Transport Addresses:
				// The ICE agent MUST check that the source and destination transport addresses in
				// the Binding request and response are symmetric. [...] If the addresses are not
				// symmetric, the agent MUST set the candidate pair state to Failed.
				if (!addr_record_is_equal(src, &entry->record, true)) {
					JLOG_DEBUG(
					    "Candidate pair check failed (non-symmetric source address in response)");
					entry->state = AGENT_STUN_ENTRY_STATE_FAILED;
					entry->next_transmission = 0;
					pair->state = ICE_CANDIDATE_PAIR_STATE_FAILED;
					break;
				}

				JLOG_DEBUG("Candidate pair check succeeded");
				pair->state = ICE_CANDIDATE_PAIR_STATE_SUCCEEDED;
			}

			if (!pair->local && msg->mapped.len)
				pair->local = ice_find_candidate_from_addr(&agent->local, &msg->mapped,
				                                           ICE_CANDIDATE_TYPE_UNKNOWN);

			// Update consent timestamp
			pair->consent_expiry = current_timestamp() + CONSENT_TIMEOUT;

			// RFC 8445 7.3.1.5. Updating the Nominated Flag:
			// [...] once the check is sent and if it generates a successful response, and
			// generates a valid pair, the agent sets the nominated flag of the pair to true.
			if (pair->nomination_requested) {
				JLOG_DEBUG("Got a nominated pair (%s)",
				           agent->mode == AGENT_MODE_CONTROLLING ? "controlling" : "controlled");
				pair->nominated = true;
			}
		} else if (entry->type == AGENT_STUN_ENTRY_TYPE_SERVER) {
			agent_update_gathering_done(agent);
		}
		break;
	}
	case STUN_CLASS_RESP_ERROR: {
		if (msg->error_code != STUN_ERROR_INTERNAL_VALIDATION_FAILED) {
			if (msg->error_code == 487)
				JLOG_DEBUG("Got STUN Binding error response, code=%u",
				           (unsigned int)msg->error_code);
			else
				JLOG_WARN("Got STUN Binding error response, code=%u",
				          (unsigned int)msg->error_code);
		}

		if (entry->type == AGENT_STUN_ENTRY_TYPE_CHECK) {
			if (msg->error_code == 487) {
				if (entry->mode == agent->mode) {
					// RFC 8445 7.2.5.1. Role Conflict:
					// If the Binding request generates a 487 (Role Conflict) error response, and if
					// the ICE agent included an ICE-CONTROLLED attribute in the request, the agent
					// MUST switch to the controlling role. If the agent included an ICE-CONTROLLING
					// attribute in the request, the agent MUST switch to the controlled role. Once
					// the agent has switched its role, the agent MUST [...] set the candidate pair
					// state to Waiting [and] change the tiebreaker value.
					JLOG_WARN("ICE role conflict");
					JLOG_DEBUG("Switching roles to %s as requested",
					           entry->mode == AGENT_MODE_CONTROLLING ? "controlled"
					                                                 : "controlling");
					agent->mode = entry->mode == AGENT_MODE_CONTROLLING ? AGENT_MODE_CONTROLLED
					                                                    : AGENT_MODE_CONTROLLING;
					juice_random(&agent->ice_tiebreaker, sizeof(agent->ice_tiebreaker));
					agent_update_candidate_pairs(agent); // expires transaction IDs

					if (entry->state != AGENT_STUN_ENTRY_STATE_IDLE) { // Check might not be started
						entry->state = AGENT_STUN_ENTRY_STATE_PENDING;
						agent_arm_transmission(agent, entry, 0);
					}
				} else {
					JLOG_DEBUG("Already switched roles to %s as requested",
					           agent->mode == AGENT_MODE_CONTROLLING ? "controlling"
					                                                 : "controlled");
				}
			} else {
				// 7.2.5.2.4. Unrecoverable STUN Response:
				// If the Binding request generates a STUN error response that is unrecoverable
				// [RFC5389], the ICE agent SHOULD set the candidate pair state to Failed.
				JLOG_DEBUG("Chandidate pair check failed (unrecoverable error)");
				entry->state = AGENT_STUN_ENTRY_STATE_FAILED;
				entry->next_transmission = 0;
				if (entry->pair)
					entry->pair->state = ICE_CANDIDATE_PAIR_STATE_FAILED;
			}
		} else if (entry->type == AGENT_STUN_ENTRY_TYPE_SERVER) {
			JLOG_INFO("STUN server binding failed (unrecoverable error)");
			entry->state = AGENT_STUN_ENTRY_STATE_FAILED;
			agent_update_gathering_done(agent);
		}
		break;
	}
	case STUN_CLASS_INDICATION: {
		JLOG_VERBOSE("Received STUN Binding indication");
		break;
	}
	default: {
		JLOG_WARN("Got STUN unexpected binding message, class=%u", (unsigned int)msg->msg_class);
		return -1;
	}
	}
	return 0;
}

int agent_send_stun_binding(juice_agent_t *agent, agent_stun_entry_t *entry, stun_class_t msg_class,
                            unsigned int error_code, const uint8_t *transaction_id,
                            const addr_record_t *mapped) {
	// Send STUN Binding
	JLOG_DEBUG("Sending STUN Binding %s",
	           msg_class == STUN_CLASS_REQUEST
	               ? "request"
	               : (msg_class == STUN_CLASS_INDICATION ? "indication" : "response"));

	stun_message_t msg;
	memset(&msg, 0, sizeof(msg));
	msg.msg_class = msg_class;
	msg.msg_method = STUN_METHOD_BINDING;

	if ((msg_class == STUN_CLASS_RESP_SUCCESS || msg_class == STUN_CLASS_RESP_ERROR) &&
	    !transaction_id) {
		JLOG_ERROR("No transaction ID specified for STUN response");
		return -1;
	}

	if (transaction_id)
		memcpy(msg.transaction_id, transaction_id, STUN_TRANSACTION_ID_SIZE);
	else if (msg_class == STUN_CLASS_INDICATION)
		juice_random(msg.transaction_id, STUN_TRANSACTION_ID_SIZE);
	else
		memcpy(msg.transaction_id, entry->transaction_id, STUN_TRANSACTION_ID_SIZE);

	const char *password = NULL;
	if (entry->type == AGENT_STUN_ENTRY_TYPE_CHECK) {
		// RFC 8445 7.2.2. Forming Credentials:
		// A connectivity-check Binding request MUST utilize the STUN short-term credential
		// mechanism. The username for the credential is formed by concatenating the username
		// fragment provided by the peer with the username fragment of the ICE agent sending the
		// request, separated by a colon (":"). The password is equal to the password provided by
		// the peer.
		switch (msg_class) {
		case STUN_CLASS_REQUEST: {
			if (*agent->remote.ice_ufrag == '\0' || *agent->remote.ice_pwd == '\0') {
				JLOG_DEBUG("Missing remote ICE credentials, dropping STUN binding request");
				return 0;
			}
			snprintf(msg.credentials.username, STUN_MAX_USERNAME_LEN, "%s:%s",
			         agent->remote.ice_ufrag, agent->local.ice_ufrag);
			password = agent->remote.ice_pwd;
			if (agent->mode == AGENT_MODE_CONTROLLING) {
			    msg.has_ice_controlling = true;
			    msg.ice_controlling = agent->ice_tiebreaker;
			} else if (agent->mode == AGENT_MODE_CONTROLLED) {
			    msg.has_ice_controlled = true;
			    msg.ice_controlled = agent->ice_tiebreaker;
			}

			// RFC 8445 7.1.1. PRIORITY
			// The PRIORITY attribute MUST be included in a Binding request and be set to the value
			// computed by the algorithm in Section 5.1.2 for the local candidate, but with the
			// candidate type preference of peer-reflexive candidates.
			int family = entry->record.addr.ss_family;
			int index = entry->pair && entry->pair->local
			                ? (int)(entry->pair->local - agent->local.candidates)
			                : 0;
			msg.priority =
			    ice_compute_priority(ICE_CANDIDATE_TYPE_PEER_REFLEXIVE, family, 1, index, false);

			// RFC 8445 8.1.1. Nominating Pairs:
			// Once the controlling agent has picked a valid pair for nomination, it repeats the
			// connectivity check that produced this valid pair [...], this time with the
			// USE-CANDIDATE attribute.

			// Keep the attribute on the later checks of the pair: a controlled agent that already
			// has the nomination changes nothing, and one that missed it gets it again.
			msg.use_candidate = agent->mode == AGENT_MODE_CONTROLLING && entry->pair &&
			                    entry->pair->nomination_requested;

			entry->mode = agent->mode; // save current mode in case of conflict
			break;
		}
		case STUN_CLASS_RESP_SUCCESS:
		case STUN_CLASS_RESP_ERROR: {
			password = agent->local.ice_pwd;
			msg.error_code = error_code;
			if (mapped)
				msg.mapped = *mapped;

			break;
		}
		case STUN_CLASS_INDICATION: {
			// RFC8445 11. Keepalives:
			// When STUN is being used for keepalives, a STUN Binding Indication is used. The
			// Indication MUST NOT utilize any authentication mechanism. It SHOULD contain the
			// FINGERPRINT attribute to aid in demultiplexing, but it SHOULD NOT contain any other
			// attributes.
		}
		}
	}

	char buffer[BUFFER_SIZE];
	int size = stun_write(buffer, BUFFER_SIZE, &msg, password);
	if (size <= 0) {
		JLOG_ERROR("STUN message write failed");
		return -1;
	}

	if (entry->relay_entry) {
		// The datagram must be sent through the relay
		JLOG_DEBUG("Sending STUN message via relay");
		int ret;
		if (entry->pair && entry->pair->nominated)
			ret = agent_channel_send(agent, entry->relay_entry, &entry->record, buffer, size, 0);
		else
			ret = agent_relay_send(agent, entry->relay_entry, &entry->record, buffer, size, 0);

		if (ret < 0) {
			JLOG_WARN("STUN message send via relay failed");
			return -1;
		}
		return 0;
	}

	// Direct send
	int ret = agent_direct_send(agent, &entry->record, buffer, size, 0);
	if (ret < 0) {
		if (ret == -SENETUNREACH)
			JLOG_INFO("STUN binding failed: Network unreachable");
		else
			JLOG_WARN("STUN message send failed");

		return -1;
	}
	return 0;
}

int agent_process_turn_allocate(juice_agent_t *agent, const stun_message_t *msg,
                                agent_stun_entry_t *entry) {
	if (msg->msg_method != STUN_METHOD_ALLOCATE && msg->msg_method != STUN_METHOD_REFRESH)
		return -1;

	if (entry->type != AGENT_STUN_ENTRY_TYPE_RELAY) {
		JLOG_WARN("Received TURN %s message for a non-relay entry, ignoring",
		          msg->msg_method == STUN_METHOD_ALLOCATE ? "Allocate" : "Refresh");
		return -1;
	}
	if (!entry->turn) {
		JLOG_ERROR("Missing TURN state on relay entry");
		return -1;
	}

	switch (msg->msg_class) {
	case STUN_CLASS_RESP_SUCCESS: {
		JLOG_DEBUG("Received TURN %s success response",
		           msg->msg_method == STUN_METHOD_ALLOCATE ? "Allocate" : "Refresh");

		if (msg->msg_method == STUN_METHOD_REFRESH) {
			JLOG_DEBUG("TURN refresh successful");
			// There is nothing to do
			break;
		}

		JLOG_DEBUG("TURN allocate successful");
		if (entry->staged != agent->pending_network_change)
			return 0;
		ice_description_t *local = entry->staged ? agent->pending_local : &agent->local;

		if (!msg->relayed.len) {
			JLOG_ERROR("Expected relayed address in TURN Allocate response");
			entry->state = AGENT_STUN_ENTRY_STATE_FAILED;
			agent_update_gathering_done(agent);
			return -1;
		}

		if (entry->state != AGENT_STUN_ENTRY_STATE_SUCCEEDED_KEEPALIVE) {
			entry->state = AGENT_STUN_ENTRY_STATE_SUCCEEDED;
			entry->next_transmission = 0;
		}

		if (!agent->selected_pair || !agent->selected_pair->nominated) {
			// We want to send refresh requests for keepalive now
			entry->state = AGENT_STUN_ENTRY_STATE_SUCCEEDED_KEEPALIVE;
			agent_arm_keepalive(agent, entry);
		}

		if (msg->mapped.len) {
			JLOG_VERBOSE("Response has mapped address");

			if (JLOG_INFO_ENABLED) {
				char mapped_str[ADDR_MAX_STRING_LEN];
				addr_record_to_string(&msg->mapped, mapped_str, ADDR_MAX_STRING_LEN);
				JLOG_INFO("Got STUN mapped address %s from TURN server", mapped_str);
			}

			if (agent_add_local_reflexive_candidate(
			        agent, local, ICE_CANDIDATE_TYPE_SERVER_REFLEXIVE, &msg->mapped)) {
				JLOG_WARN("Failed to add local peer reflexive candidate from TURN mapped address");
			}
		}

		entry->relayed = msg->relayed;
		if (agent_add_local_relayed_candidate(agent, local, &msg->relayed)) {
			JLOG_WARN("Failed to add local relayed candidate from TURN relayed address");
			agent_update_gathering_done(agent);
			return -1;
		}

		if (JLOG_INFO_ENABLED) {
			char relayed_str[ADDR_MAX_STRING_LEN];
			addr_record_to_string(&entry->relayed, relayed_str, ADDR_MAX_STRING_LEN);
			JLOG_INFO("Allocated TURN relayed address %s", relayed_str);
		}

		agent_update_gathering_done(agent);
		break;
	}
	case STUN_CLASS_RESP_ERROR: {
		if (msg->error_code == 401) { // Unauthorized
			JLOG_DEBUG("Got TURN %s Unauthorized response",
			           msg->msg_method == STUN_METHOD_ALLOCATE ? "Allocate" : "Refresh");
			/* Only fail if a credentialed request was actually sent. A 401 with
			 * a different nonce, or with the same nonce after a few retries, is
			 * a genuine authentication failure. A 401 repeating the stored
			 * nonce before/right after the first credentialed send is the
			 * server answering a retransmitted copy of the initial
			 * credential-less request; re-arm and retry instead of failing. */
			if (entry->turn->sent_with_credentials) {
				bool same_nonce =
				    strncmp(msg->credentials.nonce, entry->turn->credentials.nonce,
				            STUN_MAX_NONCE_LEN) == 0;
				if (!same_nonce || ++entry->turn->auth_retries > 2) {
					JLOG_ERROR("TURN authentication failed");
					entry->state = AGENT_STUN_ENTRY_STATE_FAILED;
					agent_update_gathering_done(agent);
					return -1;
				}
				JLOG_INFO("Got duplicate TURN 401 with same nonce after sending credentials, "
				          "retrying (%d)",
				          entry->turn->auth_retries);
			}
			if (*msg->credentials.realm == '\0' || *msg->credentials.nonce == '\0') {
				JLOG_ERROR("Expected realm and nonce in TURN error response");
				entry->state = AGENT_STUN_ENTRY_STATE_FAILED;
				agent_update_gathering_done(agent);
				return -1;
			}

			stun_process_credentials(&msg->credentials, &entry->turn->credentials);

			// Resend request when possible
			agent_arm_transmission(agent, entry, 0);

		} else if (msg->error_code == 438) { // Stale Nonce
			JLOG_DEBUG("Got TURN %s Stale Nonce response",
			           msg->msg_method == STUN_METHOD_ALLOCATE ? "Allocate" : "Refresh");
			if (*msg->credentials.realm == '\0' || *msg->credentials.nonce == '\0') {
				JLOG_ERROR("Expected realm and nonce in TURN error response");
				entry->state = AGENT_STUN_ENTRY_STATE_FAILED;
				agent_update_gathering_done(agent);
				return -1;
			}

			stun_process_credentials(&msg->credentials, &entry->turn->credentials);

			// Resend request when possible
			agent_arm_transmission(agent, entry, 0);

		} else if (msg->msg_method == STUN_METHOD_ALLOCATE &&
		           msg->error_code == 300) { // Try Alternate
			// RFC 8489 10. ALTERNATE-SERVER Mechanism:
			// A client using this extension handles a 300 (Try Alternate) error code as follows.
			// The client looks for an ALTERNATE-SERVER attribute in the error response. If one is
			// found, then the client considers the current transaction as failed and reattempts the
			// request with the server specified in the attribute, using the same transport protocol
			// used for the previous request.
			if (!msg->alternate_server.len ||
			    addr_record_is_equal(&msg->alternate_server, &entry->record, true)) {
				JLOG_ERROR("Expected alternate server in TURN Allocate 300 Try Alternate response");
				entry->state = AGENT_STUN_ENTRY_STATE_FAILED;
				agent_update_gathering_done(agent);
				return -1;
			}
			// Prevent infinite redirection loop
			if (entry->turn_redirections >= MAX_TURN_REDIRECTIONS) {
				JLOG_ERROR("Too many redirections for TURN Allocate");
				entry->state = AGENT_STUN_ENTRY_STATE_FAILED;
				agent_update_gathering_done(agent);
				return -1;
			}

			if (JLOG_INFO_ENABLED) {
				char alternate_server_str[ADDR_MAX_STRING_LEN];
				addr_record_to_string(&msg->alternate_server, alternate_server_str,
				                      ADDR_MAX_STRING_LEN);
				JLOG_INFO("Trying alternate TURN server %s", alternate_server_str);
			}

			// Change record and resend request when possible
			++entry->turn_redirections;
			entry->record = msg->alternate_server;
			agent_arm_transmission(agent, entry, 0);

		} else {
			if (msg->error_code != STUN_ERROR_INTERNAL_VALIDATION_FAILED)
				JLOG_WARN("Got TURN %s error response, code=%u",
				          msg->msg_method == STUN_METHOD_ALLOCATE ? "Allocate" : "Refresh",
				          (unsigned int)msg->error_code);

			JLOG_INFO("TURN allocation failed");
			entry->state = AGENT_STUN_ENTRY_STATE_FAILED;
			agent_update_gathering_done(agent);
		}
		break;
	}
	default: {
		JLOG_WARN("Got unexpected TURN %s message, class=%u",
		          msg->msg_method == STUN_METHOD_ALLOCATE ? "Allocate" : "Refresh",
		          (unsigned int)msg->msg_class);
		return -1;
	}
	}
	return 0;
}

int agent_send_turn_allocate_request(juice_agent_t *agent, const agent_stun_entry_t *entry,
                                     stun_method_t method) {
	if (method != STUN_METHOD_ALLOCATE && method != STUN_METHOD_REFRESH)
		return -1;

	JLOG_DEBUG("Sending TURN %s request", method == STUN_METHOD_ALLOCATE ? "Allocate" : "Refresh");

	if (entry->type != AGENT_STUN_ENTRY_TYPE_RELAY) {
		JLOG_ERROR("Attempted to send a TURN %s request for a non-relay entry",
		           method == STUN_METHOD_ALLOCATE ? "Allocate" : "Refresh");
		return -1;
	}
	if (!entry->turn) {
		JLOG_ERROR("Missing TURN state on relay entry");
		return -1;
	}

	stun_message_t msg;
	memset(&msg, 0, sizeof(msg));
	msg.msg_class = STUN_CLASS_REQUEST;
	msg.msg_method = method;
	memcpy(msg.transaction_id, entry->transaction_id, STUN_TRANSACTION_ID_SIZE);

	msg.lifetime = TURN_LIFETIME / 1000; // seconds

	// Include allocation attributes in Allocate request only
	if (method == STUN_METHOD_ALLOCATE) {
		msg.requested_transport = true;
	}

	const char *password = NULL;
	if (*entry->turn->credentials.nonce != '\0') {
		msg.credentials = entry->turn->credentials;
		password = entry->turn->password;
		entry->turn->sent_with_credentials = true; // local fix, see agent.h
	}

	char buffer[BUFFER_SIZE];
	int size = stun_write(buffer, BUFFER_SIZE, &msg, password);
	if (size <= 0) {
		JLOG_ERROR("STUN message write failed");
		return -1;
	}
	if (agent_direct_send(agent, &entry->record, buffer, size, 0) < 0) {
		JLOG_WARN("STUN message send failed");
		return -1;
	}
	return 0;
}

int agent_process_turn_create_permission(juice_agent_t *agent, const stun_message_t *msg,
                                         agent_stun_entry_t *entry) {
	// Permissions belong to an allocation, even when two relays share the same peer.
	if (entry->type != AGENT_STUN_ENTRY_TYPE_RELAY) {
		JLOG_WARN("Received TURN CreatePermission message for a non-relay entry, ignoring");
		return -1;
	}
	if (!entry->turn) {
		JLOG_ERROR("Missing TURN state on relay entry");
		return -1;
	}

	switch (msg->msg_class) {
	case STUN_CLASS_RESP_SUCCESS: {
		JLOG_DEBUG("Received TURN CreatePermission success response");
		if (!turn_set_permission(&entry->turn->map, msg->transaction_id, NULL,
		                         PERMISSION_LIFETIME / 2))
			JLOG_WARN("Transaction ID from TURN CreatePermission response does not match");
		else if (agent->network_changed) {
			// Wake only deferred checks on this allocation whose permission is
			// confirmed. A check with a future pacing slot keeps that slot.
			for (int i = 0; i < agent->entries_count; ++i) {
				agent_stun_entry_t *check = &agent->entries[i];
				if (check->relay_entry == entry && check->permission_deadline &&
				    check->next_transmission == check->permission_deadline &&
				    check->state == AGENT_STUN_ENTRY_STATE_PENDING && check->pair &&
				    !check->pair->check_started &&
				    turn_has_permission(&entry->turn->map, &check->record))
					agent_arm_transmission(agent, check, 0);
			}
		}
		break;
	}
	case STUN_CLASS_RESP_ERROR: {
		if (msg->error_code == 438) { // Stale Nonce
			JLOG_DEBUG("Got TURN CreatePermission Stale Nonce response");
			if (*msg->credentials.realm == '\0' || *msg->credentials.nonce == '\0') {
				JLOG_ERROR("Expected realm and nonce in TURN error response");
				return -1;
			}

			stun_process_credentials(&msg->credentials, &entry->turn->credentials);

			// Resend
			addr_record_t record;
			if (turn_retrieve_transaction_id(&entry->turn->map, msg->transaction_id, &record))
				agent_send_turn_create_permission_request(agent, entry, &record, 0);

		} else if (msg->error_code != STUN_ERROR_INTERNAL_VALIDATION_FAILED) {
			JLOG_WARN("Got TURN CreatePermission error response, code=%u",
			          (unsigned int)msg->error_code);
		}
		break;
	}
	default: {
		JLOG_WARN("Got unexpected TURN CreatePermission message, class=%u",
		          (unsigned int)msg->msg_class);
		return -1;
	}
	}
	return 0;
}

int agent_send_turn_create_permission_request(juice_agent_t *agent, agent_stun_entry_t *entry,
                                              const addr_record_t *record, int ds) {
	if (JLOG_DEBUG_ENABLED) {
		char record_str[ADDR_MAX_STRING_LEN];
		addr_record_to_string(record, record_str, ADDR_MAX_STRING_LEN);
		JLOG_DEBUG("Sending TURN CreatePermission request for %s", record_str);
	}

	if (entry->type != AGENT_STUN_ENTRY_TYPE_RELAY) {
		JLOG_ERROR("Attempted to send a TURN CreatePermission request for a non-relay entry");
		return -1;
	}
	if (!entry->turn) {
		JLOG_ERROR("Missing TURN state on relay entry");
		return -1;
	}
	const stun_credentials_t *credentials = &entry->turn->credentials;

	if (*credentials->realm == '\0' || *credentials->nonce == '\0') {
		JLOG_ERROR("Missing realm and nonce to send TURN CreatePermission request");
		return -1;
	}

	stun_message_t msg;
	memset(&msg, 0, sizeof(msg));
	msg.msg_class = STUN_CLASS_REQUEST;
	msg.msg_method = STUN_METHOD_CREATE_PERMISSION;
	if (!turn_set_random_permission_transaction_id(&entry->turn->map, record, msg.transaction_id))
		return -1;

	msg.credentials = entry->turn->credentials;
	msg.peers_size = 1;
	msg.peers[0] = *record;

	char buffer[BUFFER_SIZE];
	int size = stun_write(buffer, BUFFER_SIZE, &msg, entry->turn->password);
	if (size <= 0) {
		JLOG_ERROR("STUN message write failed");
		return -1;
	}
	if (agent_direct_send(agent, &entry->record, buffer, size, ds) < 0) {
		JLOG_WARN("STUN message send failed");
		return -1;
	}
	return 0;
}

int agent_process_turn_channel_bind(juice_agent_t *agent, const stun_message_t *msg,
                                    agent_stun_entry_t *entry) {
	(void)agent;
	if (entry->type != AGENT_STUN_ENTRY_TYPE_RELAY) {
		JLOG_WARN("Received TURN ChannelBind message for a non-relay entry, ignoring");
		return -1;
	}
	if (!entry->turn) {
		JLOG_ERROR("Missing TURN state on relay entry");
		return -1;
	}

	switch (msg->msg_class) {
	case STUN_CLASS_RESP_SUCCESS: {
		JLOG_DEBUG("Received TURN ChannelBind success response");
		if (!turn_bind_current_channel(&entry->turn->map, msg->transaction_id, NULL,
		                               BIND_LIFETIME / 2))
			JLOG_WARN("Transaction ID from TURN ChannelBind response does not match");
		break;
	}
	case STUN_CLASS_RESP_ERROR: {
		if (msg->error_code == 438) { // Stale Nonce
			JLOG_DEBUG("Got TURN ChannelBind Stale Nonce response");
			if (*msg->credentials.realm == '\0' || *msg->credentials.nonce == '\0') {
				JLOG_ERROR("Expected realm and nonce in TURN error response");
				return -1;
			}

			stun_process_credentials(&msg->credentials, &entry->turn->credentials);

			// Resend
			addr_record_t record;
			if (turn_retrieve_transaction_id(&entry->turn->map, msg->transaction_id, &record))
				agent_send_turn_channel_bind_request(agent, entry, &record, 0, NULL);

		} else if (msg->error_code != STUN_ERROR_INTERNAL_VALIDATION_FAILED) {
			JLOG_WARN("Got TURN ChannelBind error response, code=%u",
			          (unsigned int)msg->error_code);
		}
		break;
	}
	default: {
		JLOG_WARN("Got STUN unexpected ChannelBind message, class=%u",
		          (unsigned int)msg->msg_class);
		return -1;
	}
	}
	return 0;
}

int agent_send_turn_channel_bind_request(juice_agent_t *agent, agent_stun_entry_t *entry,
                                         const addr_record_t *record, int ds,
                                         uint16_t *out_channel) {
	if (JLOG_DEBUG_ENABLED) {
		char record_str[ADDR_MAX_STRING_LEN];
		addr_record_to_string(record, record_str, ADDR_MAX_STRING_LEN);
		JLOG_DEBUG("Sending TURN ChannelBind request for %s", record_str);
	}

	if (entry->type != AGENT_STUN_ENTRY_TYPE_RELAY) {
		JLOG_ERROR("Attempted to send a TURN ChannelBind request for a non-relay entry");
		return -1;
	}
	if (!entry->turn) {
		JLOG_ERROR("Missing TURN state on relay entry");
		return -1;
	}
	const stun_credentials_t *credentials = &entry->turn->credentials;
	const char *password = entry->turn->password;

	if (*credentials->realm == '\0' || *credentials->nonce == '\0') {
		JLOG_ERROR("Missing realm and nonce to send TURN ChannelBind request");
		return -1;
	}

	uint16_t channel;
	if (!turn_get_channel(&entry->turn->map, record, &channel))
		if (!turn_bind_random_channel(&entry->turn->map, record, &channel, 0))
			return -1;

	stun_message_t msg;
	memset(&msg, 0, sizeof(msg));
	msg.msg_class = STUN_CLASS_REQUEST;
	msg.msg_method = STUN_METHOD_CHANNEL_BIND;
	if (!turn_set_random_channel_transaction_id(&entry->turn->map, record, msg.transaction_id,
	                                            MIN_STUN_RETRANSMISSION_TIMEOUT))
		return -1;

	msg.credentials = entry->turn->credentials;
	msg.channel_number = channel;
	msg.peers_size = 1;
	msg.peers[0] = *record;

	if (out_channel)
		*out_channel = channel;

	char buffer[BUFFER_SIZE];
	int size = stun_write(buffer, BUFFER_SIZE, &msg, password);
	if (size <= 0) {
		JLOG_ERROR("STUN message write failed");
		return -1;
	}
	if (agent_direct_send(agent, &entry->record, buffer, size, ds) < 0) {
		JLOG_WARN("STUN message send failed");
		return -1;
	}
	return 0;
}

int agent_process_turn_data(juice_agent_t *agent, const stun_message_t *msg,
                            agent_stun_entry_t *entry) {
	if (entry->type != AGENT_STUN_ENTRY_TYPE_RELAY) {
		JLOG_WARN("Received TURN Data message for a non-relay entry, ignoring");
		return -1;
	}
	if (msg->msg_class != STUN_CLASS_INDICATION) {
		JLOG_WARN("Received non-indication TURN Data message, ignoring");
		return -1;
	}

	JLOG_DEBUG("Received TURN Data indication");
	if (!msg->data) {
		JLOG_WARN("Missing data in TURN Data indication");
		return -1;
	}
	if (!msg->peers_size) {
		JLOG_WARN("Missing peer address in TURN Data indication");
		return -1;
	}
	const addr_record_t *peer = msg->peers;
	return agent_input(agent, (char *)msg->data, msg->data_size, peer, &entry->relayed);
}

int agent_process_channel_data(juice_agent_t *agent, agent_stun_entry_t *entry, char *buf,
                               size_t len) {
	if (len < sizeof(struct channel_data_header)) {
		JLOG_WARN("ChannelData is too short");
		return -1;
	}

	const struct channel_data_header *header = (const struct channel_data_header *)buf;
	buf += sizeof(struct channel_data_header);
	len -= sizeof(struct channel_data_header);
	uint16_t channel = ntohs(header->channel_number);
	uint16_t length = ntohs(header->length);
	JLOG_VERBOSE("Received ChannelData, channel=0x%hX, length=%hu", channel, length);
	if (length > len) {
		JLOG_WARN("ChannelData has invalid length");
		return -1;
	}

	addr_record_t src;
	if (!turn_find_channel(&entry->turn->map, channel, &src)) {
		JLOG_WARN("Channel not found");
		return -1;
	}

	return agent_input(agent, buf, length, &src, &entry->relayed);
}

// Candidate callbacks can run while the STUN handler still references a staged entry.
// Do not let a reentrant offer or rollback invalidate that entry.
static void notify_candidate(juice_agent_t *agent, const char *sdp) {
	if (agent->config.cb_candidate) {
		bool notifying = agent->notifying_callback;
		agent->notifying_callback = true;
		agent->config.cb_candidate(agent, sdp, agent->config.user_ptr);
		agent->notifying_callback = notifying;
	}
}

int agent_add_local_relayed_candidate(juice_agent_t *agent, ice_description_t *description,
                                      const addr_record_t *record) {
	if (ice_find_candidate_from_addr(description, record, ICE_CANDIDATE_TYPE_RELAYED)) {
		JLOG_VERBOSE("The relayed local candidate already exists");
		return 0;
	}
	ice_candidate_t candidate;
	if (ice_create_local_candidate(ICE_CANDIDATE_TYPE_RELAYED, 1, description->candidates_count,
	                               record, &candidate, ICE_CANDIDATE_TRANSPORT_UDP)) {
		JLOG_ERROR("Failed to create relayed candidate");
		return -1;
	}
	if (ice_add_candidate(&candidate, description)) {
		JLOG_ERROR("Failed to add candidate to local description");
		return -1;
	}

	char buffer[BUFFER_SIZE];
	if (ice_generate_candidate_sdp(&candidate, buffer, BUFFER_SIZE) < 0) {
		JLOG_ERROR("Failed to generate SDP for local candidate");
		return -1;
	}
	JLOG_DEBUG("Gathered relayed candidate: %s", buffer);

	// Only active local candidates can form pairs with the current remote description.
	if (description == &agent->local) {
		ice_candidate_t *local = description->candidates + description->candidates_count - 1;
		for (int i = 0; i < agent->remote.candidates_count; ++i) {
			ice_candidate_t *remote = agent->remote.candidates + i;
			if (local->resolved.addr.ss_family == remote->resolved.addr.ss_family)
				agent_add_candidate_pair(agent, local, remote);
		}
	}

	notify_candidate(agent, buffer);

	return 0;
}

int agent_add_local_reflexive_candidate(juice_agent_t *agent, ice_description_t *description,
                                        ice_candidate_type_t type, const addr_record_t *record) {
	if (type != ICE_CANDIDATE_TYPE_SERVER_REFLEXIVE && type != ICE_CANDIDATE_TYPE_PEER_REFLEXIVE) {
		JLOG_ERROR("Invalid type for local reflexive candidate");
		return -1;
	}
	int family = record->addr.ss_family;
	if (ice_find_candidate_from_addr(description, record,
	                                 family == AF_INET6 ? ICE_CANDIDATE_TYPE_UNKNOWN : type)) {
		JLOG_VERBOSE("A local candidate exists for the mapped address");
		return 0;
	}
	ice_candidate_t candidate;
	if (ice_create_local_candidate(type, 1, description->candidates_count, record, &candidate,
	                               ICE_CANDIDATE_TRANSPORT_UDP)) {
		JLOG_ERROR("Failed to create reflexive candidate");
		return -1;
	}
	if (candidate.type == ICE_CANDIDATE_TYPE_PEER_REFLEXIVE &&
	    ice_candidates_count(description, ICE_CANDIDATE_TYPE_PEER_REFLEXIVE) >=
	        MAX_PEER_REFLEXIVE_CANDIDATES_COUNT) {
		JLOG_INFO(
		    "Local description has the maximum number of peer reflexive candidates, ignoring");
		return 0;
	}
	if (ice_add_candidate(&candidate, description)) {
		JLOG_ERROR("Failed to add candidate to local description");
		return -1;
	}

	char buffer[BUFFER_SIZE];
	if (ice_generate_candidate_sdp(&candidate, buffer, BUFFER_SIZE) < 0) {
		JLOG_ERROR("Failed to generate SDP for local candidate");
		return -1;
	}
	JLOG_DEBUG("Gathered reflexive candidate: %s", buffer);

	if (type != ICE_CANDIDATE_TYPE_PEER_REFLEXIVE)
		notify_candidate(agent, buffer);

	return 0;
}

int agent_add_remote_reflexive_candidate(juice_agent_t *agent, ice_candidate_type_t type,
                                         uint32_t priority, const addr_record_t *record) {
	if (type != ICE_CANDIDATE_TYPE_PEER_REFLEXIVE) {
		JLOG_ERROR("Invalid type for remote reflexive candidate");
		return -1;
	}
	if (ice_find_candidate_from_addr(&agent->remote, record, ICE_CANDIDATE_TYPE_UNKNOWN)) {
		JLOG_VERBOSE("A remote candidate exists for the remote address");
		return 0;
	}
	ice_candidate_t candidate;
	if (ice_create_local_candidate(type, 1, agent->local.candidates_count, record, &candidate,
	                               ICE_CANDIDATE_TRANSPORT_UDP)) {
		JLOG_ERROR("Failed to create reflexive candidate");
		return -1;
	}
	if (ice_candidates_count(&agent->remote, ICE_CANDIDATE_TYPE_PEER_REFLEXIVE) >=
	    MAX_PEER_REFLEXIVE_CANDIDATES_COUNT) {
		JLOG_INFO(
		    "Remote description has the maximum number of peer reflexive candidates, ignoring");
		return 0;
	}
	if (ice_add_candidate(&candidate, &agent->remote)) {
		JLOG_ERROR("Failed to add candidate to remote description");
		return -1;
	}

	JLOG_DEBUG("Obtained a new remote reflexive candidate, priority=%lu", (unsigned long)priority);

	ice_candidate_t *remote = agent->remote.candidates + agent->remote.candidates_count - 1;
	remote->priority = priority;

	return agent_add_candidate_pairs_for_remote(agent, remote);
}

int agent_add_local_tcp_active_candidate(juice_agent_t *agent, addr_record_t *record) {
	ice_candidate_t candidate;
	if (ice_create_local_candidate(ICE_CANDIDATE_TYPE_HOST, 1, agent->local.candidates_count,
	                               record, &candidate, ICE_CANDIDATE_TRANSPORT_TCP_TYPE_ACTIVE)) {
		JLOG_ERROR("Failed to create TCP candidate");
		return -1;
	}
	if (ice_add_candidate(&candidate, &agent->local)) {
		JLOG_ERROR("Failed to add TCP candidate to local description");
		return -1;
	}

	return 0;
}

int agent_add_candidate_pair(juice_agent_t *agent, ice_candidate_t *local, // local may be NULL
                             ice_candidate_t *remote) {
	ice_candidate_pair_t pair;
	bool is_controlling = agent->mode == AGENT_MODE_CONTROLLING;
	if (ice_create_candidate_pair(local, remote, is_controlling, &pair)) {
		JLOG_ERROR("Failed to create candidate pair");
		return -1;
	}

	if (agent->candidate_pairs_count >= MAX_CANDIDATE_PAIRS_COUNT) {
		JLOG_WARN("Session already has the maximum number of candidate pairs");
		return -1;
	}

	if (remote->transport != ICE_CANDIDATE_TRANSPORT_UDP) {
		if (agent->ice_tcp_mode != JUICE_ICE_TCP_MODE_ACTIVE) {
			JLOG_WARN("ICE-TCP is disabled, ignoring TCP candidate");
			return 0;
		}

		if (remote->transport != ICE_CANDIDATE_TRANSPORT_TCP_TYPE_PASSIVE &&
		    remote->transport != ICE_CANDIDATE_TRANSPORT_TCP_TYPE_SO) {
			JLOG_INFO("TCP candidate is not passive or simultaneous open, ignoring");
			return 0;
		}

		for (int i = 0; i < agent->candidate_pairs_count; ++i) {
			ice_candidate_pair_t *pair = &agent->candidate_pairs[i];
			if (pair->remote->transport != ICE_CANDIDATE_TRANSPORT_UDP &&
			    pair->remote->resolved.addr.ss_family == remote->resolved.addr.ss_family) {
				JLOG_INFO("Only one remote TCP candidate is supported, ignoring");
				return 0;
			}
		}
	}

	JLOG_VERBOSE("Adding new candidate pair, priority=%" PRIu64, pair.priority);

	// Add pair
	ice_candidate_pair_t *pos = agent->candidate_pairs + agent->candidate_pairs_count;
	*pos = pair;
	++agent->candidate_pairs_count;

	agent_update_ordered_pairs(agent);

	if (agent->entries_count == MAX_STUN_ENTRIES_COUNT) {
		JLOG_WARN("No free STUN entry left for candidate pair checking");
		return -1;
	}

	agent_stun_entry_t *relay_entry = NULL;
	if (local && local->type == ICE_CANDIDATE_TYPE_RELAYED) {
		for (int i = 0; i < agent->entries_count; ++i) {
			agent_stun_entry_t *other_entry = agent->entries + i;
			if (!other_entry->staged && other_entry->type == AGENT_STUN_ENTRY_TYPE_RELAY &&
			    addr_record_is_equal(&other_entry->relayed, &local->resolved, true)) {
				relay_entry = other_entry;
				break;
			}
		}
		if (!relay_entry) {
			JLOG_ERROR("Relay entry not found");
			return -1;
		}
	}

	agent_register_entry_for_candidate_pair(agent, pos, relay_entry);

	if (agent->mode == AGENT_MODE_CONTROLLING) {
		for (int i = 0; i < agent->candidate_pairs_count; ++i) {
			ice_candidate_pair_t *ordered_pair = agent->ordered_pairs[i];
			if (ordered_pair == pos) {
				JLOG_VERBOSE("Candidate pair has priority");
				break;
			}
			if (ordered_pair->state == ICE_CANDIDATE_PAIR_STATE_SUCCEEDED) {
				// We found a succeeded pair with higher priority, ignore this one
				JLOG_VERBOSE("Candidate pair doesn't have priority, keeping it frozen");
				return 0;
			}
		}
	}

	// There is only one component, therefore we can unfreeze if no pair is nominated
	if (*agent->remote.ice_ufrag != '\0' &&
	    (!agent->selected_pair || !agent->selected_pair->nominated)) {
		JLOG_VERBOSE("Unfreezing the new candidate pair");
		agent_unfreeze_candidate_pair(agent, pos);
	}

	return 0;
}

int agent_add_candidate_pairs_for_remote(juice_agent_t *agent, ice_candidate_t *remote) {
	// Here is the trick: local non-relayed candidates are undifferentiated for sending.
	// Therefore, we don't need to match remote candidates with local ones.
	if (agent_add_candidate_pair(agent, NULL, remote))
		return -1;

	// However, we need still to differenciate local relayed candidates
	for (int i = 0; i < agent->local.candidates_count; ++i) {
		ice_candidate_t *local = agent->local.candidates + i;
		if (local->type == ICE_CANDIDATE_TYPE_RELAYED &&
		    local->resolved.addr.ss_family == remote->resolved.addr.ss_family)
			if (agent_add_candidate_pair(agent, local, remote))
				return -1;
	}

	return 0;
}

int agent_unfreeze_candidate_pair(juice_agent_t *agent, ice_candidate_pair_t *pair) {
	if (pair->state != ICE_CANDIDATE_PAIR_STATE_FROZEN)
		return 0;

	for (int i = 0; i < agent->entries_count; ++i) {
		agent_stun_entry_t *entry = agent->entries + i;
		if (entry->pair == pair) {
			pair->state = ICE_CANDIDATE_PAIR_STATE_PENDING;
			entry->state = AGENT_STUN_ENTRY_STATE_PENDING;
			agent_arm_transmission(agent, entry, 0); // transmit now
			return 0;
		}
	}

	JLOG_WARN("Unable to unfreeze the pair: no matching entry");
	return -1;
}

void agent_arm_keepalive(juice_agent_t *agent, agent_stun_entry_t *entry) {
	if (entry->state == AGENT_STUN_ENTRY_STATE_SUCCEEDED)
		entry->state = AGENT_STUN_ENTRY_STATE_SUCCEEDED_KEEPALIVE;

	if (entry->state != AGENT_STUN_ENTRY_STATE_SUCCEEDED_KEEPALIVE)
		return;

	timediff_t period;
	switch (entry->type) {
	case AGENT_STUN_ENTRY_TYPE_RELAY:
		period = agent->remote.candidates_count > 0 ? TURN_REFRESH_PERIOD : STUN_KEEPALIVE_PERIOD;
		break;
	case AGENT_STUN_ENTRY_TYPE_SERVER:
		period = STUN_KEEPALIVE_PERIOD;
		break;
	default:
		period = consent_period();
		break;
	}

	entry->transaction_id_expired = true;
	agent_arm_transmission(agent, entry, period);
}

void agent_arm_transmission(juice_agent_t *agent, agent_stun_entry_t *entry, timediff_t delay) {
	if (entry->state != AGENT_STUN_ENTRY_STATE_SUCCEEDED_KEEPALIVE)
		entry->state = AGENT_STUN_ENTRY_STATE_PENDING;

	// Arm transmission
	entry->next_transmission = current_timestamp() + delay;

	if (entry->state == AGENT_STUN_ENTRY_STATE_PENDING) {
		if (entry_is_tcp(entry)) {
			entry->retransmission_timeout = STUN_TCP_TIMEOUT;
			entry->retransmissions = 0; // do not retransmit
		} else {
			entry->retransmission_timeout = MIN_STUN_RETRANSMISSION_TIMEOUT;
			entry->retransmissions = entry->type == AGENT_STUN_ENTRY_TYPE_CHECK
			                             ? MAX_STUN_CHECK_RETRANSMISSION_COUNT
			                             : MAX_STUN_SERVER_RETRANSMISSION_COUNT;
		}
	}

	// Find a time slot
	agent_stun_entry_t *other = agent->entries;
	while (other != agent->entries + agent->entries_count) {
		if (other != entry) {
			timestamp_t other_transmission = other->next_transmission;
			timediff_t timediff = entry->next_transmission - other_transmission;
			if (other_transmission && abs((int)timediff) < STUN_PACING_TIME) {
				entry->next_transmission = other_transmission + STUN_PACING_TIME;
				other = agent->entries;
				continue;
			}
		}
		++other;
	}
}

void agent_update_pac_timer(juice_agent_t *agent) {
	if (agent->pac_timestamp)
		return;

	// RFC 8863: The ICE agent will start its timer once it believes ICE connectivity checks are
	// starting. This occurs when the agent has sent the values needed to perform connectivity
	// checks (e.g., the Username Fragment and Password [...]) and has received some indication that
	// the remote side is ready to start connectivity checks, typically via receipt of the values
	// mentioned above.
	if (*agent->remote.ice_ufrag != '\0' && agent->gathering_done) {
		JLOG_INFO("Connectivity timer started");
		agent->pac_timestamp = current_timestamp() + ICE_PAC_TIMEOUT;
	}
}

void agent_update_gathering_done(juice_agent_t *agent) {
	if (agent->regather_pending || agent->resolving_servers || agent->gathering_done)
		return;
	JLOG_VERBOSE("Updating gathering status");
	for (int i = 0; i < agent->entries_count; ++i) {
		agent_stun_entry_t *entry = agent->entries + i;
		if (entry_is_server(entry) && entry->staged == agent->pending_network_change &&
		    entry->state == AGENT_STUN_ENTRY_STATE_PENDING) {
			JLOG_VERBOSE("STUN server or relay entry %d is still pending", i);
			return;
		}
	}

	JLOG_INFO("Candidate gathering done");
	ice_description_t *local = agent->pending_network_change ? agent->pending_local : &agent->local;
	local->finished = true;
	agent->gathering_done = true;

	agent_update_pac_timer(agent);
	if (agent->config.cb_gathering_done)
		agent->config.cb_gathering_done(agent, agent->config.user_ptr);
}

void agent_update_candidate_pairs(juice_agent_t *agent) {
	bool is_controlling = agent->mode == AGENT_MODE_CONTROLLING;
	for (int i = 0; i < agent->candidate_pairs_count; ++i) {
		ice_candidate_pair_t *pair = agent->candidate_pairs + i;
		ice_update_candidate_pair(pair, is_controlling);
	}
	agent_update_ordered_pairs(agent);

	// Expire all transaction IDs for checks
	for (int i = 0; i < agent->entries_count; ++i) {
		agent_stun_entry_t *entry = agent->entries + i;
		if (entry->type == AGENT_STUN_ENTRY_TYPE_CHECK) {
			entry->transaction_id_expired = true;
		}
	}
}

void agent_update_ordered_pairs(juice_agent_t *agent) {
	JLOG_VERBOSE("Updating ordered candidate pairs");
	for (int i = 0; i < agent->candidate_pairs_count; ++i) {
		ice_candidate_pair_t **begin = agent->ordered_pairs;
		ice_candidate_pair_t **end = begin + i;
		ice_candidate_pair_t **prev = end;
		uint64_t priority = agent->candidate_pairs[i].priority;
		while (--prev >= begin && (*prev)->priority < priority)
			*(prev + 1) = *prev;

		*(prev + 1) = agent->candidate_pairs + i;
	}
}

static inline bool entry_is_relayed(const agent_stun_entry_t *entry) {
	return entry->pair && pair_is_relayed(entry->pair);
}

agent_stun_entry_t *agent_find_entry_from_transaction_id(juice_agent_t *agent,
                                                         const uint8_t *transaction_id) {
	for (int i = 0; i < agent->entries_count; ++i) {
		agent_stun_entry_t *entry = agent->entries + i;
		if (entry->type == AGENT_STUN_ENTRY_TYPE_EMPTY ||
		    (entry->staged && entry->state == AGENT_STUN_ENTRY_STATE_IDLE))
			continue;
		if (memcmp(transaction_id, entry->transaction_id, STUN_TRANSACTION_ID_SIZE) == 0) {
			JLOG_VERBOSE("STUN entry %d matching incoming transaction ID", i);
			return entry;
		}
		if (entry->turn) {
			if (turn_retrieve_transaction_id(&entry->turn->map, transaction_id, NULL)) {
				JLOG_VERBOSE("STUN entry %d matching incoming transaction ID (TURN)", i);
				return entry;
			}
		}
	}
	return NULL;
}

agent_stun_entry_t *agent_find_entry_from_record(juice_agent_t *agent, const addr_record_t *record,
                                                 const addr_record_t *relayed) {
	agent_stun_entry_t *selected_entry = atomic_load(&agent->selected_entry);

	if (selected_entry && selected_entry->pair && selected_entry->pair->nominated) {
		// As an optimization, try to match the nominated entry first
		if (relayed) {
			if (entry_is_relayed(selected_entry) &&
			    addr_record_is_equal(&selected_entry->pair->local->resolved, relayed, true) &&
			    addr_record_is_equal(&selected_entry->record, record, true)) {
				JLOG_DEBUG("STUN selected entry matching incoming relayed address");
				return selected_entry;
			}
		} else {
			if (!entry_is_relayed(selected_entry) &&
			    addr_record_is_equal(&selected_entry->record, record, true)) {
				JLOG_DEBUG("STUN selected entry matching incoming address");
				return selected_entry;
			}
		}
	}

	if (relayed) {
		for (int i = 0; i < agent->entries_count; ++i) {
			agent_stun_entry_t *entry = agent->entries + i;
			if (entry_is_relayed(entry) &&
			    addr_record_is_equal(&entry->pair->local->resolved, relayed, true) &&
			    addr_record_is_equal(&entry->record, record, true)) {
				JLOG_DEBUG("STUN entry %d matching incoming relayed address", i);
				return entry;
			}
		}
	} else {
		// Try to match pairs by priority first
		ice_candidate_pair_t *matching_pair = NULL;
		for (int i = 0; i < agent->candidate_pairs_count; ++i) {
			ice_candidate_pair_t *pair = agent->ordered_pairs[i];
			if (!pair_is_relayed(pair) &&
			    addr_record_is_equal(&pair->remote->resolved, record, true)) {
				matching_pair = pair;
				break;
			}
		}

		if (matching_pair) {
			// Just find the corresponding entry
			for (int i = 0; i < agent->entries_count; ++i) {
				agent_stun_entry_t *entry = agent->entries + i;
				if (entry->pair == matching_pair) {
					JLOG_DEBUG("STUN entry %d pair matching incoming address", i);
					return entry;
				}
			}
		}

		// Try to match entries directly
		for (int i = 0; i < agent->entries_count; ++i) {
			agent_stun_entry_t *entry = agent->entries + i;
			if (!entry->staged && !entry_is_relayed(entry) &&
			    addr_record_is_equal(&entry->record, record, true)) {
				JLOG_DEBUG("STUN entry %d matching incoming address", i);
				return entry;
			}
		}
	}
	return NULL;
}

int agent_set_ice_tcp_mode(juice_agent_t *agent, juice_ice_tcp_mode_t ice_tcp_mode) {
	if (agent->conn_impl) {
		JLOG_WARN("Unable to set ICE attributes, candidates gathering already started");
		return JUICE_ERR_FAILED;
	}

	agent->ice_tcp_mode = ice_tcp_mode;
	return JUICE_ERR_SUCCESS;
}

void agent_translate_host_candidate_entry(juice_agent_t *agent, agent_stun_entry_t *entry) {
	if (!entry->pair || entry->pair->remote->type != ICE_CANDIDATE_TYPE_HOST)
		return;

#if defined(JUICE_ENABLE_LOCAL_ADDRESS_TRANSLATION) && JUICE_ENABLE_LOCAL_ADDRESS_TRANSLATION
	for (int i = 0; i < agent->local.candidates_count; ++i) {
		ice_candidate_t *candidate = agent->local.candidates + i;
		if (candidate->type != ICE_CANDIDATE_TYPE_HOST)
			continue;

		if (addr_record_is_equal(&candidate->resolved, &entry->record, false)) {
			JLOG_DEBUG("Entry remote address matches local candidate, translating to localhost");
			struct sockaddr_storage *addr = &entry->record.addr;
			switch (addr->ss_family) {
			case AF_INET6: {
				struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *)addr;
				memset(&sin6->sin6_addr, 0, 16);
				*((uint8_t *)&sin6->sin6_addr + 15) = 0x01;
				break;
			}
			case AF_INET: {
				struct sockaddr_in *sin = (struct sockaddr_in *)addr;
				const uint8_t localhost[4] = {127, 0, 0, 1};
				memcpy(&sin->sin_addr, localhost, 4);
				break;
			}
			default:
				// Ignore
				break;
			}
			break;
		}
	}
#else
	(void)agent;
#endif
}
