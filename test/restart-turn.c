/**
 * Copyright (c) 2026
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */

#include "restart.h"

#ifndef NO_SERVER
typedef struct gather_events {
	atomic(int) completed;
	atomic(int) relays;
} gather_events_t;

static void gathered(juice_agent_t *agent, void *ptr) {
	(void)agent;
	gather_events_t *events = ptr;
	atomic_store(&events->completed, atomic_load(&events->completed) + 1);
}

static void candidate_found(juice_agent_t *agent, const char *sdp, void *ptr) {
	(void)agent;
	gather_events_t *events = ptr;
	if (strstr(sdp, " typ relay"))
		atomic_store(&events->relays, atomic_load(&events->relays) + 1);
}

static bool wait_gathering(gather_events_t *events, int count) {
	for (int i = 0; i < 500; ++i) {
		if (atomic_load(&events->completed) >= count)
			return atomic_load(&events->completed) == count;
		pause_ms();
	}
	return false;
}

// A check on the active generation can be appended after staged server entries.
// Rollback must leave that check in place and ignore the empty slots before it.
static int run_interleaved_rollback(juice_agent_t *agent) {
	int result = -1;
	conn_lock(agent);
	int slot = 0;
	while (slot < agent->entries_count && !agent->entries[slot].staged)
		++slot;
	int live = agent->entries_count;
	CHECK(slot < live);
	CHECK(!agent_add_remote_reflexive_candidate(agent, ICE_CANDIDATE_TYPE_PEER_REFLEXIVE, 1,
	                                            &agent->local.candidates[0].resolved));
	CHECK(agent->entries_count > live);
	CHECK(!juice_set_local_ice_attributes(agent, agent->local.ice_ufrag, agent->local.ice_pwd));
	CHECK(agent->entries_count > live && agent->entries[live].type == AGENT_STUN_ENTRY_TYPE_CHECK);

	agent_stun_entry_t *empty = &agent->entries[slot];
	CHECK(empty->type == AGENT_STUN_ENTRY_TYPE_EMPTY);
	agent->gathering_done = false;
	agent_update_gathering_done(agent);
	CHECK(agent->gathering_done);

	agent_stun_entry_state_t state = empty->state;
	timestamp_t next;
	CHECK(!agent_bookkeeping(agent, &next));
	CHECK(empty->state == state && !empty->next_transmission);
	result = 0;
cleanup:
	conn_unlock(agent);
	return result;
}

// Restart the local server to simulate losing a TURN allocation. A rollback must
// preserve the old generation, even when the new server transactions are staged.
static int run_regather(void) {
	int result = -1;
	juice_agent_t *agent = NULL;
	gather_events_t events = {0};
	juice_server_credentials_t credentials = {"test", "test", 4};
	juice_server_config_t sc = {0};
	sc.bind_address = "127.0.0.1";
	sc.credentials = &credentials;
	sc.credentials_count = 1;
	juice_server_t *server = juice_server_create(&sc);
	CHECK(server);
	sc.port = juice_server_get_port(server);
	CHECK(sc.port);
	juice_turn_server_t turn = {0};
	turn.host = sc.bind_address;
	turn.port = sc.port;
	turn.username = credentials.username;
	turn.password = credentials.password;
	juice_config_t config = {0};
	config.bind_address = sc.bind_address;
	config.stun_server_host = turn.host;
	config.stun_server_port = turn.port;
	config.turn_servers = &turn;
	config.turn_servers_count = 1;
	config.cb_candidate = candidate_found;
	config.cb_gathering_done = gathered;
	config.user_ptr = &events;
	agent = juice_create(&config);
	CHECK(agent);
	CHECK(juice_request_regather(agent) == JUICE_ERR_FAILED);
	CHECK(!juice_gather_candidates(agent));
	CHECK(wait_gathering(&events, 1));
	CHECK(atomic_load(&events.relays) == 1);
	CHECK(!juice_set_remote_description(agent, "a=ice-ufrag:previous\r\n"
	                                           "a=ice-pwd:012345678901234567890A\r\n"));
	char original[JUICE_MAX_SDP_STRING_LEN], current[JUICE_MAX_SDP_STRING_LEN];
	CHECK(!juice_get_local_description(agent, original, sizeof(original)));
	ice_description_t active;
	CHECK(!ice_parse_sdp(original, &active));
	CHECK(active.finished && strstr(original, " typ relay"));

	// Multiple cancellations must not consume entries or reuse previous relay candidates.
	for (int i = 0; i < MAX_STUN_ENTRIES_COUNT; ++i) {
		CHECK(!juice_request_regather(agent));
		CHECK(!juice_set_local_ice_attributes(agent, "pending", "012345678901234567890B"));
		CHECK(juice_request_regather(agent) == JUICE_ERR_FAILED);
		CHECK(!juice_get_local_description(agent, current, sizeof(current)));
		CHECK(!strstr(current, " typ relay") && !strstr(current, " typ srflx"));
		CHECK(!strstr(current, "a=end-of-candidates"));
		CHECK(!juice_set_local_ice_attributes(agent, active.ice_ufrag, active.ice_pwd));
	}
	CHECK(!juice_get_local_description(agent, current, sizeof(current)));
	CHECK(!strcmp(current, original));

	// Cancel in flight after closing the server. No responses can win this race.
	juice_server_destroy(server);
	server = NULL;
	CHECK(!juice_request_regather(agent));
	CHECK(!juice_set_local_ice_attributes(agent, "cancel", "012345678901234567890E"));
	CHECK(!juice_gather_candidates(agent));
	CHECK(!juice_set_local_ice_attributes(agent, active.ice_ufrag, active.ice_pwd));
	CHECK(atomic_load(&events.completed) == 2);
	CHECK(!juice_get_local_description(agent, current, sizeof(current)));
	CHECK(!strcmp(current, original));
	server = juice_server_create(&sc);
	CHECK(server);
	CHECK(!juice_request_regather(agent));
	CHECK(!juice_set_local_ice_attributes(agent, "fresh", "012345678901234567890C"));
	CHECK(!juice_gather_candidates(agent));
	CHECK(!juice_gather_candidates(agent));
	CHECK(wait_gathering(&events, 3));
	CHECK(!juice_set_remote_description(agent, "a=ice-ufrag:changed\r\n"
	                                           "a=ice-pwd:012345678901234567890D\r\n"
	                                           "a=end-of-candidates\r\n"));
	CHECK(atomic_load(&events.relays) == 2);
	CHECK(!juice_get_local_description(agent, current, sizeof(current)));
	CHECK(strstr(current, "a=end-of-candidates") && strstr(current, " typ relay"));
	CHECK(strstr(current, " typ srflx") && strstr(current, "a=ice-ufrag:fresh"));

	CHECK(!juice_request_regather(agent));
	CHECK(!juice_set_local_ice_attributes(agent, "staged", "012345678901234567890F"));
	CHECK(!run_interleaved_rollback(agent));
	result = 0;
cleanup:
	if (agent)
		juice_destroy(agent);
	if (server)
		juice_server_destroy(server);
	return result;
}
#endif

int test_restart_turn(void) {
#ifndef NO_SERVER
	return run_regather();
#else
	return 0;
#endif
}
