/**
 * Copyright (c) 2026
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */

#include "agent.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <windows.h>
static void pause_ms(void) { Sleep(10); }
#else
#include <unistd.h>
static void pause_ms(void) { usleep(10000); }
#endif

typedef struct endpoint {
	juice_agent_t *agent;
	atomic(int) received;
	char sdp[JUICE_MAX_SDP_STRING_LEN];
} endpoint_t;

static void receive(juice_agent_t *agent, const char *data, size_t size, void *user_ptr) {
	(void)agent;
	endpoint_t *ep = user_ptr;
	if (size == 1)
		atomic_store(&ep->received, (unsigned char)data[0]);
}

static bool exchange(endpoint_t *a, endpoint_t *b, unsigned char token) {
	char data = (char)token;
	if (juice_send(a->agent, &data, 1) || juice_send(b->agent, &data, 1))
		return false;
	for (int i = 0; i < 200; ++i) {
		if (atomic_load(&a->received) == token && atomic_load(&b->received) == token)
			return true;
		pause_ms();
	}
	return false;
}

static bool completed(endpoint_t *a, endpoint_t *b) {
	for (int i = 0; i < 500; ++i) {
		if (juice_get_state(a->agent) == JUICE_STATE_COMPLETED &&
		    juice_get_state(b->agent) == JUICE_STATE_COMPLETED)
			return true;
		pause_ms();
	}
	return false;
}

#define CHECK(expr)                                                                                \
	do {                                                                                           \
		if (!(expr)) {                                                                             \
			fprintf(stderr, "ICE restart failed at line %d: %s\n", __LINE__, #expr);               \
			goto cleanup;                                                                          \
		}                                                                                          \
	} while (0)

static int run_previous_responses(void) {
	int result = -1;
	juice_config_t config = {0};
	juice_agent_t *a = juice_create(&config);
	CHECK(a);
	a->state = JUICE_STATE_CONNECTED;
	agent_previous_route_t *old = &a->previous;
	old->record.addr.ss_family = AF_INET;
	old->record.len = sizeof(struct sockaddr_in);
	((struct sockaddr_in *)&old->record.addr)->sin_port = htons(1234);
	addr_record_t other = old->record;
	((struct sockaddr_in *)&other.addr)->sin_port = htons(1235);
	timestamp_t now = current_timestamp();
	old->expiry = now + 5000;
	strcpy(old->consent.remote_pwd, "previousSynthetic0123456789");
	agent_consent_probe_t *probe = old->consent.probes;
	probe->expires = now + CONSENT_TIMEOUT;
	memset(probe->id, 1, sizeof(probe->id));
	stun_message_t reply = {0};
	reply.msg_method = STUN_METHOD_BINDING;
	reply.msg_class = STUN_CLASS_RESP_SUCCESS;
	reply.mapped = old->record;
	memcpy(reply.transaction_id, probe->id, sizeof(probe->id));
	char buf[4096];
	int n = stun_write(buf, sizeof(buf), &reply, "wrongSynthetic0123456789");
	CHECK(n > 0);
	agent_input(a, buf, (size_t)n, &old->record, NULL);
	CHECK(old->expiry == now + 5000 && probe->expires);
	n = stun_write(buf, sizeof(buf), &reply, old->consent.remote_pwd);
	CHECK(n > 0);
	agent_input(a, buf, (size_t)n, &other, NULL);
	CHECK(old->expiry == now + 5000 && probe->expires);
	agent_input(a, buf, (size_t)n, &old->record, NULL);
	CHECK(old->expiry > now + 5000 && !probe->expires);
	old->expiry = now + 5000;
	agent_input(a, buf, (size_t)n, &old->record, NULL);
	CHECK(old->expiry == now + 5000); // response already consumed
	probe->expires = now + CONSENT_TIMEOUT;
	reply.transaction_id[0] = ++probe->id[0];
	reply.msg_class = STUN_CLASS_RESP_ERROR;
	reply.error_code = 403;
	n = stun_write(buf, sizeof(buf), &reply, old->consent.remote_pwd);
	CHECK(n > 0);
	agent_input(a, buf, (size_t)n, &old->record, NULL);
	CHECK(old->expiry <= current_timestamp() && !probe->expires);
	CHECK(juice_send(a, "x", 1) == JUICE_ERR_FAILED);
	// A delayed success for another outstanding transaction cannot revive consent.
	probe->expires = now + CONSENT_TIMEOUT;
	reply.transaction_id[0] = ++probe->id[0];
	reply.msg_class = STUN_CLASS_RESP_SUCCESS;
	reply.error_code = 0;
	n = stun_write(buf, sizeof(buf), &reply, old->consent.remote_pwd);
	CHECK(n > 0);
	agent_input(a, buf, (size_t)n, &old->record, NULL);
	CHECK(old->expiry <= current_timestamp() && !a->candidate_pairs_count);
	result = 0;
cleanup:
	if (a)
		juice_destroy(a);
	return result;
}

static int run_credential_limits(void) {
	int result = -1;
	juice_config_t config = {0};
	juice_agent_t *a = juice_create(&config);
	CHECK(a);
	char ufrag[258], pwd[258], sdp[640];
	memset(ufrag, 'U', sizeof(ufrag));
	memset(pwd, 'P', sizeof(pwd));
	ufrag[33] = pwd[257] = '\0';
	CHECK(juice_set_local_ice_attributes(a, ufrag, pwd + 1) == JUICE_ERR_INVALID);
	CHECK(juice_set_local_ice_attributes(a, ufrag + 1, pwd) == JUICE_ERR_INVALID);
	CHECK(!juice_set_local_ice_attributes(a, ufrag + 1, pwd + 1));
	ufrag[33] = 'U';
	ufrag[257] = '\0';
	snprintf(sdp, sizeof(sdp), "a=ice-ufrag:%s\r\na=ice-pwd:%s\r\n", ufrag, pwd + 1);
	CHECK(juice_set_remote_description(a, sdp) == JUICE_ERR_INVALID);
	snprintf(sdp, sizeof(sdp), "a=ice-ufrag: %s\r\na=ice-pwd:%s\r\n", ufrag, pwd + 1);
	CHECK(juice_set_remote_description(a, sdp) == JUICE_ERR_INVALID);
	snprintf(sdp, sizeof(sdp), "a=ice-ufrag:%s\r\na=ice-pwd:%s\r\n", ufrag + 1, pwd + 1);
	CHECK(!juice_set_remote_description(a, sdp));
	CHECK(!strcmp(a->remote.ice_ufrag, ufrag + 1));
	CHECK(!strcmp(a->remote.ice_pwd, pwd + 1));
	result = 0;
cleanup:
	if (a)
		juice_destroy(a);
	return result;
}

#if !defined(JUICE_DISABLE_CONSENT_FRESHNESS) || !JUICE_DISABLE_CONSENT_FRESHNESS
static bool renew_previous(juice_agent_t *a) {
	// Advance the probe deadline, not the expiry. The actual request and
	// authenticated response still travel through the UDP sockets.
	conn_lock(a);
	timestamp_t now = current_timestamp();
	a->previous.expiry = now + 5000;
	a->previous.consent.next = now;
	conn_unlock(a);
	conn_interrupt(a);
	for (int i = 0; i < 200; ++i) {
		pause_ms();
		conn_lock(a);
		bool renewed = a->previous.expiry > now + 5000 && a->candidate_pairs_count == 0 &&
		               a->previous.consent.next >= now + MIN_CONSENT_CHECK_PERIOD;
		conn_unlock(a);
		if (renewed)
			return true;
	}
	return false;
}
#endif

// Wait for an authenticated success on the new checklist before forwarding
// the SDP answer. The active application route must still be the old one.
static bool early_success(juice_agent_t *answerer) {
	for (int i = 0; i < 200; ++i) {
		conn_lock(answerer);
		bool valid = answerer->selected_pair &&
		             answerer->selected_pair->state == ICE_CANDIDATE_PAIR_STATE_SUCCEEDED &&
		             !answerer->selected_pair->nominated &&
		             !atomic_load(&answerer->selected_entry) &&
		             answerer->previous.expiry > current_timestamp();
		conn_unlock(answerer);
		if (valid)
			return true;
		pause_ms();
	}
	return false;
}

static int run_restart(juice_concurrency_mode_t mode) {
	int result = -1;
	endpoint_t a = {0}, b = {0}, replacement = {0};
	juice_config_t config = {0};
	config.cb_recv = receive;
	config.user_ptr = &a;
	config.concurrency_mode = mode;
	a.agent = juice_create(&config);
	config.user_ptr = &b;
	config.concurrency_mode = JUICE_CONCURRENCY_MODE_POLL;
	b.agent = juice_create(&config);
	CHECK(a.agent && b.agent);
	CHECK(!juice_gather_candidates(a.agent));
	CHECK(!juice_get_local_description(a.agent, a.sdp, sizeof(a.sdp)));
	CHECK(!juice_set_remote_description(b.agent, a.sdp));
	CHECK(!juice_gather_candidates(b.agent));
	CHECK(!juice_get_local_description(b.agent, b.sdp, sizeof(b.sdp)));
	CHECK(!juice_set_remote_description(a.agent, b.sdp));
	CHECK(completed(&a, &b));
	CHECK(exchange(&a, &b, 128));

	// An uncommitted restart can be cancelled without disrupting the live association.
	ice_description_t active;
	CHECK(!ice_parse_sdp(a.sdp, &active));
	CHECK(!juice_set_local_ice_attributes(a.agent, "rollback", "012345678901234567890Q"));
	CHECK(!juice_set_local_ice_attributes(a.agent, "rollback", "012345678901234567890Q"));
	CHECK(juice_set_local_ice_attributes(a.agent, "overlap", "012345678901234567890Z") ==
	      JUICE_ERR_FAILED);
	CHECK(juice_set_remote_description(a.agent, b.sdp) == JUICE_ERR_INVALID);
	char too_small[16];
	CHECK(juice_get_local_description(a.agent, too_small, sizeof(too_small)) == JUICE_ERR_FAILED);
	CHECK(exchange(&a, &b, 144));
	CHECK(!juice_set_local_ice_attributes(a.agent, active.ice_ufrag, active.ice_pwd));
	char restored[JUICE_MAX_SDP_STRING_LEN];
	CHECK(!juice_get_local_description(a.agent, restored, sizeof(restored)));
	CHECK(!strcmp(a.sdp, restored));
	CHECK(exchange(&a, &b, 143));

	for (int i = 0; i < 4; ++i) {
		endpoint_t *offer = i % 2 ? &b : &a;
		endpoint_t *answer = i % 2 ? &a : &b;
		char ufrag[32], pwd[64];
		snprintf(ufrag, sizeof(ufrag), "next%d", i);
		snprintf(pwd, sizeof(pwd), "012345678901234567890%d", i);

		ice_description_t before, after;
		CHECK(!ice_parse_sdp(answer->sdp, &before));
		CHECK(!juice_set_local_ice_attributes(offer->agent, ufrag, pwd));
		CHECK(!juice_get_local_description(offer->agent, offer->sdp, sizeof(offer->sdp)));
		CHECK(!ice_parse_sdp(offer->sdp, &after));
		CHECK(!strcmp(after.ice_ufrag, ufrag) && !strcmp(after.ice_pwd, pwd));
		CHECK(!juice_set_remote_description(answer->agent, offer->sdp));
		if (i == 0) {
			CHECK(early_success(answer->agent));
			CHECK(juice_get_state(answer->agent) == JUICE_STATE_CONNECTED);
		}
		CHECK(exchange(&a, &b, 129 + 2 * i));
		CHECK(!juice_get_local_description(answer->agent, answer->sdp, sizeof(answer->sdp)));
		CHECK(!ice_parse_sdp(answer->sdp, &after));
		CHECK(strcmp(before.ice_ufrag, after.ice_ufrag) && strcmp(before.ice_pwd, after.ice_pwd));
		CHECK(!juice_set_remote_description(offer->agent, answer->sdp));
		CHECK(completed(&a, &b));
		conn_lock(offer->agent);
		bool drained = !offer->agent->early_checks && !offer->agent->early_checks_count;
		conn_unlock(offer->agent);
		CHECK(drained);
		CHECK(exchange(&a, &b, 130 + 2 * i));
		CHECK(!juice_set_remote_description(answer->agent, offer->sdp));
		CHECK(juice_get_state(answer->agent) == JUICE_STATE_COMPLETED);
		CHECK(juice_set_local_ice_attributes(offer->agent, ufrag, "012345678901234567890X") ==
		      JUICE_ERR_INVALID);
		char partial[128];
		snprintf(partial, sizeof(partial), "a=ice-ufrag:%s\r\na=ice-pwd:012345678901234567890X\r\n",
		         ufrag);
		CHECK(juice_set_remote_description(answer->agent, partial) == JUICE_ERR_INVALID);
		CHECK(juice_get_state(answer->agent) == JUICE_STATE_COMPLETED);
	}
	// Replace one UDP endpoint using a single complete remote description.
	char old_addr[JUICE_MAX_ADDRESS_STRING_LEN], new_addr[JUICE_MAX_ADDRESS_STRING_LEN];
	CHECK(!juice_get_selected_addresses(a.agent, NULL, 0, old_addr, sizeof(old_addr)));
	config.user_ptr = &replacement;
	replacement.agent = juice_create(&config);
	CHECK(replacement.agent);
	CHECK(!juice_gather_candidates(replacement.agent));
	CHECK(
	    !juice_get_local_description(replacement.agent, replacement.sdp, sizeof(replacement.sdp)));
	CHECK(strstr(replacement.sdp, "a=end-of-candidates"));
	CHECK(!juice_set_remote_description(a.agent, replacement.sdp));
	CHECK(exchange(&a, &b, 140));
	CHECK(!juice_get_selected_addresses(a.agent, NULL, 0, new_addr, sizeof(new_addr)));
	CHECK(!strcmp(old_addr, new_addr));
	CHECK(!juice_get_local_description(a.agent, a.sdp, sizeof(a.sdp)));
	CHECK(!juice_set_remote_description(replacement.agent, a.sdp));
	CHECK(completed(&a, &replacement));
	CHECK(!juice_get_selected_addresses(a.agent, NULL, 0, new_addr, sizeof(new_addr)));
	CHECK(strcmp(old_addr, new_addr));
	CHECK(exchange(&a, &replacement, 141));

	// Withhold all new candidates. Expiring consent must disable the fallback immediately,
	// even before the next bookkeeping tick. No real-time 30 second sleep is required.
	CHECK(!juice_set_remote_description(a.agent, "a=ice-ufrag:waiting\r\n"
	                                             "a=ice-pwd:012345678901234567890Q\r\n"));
	CHECK(exchange(&a, &replacement, 142));
#if !defined(JUICE_DISABLE_CONSENT_FRESHNESS) || !JUICE_DISABLE_CONSENT_FRESHNESS
	CHECK(renew_previous(a.agent));
	CHECK(!juice_set_remote_description(replacement.agent, "a=ice-ufrag:waitingB\r\n"
	                                                       "a=ice-pwd:012345678901234567890R\r\n"));
	CHECK(renew_previous(replacement.agent));
	CHECK(exchange(&a, &replacement, 145));
#endif
	conn_lock(a.agent);
	a.agent->previous.expiry = current_timestamp() - 1;
	conn_unlock(a.agent);
	CHECK(juice_send(a.agent, "x", 1) == JUICE_ERR_FAILED);
	CHECK(juice_get_selected_addresses(a.agent, NULL, 0, new_addr, sizeof(new_addr)) ==
	      JUICE_ERR_NOT_AVAIL);
	// Destroy with an unanswered offer. The staged candidate set belongs to the agent.
	CHECK(
	    !juice_set_local_ice_attributes(replacement.agent, "unanswered", "012345678901234567890B"));
	result = 0;
cleanup:
	if (replacement.agent)
		juice_destroy(replacement.agent);
	if (a.agent)
		juice_destroy(a.agent);
	if (b.agent)
		juice_destroy(b.agent);
	return result;
}

int test_restart(void) {
	if (run_previous_responses() || run_credential_limits())
		return -1;
	return run_restart(JUICE_CONCURRENCY_MODE_POLL) || run_restart(JUICE_CONCURRENCY_MODE_THREAD) ||
	       run_restart(JUICE_CONCURRENCY_MODE_MUX);
}
