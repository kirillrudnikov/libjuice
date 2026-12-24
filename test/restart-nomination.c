/**
 * Copyright (c) 2026
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */

#include "restart.h"

static void init_pairs(juice_agent_t *a, timestamp_t now) {
	a->state = JUICE_STATE_CONNECTED;
	a->mode = AGENT_MODE_CONTROLLING;
	a->gathering_done = true;
	a->remote.finished = true;
	ice_candidate_t *relay = &a->remote.candidates[0];
	ice_candidate_t *direct = &a->remote.candidates[1];
	relay->type = ICE_CANDIDATE_TYPE_RELAYED;
	direct->type = ICE_CANDIDATE_TYPE_SERVER_REFLEXIVE;
	ice_candidate_pair_t *best = &a->candidate_pairs[0];
	ice_candidate_pair_t *valid = &a->candidate_pairs[1];
	best->remote = relay;
	best->state = ICE_CANDIDATE_PAIR_STATE_PENDING;
	valid->remote = relay;
	valid->local = relay;
	valid->state = ICE_CANDIDATE_PAIR_STATE_SUCCEEDED;
	a->ordered_pairs[0] = best;
	a->ordered_pairs[1] = valid;
	a->candidate_pairs_count = 2;
	a->selected_pair = valid;
	a->nomination_started = now;
	valid->check_started = now - 20;
}

static int run_relay_delay(void) {
	int result = -1;
	juice_agent_t *a = calloc(1, sizeof(*a));
	CHECK(a);
	timestamp_t now = current_timestamp();
	init_pairs(a, now);
	ice_candidate_t *relay = &a->remote.candidates[0];
	ice_candidate_pair_t *valid = &a->candidate_pairs[1];
	CHECK(agent_nomination_delay(a, valid, false) == NOMINATION_TIMEOUT);
	a->previous.expiry = now + CONSENT_TIMEOUT;
	CHECK(agent_nomination_delay(a, valid, false) == MIN_RESTART_NOMINATION_DELAY);
	CHECK(agent_nomination_delay(a, valid, true) == NOMINATION_TIMEOUT);
	a->remote.finished = false;
	CHECK(agent_nomination_delay(a, valid, false) == NOMINATION_TIMEOUT);
	a->remote.finished = true;
	a->gathering_done = false;
	CHECK(agent_nomination_delay(a, valid, false) == NOMINATION_TIMEOUT);
	a->gathering_done = true;
	const struct {
		timediff_t elapsed;
		timediff_t expected;
	} boundaries[] = {{74, 200}, {75, 200}, {76, 202}, {974, 1998}, {975, 2000}, {976, 2000}};
	for (size_t i = 0; i < sizeof(boundaries) / sizeof(boundaries[0]); ++i) {
		valid->check_started = now - boundaries[i].elapsed;
		CHECK(agent_nomination_delay(a, valid, false) == boundaries[i].expected);
	}
	valid->check_started = now - 300;
	CHECK(agent_nomination_delay(a, valid, false) == 600 + STUN_PACING_TIME);
	valid->check_started = now - 1200;
	CHECK(agent_nomination_delay(a, valid, false) == NOMINATION_TIMEOUT);
	valid->check_started = 0;
	CHECK(agent_nomination_delay(a, valid, false) == NOMINATION_TIMEOUT);

	// Keep an advertised old tuple eligible, even if its priority has changed.
	relay->resolved.addr.ss_family = AF_INET;
	relay->resolved.len = sizeof(struct sockaddr_in);
	a->previous.remote = *relay;
	a->remote.candidates_count = 1;
	valid->check_started = now - 20;
	CHECK(agent_nomination_delay(a, valid, false) == NOMINATION_TIMEOUT);
	((struct sockaddr_in *)&relay->resolved.addr)->sin_port = htons(1234);
	CHECK(agent_nomination_delay(a, valid, false) == MIN_RESTART_NOMINATION_DELAY);

	// The same local allocation can nominate a verified replacement immediately.
	a->previous.relay = &a->entries[0];
	a->previous.local = *relay;
	a->local.candidates_count = 1;
	a->local.candidates[0] = *relay;
	valid->local = &a->local.candidates[0];
	valid->consent_expiry = now + CONSENT_TIMEOUT;
	CHECK(agent_nomination_delay(a, valid, false) == 0);
	CHECK(agent_nomination_delay(a, valid, true) == NOMINATION_TIMEOUT);
	a->remote.finished = false;
	CHECK(agent_nomination_delay(a, valid, false) == NOMINATION_TIMEOUT);
	a->remote.finished = true;
	a->remote.candidates_count = 2;
	CHECK(agent_nomination_delay(a, valid, false) == MIN_RESTART_NOMINATION_DELAY);
	a->remote.candidates_count = 1;
	a->local.candidates_count = 2;
	a->local.candidates[1] = *relay;
	CHECK(agent_nomination_delay(a, valid, false) == MIN_RESTART_NOMINATION_DELAY);
	a->local.candidates_count = 1;
	valid->consent_expiry = 0;
	CHECK(agent_nomination_delay(a, valid, false) == MIN_RESTART_NOMINATION_DELAY);
	valid->consent_expiry = now + CONSENT_TIMEOUT;
	result = 0;
cleanup:
	free(a);
	return result;
}

static int run_nomination_order(void) {
	int result = -1;
	juice_agent_t *a = calloc(1, sizeof(*a));
	CHECK(a);
	timestamp_t now = current_timestamp();
	init_pairs(a, now);
	ice_candidate_t *relay = &a->remote.candidates[0];
	ice_candidate_pair_t *valid = &a->candidate_pairs[1];
	ice_candidate_t *direct = &a->remote.candidates[1];
	ice_candidate_pair_t *best = &a->candidate_pairs[0];

	// A network change removes the old send route but still requires nomination.
	valid->consent_expiry = now + CONSENT_TIMEOUT;
	a->network_changed = true;
	CHECK(agent_nomination_delay(a, valid, false) == NOMINATION_TIMEOUT);
	a->awaiting_nomination = true;
	CHECK(agent_nomination_delay(a, valid, false) == 0);
	timediff_t grace = MIN_STUN_RETRANSMISSION_TIMEOUT + STUN_PACING_TIME + 20;
	CHECK(agent_nomination_delay(a, valid, true) == grace);
	valid->check_started = now - NOMINATION_TIMEOUT;
	CHECK(agent_nomination_delay(a, valid, true) == NOMINATION_TIMEOUT);
	valid->check_started = now - 20;
	valid->consent_expiry = now;
	CHECK(agent_nomination_delay(a, valid, false) == NOMINATION_TIMEOUT);
	valid->consent_expiry = now + CONSENT_TIMEOUT;
	a->remote.finished = false;
	CHECK(agent_nomination_delay(a, valid, false) == NOMINATION_TIMEOUT);
	a->remote.finished = true;
	a->gathering_done = false;
	CHECK(agent_nomination_delay(a, valid, true) == NOMINATION_TIMEOUT);
	a->gathering_done = true;

	// A direct check that succeeds during the grace period wins.
	best->remote = direct;
	timestamp_t next = 0;
	CHECK(!agent_bookkeeping(a, &next));
	CHECK(!valid->nomination_requested && next == now + grace);
	best->state = ICE_CANDIDATE_PAIR_STATE_SUCCEEDED;
	CHECK(!agent_bookkeeping(a, &next));
	CHECK(best->nomination_requested && !valid->nomination_requested);
	CHECK(!atomic_load(&a->selected_entry));
	best->nomination_requested = false;
	best->state = ICE_CANDIDATE_PAIR_STATE_PENDING;
	a->selected_pair = valid;
	a->nomination_started = now;
	a->network_changed = false;
	a->awaiting_nomination = false;
	a->previous.expiry = now + CONSENT_TIMEOUT;
	a->previous.relay = &a->entries[0];
	a->previous.remote = *relay;
	relay->resolved.addr.ss_family = AF_INET;
	relay->resolved.len = sizeof(struct sockaddr_in);
	((struct sockaddr_in *)&relay->resolved.addr)->sin_port = htons(1234);
	a->remote.candidates_count = 1;
	a->local.candidates_count = 1;
	a->local.candidates[0] = *relay;
	valid->local = &a->local.candidates[0];
	a->previous.local = *valid->local;

	// An outstanding direct check prevents immediate nomination on the old path.
	next = 0;
	CHECK(!agent_bookkeeping(a, &next));
	CHECK(!valid->nomination_requested && next == a->nomination_started + NOMINATION_TIMEOUT);
	best->remote = relay;
	CHECK(!agent_bookkeeping(a, &next));
	CHECK(valid->nomination_requested && !best->nomination_requested);
	CHECK(!valid->nominated && !atomic_load(&a->selected_entry));
	CHECK(a->previous.expiry == now + CONSENT_TIMEOUT);
	// A later success must not trigger a competing USE-CANDIDATE.
	best->state = ICE_CANDIDATE_PAIR_STATE_SUCCEEDED;
	CHECK(!agent_bookkeeping(a, &next));
	CHECK(!best->nomination_requested);

	// Losing the old path cannot promote a merely valid pair. Even if the
	// same pair wins, publish it only once nomination has succeeded.
	a->awaiting_nomination = true;
	a->previous.expiry = now - 1;
	a->entries_count = 1;
	a->entries[0].type = AGENT_STUN_ENTRY_TYPE_CHECK;
	a->entries[0].state = AGENT_STUN_ENTRY_STATE_SUCCEEDED;
	a->entries[0].pair = best;
	best->consent_expiry = now + CONSENT_TIMEOUT;
	a->selected_pair = NULL;
	CHECK(!agent_bookkeeping(a, &next));
	CHECK(!atomic_load(&a->selected_entry) && a->state == JUICE_STATE_CONNECTING);
	CHECK(agent_get_selected_candidate_pair(a, NULL, NULL) < 0);
	best->nominated = true;
	CHECK(!agent_bookkeeping(a, &next));
	CHECK(atomic_load(&a->selected_entry) == a->entries && a->state == JUICE_STATE_COMPLETED);
	result = 0;
cleanup:
	free(a);
	return result;
}

int test_restart_nomination(void) { return run_relay_delay() || run_nomination_order(); }
