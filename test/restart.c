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

#define CHECK(expr)                                                                                \
	do {                                                                                           \
		if (!(expr)) {                                                                             \
			fprintf(stderr, "ICE restart failed at line %d: %s\n", __LINE__, #expr);               \
			goto cleanup;                                                                          \
		}                                                                                          \
	} while (0)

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

int test_restart(void) { return run_credential_limits(); }
