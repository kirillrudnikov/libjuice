/**
 * Copyright (c) 2026
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */

#ifndef JUICE_TEST_RESTART_H
#define JUICE_TEST_RESTART_H

#include "agent.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <windows.h>
static inline void pause_ms(void) { Sleep(10); }
#else
#include <unistd.h>
static inline void pause_ms(void) { usleep(10000); }
#endif

#define CHECK(expr)                                                                                \
	do {                                                                                           \
		if (!(expr)) {                                                                             \
			fprintf(stderr, "ICE restart failed at %s:%d: %s\n", __FILE__, __LINE__, #expr);       \
			goto cleanup;                                                                          \
		}                                                                                          \
	} while (0)

int test_restart_turn(void);
int test_restart_nomination(void);

#endif
