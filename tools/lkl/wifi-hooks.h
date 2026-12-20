// SPDX-License-Identifier: GPL-2.0-only
#ifndef LUMEN_WIFI_HOOKS_H
#define LUMEN_WIFI_HOOKS_H
#include <stddef.h>
#include <stdint.h>

/* Hooks shared with the patched supplicant. Buffers are borrowed for the
 * call only. Randomness must fill the entire buffer or return -1. */
int wifi_random(void *buf, size_t len);
extern int wifi_transition, wifi_hwsim, wifi_tkip;
extern uint32_t wifi_akm;
void wifi_rsn(int source, const uint8_t *ie, size_t len);
void wifi_control(int index, int sending);
#endif
