// SPDX-License-Identifier: GPL-2.0-only
#ifndef LUMEN_WIFI_H
#define LUMEN_WIFI_H
#include <stddef.h>
#include <stdint.h>

/* The loop publishes values only. No WPA pointer outlives a callback. */
enum event_kind {
	STATE, DISCONNECT, TEMP_DISABLED, PAIR_KEYS, GROUP_KEYS, AUTHORIZED,
	DISABLED, ERROR_EVENT, LOOP_EXIT
};
/* Commands are acknowledged one at a time. STOP can interrupt one
 * outstanding command, so give it a separate bit in the eventfd sum.
 */
enum command { GTK = 1, PTK, LOSS, RESUME, STOP = 1 << 16 };
struct event {
	enum event_kind kind;
	int station, state, old, completed, below, four_way, group;
};
struct radios {
	char ap[16], sta[16];
	int ap_index, sta_index, command, transition;
	uint8_t bssid[6], mac[6];
};
int wifi_shutdown(void);
int wifi_random(void *buf, size_t len);
void wifi_event(struct event event);
int wifi_command_fd(int fd);
int wifi_map_empty(void);
int wifi_shim_test(void);
int wifi_wpa_test(void);
void *wifi_supplicant(void *arg);
int wifi_packet(int index);
int wifi_ap_init(const struct radios *, uint32_t, int);
struct pump;
int wifi_ap_start(struct pump *);
void *wifi_serve(void *);
int wifi_ap_close(void);
#endif
