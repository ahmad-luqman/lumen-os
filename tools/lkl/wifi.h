// SPDX-License-Identifier: GPL-2.0-only
#ifndef LUMEN_WIFI_H
#define LUMEN_WIFI_H
#include <stddef.h>
#include <stdint.h>

/* Hooks shared with the patched supplicant. Buffers are borrowed for the
 * call only. Randomness must fill the entire buffer or return -1. */
int wifi_random(void *buf, size_t len);
extern int wifi_transition;
void wifi_rsn(int source, const uint8_t *ie, size_t len);
void wifi_control(int index, int sending);

/* The loop publishes values only. No WPA pointer outlives a callback. */
enum event_kind {
	STATE, DISCONNECT, TEMP_DISABLED, PAIR_KEYS, GROUP_KEYS, AUTHORIZED,
	DISABLED, COMMAND_READ, LOOP_EXIT
};
/* The owner allows one outstanding request until the matching rekey,
 * down or up. The loop processes bits in GTK, PTK, LOSS, RESUME, STOP
 * order. Only STOP may share an eventfd read with another request. */
enum command { GTK = 1, PTK = 2, LOSS = 4, RESUME = 8, STOP = 16 };
struct event {
	enum event_kind kind;
	int station, state, old, completed, below, four_way, group;
};
struct radios {
	char ap[16], sta[16];
	/* The supplicant takes ownership of the LKL command fd at launch.
	 * The owner borrows it for writes until loop exit. */
	int ap_index, sta_index, command_fd, transition;
	uint8_t bssid[6], mac[6];
};
/* Report the first failure using constant text, wake the owner and return -1. */
int wifi_fail(const char *step, const char *reason);
int wifi_shutdown(void); /* True if the owner could not send STOP. */
void wifi_event(struct event event); /* Copy into the owner's FIFO. */
int wifi_command_fd(int fd); /* Consume LKL fd, return host placeholder or -1 with errno. */
int wifi_map_empty(void); /* Drain leaked mappings, return true only if already empty. */
int wifi_shim_test(void); /* Single-threaded, zero on success. */
int wifi_wpa_test(void); /* Single-threaded, zero on success. */
void *wifi_supplicant(void *arg); /* Borrow radios until join. Return NULL on success, arg on failure. */
struct pump;
/* AP setup retains radios across attaches. Setup and close return zero on success. */
int wifi_ap_init(const struct radios *radios, uint32_t seed, int kill_mode);
int wifi_ap_start(struct pump *pump); /* Borrow pump until server exit or close. */
void *wifi_serve(void *unused); /* Close all server fds on exit. Failures wake the owner. */
int wifi_ap_close(void); /* Idempotent. Call only without a running server. */
#endif
