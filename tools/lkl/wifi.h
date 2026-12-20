// SPDX-License-Identifier: GPL-2.0-only
#ifndef LUMEN_WIFI_H
#define LUMEN_WIFI_H
#include "wifi-hooks.h"
#include <stdbool.h>
#include <stdio.h>

#define AP_ADDR 0xc0000201

/* The loop publishes values only. No WPA pointer outlives a callback. */
enum event_kind {
	STATE, DISCONNECT, TEMP_DISABLED, PAIR_KEYS, GROUP_KEYS, AUTHORIZED,
	DISABLED, COMMAND_READ, PROMPT_DONE, SCANNED, LOOP_EXIT
};
/* The owner allows one outstanding request until the matching rekey,
 * down or up. STOP supersedes a queued request. Any other combination
 * of requests in one eventfd read is invalid. */
enum command { NO_COMMAND = 0, GTK = 1, PTK = 2, LOSS = 4, RESUME = 8, STOP = 16 };
struct event {
	enum event_kind kind;
	int station, state, old, completed, below, four_way, group;
};
enum fixture { PSK, TWIN, OPEN_AP, SAE_ONLY, ENTERPRISE, TKIP_ONLY };
struct wifi_target {
	const char *bdf, *driver;
	unsigned id;
	bool order_fixture;
};
struct radios {
	enum { NORMAL, SELFTEST, FRAMES_ONLY, RECONNECT, KILL, AUDIT } mode;
	const struct wifi_target *target;
	uint32_t seed;
	enum {
		INJECT_NONE, INJECT_WRONG_DEVICE, INJECT_RESET, INJECT_LATE_RESET,
		INJECT_SCAN_FAILURE, INJECT_SCAN_RESET, INJECT_HOLD_JOIN
	} inject;
	int simulated, scan, verbose, prompt, console, third, rng_ready;
	enum fixture fixture;
	uint32_t id, server;
	const char *manifest;
	char decoy[16];
	int decoy_index;

	char ap[16], sta[16];
	/* The supplicant takes ownership of the LKL command fd at launch.
	 * The owner borrows it for writes until loop exit. */
	int ap_index, sta_index, command_fd, transition;
	uint8_t bssid[6], mac[6];
};
static inline bool real_card(const struct radios *r)
{
	return r->target && !r->target->order_fixture;
}
/* Host operations outside the wrapped link. The owner runs PCI setup, stop
 * and the client. The supplicant loop borrows stdin through PROMPT_DONE.
 * wifi_print is the LKL printk callback. */
int wifi_cancel(void);
/* The first device reason must be a string literal. It survives through halt. */
void wifi_device_error(const char *reason);
const char *wifi_device_reason(void);
int wifi_stopping(void);
void wifi_init_output(const struct radios *r);
void wifi_print(const char *data, int len);
int wifi_setup(struct radios *r);
int wifi_probe(struct radios *r);
int wifi_check_radio(void);
int wifi_unbind(void);
void wifi_release(void);
int wifi_probe_test(void);
void wifi_radio_summary(FILE *out);
int wifi_vt(void);
int wifi_name(char name[33], const struct radios *r);
int wifi_key(char key[64]);
int wifi_restore(void);
void wifi_mask(char out[33], const uint8_t *name, size_t len);
int wifi_page(bool diagnostic);
bool wifi_page_cancelled(void);
int wifi_diagnostics(const struct radios *r, bool final);
void wifi_fixture(uint32_t id, char name[33], char key[64], char decoy[33]);
int wifi_scan_secret(uint32_t id);
void wifi_summary(const struct radios *r, const char *failure);
void wifi_scan_line(int rank, const char *line);
void wifi_authorized(int index);
void wifi_connected(int pmf);
int wifi_client(struct radios *r, int wake, int active);
void wifi_client_close(void);
int wifi_console_test(void);
extern int wifi_stop_fd;
enum response { STANDARD, HOLD, CORRUPT };
void wifi_response(enum response);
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
int wifi_ap_init(const struct radios *radios);
int wifi_ap_start(struct pump *pump); /* Borrow pump until server exit or close. */
void *wifi_serve(void *unused); /* Close all server fds on exit. Failures wake the owner. */
int wifi_ap_close(void); /* Idempotent. Call only without a running server. */
#endif
