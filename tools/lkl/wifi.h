// SPDX-License-Identifier: GPL-2.0-only
#ifndef LUMEN_WIFI_H
#define LUMEN_WIFI_H
#include "wifi-hooks.h"

/* The loop publishes values only. No WPA pointer outlives a callback. */
enum event_kind {
	STATE, DISCONNECT, TEMP_DISABLED, PAIR_KEYS, GROUP_KEYS, AUTHORIZED,
	DISABLED, COMMAND_READ, SCANNED, LOOP_EXIT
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
struct radios {
	int simulated, scan, verbose, prompt, console, order, third, rng_ready;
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
/* Host-only operations. The supplicant calls these outside the wrapped link. */
int wifi_cancel(void);
void wifi_device_error(const char *reason);
void wifi_output(const struct radios *r);
void wifi_print(const char *data, int len);
int wifi_setup(struct radios *r);
int wifi_probe(struct radios *r);
int wifi_check_radio(void);
int wifi_unbind(void);
void wifi_release(void);
int wifi_probe_test(void);
void wifi_radio_summary(void);
int wifi_vt(void);
int wifi_name(char name[33], const struct radios *r);
int wifi_key(char key[64]);
void wifi_mask(char out[33], const uint8_t *name, size_t len);
int wifi_page(void);
void wifi_diagnostics(void);
void wifi_fixture(uint32_t id, char name[33], char key[64], char decoy[33]);
int wifi_scan_secret(uint32_t id);
void wifi_summary(const struct radios *r, const char *failure);
void wifi_scan_line(int rank, const char *line);
void wifi_authorized(int index);
void wifi_connected(int pmf);
int wifi_client(struct radios *r, int wake);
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
int wifi_ap_init(const struct radios *radios, uint32_t seed, int kill_mode);
int wifi_ap_start(struct pump *pump); /* Borrow pump until server exit or close. */
void *wifi_serve(void *unused); /* Close all server fds on exit. Failures wake the owner. */
int wifi_ap_close(void); /* Idempotent. Call only without a running server. */
#endif
