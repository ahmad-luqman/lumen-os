// SPDX-License-Identifier: GPL-2.0-only
/* SPIKE(#729-p5) CONFIG_MAIN replacement, built with the supplicant's
 * private headers and config. Only the eloop thread inspects WPA state.
 */
#include "includes.h"
#include "common.h"
#include "eloop.h"
#include "drivers/driver.h"
#include "common/wpa_common.h"
#include "ap/hostapd.h"
#include "ap/sta_info.h"
#include "wpa_supplicant_i.h"
#include "bss.h"

/* SPIKE(#729-p5) Publish the selected station AKM and AP peer's PMF flag. */
extern int wifi_progress(int scanned, const char *akm, int pmf);

struct radios {
	struct wpa_supplicant *ap, *sta;
	int psk, stopped;
};

static void observe(void *ctx, void *unused)
{
	struct radios *r = ctx;
	struct wpa_supplicant *sta = r->sta, *ap = r->ap;
	const u8 ssid[] = "lumen-hwsim";
	struct wpa_bss *bss = wpa_bss_get(sta, ap->own_addr, ssid, sizeof(ssid) - 1);
	int scanned = bss && bss->freq == 2412 && ap->ap_iface &&
		ap->wpa_state == WPA_COMPLETED;
	int authorized = 0, pmf = 0;
	const char *akm = NULL;

	if (scanned && sta->wpa_state == WPA_COMPLETED &&
	    !os_memcmp(sta->bssid, ap->own_addr, ETH_ALEN)) {
		struct sta_info *peer = ap_get_sta(ap->ap_iface->bss[0], sta->own_addr);
		int suite = r->psk ? sta->key_mgmt == WPA_KEY_MGMT_PSK &&
			sta->wpa_proto == WPA_PROTO_RSN &&
			sta->pairwise_cipher == WPA_CIPHER_CCMP &&
			sta->group_cipher == WPA_CIPHER_CCMP :
			sta->key_mgmt == WPA_KEY_MGMT_NONE;
		authorized = suite && peer && (peer->flags & WLAN_STA_AUTHORIZED);
		/* SPIKE(#729-p5) Read the negotiated state on the eloop thread. */
		if (authorized) {
			akm = wpa_key_mgmt_txt(sta->key_mgmt, sta->wpa_proto);
			pmf = !!(peer->flags & WLAN_STA_MFP);
		}
	}
	if (wifi_progress(scanned, akm, pmf)) {
		wpa_printf(MSG_INFO, "hwsim: ap=%s sta=%s authorized=%d sta-control-tx=%s",
			   wpa_supplicant_state_txt(ap->wpa_state),
			   wpa_supplicant_state_txt(sta->wpa_state), authorized,
			   sta->drv_flags & WPA_DRIVER_FLAGS_CONTROL_PORT ? "nl80211" : "packet");
		r->stopped = 1;
		eloop_terminate();
	} else if (eloop_register_timeout(0, 100000, observe, r, NULL)) {
		eloop_terminate();
	}
}

int wifi_supplicant(const char *ap_file, const char *sta_file, int psk)
{
	struct wpa_params params = { .wpa_debug_level = MSG_INFO };
	struct wpa_interface ap = {
		.ifname = "wlan0", .driver = "nl80211", .confname = ap_file,
	};
	struct wpa_interface sta = {
		.ifname = "wlan1", .driver = "nl80211", .confname = sta_file,
	};
	struct radios radios = { .psk = psk };
	int ret = -1;

	if (os_program_init())
		return -1;
	struct wpa_global *global = wpa_supplicant_init(&params);
	if (global) {
		radios.ap = wpa_supplicant_add_iface(global, &ap, NULL);
		if (radios.ap)
			radios.sta = wpa_supplicant_add_iface(global, &sta, NULL);
		if (!radios.sta)
			wpa_printf(MSG_ERROR, "hwsim: could not add %s",
				   radios.ap ? sta.ifname : ap.ifname);
		if (radios.sta && !eloop_register_timeout(0, 0, observe, &radios, NULL)) {
			if (!wpa_supplicant_run(global) && radios.stopped)
				ret = 0;
			eloop_cancel_timeout(observe, &radios, NULL);
		}
		wpa_supplicant_deinit(global);
	}
	os_program_deinit();
	return ret;
}
