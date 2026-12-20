// SPDX-License-Identifier: GPL-2.0-only
/* CONFIG_MAIN entry. Only the eloop thread touches WPA state and libnl. */
#include "includes.h"
#include <net/if.h>
#include <netlink/genl/ctrl.h>
#include <netlink/genl/genl.h>
#include "common.h"
#include "eloop.h"
#include "drivers/driver.h"
#include "drivers/nl80211_copy.h"
#include "common/wpa_common.h"
#include "common/wpa_ctrl.h"
#include "ap/hostapd.h"
#include "ap/sta_info.h"
#include "ap/wpa_auth.h"
#include "rsn_supp/wpa.h"
#include "wpa_supplicant_i.h"
#include "notify.h"
#include "config.h"
#include "bss.h"
#include "scan.h"
#include "crypto/sha1.h"
#include "wifi.h"

/* Inspect the raw AKM selectors even when SAE support is compiled out. */
static int suites(const u8 *ie, size_t n, int *caps)
{
	if (!ie || n < 18 || ie[0] != WLAN_EID_RSN || ie[1] + 2u != n ||
	    WPA_GET_LE16(ie + 2) != 1 || WPA_GET_BE32(ie + 4) != RSN_CIPHER_SUITE_CCMP)
		return 0;
	size_t pairs = WPA_GET_LE16(ie + 8);
	if (!pairs || pairs > (n - 12) / 4)
		return 0;
	int ccmp = 0;
	for (size_t i = 0; i < pairs; i++)
		ccmp |= WPA_GET_BE32(ie + 10 + 4*i) == RSN_CIPHER_SUITE_CCMP;
	size_t at = 10 + 4*pairs;
	size_t count = WPA_GET_LE16(ie + at);
	at += 2;
	if (!ccmp || !count || count > (n - at) / 4)
		return 0;
	int mask = 0;
	for (size_t i = 0; i < count; i++, at += 4) {
		u32 suite = WPA_GET_BE32(ie + at);
		if (suite == RSN_AUTH_KEY_MGMT_PSK_OVER_802_1X)
			mask |= 1;
		else if (suite == RSN_AUTH_KEY_MGMT_SAE)
			mask |= 2;
		else
			mask |= 4;
	}
	if (n - at == 1)
		return 0;
	*caps = n == at ? 0 : WPA_GET_LE16(ie + at);
	return mask;
}

static int psk_capable(const u8 *ie, size_t len)
{
	int caps;
	return suites(ie, len, &caps) & 1;
}

static char network[33];
static struct wpa_supplicant *sta, *ap, *decoy;
static struct radios *radio;
static struct wpa_global *global;
static struct wpa_ssid *profile;
static int ready, forcing, evidence, invalid;
static enum { RUNNING, STOPPED, ABORTED } loop_state;
static unsigned tx, rx, ap_tx, ap_rx;
int wifi_transition, wifi_hwsim, wifi_tkip;
uint32_t wifi_akm;

/* The fixture emits exactly one pairwise cipher and one or two AKMs.
 * Compare the actual emitted beacon, probe reply, received M3 and scan.
 */
void wifi_rsn(int source, const u8 *ie, size_t n)
{
	int caps;
	if (!wifi_hwsim || !n)
		return;
	if (n < 22 || suites(ie, n, &caps) != (wifi_transition ? 3 : 1) ||
	    WPA_GET_LE16(ie + 8) != 1 || WPA_GET_LE16(ie + 14) != 1 + wifi_transition ||
	    WPA_GET_BE32(ie + 16) != RSN_AUTH_KEY_MGMT_PSK_OVER_802_1X ||
	    (caps & (WPA_CAPABILITY_MFPC | WPA_CAPABILITY_MFPR)) != WPA_CAPABILITY_MFPC)
		invalid = 1;
	else
		evidence |= 1 << source;
}

void wifi_control(int index, int sending)
{
	if (index == radio->ap_index) {
		if (sending)
			ap_tx++;
		else
			ap_rx++;
	} else if (index == radio->sta_index) {
		if (sending)
			tx++;
		else
			rx++;
	}
}

static void abort_loop(const char *reason)
{
	loop_state = ABORTED;
	wifi_fail("supplicant", reason);
	eloop_terminate();
}

extern __typeof(wpas_notify_state_changed) __real_wpas_notify_state_changed;
void __wrap_wpas_notify_state_changed(struct wpa_supplicant *s,
				      enum wpa_states state, enum wpa_states old)
{
	wifi_event((struct event){
		.kind = STATE, .station = s == sta, .state = state, .old = old,
		.completed = state == WPA_COMPLETED, .below = state < WPA_ASSOCIATED,
		.four_way = state == WPA_4WAY_HANDSHAKE, .group = state == WPA_GROUP_HANDSHAKE,
	});
	if (s == sta && state < WPA_ASSOCIATED)
		ready = 0;
	__real_wpas_notify_state_changed(s, state, old);
}

static void disable(void *ctx, void *unused)
{
	wpa_supplicant_disable_network(sta, profile);
	if (!profile->disabled)
		abort_loop("disable network");
	else
		wifi_event((struct event){ .kind = DISABLED });
}

#define PAIR_DONE "WPA: Key negotiation completed with "
#define GROUP_DONE "RSN: Group rekeying completed with "
static void message(void *ctx, int level, enum wpa_msg_type type, const char *text, size_t len)
{
	enum event_kind kind;
#define PREFIX(p) (len >= sizeof(p)-1 && !os_memcmp(text, p, sizeof(p)-1))
	if (ctx && (ctx == ap || ctx == decoy) && PREFIX(AP_STA_CONNECTED))
		wifi_authorized(ctx == ap ? 0 : 2);
	if (!sta || ctx != sta)
		return;
	if (PREFIX(WPA_EVENT_SCAN_FAILED) && !profile)
		return abort_loop("scan failed");
	if (PREFIX(WPA_EVENT_DISCONNECTED)) {
		kind = DISCONNECT;
		ready = 0;
		if (forcing) {
			forcing = 0;
			if (eloop_register_timeout(0, 0, disable, NULL, NULL))
				abort_loop("schedule disable");
		}
	} else if (PREFIX(WPA_EVENT_TEMP_DISABLED))
		kind = TEMP_DISABLED;
	else if (PREFIX(PAIR_DONE))
		kind = PAIR_KEYS;
	else if (PREFIX(GROUP_DONE))
		kind = GROUP_KEYS;
	else
		return;
	wifi_event((struct event){ .kind = kind, .station = 1 });
}

static void tune_fixture(struct wpa_config *config, int is_ap)
{
	if (wifi_hwsim && is_ap)
		config->disassoc_low_ack = 0;
}

static struct wpa_ssid *add_network(struct wpa_supplicant *s, int is_ap, const char *name, int freq, const u8 *psk)
{
	if (is_ap && !wifi_hwsim)
		return NULL;
	s->conf->mac_addr = s->conf->preassoc_mac_addr = WPAS_MAC_ADDR_STYLE_PERMANENT;
	struct wpa_ssid *ssid = wpa_config_add_network(s->conf);
	if (!ssid)
		return NULL;
	wpa_config_set_network_defaults(ssid);
	ssid->ssid_len = strlen(name);
	ssid->ssid = os_memdup(name, ssid->ssid_len);
	if (!ssid->ssid)
		return NULL;
	ssid->mac_addr = WPAS_MAC_ADDR_STYLE_PERMANENT;
	ssid->proto = WPA_PROTO_RSN;
	ssid->key_mgmt = WPA_KEY_MGMT_PSK;
	ssid->pairwise_cipher = ssid->group_cipher = WPA_CIPHER_CCMP;
	ssid->ieee80211w = MGMT_FRAME_PROTECTION_OPTIONAL;
	if (psk) {
		os_memcpy(ssid->psk, psk, PMK_LEN);
		ssid->psk_set = 1;
	}
	tune_fixture(s->conf, is_ap);
	if (is_ap) {
		ssid->mode = WPAS_MODE_AP;
		ssid->frequency = 2412;
		/* Keep discovery at the normal cadence. The simulated station
		 * tolerates missed intervals without slowing the AP's beacons. */
		ssid->beacon_int = 100;
		if (!psk) {
			ssid->key_mgmt = WPA_KEY_MGMT_NONE;
			ssid->proto = 0;
			ssid->pairwise_cipher = ssid->group_cipher = WPA_CIPHER_NONE;
			ssid->ieee80211w = NO_MGMT_FRAME_PROTECTION;
		}
		wpa_supplicant_select_network(s, ssid);
	} else {
		ssid->scan_freq = os_calloc(2, sizeof(int));
		if (!ssid->scan_freq)
			return NULL;
		ssid->scan_freq[0] = freq;
		os_memcpy(ssid->bssid, radio->bssid, ETH_ALEN);
		ssid->bssid_set = 1;
	}
	return ssid;
}

/* Write directly into the network's PMK. No second copy or stored passphrase. */
static int prompt_psk(struct wpa_ssid *ssid)
{
	char key[64] = {0};
	int err = wifi_key(key) || pbkdf2_sha1(key, ssid->ssid, ssid->ssid_len,
					       4096, ssid->psk, PMK_LEN);
	explicit_bzero(key, sizeof(key));
	if (err || wifi_cancel()) {
		explicit_bzero(ssid->psk, PMK_LEN);
		return wifi_fail("station", "key derivation");
	}
	ssid->psk_set = 1;
	if (wifi_hwsim) {
		puts("lkl-wifi: passphrase=unset");
		if (wifi_page(false))
			return -1;
	}
	wifi_event((struct event){ .kind = PROMPT_DONE });
	return 0;
}

static void rank_bss(const struct wpa_scan_res *best[3], const struct wpa_scan_res *candidate)
{
	for (int i = 0; i < 3 && candidate; i++) {
		if (!best[i] || best[i]->level < candidate->level) {
			const struct wpa_scan_res *last = best[i];
			best[i] = candidate;
			candidate = last;
		}
	}
}

static const struct wpa_scan_res *choose(struct wpa_scan_results *results,
					 const char *name, size_t len, const char **reason)
{
	const struct wpa_scan_res *best = NULL;
	*reason = NULL;
	for (size_t i = 0; i < results->num; i++) {
		const struct wpa_scan_res *res = results->res[i];
		const u8 *id = wpa_scan_get_ie(res, WLAN_EID_SSID);
		if (!id || id[1] != len || os_memcmp(id+2, name, len))
			continue;
		const u8 *ie = wpa_scan_get_ie(res, WLAN_EID_RSN);
		int caps, mask = suites(ie, ie ? ie[1]+2u : 0, &caps);
		if (!ie)
			*reason = wpa_scan_get_vendor_ie(res, WPA_IE_VENDOR_TYPE) ? "WPA1" : "open";
		else if (!mask)
			*reason = "cipher";
		else if (!(mask & 1))
			*reason = mask == 2 ? "WPA3-only" : "802.1X";
		else if (!best || res->level > best->level)
			best = res;
	}
	return best;
}

static void scanned(struct wpa_supplicant *s, struct wpa_scan_results *results)
{
	char line[78], name[33] = {0};
	const struct wpa_scan_res *top[3] = {0};
	for (size_t i = 0; i < results->num; i++)
		rank_bss(top, results->res[i]);
	snprintf(line, sizeof(line), "lkl-wifi: scan count=%zu", results->num);
	wifi_scan_line(0, line);
	if (!radio->simulated && !results->num) {
		wifi_fail("scan", "no results");
		return;
	}
	for (int i = 0; i < 3 && top[i]; i++) {
		const u8 *id = wpa_scan_get_ie(top[i], WLAN_EID_SSID);
		char mask[33];
		wifi_mask(mask, id ? id+2 : NULL, id ? id[1] : 0);
		const char *band = "2.4";
		if (top[i]->freq >= 3000)
			band = top[i]->freq < 5925 ? "5" : "6";
		snprintf(line, sizeof(line), "%s GHz signal=%d dBm SSID=%s", band, top[i]->level, mask);
		wifi_scan_line(i+1, line);
	}
	if (radio->scan) {
		wifi_event((struct event){ .kind = SCANNED });
		return;
	}
	const u8 *psk = NULL;
	int len;
	if (radio->prompt) {
		len = wifi_name(name, radio);
	} else {
		/* Validate at use, after the asynchronous scan. */
		if (!ap || !ap->current_ssid) {
			abort_loop("missing fixture profile");
			goto done;
		}
		psk = ap->current_ssid->psk;
		strcpy(name, network);
		len = strlen(name);
	}
	if (len <= 0 || wifi_cancel())
		goto done;
	const char *reason;
	const struct wpa_scan_res *selected = choose(results, name, len, &reason);
	if (!selected) {
		if (reason)
			printf("lkl-wifi: network unsupported %s\n", reason);
		else
			puts("lkl-wifi: no match");
		wifi_fail("selection", reason ? reason : "no match");
		goto done;
	}
	if (ap && os_memcmp(selected->bssid, ap->own_addr, ETH_ALEN)) {
		abort_loop("unexpected fixture BSS");
		goto done;
	}
	os_memcpy(radio->bssid, selected->bssid, ETH_ALEN);
	if (radio->inject == INJECT_HOLD_JOIN) {
		/* Leave the command fd live without starting association. */
		puts("lkl-wifi: fixture holding join");
		goto done;
	}
	profile = add_network(s, 0, name, selected->freq, psk);
	if (!profile)
		abort_loop("station network");
	else if (psk || !prompt_psk(profile))
		wpa_supplicant_select_network(s, profile);
done:
	/* Includes selection refusals and allocation failures before wifi_key. */
	wifi_restore();
	explicit_bzero(name, sizeof(name));
}

static int scan_station(void)
{
	int *freqs = os_calloc(12, sizeof(int));
	if (!freqs)
		return wifi_fail("scan", "memory");
	sta->manual_scan_freqs = freqs;
	char country[3] = {0};
	if (radio->verbose) {
		if (wifi_diagnostics(radio, false) || wifi_cancel())
			return -1;
		if (!sta->driver->get_country || sta->driver->get_country(sta->drv_priv, country) ||
		    strspn(country, "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789") != 2)
			strcpy(country, "??");
		printf("lkl-wifi: alpha2=%.2s\n", country);
	}
	int count = 0;
	for (int channel = 1; channel <= 11; channel++) {
		int freq = 2407 + 5*channel;
		if (radio->simulated && channel > 1 && !radio->verbose)
			break;
		for (int m = 0; m < sta->hw.num_modes; m++) {
			struct hostapd_hw_modes *mode = &sta->hw.modes[m];
			if (mode->mode != HOSTAPD_MODE_IEEE80211G)
				continue;
			for (int j = 0; j < mode->num_channels; j++) {
				struct hostapd_channel_data *ch = &mode->channels[j];
				if (ch->freq != freq || (ch->flag & HOSTAPD_CHAN_DISABLED))
					continue;
				if (radio->verbose)
					printf("channel %d flags=0x%x\n", channel, ch->flag);
				freqs[count++] = freq;
				break;
			}
			break;
		}
	}
	if (!count)
		return wifi_fail("scan", "no enabled 2.4 GHz channels");
	if ((radio->verbose && wifi_page(false)) || wifi_cancel())
		return -1;
	sta->scan_req = MANUAL_SCAN_REQ;
	sta->scan_res_handler = scanned;
	wpa_supplicant_req_scan(sta, 0, 0);
	return 0;
}

static int control_port(struct wpa_supplicant *s)
{
	return (s->drv_flags & WPA_DRIVER_FLAGS_CONTROL_PORT) &&
		(s->drv_flags2 & WPA_DRIVER_FLAGS2_CONTROL_PORT_RX);
}

static const char *authorize(struct hostapd_data *hapd, struct sta_info *peer)
{
	struct wpa_bss *bss = wpa_bss_get(sta, radio->bssid, profile->ssid, profile->ssid_len);
	if (!bss || bss->freq != profile->scan_freq[0] || os_memcmp(sta->bssid, radio->bssid, ETH_ALEN) ||
	    os_memcmp(sta->own_addr, radio->mac, ETH_ALEN) ||
	    bss->ssid_len != profile->ssid_len || os_memcmp(bss->ssid, profile->ssid, profile->ssid_len))
		return "association identity";
	if (!control_port(sta) || !sta->l2 || !tx || !rx || (ap && (!ap_tx || !ap_rx)))
		return "control port evidence";
	if (!wpa_sm_has_ptk_installed(sta->wpa) || sta->key_mgmt != WPA_KEY_MGMT_PSK ||
	    sta->wpa_proto != WPA_PROTO_RSN || sta->pairwise_cipher != WPA_CIPHER_CCMP ||
	    sta->group_cipher != WPA_CIPHER_CCMP)
		return "negotiated keys";
	const u8 *ie = wpa_bss_get_ie(bss, WLAN_EID_RSN);
	size_t len = ie ? ie[1]+2u : 0;
	if (!psk_capable(ie, len))
		return "missing PSK suite";
	int pmf = wpa_sm_pmf_enabled(sta->wpa);
	wifi_connected(pmf);
	if (!ap)
		return NULL;
	wifi_rsn(3, ie, len);
	int peer_pmf = !!(peer->flags & WLAN_STA_MFP);
	if (invalid || evidence != 15)
		return "RSN evidence";
	if (wifi_transition && (!pmf || !peer_pmf))
		return "management protection";
	if (hapd->conf->ap_max_inactivity || hapd->conf->bss_max_idle ||
	    hapd->conf->disassoc_low_ack || eloop_is_timeout_registered(ap_handle_timer, hapd, peer))
		return "AP inactivity timer";
	if (hapd->conf->wpa_pairwise_update_count != 32 || hapd->conf->wpa_group_update_count != 32)
		return "EAPOL retry limit";
	printf("lkl-wifi: scan akm=%s mfpc=1 mfpr=0 beacon=probe=m3 retries=32,32\n",
	       wifi_transition ? "PSK,SAE" : "PSK");
	printf("lkl-wifi: COMPLETED WPA2-PSK CCMP pmf=%d peer_pmf=%d authorized=1 nl80211 tx=%u rx=%u ap_tx=%u ap_rx=%u\n",
	       pmf, peer_pmf, tx, rx, ap_tx, ap_rx);
	return NULL;
}

/* AP activation and station authorization are asynchronous and can be
 * observed in either order relative to the corresponding state callbacks.
 */
static void observe(void *ctx, void *unused)
{
	/* Also terminate if writing the command eventfd failed. */
	if (wifi_shutdown()) {
		loop_state = STOPPED;
		eloop_terminate();
		return;
	}
	if (!sta && (!ap || (ap->ap_iface && ap->ap_iface->state == HAPD_IFACE_ENABLED)) &&
	    (!decoy || (decoy->ap_iface && decoy->ap_iface->state == HAPD_IFACE_ENABLED))) {
		struct wpa_interface iface = { .ifname = radio->sta, .driver = "nl80211" };
		sta = wpa_supplicant_add_iface(global, &iface, NULL);
		if (!sta)
			return abort_loop("station interface");
		if (!control_port(sta))
			return abort_loop("station control port");
		if (if_nametoindex(iface.ifname) != radio->sta_index)
			return abort_loop("station ifindex");
		if (scan_station())
			return abort_loop("station scan");
	}
	if (sta && ap && !ap->ap_iface)
		return abort_loop("AP interface lost");
	if (profile && !ready && sta->wpa_state == WPA_COMPLETED) {
		struct hostapd_data *hapd = ap ? ap->ap_iface->bss[0] : NULL;
		struct sta_info *peer = hapd ? ap_get_sta(hapd, sta->own_addr) : NULL;
		if (!ap || (peer && (peer->flags & WLAN_STA_AUTHORIZED))) {
			const char *reason = authorize(hapd, peer);
			if (reason)
				return abort_loop(reason);
			ready = 1;
			wifi_event((struct event){ .kind = AUTHORIZED });
		}
	}
	if (eloop_register_timeout(0, 100000, observe, NULL, NULL))
		abort_loop("schedule observer");
}

static const char *dispatch(enum command op)
{
	if (op == STOP) {
		loop_state = STOPPED;
		eloop_terminate();
		return NULL;
	}
	if (op == RESUME) {
		if (!profile || !profile->disabled)
			return "resume while enabled";
		tx = rx = ap_tx = ap_rx = 0;
		evidence &= 3;
		wpa_supplicant_enable_network(sta, profile);
		return NULL;
	}
	if (!ready || !ap || !ap->ap_iface)
		return "command before authorization";
	struct hostapd_data *hapd = ap->ap_iface->bss[0];
	struct sta_info *peer = ap_get_sta(hapd, sta->own_addr);
	if (!peer || !(peer->flags & WLAN_STA_AUTHORIZED))
		return "unauthorized peer";
	if (op == LOSS) {
		forcing = 1;
		ap_sta_disconnect(hapd, peer, peer->addr, WLAN_REASON_DEAUTH_LEAVING);
	} else if (op == GTK) {
		if (wpa_auth_rekey_gtk(hapd->wpa_auth))
			return "GTK request";
	} else if (op == PTK) {
		if (wpa_auth_rekey_ptk(hapd->wpa_auth, peer->wpa_sm))
			return "PTK request";
	}
	return NULL;
}

static enum command decode_command(uint64_t bits)
{
	if (bits & ~(uint64_t)(GTK | PTK | LOSS | RESUME | STOP))
		return NO_COMMAND;
	uint64_t request = bits & ~(uint64_t)STOP;
	if (request & (request - 1))
		return NO_COMMAND;
	return bits & STOP ? STOP : (enum command)request;
}

static void command(int fd, void *ctx, void *unused)
{
	uint64_t bits;
	if (read(fd, &bits, sizeof(bits)) != sizeof(bits))
		return abort_loop("command read");
	enum command op = decode_command(bits);
	if (op == NO_COMMAND)
		return abort_loop("invalid command bits");
	if (op != STOP)
		wifi_event((struct event){ .kind = COMMAND_READ });
	const char *reason = dispatch(op);
	if (reason)
		abort_loop(reason);
}

void *wifi_supplicant(void *arg)
{
	radio = arg;
	wifi_hwsim = radio->simulated;
	struct wpa_params params = {0};
	struct wpa_interface iface = {
		.ifname = radio->ap, .driver = "nl80211", .driver_param = "control_port_ap=1",
	};
	int fd = wifi_command_fd(radio->command_fd);
	u8 psk[PMK_LEN];
	if (fd < 0 || os_program_init()) {
		wifi_fail("supplicant", fd < 0 ? "command placeholder" : "program init");
		goto done;
	}
	global = wpa_supplicant_init(&params);
	if (!global) {
		wifi_fail("supplicant", "init");
		goto finish;
	}
	wpa_msg_register_cb(message);
	if (eloop_register_read_sock(fd, command, NULL, NULL)) {
		wifi_fail("supplicant", "register command");
		goto cleanup;
	}
	if (wifi_hwsim) {
		wifi_transition = radio->transition;
		if (radio->fixture == SAE_ONLY)
			wifi_akm = RSN_AUTH_KEY_MGMT_SAE;
		else if (radio->fixture == ENTERPRISE)
			wifi_akm = RSN_AUTH_KEY_MGMT_UNSPEC_802_1X;
		wifi_tkip = radio->fixture == TKIP_ONLY;
		char key[64], other[33];
		wifi_fixture(radio->id, network, key, other);
		int err = radio->prompt ? pbkdf2_sha1(key, (u8 *)network, strlen(network),
							4096, psk, sizeof(psk)) :
					  wifi_random(psk, sizeof(psk));
		explicit_bzero(key, sizeof(key));
		ap = wpa_supplicant_add_iface(global, &iface, NULL);
		if (err || !ap || !control_port(ap) || if_nametoindex(iface.ifname) != radio->ap_index ||
		    os_memcmp(ap->own_addr, radio->bssid, ETH_ALEN) ||
		    !add_network(ap, 1, network, 2412, radio->fixture == OPEN_AP ? NULL : psk)) {
			explicit_bzero(other, sizeof(other));
			wifi_fail("supplicant", "AP interface");
			goto wipe;
		}
		if (radio->third) {
			iface.ifname = radio->decoy;
			decoy = wpa_supplicant_add_iface(global, &iface, NULL);
			if (!decoy || if_nametoindex(iface.ifname) != radio->decoy_index ||
			    !os_memcmp(decoy->own_addr, radio->bssid, ETH_ALEN) ||
			    !add_network(decoy, 1, radio->fixture == TWIN ? network : other, 2412, NULL)) {
				explicit_bzero(other, sizeof(other));
				wifi_fail("supplicant", "decoy interface");
				goto wipe;
			}
		}
		explicit_bzero(other, sizeof(other));
	}
	if (eloop_register_timeout(0, 0, observe, NULL, NULL))
		wifi_fail("supplicant", "register observer");
	else {
		explicit_bzero(psk, sizeof(psk));
		eloop_run();
		if (loop_state == RUNNING)
			wifi_fail("supplicant", "unexpected loop exit");
	}
wipe:
	explicit_bzero(psk, sizeof(psk));
	eloop_unregister_read_sock(fd);
	eloop_cancel_timeout(observe, NULL, NULL);
	eloop_cancel_timeout(disable, NULL, NULL);
cleanup:
	wpa_msg_register_cb(NULL);
	if (sta && sta->wpa) {
		wpa_sm_drop_sa(sta->wpa);
		wpa_sm_pmksa_cache_flush(sta->wpa, NULL);
	}
	wpa_supplicant_deinit(global);
	explicit_bzero(network, sizeof(network));
finish:
	os_program_deinit();
done:
	wifi_event((struct event){ .kind = LOOP_EXIT });
	if (fd >= 0 && close(fd)) {
		wifi_fail("supplicant", "close command");
		loop_state = ABORTED;
	}
	if (!wifi_map_empty()) {
		wifi_fail("supplicant", "leaked descriptors");
		loop_state = ABORTED;
	}
	return loop_state == STOPPED ? NULL : arg;
}

static int seen(struct nl_msg *msg, void *arg)
{
	*(int *)arg = 1;
	return NL_OK;
}

static int no_radios(void)
{
	struct nl_sock *sock = nl_socket_alloc();
	struct nl_msg *msg = nlmsg_alloc();
	int found = 0, done = 0, rc = -1;
	if (!sock || !msg || genl_connect(sock))
		goto out;
	int family = genl_ctrl_resolve(sock, "nl80211");
	if (family > 0 && genlmsg_put(msg, NL_AUTO_PORT, NL_AUTO_SEQ, family, 0,
				       NLM_F_DUMP, NL80211_CMD_GET_WIPHY, 0) &&
	    !nl_socket_modify_cb(sock, NL_CB_VALID, NL_CB_CUSTOM, seen, &found) &&
	    !nl_socket_modify_cb(sock, NL_CB_FINISH, NL_CB_CUSTOM, seen, &done) &&
	    nl_send_auto(sock, msg) > 0 && !nl_recvmsgs_default(sock) && done && !found)
		rc = 0;
out:
	if (sock)
		nl_socket_free(sock);
	if (msg)
		nlmsg_free(msg);
	return rc;
}

/* Exercise the actual raw-IE selector with the weaker twin first and last. */
static int selector_test(const u8 *psk, const u8 *sae, size_t size)
{
	struct {
		struct wpa_scan_res r;
		u8 ies[64];
	} strong = {0}, weak = {0};
	struct wpa_scan_res *pair[2];
	struct wpa_scan_results results = { .num = 2, .res = pair };
	const char *why;
	u8 salt;
	if (wifi_random(&salt, 1) || size > sizeof(strong.ies)-3)
		return -1;
	strong.ies[1] = 1;
	strong.ies[2] = salt;
	os_memcpy(strong.ies+3, psk, size);
	strong.r.ie_len = size+3;
	weak = strong;
	os_memcpy(weak.ies+3, sae, size);
	for (int i = 0; i < 4; i++) {
		weak.r.ie_len = i < 2 ? 3 : size+3;
		pair[i % 2] = &weak.r;
		pair[1-i % 2] = &strong.r;
		if (choose(&results, (char *)&salt, 1, &why) != &strong.r)
			return -1;
	}
	/* Vendor-only WPA is protected but never eligible for RSN selection. */
	const u8 wpa[] = { WLAN_EID_VENDOR_SPECIFIC, 4, 0, 0x50, 0xf2, 1 };
	os_memcpy(weak.ies+3, wpa, sizeof(wpa));
	weak.r.ie_len = 3 + sizeof(wpa);
	pair[0] = &weak.r;
	results.num = 1;
	if (choose(&results, (char *)&salt, 1, &why) || !why || strcmp(why, "WPA1"))
		return -1;
	struct wpa_scan_res records[5] = {
		{.level=-66}, {.level=-71}, {.level=-33}, {.level=-55}, {.level=-39}
	};
	const struct wpa_scan_res *top[3] = {0};
	for (int i = 0; i < 5; i++)
		rank_bss(top, &records[i]);
	char mask[33];
	u8 edges[] = {0, 0xff, 'z'};
	for (int n = 1; n <= 2; n++) {
		wifi_mask(mask, edges+3-n, n);
		if (strcmp(mask, n == 1 ? "*" : "**"))
			return -1;
	}
	wifi_mask(mask, edges, 3);
	return strcmp(mask, "**z") || top[0] != records+2 || top[1] != records+4 ||
	       top[2] != records+3;
}

int wifi_wpa_test(void)
{
	if (decode_command(GTK | PTK) != NO_COMMAND || decode_command(0) != NO_COMMAND ||
	    decode_command(1ULL << 40) != NO_COMMAND || decode_command(LOSS | STOP) != STOP ||
	    decode_command(RESUME) != RESUME)
		return wifi_fail("selftest", "command bits");
	u8 ie[] = {48, 18, 1,0, 0,15,172,4, 1,0, 0,15,172,4, 1,0, 0,15,172,2};
	u8 sae[sizeof(ie)];
	os_memcpy(sae, ie, sizeof(ie));
	sae[19] = 8;
	if (!psk_capable(ie, sizeof(ie)) || psk_capable(sae, sizeof(sae)) || psk_capable(NULL, 0))
		return wifi_fail("selftest", "PSK capability");
	if (selector_test(ie, sae, sizeof(ie)))
		return wifi_fail("selftest", "selector");
	struct hostapd_config *defaults = hostapd_config_defaults();
	if (!defaults)
		return wifi_fail("selftest", "defaults");
	/* Preserve a caller's nonzero policy outside hwsim, even on an AP. */
	struct wpa_config config = { .disassoc_low_ack = 1 };
	tune_fixture(&config, 1);
	tune_fixture(&config, 0);
	struct hostapd_bss_config *bss = defaults->bss[0];
	int bad = !config.disassoc_low_ack || !bss->ap_max_inactivity || !bss->bss_max_idle ||
		  bss->wpa_pairwise_update_count != 4 || bss->wpa_group_update_count != 4;
	hostapd_config_free(defaults);
	if (bad)
		return wifi_fail("selftest", "hwsim knobs outside fixture");
	puts("lkl-wifi: selector twins=4 strongest=3 masks=ok");
	if (no_radios() || eloop_init())
		return wifi_fail("selftest", "wiphy dump or loop init");
	static const struct wpa_driver_ops driver;
	struct wpa_supplicant fake = { .driver = &driver, .wpa_state = WPA_ASSOCIATED };
	sta = &fake;
	wpa_msg_register_cb(message);
	wpa_msg(sta, MSG_INFO, PAIR_DONE);
	wpa_supplicant_set_state(sta, WPA_COMPLETED);
	wpa_msg(sta, MSG_INFO, WPA_EVENT_DISCONNECTED);
	wpa_supplicant_set_state(sta, WPA_DISCONNECTED);
	wpa_msg(sta, MSG_INFO, PAIR_DONE);
	wpa_supplicant_set_state(sta, WPA_COMPLETED);
	wpa_msg(sta, MSG_INFO, WPA_EVENT_TEMP_DISABLED);
	wpa_msg_register_cb(NULL);
	sta = NULL;
	eloop_destroy();
	return wifi_map_empty() ? 0 : wifi_fail("selftest", "WPA descriptors");
}
