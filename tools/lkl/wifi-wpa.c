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

static const u8 network[] = "lumen-hwsim";
static struct wpa_supplicant *sta, *ap;
static struct radios *radio;
static struct wpa_global *global;
static struct wpa_ssid *profile;
static int ready, forcing, evidence, invalid;
static enum { RUNNING, STOPPED, ABORTED } loop_state;
static unsigned tx, rx, ap_tx, ap_rx;
int wifi_transition;

/* The fixture emits exactly one pairwise cipher and one or two AKMs.
 * Compare the actual emitted beacon, probe reply, received M3 and scan.
 */
void wifi_rsn(int source, const u8 *ie, size_t n)
{
	int caps;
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
	if (!sta || ctx != sta)
		return;
	enum event_kind kind;
#define PREFIX(p) (len >= sizeof(p)-1 && !os_memcmp(text, p, sizeof(p)-1))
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

static struct wpa_ssid *add_network(struct wpa_supplicant *s, int is_ap, const u8 *psk)
{
	s->conf->mac_addr = s->conf->preassoc_mac_addr = WPAS_MAC_ADDR_STYLE_PERMANENT;
	struct wpa_ssid *ssid = wpa_config_add_network(s->conf);
	if (!ssid)
		return NULL;
	wpa_config_set_network_defaults(ssid);
	ssid->ssid_len = sizeof(network)-1;
	ssid->ssid = os_memdup(network, ssid->ssid_len);
	if (!ssid->ssid)
		return NULL;
	ssid->mac_addr = WPAS_MAC_ADDR_STYLE_PERMANENT;
	ssid->proto = WPA_PROTO_RSN;
	ssid->key_mgmt = WPA_KEY_MGMT_PSK;
	ssid->pairwise_cipher = ssid->group_cipher = WPA_CIPHER_CCMP;
	ssid->ieee80211w = MGMT_FRAME_PROTECTION_OPTIONAL;
	if (is_ap) {
		ssid->mode = WPAS_MODE_AP;
		ssid->frequency = 2412;
		/* Keep discovery at the normal cadence. The simulated station
		 * tolerates missed intervals without slowing the AP's beacons. */
		ssid->beacon_int = 100;
		s->conf->disassoc_low_ack = 0;
	} else {
		ssid->scan_freq = os_calloc(2, sizeof(int));
		if (!ssid->scan_freq)
			return NULL;
		ssid->scan_freq[0] = 2412;
		os_memcpy(ssid->bssid, radio->bssid, ETH_ALEN);
		ssid->bssid_set = 1;
	}
	os_memcpy(ssid->psk, psk, PMK_LEN);
	ssid->psk_set = 1;
	wpa_supplicant_select_network(s, ssid);
	return ssid;
}

static int control_port(struct wpa_supplicant *s)
{
	return (s->drv_flags & WPA_DRIVER_FLAGS_CONTROL_PORT) &&
		(s->drv_flags2 & WPA_DRIVER_FLAGS2_CONTROL_PORT_RX);
}

static const char *authorize(struct hostapd_data *hapd, struct sta_info *peer)
{
	struct wpa_bss *bss = wpa_bss_get(sta, radio->bssid, network, sizeof(network)-1);
	if (!bss || bss->freq != 2412 || os_memcmp(sta->bssid, radio->bssid, ETH_ALEN) ||
	    os_memcmp(sta->own_addr, radio->mac, ETH_ALEN) ||
	    bss->ssid_len != sizeof(network)-1 || os_memcmp(bss->ssid, network, sizeof(network)-1))
		return "association identity";
	if (!control_port(sta) || !sta->l2 || !tx || !rx || !ap_tx || !ap_rx)
		return "control port evidence";
	if (!wpa_sm_has_ptk_installed(sta->wpa) || sta->key_mgmt != WPA_KEY_MGMT_PSK ||
	    sta->wpa_proto != WPA_PROTO_RSN || sta->pairwise_cipher != WPA_CIPHER_CCMP ||
	    sta->group_cipher != WPA_CIPHER_CCMP)
		return "negotiated keys";
	const u8 *ie = wpa_bss_get_ie(bss, WLAN_EID_RSN);
	size_t len = ie ? ie[1]+2u : 0;
	if (!psk_capable(ie, len))
		return "missing PSK suite";
	wifi_rsn(3, ie, len);
	int pmf = wpa_sm_pmf_enabled(sta->wpa), peer_pmf = !!(peer->flags & WLAN_STA_MFP);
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
	if (ap->ap_iface && ap->ap_iface->state == HAPD_IFACE_ENABLED && !sta) {
		struct wpa_interface iface = { .ifname = radio->sta, .driver = "nl80211" };
		sta = wpa_supplicant_add_iface(global, &iface, NULL);
		if (!sta || !ap->current_ssid || !control_port(sta) || if_nametoindex(iface.ifname) != radio->sta_index ||
		    !(profile = add_network(sta, 0, ap->current_ssid->psk)))
			return abort_loop("add station");
	}
	if (sta && !ap->ap_iface)
		return abort_loop("AP interface lost");
	if (sta && !ready && sta->wpa_state == WPA_COMPLETED) {
		struct hostapd_data *hapd = ap->ap_iface->bss[0];
		struct sta_info *peer = ap_get_sta(hapd, sta->own_addr);
		if (peer && (peer->flags & WLAN_STA_AUTHORIZED)) {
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
	if (!ready || !ap->ap_iface)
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
	wifi_transition = radio->transition;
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
	ap = wpa_supplicant_add_iface(global, &iface, NULL);
	if (!ap || !control_port(ap) || if_nametoindex(iface.ifname) != radio->ap_index ||
	    os_memcmp(ap->own_addr, radio->bssid, ETH_ALEN))
		wifi_fail("supplicant", "AP interface");
	else if (wifi_random(psk, sizeof(psk)))
		goto wipe;
	else if (!add_network(ap, 1, psk))
		wifi_fail("supplicant", "AP network");
	else if (eloop_register_timeout(0, 0, observe, NULL, NULL))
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
	wpa_supplicant_deinit(global);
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
