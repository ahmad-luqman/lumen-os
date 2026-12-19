// SPDX-License-Identifier: GPL-2.0-only
/* SPIKE(#729-p5) One Lumen process. Only the config files, test passphrase,
 * stdio, timers and pthreads live on the host. All probes use LKL directly.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <lkl_host.h>

extern int lkl_vfio_noiommu_setup(unsigned int, const char *, size_t);
extern void lkl_vfio_release_ram(void);
extern int lkl_vfio_stop_error(const char **);
extern int wifi_supplicant(const char *, const char *, int);

#define NET "/sysfs/class/net/"
#define IGB "/sysfs/bus/pci/drivers/igb/"
#define MISC "/sysfs/class/misc/test_firmware/"
#define MAC "%02x:%02x:%02x:%02x:%02x:%02x"
#define OCTETS(a) (a)[0], (a)[1], (a)[2], (a)[3], (a)[4], (a)[5]

static int fail(const char *step, int err)
{
	printf("lkl-wifi: FAIL %s %d\n", step, err);
	return 1;
}

static int64_t now_ms(void)
{
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static int put(const char *path, const char *buf, int len, int flags)
{
	int fd = lkl_sys_open(path, LKL_O_WRONLY | flags, 0600);
	if (fd < 0)
		return fd;
	int n = lkl_sys_write(fd, buf, len);
	int err = lkl_sys_close(fd);
	return n == len ? err : n < 0 ? n : -EIO;
}

static int get(const char *path, char *buf, int size)
{
	int fd = lkl_sys_open(path, LKL_O_RDONLY, 0);
	if (fd < 0)
		return fd;
	int n = lkl_sys_read(fd, buf, size);
	int err = lkl_sys_close(fd);
	return err ? err : n;
}

static int firmware(void)
{
	static const char name[] = "lumen-spike.bin";
	static const char blob[] = { 'L', 0, 'K', 'L', '\xff', 0, 7, 2, 9 };
	char actual[sizeof(blob) + 1];
	int err = lkl_mount_fs("devtmpfs");
	if (err < 0)
		return fail("devtmpfs", err);
	err = lkl_sys_mkdir("/lib", 0755);
	if (err && err != -EEXIST)
		return fail("mkdir-lib", err);
	err = lkl_sys_mkdir("/lib/firmware", 0755);
	if (err && err != -EEXIST)
		return fail("mkdir-firmware", err);
	err = put("/lib/firmware/lumen-spike.bin", blob, sizeof(blob), LKL_O_CREAT | LKL_O_EXCL);
	if (err)
		return fail("write-firmware", err);
	printf("lkl-wifi: firmware-write ok bytes=%zu\n", sizeof(blob));
	/* trigger_request_store copies count bytes literally, including any newline. */
	err = put(MISC "trigger_request", name, sizeof(name) - 1, 0);
	if (err)
		return fail("request_firmware", err);
	int n = get("/devtmpfs/test_firmware", actual, sizeof(actual));
	if (n != sizeof(blob) || memcmp(actual, blob, sizeof(blob)))
		return fail("firmware-compare", n < 0 ? n : -EBADMSG);
	printf("lkl-wifi: request_firmware ok matched=%d\n", n);
	return 0;
}

struct nic {
	int index;
	unsigned char mac[ETH_ALEN];
};

static int identify(const char *name, struct nic *nic)
{
	struct lkl_ifreq ifr = {0};
	int fd = lkl_sys_socket(LKL_AF_INET, LKL_SOCK_DGRAM, 0);
	if (fd < 0)
		return fd;
	strcpy(ifr.lkl_ifr_name, name);
	int err = lkl_sys_ioctl(fd, LKL_SIOCGIFINDEX, (lkl_ulong_t)&ifr);
	if (!err) {
		nic->index = ifr.lkl_ifr_ifindex;
		err = lkl_sys_ioctl(fd, LKL_SIOCGIFHWADDR, (lkl_ulong_t)&ifr);
		if (!err)
			memcpy(nic->mac, ifr.lkl_ifr_hwaddr.sa_data, ETH_ALEN);
	}
	int closed = lkl_sys_close(fd);
	return err ? err : closed;
}

static bool valid_bdf(const char *name)
{
	const char *hex = "0123456789abcdef";
	return strlen(name) == 12 && strspn(name, hex) == 4 && name[4] == ':' &&
	       strspn(name + 5, hex) == 2 && name[7] == ':' &&
	       strspn(name + 8, hex) == 2 && name[8] <= '1' && name[10] == '.' &&
	       name[11] >= '0' && name[11] <= '7';
}

/* The host BDF identifies the VFIO device. LKL scans its own bus at devfn 0. */
static int only_entry(const char *dir, char name[LKL_IFNAMSIZ], bool pci)
{
	int err = 0;
	struct lkl_dir *d = lkl_opendir(dir, &err);
	struct lkl_linux_dirent64 *entry;
	if (!d)
		return err;
	name[0] = 0;
	while ((entry = lkl_readdir(d))) {
		const char *s = entry->d_name;
		if (!strcmp(s, ".") || !strcmp(s, "..") || (pci && !valid_bdf(s)))
			continue;
		if (*name || strlen(s) >= LKL_IFNAMSIZ) {
			err = -EINVAL;
			break;
		}
		strcpy(name, s);
	}
	if (!err)
		err = lkl_errdir(d);
	int closed = lkl_closedir(d);
	return err ? err : closed ? closed : *name ? 0 : -ENODEV;
}

static int carrier(const char *pci, char *name, struct nic *nic)
{
	char path[96], value[8];
	snprintf(path, sizeof(path), IGB "%s/net", pci);
	int err = only_entry(path, name, false);
	if (!err)
		err = identify(name, nic);
	if (!err)
		err = lkl_if_up(nic->index);
	if (err)
		return err;
	snprintf(path, sizeof(path), NET "%s/carrier", name);
	int64_t deadline = now_ms() + 90000;
	do {
		int n = get(path, value, sizeof(value));
		if (n == 2 && !memcmp(value, "1\n", 2))
			return 0;
		if (n != 2 || memcmp(value, "0\n", 2))
			return n < 0 ? n : -EIO;
		usleep(100000);
	} while (now_ms() < deadline);
	return -ETIMEDOUT;
}

static int rebind(const char *host)
{
	char pci[LKL_IFNAMSIZ], name[LKL_IFNAMSIZ], path[96];
	struct nic before, after;
	int err = only_entry(IGB, pci, true);
	if (err)
		return fail("find-igb", err);
	err = carrier(pci, name, &before);
	if (err)
		return fail("initial-carrier", err);
	printf("lkl-wifi: igb ok host=%s pci=%s net=%s index=%d carrier=1\n",
	       host, pci, name, before.index);
	err = put(IGB "unbind", pci, strlen(pci), 0);
	if (err)
		return fail("unbind", err);
	snprintf(path, sizeof(path), NET "%s", name);
	err = lkl_sys_access(path, F_OK);
	if (err != -ENOENT)
		return fail("netdev-still-present", err ? err : -EEXIST);
	puts("lkl-wifi: unbind ok netdev=absent");
	err = put(IGB "bind", pci, strlen(pci), 0);
	if (err)
		return fail("bind", err);
	err = carrier(pci, name, &after);
	if (err)
		return fail("rebound-carrier", err);
	if (before.index == after.index || memcmp(before.mac, after.mac, ETH_ALEN))
		return fail("rebound-identity", -EINVAL);
	printf("lkl-wifi: rebind ok net=%s index=%d carrier=1\n", name, after.index);
	return 0;
}

static int radios(struct nic *ap, struct nic *sta)
{
	struct nic *radio[] = { ap, sta };
	for (int i = 0; i < 2; i++) {
		char path[96], value[8], name[16];
		snprintf(name, sizeof(name), "wlan%d", i);
		snprintf(path, sizeof(path), NET "%s/phy80211/index", name);
		int n = get(path, value, sizeof(value));
		if (n != 2 || value[0] != '0' + i || value[1] != '\n')
			return fail("wiphy-index", n < 0 ? n : -EINVAL);
		int err = identify(name, radio[i]);
		if (err)
			return fail(name, err);
		printf("lkl-wifi: wiphy ok phy=%d net=%s index=%d mac=" MAC "\n",
		       i, name, radio[i]->index, OCTETS(radio[i]->mac));
	}
	if (ap->index == sta->index || !memcmp(ap->mac, sta->mac, ETH_ALEN))
		return fail("distinct-radios", -EINVAL);
	return 0;
}

static int packet(int index)
{
	struct sockaddr_ll ll = {
		.sll_family = AF_PACKET, .sll_protocol = htons(ETH_P_ALL),
		.sll_ifindex = index,
	};
	int fd = lkl_sys_socket(AF_PACKET, SOCK_RAW | SOCK_NONBLOCK, 0);
	if (fd < 0)
		return fd;
	int err = lkl_sys_bind(fd, (struct lkl_sockaddr *)&ll, sizeof(ll));
	if (err) {
		lkl_sys_close(fd);
		return err;
	}
	return fd;
}

/* SPIKE(#729-p5) EtherType, sequence and nonzero payload distinguish our probes
 * from local traffic. Only peer ingress counts. Return 1 for a match, zero
 * for no observation within the window, or negative errno.
 */
static int probe(int tx, int rx, int ifindex, const unsigned char *dst,
		 const unsigned char *src, uint16_t type, int seq, unsigned char *observed)
{
	unsigned char data[64], buf[ETH_FRAME_LEN];
	memset(data, 0xa5, sizeof(data));
	memcpy(data, dst, ETH_ALEN);
	memcpy(data + ETH_ALEN, src, ETH_ALEN);
	data[12] = type >> 8;
	data[13] = type & 0xff;
	data[14] = seq;
	int n = lkl_sys_send(tx, data, sizeof(data), 0);
	if (n != sizeof(data))
		return n < 0 ? n : -EIO;

	int64_t deadline = now_ms() + (seq == 2 ? 5000 : 30000);
	for (;;) {
		int remaining = deadline - now_ms();
		if (remaining <= 0)
			return 0;
		struct lkl_pollfd pfd = { rx, LKL_POLLIN, 0 };
		n = lkl_sys_poll(&pfd, 1, remaining);
		if (n == -EINTR)
			continue;
		if (n <= 0)
			return n;
		if (!(pfd.revents & LKL_POLLIN))
			return -EIO;
		struct sockaddr_ll from = {0};
		int len = sizeof(from);
		n = lkl_sys_recvfrom(rx, buf, sizeof(buf), MSG_TRUNC,
				     (struct lkl_sockaddr *)&from, &len);
		if (n == -EINTR || n == -EAGAIN)
			continue;
		if (n < 0)
			return n;
		if (len != sizeof(from) || from.sll_ifindex != ifindex ||
		    from.sll_pkttype == PACKET_OUTGOING || n != sizeof(data) ||
		    memcmp(data, buf, ETH_ALEN) || memcmp(data + 12, buf + 12, sizeof(data) - 12))
			continue;
		memcpy(observed, buf + ETH_ALEN, ETH_ALEN);
		return 1;
	}
}

/* hwsim0 mirrors TX before delivery to the peer. Addr2 is visible even
 * under CCMP. Only count ToDS data bearing our AP in both Addr1 and Addr3.
 * In particular, ignore QoS null, ACK, beacon and AP-originated frames.
 */
static int monitor(int fd, const struct nic *ap, const struct nic *sta,
		   const unsigned char *foreign)
{
	unsigned char buf[4096];
	int own = 0, other = 0;
	for (;;) {
		int n = lkl_sys_recv(fd, buf, sizeof(buf), MSG_DONTWAIT);
		if (n == -EAGAIN)
			break;
		if (n == -EINTR)
			continue;
		if (n < 0)
			return n;
		if (n < 8 || buf[0] != 0)
			continue;
		int offset = buf[2] | buf[3] << 8;
		if (offset < 8 || offset + 24 > n)
			continue;
		const unsigned char *h = buf + offset;
		if ((h[0] != 0x08 && h[0] != 0x88) || (h[1] & 3) != 1 ||
		    memcmp(h + 4, ap->mac, ETH_ALEN) || memcmp(h + 16, ap->mac, ETH_ALEN))
			continue;
		own += !memcmp(h + 10, sta->mac, ETH_ALEN);
		other += !memcmp(h + 10, foreign, ETH_ALEN);
	}
	if (!own)
		return -ENODATA;
	printf("lkl-wifi: monitor ok own-ta=%d foreign-ta=%d\n", own, other);
	return 0;
}

/* SPIKE(#729-p5) Reuse both bound sockets in reverse. The group frame
 * exercises GTK reception on a protected BSS. Tags are local to hwsim.
 */
static int ap_frames(int tx, int rx, const struct nic *ap, const struct nic *sta)
{
	static const unsigned char broadcast[ETH_ALEN] = { 0xff, 0xff, 0xff, 0xff, 0xff, 0xff };
	unsigned char seen[ETH_ALEN];
	for (int i = 0; i < 2; i++) {
		const char *step = i ? "ap-broadcast" : "ap-unicast";
		const unsigned char *dst = i ? broadcast : sta->mac;
		int n = probe(tx, rx, sta->index, dst, ap->mac, 0x7294 + i, 4 + i, seen);
		if (n <= 0)
			return fail(step, n ? n : -ETIMEDOUT);
		if (memcmp(seen, ap->mac, ETH_ALEN))
			return fail(step, -EBADMSG);
		printf("lkl-wifi: %s ok seq=%d rx=sta src=" MAC " dst=" MAC "\n",
		       step, 4 + i, OCTETS(seen), OCTETS(dst));
	}
	return 0;
}

static int frames(const struct nic *ap, const struct nic *sta)
{
	unsigned char foreign[ETH_ALEN], seen[ETH_ALEN] = {0};
	struct nic mon;
	int err = identify("hwsim0", &mon);
	if (!err)
		err = lkl_if_up(mon.index);
	if (err)
		return fail("monitor-up", err);
	memcpy(foreign, sta->mac, ETH_ALEN);
	foreign[5] ^= 0x80;
	/* SPIKE(#729-p5) Each bound socket serves as sender and receiver. */
	int ap_fd = packet(ap->index);
	if (ap_fd < 0)
		return fail("packet-ap", ap_fd);
	int sta_fd = packet(sta->index);
	int ret = 0;
	if (sta_fd < 0) {
		ret = fail("packet-sta", sta_fd);
		goto out;
	}
	int capture = packet(mon.index);
	if (capture < 0) {
		ret = fail("packet-monitor", capture);
		goto close_sta;
	}
	/* Bracket the foreign source with positive controls on the same sockets. */
	for (int seq = 1; seq <= 3; seq++) {
		const unsigned char *src = seq == 2 ? foreign : sta->mac;
		int n = probe(sta_fd, ap_fd, ap->index, ap->mac, src, 0x88b5, seq, seen);
		if (n < 0) {
			ret = fail("packet-io", n);
			break;
		}
		if (seq != 2) {
			if (!n || memcmp(seen, sta->mac, ETH_ALEN)) {
				ret = fail("packet-own", n ? -EBADMSG : -ETIMEDOUT);
				break;
			}
			printf("lkl-wifi: own ok seq=%d rx=ap src=" MAC "\n", seq, OCTETS(seen));
		} else if (!n) {
			printf("lkl-wifi: foreign ok result=not-seen src=" MAC "\n", OCTETS(src));
		} else {
			printf("lkl-wifi: foreign ok result=%s src=" MAC " rx=" MAC "\n",
			       memcmp(src, seen, ETH_ALEN) ? "rewritten" : "unchanged",
			       OCTETS(src), OCTETS(seen));
		}
	}
	if (!ret && (err = monitor(capture, ap, sta, foreign)))
		ret = fail("monitor", err);
	err = lkl_sys_close(capture);
	if (err)
		ret = fail("close-monitor", err);
	/* SPIKE(#729-p5) Finish the station probes before sending from wlan0. */
	if (!ret)
		ret = ap_frames(ap_fd, sta_fd, ap, sta);
close_sta:
	err = lkl_sys_close(sta_fd);
	if (err)
		ret = fail("close-sta", err);
out:
	err = lkl_sys_close(ap_fd);
	return err ? fail("close-ap", err) : ret;
}

/* The PSK case gets only the scenario's dummy fixture on its private disk.
 * Never accept config syntax in the fixture. */
static int dummy_key(char key[17])
{
	FILE *in = fopen("/opt/lkl/hwsim-psk", "r");
	if (!in)
		return -errno;
	size_t n = fread(key, 1, 17, in);
	int bad = ferror(in);
	fclose(in);
	if (bad || n != 16)
		return -EINVAL;
	key[16] = 0;
	return strspn(key, "abcdefghijklmnopqrstuvwxyz0123456789") == 16 ? 0 : -EINVAL;
}

static int config(char *path, bool ap, const char *key, bool mixed)
{
	int fd = mkstemp(path);
	if (fd < 0)
		return -errno;
	FILE *out = fdopen(fd, "w");
	if (!out) {
		int err = errno;
		close(fd);
		unlink(path);
		return -err;
	}
	fputs("network={\n ssid=\"lumen-hwsim\"\n", out);
	fputs(ap ? " mode=2\n frequency=2412\n" : " mode=0\n scan_freq=2412\n", out);
	if (key) {
		/* SPIKE(#729-p5) The internal backend lacks SAE's ECC operations.
		 * Exercise the PSK fallback with optional PMF on both radios. */
		if (mixed)
			fputs(" ieee80211w=1\n", out);
		fprintf(out, " key_mgmt=WPA-PSK\n proto=RSN\n pairwise=CCMP\n"
			     " group=CCMP\n psk=\"%s\"\n", key);
	} else {
		fputs(" key_mgmt=NONE\n", out);
	}
	fputs("}\n", out);
	int bad = ferror(out);
	if (fclose(out) || bad) {
		unlink(path);
		return -EIO;
	}
	return 0;
}

static atomic_bool stop, done, scan_seen, connected;
static char ap_file[] = "/tmp/lumen-ap-XXXXXX";
static char sta_file[] = "/tmp/lumen-sta-XXXXXX";

/* SPIKE(#729-p5) The eloop publishes one snapshot before setting connected.
 * wpa_key_mgmt_txt returns string literals. */
static const char *selected_akm;
static int peer_pmf;

int wifi_progress(int scanned, const char *akm, int pmf)
{
	if (scanned)
		scan_seen = true;
	if (akm && !connected) {
		selected_akm = akm;
		peer_pmf = pmf;
		connected = true;
	}
	return stop;
}

static void *supplicant(void *arg)
{
	bool psk = *(bool *)arg;
	int rc = wifi_supplicant(ap_file, sta_file, psk);
	done = true;
	return rc ? arg : NULL;
}

/* SPIKE(#729-p5) No association mode means a scan-only open BSS. */
static int wireless(const char *mode)
{
	bool mixed = mode && !strcmp(mode, "sae-mixed");
	bool psk = mixed || (mode && !strcmp(mode, "psk"));
	struct nic ap, sta;
	char key[17];
	pthread_t thread;
	void *status;
	int ret = 1, err;

	if (radios(&ap, &sta))
		return 1;
	if (psk && (err = dummy_key(key)))
		return fail("dummy-passphrase", err);
	err = config(ap_file, true, psk ? key : NULL, mixed);
	if (err)
		return fail("ap-config", err);
	err = config(sta_file, false, psk ? key : NULL, mixed);
	if (err) {
		unlink(ap_file);
		return fail("sta-config", err);
	}
	err = pthread_create(&thread, NULL, supplicant, &psk);
	if (err) {
		fail("pthread-create", -err);
		goto remove;
	}
	int64_t deadline = now_ms() + 180000;
	while (!scan_seen && !done && now_ms() < deadline)
		usleep(100000);
	if (!scan_seen) {
		fail("scan", done ? -EIO : -ETIMEDOUT);
		goto shutdown_wpa;
	}
	printf("lkl-wifi: scan ok sta=wlan1 ssid=lumen-hwsim freq=2412 bssid=" MAC "\n",
	       OCTETS(ap.mac));
	if (!mode) {
		ret = 0;
		goto shutdown_wpa;
	}
	while (!connected && !done && now_ms() < deadline)
		usleep(100000);
	if (!connected) {
		fail("association", done ? -EIO : -ETIMEDOUT);
		goto shutdown_wpa;
	}
	/* SPIKE(#729-p5) Distinguish the requested profile from the actual AKM. */
	printf("lkl-wifi: assoc ok sta=wlan1 state=COMPLETED suite=%s akm=%s pmf=%d%s\n",
	       psk ? "WPA2-PSK-CCMP" : "open", selected_akm, peer_pmf,
	       mixed ? " sae-mixed fallback=WPA-PSK ieee80211w=1 reason=no-internal-ecc" : "");
	ret = frames(&ap, &sta);
shutdown_wpa:
	stop = true;
	err = pthread_join(thread, &status);
	if (err || status)
		ret = fail("supplicant", err ? -err : -EIO);
	else
		puts("lkl-wifi: supplicant ok stopped=1");
remove:
	if (unlink(ap_file))
		ret = fail("unlink-ap", -errno);
	if (unlink(sta_file))
		ret = fail("unlink-sta", -errno);
	return ret;
}

int main(int argc, char **argv)
{
	setbuf(stdout, NULL);
	bool scan = argc == 2 && !strcmp(argv[1], "--spike-hwsim");
	bool fw = argc == 2 && !strcmp(argv[1], "--spike-fw");
	/* SPIKE(#729-p5) sae-mixed uses the same scenario-only fixture as PSK. */
	bool assoc = argc == 3 && !strcmp(argv[1], "--spike-assoc") &&
		     (!strcmp(argv[2], "open") || !strcmp(argv[2], "psk") ||
		      !strcmp(argv[2], "sae-mixed"));
	bool vfio = argc == 3 && !strcmp(argv[1], "--spike-rebind") && valid_bdf(argv[2]);
	if (!scan && !fw && !assoc && !vfio)
		return fail("arguments", -EINVAL);

	int ret = 1, err = lkl_init(&lkl_host_ops);
	if (err)
		return fail("init", err);
	if (vfio && lkl_vfio_noiommu_setup(0, argv[2], 128UL << 20)) {
		fail("vfio-setup", -errno);
		goto cleanup;
	}
	err = vfio ?
		lkl_start_kernel("mem=128M ip=off mac80211_hwsim.radios=0 lkl_pci=vfio-noiommu0@%s", argv[2]) :
		lkl_start_kernel("mem=128M ip=off mac80211_hwsim.radios=%d", fw ? 0 : 2);
	if (err) {
		fail("start", err);
		goto cleanup;
	}
	puts("lkl-wifi: boot ok");
	err = lkl_mount_fs("sysfs");
	if (err < 0)
		fail("sysfs", err);
	else if (fw)
		ret = firmware();
	else if (vfio)
		ret = rebind(argv[2]);
	else
		ret = wireless(scan ? NULL : argv[2]);

	err = lkl_sys_halt();
	if (err)
		ret = fail("halt", err);
cleanup:
	if (vfio && !lkl_is_running())
		lkl_vfio_release_ram();
	lkl_cleanup();
	if (vfio) {
		const char *operation;
		err = lkl_vfio_stop_error(&operation);
		if (err)
			ret = fail(operation, -err);
	}
	if (!ret)
		puts("lkl-wifi: halt ok");
	return ret || ferror(stdout);
}
