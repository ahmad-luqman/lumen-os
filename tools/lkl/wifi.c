// SPDX-License-Identifier: GPL-2.0-only
/* One host owner sequences attachment, traffic and last close. The WPA
 * thread runs both radios and owns the descriptor map. */
#define _GNU_SOURCE
#include "pump.h"
#include "wifi.h"
#include <sys/random.h>

enum mode { SELFTEST, FRAMES_ONLY, DHCP_ONLY, RECONNECT, KILL };
/* Only this two-radio kernel can tolerate long gaps in simulated airtime.
 * 35000 * 100 TU fits usecs_to_jiffies(u32). The separate 30 s idle
 * monitor can still probe, so allow a delayed nullfunc TX status too.
 * Explicit deauthentication still takes effect immediately. */
#define HWSIM_BEACONS "35000"
#define HWSIM_PROBE_MS "3600000"
static struct radios radios;
static enum mode mode;
static uint32_t seed;
static sigset_t signals;
static int wake = -1;
static atomic_bool failed, stopping, loop_done, shutdown_requested;

int wifi_shutdown(void)
{
	return shutdown_requested;
}
static atomic_uint losses;
static unsigned handled;
static struct event queue[128];
static unsigned head, count;
static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;

static void notify(void)
{
	while (eventfd_write(wake, 1))
		if (errno != EINTR) {
			failed = true;
			break;
		}
}

static void fatal(void)
{
	failed = true;
	notify();
}

static int lost(struct event e)
{
	return e.station && (e.kind == DISCONNECT || (e.kind == STATE && e.below));
}

void wifi_event(struct event e)
{
	pthread_mutex_lock(&lock);
	if (lost(e))
		losses++;
	if (e.kind == LOOP_EXIT)
		loop_done = true;
	if (count == COUNT(queue))
		failed = true;
	else
		queue[(head + count++) % COUNT(queue)] = e;
	pthread_mutex_unlock(&lock);
	notify();
}

static int pop(struct event *e)
{
	pthread_mutex_lock(&lock);
	int have = count != 0;
	if (have) {
		*e = queue[head];
		head = (head + 1) % COUNT(queue);
		count--;
	}
	pthread_mutex_unlock(&lock);
	return have;
}

static bool cancelled(void)
{
	return failed || stopping || loop_done || handled != losses;
}

static void *wait_signal(void *unused)
{
	int sig, err;
	do {
		err = sigwait(&signals, &sig);
	} while (err == EINTR);
	if (err)
		failed = true;
	stopping = true;
	notify();
	return NULL;
}

int wifi_random(void *buf, size_t n)
{
	if (getrandom(buf, n, 0) == (ssize_t)n)
		return 0;
	fatal();
	return -1;
}

static int send_command(uint64_t op)
{
	int n;
	do {
		n = lkl_sys_write(radios.command, (char *)&op, sizeof(op));
	} while (n == -EINTR);
	return n == sizeof(op) ? 0 : -1;
}

static int identify(const char *name, int phy, int *index, uint8_t *mac)
{
	char path[96], value[16];
	snprintf(path, sizeof(path), "/sysfs/class/net/%s/phy80211/index", name);
	if (read_value(path, value, sizeof(value)) || value[0] != '0'+phy || value[1])
		return -1;
	struct lkl_ifreq req = {0};
	strcpy(req.lkl_ifr_name, name);
	int fd = lkl_sys_socket(AF_INET, SOCK_DGRAM, 0);
	if (fd < 0)
		return fd;
	int err = lkl_sys_ioctl(fd, SIOCGIFINDEX, (lkl_ulong_t)&req);
	if (!err) {
		*index = req.lkl_ifr_ifindex;
		err = lkl_sys_ioctl(fd, SIOCGIFHWADDR, (lkl_ulong_t)&req);
		if (!err)
			memcpy(mac, req.lkl_ifr_hwaddr.sa_data, ETH_ALEN);
	}
	return lkl_sys_close(fd) || err;
}

int wifi_packet(int index)
{
	struct sockaddr_ll ll = {
		.sll_family = AF_PACKET, .sll_protocol = htons(ETH_P_ALL), .sll_ifindex = index,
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

static int probe(int tx, int rx, int index, const uint8_t *dst, const uint8_t *src, int seq)
{
	uint8_t data[64], buf[ETH_FRAME_LEN];
	memset(data, 0xa5, sizeof(data));
	memcpy(data, dst, ETH_ALEN);
	memcpy(data+6, src, ETH_ALEN);
	data[12] = 0x88;
	data[13] = 0xb5;
	data[14] = seq;
	if (lkl_sys_send(tx, data, sizeof(data), 0) != sizeof(data))
		return -1;
	while (!cancelled()) {
		struct lkl_pollfd pfd = { rx, POLLIN, 0 };
		int n = lkl_sys_poll(&pfd, 1, 100);
		if (!n || n == -EINTR)
			continue;
		if (n < 0 || !(pfd.revents & POLLIN))
			return -1;
		struct sockaddr_ll from = {0};
		int len = sizeof(from);
		n = lkl_sys_recvfrom(rx, buf, sizeof(buf), MSG_TRUNC,
				     (struct lkl_sockaddr *)&from, &len);
		if (n == -EINTR || n == -EAGAIN)
			continue;
		if (n < 0)
			return n;
		if (len == sizeof(from) && from.sll_ifindex == index &&
		    from.sll_pkttype != PACKET_OUTGOING && n == sizeof(data) &&
		    !memcmp(data, buf, sizeof(data)))
			return 0;
	}
	return -ECANCELED;
}

static int frames(void)
{
	const uint8_t group[6] = {255,255,255,255,255,255};
	int a = wifi_packet(radios.ap_index), s = wifi_packet(radios.sta_index);
	int err = a < 0 || s < 0 ||
		  probe(s, a, radios.ap_index, radios.bssid, radios.mac, 1) ||
		  probe(a, s, radios.sta_index, radios.mac, radios.bssid, 2) ||
		  probe(a, s, radios.sta_index, group, radios.bssid, 3);
	if (a >= 0)
		err |= lkl_sys_close(a);
	if (s >= 0)
		err |= lkl_sys_close(s);
	if (!err)
		puts("lkl-wifi: frames sta-ap=1 ap-sta=1 broadcast=1");
	return err;
}

struct owner {
	struct pump p;
	pthread_t server;
	unsigned generation, gtk, ptk, attached, detached;
	int initialized, serving, workers, active, pending, completed, keys, four, group, down, fake;
};

static void detach(struct owner *o)
{
	struct pump *p = &o->p;
	o->pending = o->completed = o->keys = o->four = o->group = 0;
	if (o->active)
		o->detached++;
	o->active = 0;
	if (o->fake)
		return;
	if (o->workers || o->serving)
		stop_workers(p);
	join_workers(p, o->workers);
	if (o->serving)
		join_thread(o->server);
	if (o->workers)
		printf("lkl-wifi: joined=%d tx=%lu rx=%lu\n", o->workers,
		       atomic_load(&p->workers[TAP].forwarded),
		       atomic_load(&p->workers[PACKET].forwarded));
	cleanup_fds(p);
	o->serving = o->workers = 0;
	if (p->failed)
		fatal();
}

static int carrier(void)
{
	char path[96], value[8];
	snprintf(path, sizeof(path), "/sysfs/class/net/%s/carrier", radios.sta);
	if (read_value(path, value, sizeof(value)))
		return -1;
	return !strcmp(value, "1") ? 1 : !strcmp(value, "0") ? 0 : -1;
}

static int check_link(struct pump *p)
{
	uint8_t mac[6];
	int index;
	if (identify(radios.sta, 1, &index, mac) || index != p->nic.index ||
	    memcmp(mac, radios.mac, 6) || memcmp(mac, p->nic.mac, 6) || no_addresses(p))
		return -1;
	int fd = lkl_sys_socket(AF_INET, SOCK_DGRAM, 0);
	if (fd < 0)
		return fd;
	int err = features(p, fd, true);
	return lkl_sys_close(fd) || err;
}

static void reset_pump(struct pump *p)
{
	struct nic nic = p->nic;
	*p = (struct pump){ .nic = nic, .fd = {-1,-1}, .stop_fd = {-1,-1},
			    .fatal = fatal, .cancel = cancelled };
}

static int attach(struct owner *o)
{
	struct pump *p = &o->p;
	if (!o->pending || !o->completed || !o->keys || o->active)
		return -1;
	if (!o->fake) {
		reset_pump(p);
		if (cancelled())
			return -ECANCELED;
		if (check_link(p))
			return -1;
		if (mode == FRAMES_ONLY)
			return frames();
		if (!o->initialized && wifi_ap_init(&radios, seed, mode == KILL))
			return -1;
		o->initialized = 1;
		p->stop_fd[TAP] = eventfd(0, EFD_NONBLOCK);
		p->stop_fd[PACKET] = lkl_sys_eventfd2(0, LKL_O_NONBLOCK);
		if (p->stop_fd[TAP] < 0 || p->stop_fd[PACKET] < 0 || bind_packet(p))
			return -1;
		/* Install both capture sockets before TAP can emit its first Discover. */
		if (wifi_ap_start(p))
			return -1;
		if (pthread_create(&o->server, NULL, wifi_serve, NULL)) {
			wifi_ap_close();
			return -1;
		}
		o->serving = 1;
		if (cancelled() || open_tap(p) ||
		    memcmp(p->tap.ifr_hwaddr.sa_data, radios.mac, ETH_ALEN))
			return -1;
		printf("lkl-wifi: tap=%s mac=%02x:%02x:%02x:**:**:%02x addresses=none aggregation=off\n",
		       p->tap.ifr_name, radios.mac[0], radios.mac[1], radios.mac[2], radios.mac[5]);
		if (wait_tap(p) || cancelled() || carrier() != 1)
			return -1;
		o->workers = start_workers(p);
		if (o->workers != 2)
			return -1;
	}
	o->pending = o->keys = 0;
	o->active = 1;
	o->attached++;
	if (!o->fake)
		printf("lkl-wifi: up generation=%u\n", o->generation);
	return 0;
}

static int event(struct owner *o, struct event e)
{
	if (lost(e)) {
		handled++;
		detach(o);
	} else if (e.kind == DISABLED) {
		if (o->active || o->pending || o->serving || o->workers)
			return -1;
		o->down = 1;
		puts("lkl-wifi: down");
	} else if (e.kind == TEMP_DISABLED || e.kind == ERROR_EVENT || e.kind == LOOP_EXIT) {
		if (!o->fake && e.kind == TEMP_DISABLED)
			puts("lkl-wifi: auth failed");
		return -1;
	} else if (e.kind == AUTHORIZED) {
		if (!o->completed || !o->keys || o->active)
			return -1;
		o->pending = 1;
	} else if (e.station && (e.kind == PAIR_KEYS || e.kind == GROUP_KEYS)) {
		o->keys = e.kind;
	} else if (e.station && e.kind == STATE) {
		o->four |= e.four_way;
		o->group |= e.group;
		if (!e.completed)
			return 0;
		if (!o->active) {
			if (o->keys != PAIR_KEYS)
				return -1;
			o->generation++;
		} else {
			if (o->four && o->keys == PAIR_KEYS)
				o->ptk++;
			else if (!o->four && o->group && o->keys == GROUP_KEYS)
				o->gtk++;
			else
				return -1;
			if (carrier() != 1)
				return -1;
			printf("lkl-wifi: rekeys=%u gtk=%u ptk=%u generation=%u\n",
			       o->gtk+o->ptk, o->gtk, o->ptk, o->generation);
			o->keys = 0;
		}
		o->completed = 1;
		o->group = o->four = 0;
	}
	return 0;
}

static int selftest(void)
{
	if (wifi_shim_test() || wifi_wpa_test())
		return -1;
	struct owner o = { .fake = 1 };
	struct event e, previous = {0};
	enum event_kind expected[] = {PAIR_KEYS, STATE, DISCONNECT, STATE, PAIR_KEYS, STATE, TEMP_DISABLED};
	for (int i = 0; i < (int)COUNT(expected); i++) {
		if (!pop(&e) || !e.station || e.kind != expected[i])
			return -1;
		if (i == 6) {
			if (!event(&o, e))
				return -1;
			break;
		}
		if (event(&o, e))
			return -1;
		if (e.kind == STATE) {
			if (i != 1 && e.old != previous.state)
				return -1;
			previous = e;
			if (i == 3 ? !e.below : !e.completed)
				return -1;
			if (e.completed && (event(&o, (struct event){ .kind = AUTHORIZED }) || attach(&o)))
				return -1;
		}
	}
	if (pop(&e) || o.generation != 2 || o.attached != 2 || o.detached != 1)
		return -1;
	detach(&o);
	if (event(&o, (struct event){ .kind = PAIR_KEYS, .station = 1 }) ||
	    event(&o, previous) || event(&o, (struct event){ .kind = AUTHORIZED }) || !o.pending ||
	    event(&o, (struct event){ .kind = DISCONNECT, .station = 1 }) || o.pending ||
	    !attach(&o) || o.attached != 2 || o.detached != 2)
		return -1;
	puts("lkl-wifi: shim ok radios=0 selector=4 ordered=7 attaches=2 stale=0");
	return 0;
}

static int run_owner(struct owner *o)
{
	char line[32];
	size_t len = 0;
	bool rekeying = false;
	while (!failed && !stopping) {
		struct event e;
		while (pop(&e))
			if (event(o, e))
				return -1;
		if (o->pending && !cancelled()) {
			int up = carrier();
			if (up < 0)
				return -1;
			if (up) {
				int err = attach(o);
				if (err && !cancelled())
					return -1;
				if (mode == FRAMES_ONLY)
					return err;
				if (err)
					detach(o);
			}
		}
		struct pollfd fds[] = { { wake, POLLIN, 0 }, { mode == FRAMES_ONLY ? -1 : 0, POLLIN, 0 } };
		int n = poll(fds, 2, 100);
		if (n < 0 && errno == EINTR)
			continue;
		if (n < 0)
			return -1;
		if (fds[0].revents) {
			eventfd_t value;
			if (eventfd_read(wake, &value))
				return -1;
			continue;
		}
		if (rekeying && (!o->active || carrier() != 1))
			return -1;
		if (!fds[1].revents)
			continue;
		char ch;
		if (read(0, &ch, 1) != 1 || len == sizeof(line)-1)
			return -1;
		if (ch != '\n') {
			line[len++] = ch;
			continue;
		}
		line[len] = 0;
		len = 0;
		if (!strcmp(line, "q"))
			return 0;
		if (mode != RECONNECT)
			return -1;
		int op = !strcmp(line, "gtk") ? GTK : !strcmp(line, "ptk") ? PTK :
			 !strcmp(line, "loss") ? LOSS : !strcmp(line, "resume") ? RESUME : 0;
		if (!op || (op == RESUME ? !o->down : !o->active) || send_command(op))
			return -1;
		rekeying = op == GTK || op == PTK;
		o->down = op == LOSS;
	}
	return failed ? -1 : 0;
}

static int wireless(void)
{
	struct owner o = {0};
	char value[16];
	reset_pump(&o.p);
	strcpy(radios.ap, "wlan0");
	strcpy(radios.sta, "wlan1");
	if (lkl_mount_fs("sysfs") < 0 ||
	    read_value("/sysfs/module/mac80211/parameters/beacon_loss_count", value, sizeof(value)) ||
	    strcmp(value, HWSIM_BEACONS) ||
	    read_value("/sysfs/module/mac80211/parameters/probe_wait_ms", value, sizeof(value)) ||
	    strcmp(value, HWSIM_PROBE_MS) ||
	    identify(radios.ap, 0, &radios.ap_index, radios.bssid) ||
	    identify(radios.sta, 1, &radios.sta_index, radios.mac) ||
	    radios.ap_index == radios.sta_index || !memcmp(radios.mac, radios.bssid, ETH_ALEN))
		return -1;
	strcpy(o.p.nic.name, radios.sta);
	o.p.nic.index = radios.sta_index;
	int fd = lkl_sys_socket(AF_INET, SOCK_DGRAM, 0);
	if (fd < 0)
		return -1;
	int err = configure(&o.p, fd);
	if (!err)
		err = features(&o.p, fd, true);
	if (lkl_sys_close(fd) || err || no_addresses(&o.p))
		return -1;
	radios.command = lkl_sys_eventfd2(0, LKL_O_NONBLOCK);
	if (radios.command < 0)
		return -1;
	pthread_t thread;
	if (pthread_create(&thread, NULL, wifi_supplicant, &radios)) {
		lkl_sys_close(radios.command);
		return -1;
	}
	err = run_owner(&o);
	detach(&o);
	if (!loop_done && send_command(STOP)) {
		/* Use the observer only if the command wakeup failed. Otherwise
		 * it could close the eventfd just before the stop write.
		 */
		shutdown_requested = true;
		failed = true;
	}
	void *result;
	if (pthread_join(thread, &result))
		_Exit(1);
	return err || result || failed || !wifi_map_empty();
}

static void discard(const char *s, int len) {}

int main(int argc, char **argv)
{
	setbuf(stdout, NULL);
	if (getenv("NLCB") || getenv("NLDBG")) {
		puts("lkl-wifi: unsafe libnl environment");
		return 1;
	}
	if (argc == 2 && !strcmp(argv[1], "--selftest"))
		mode = SELFTEST;
	else if (argc >= 2 && !strcmp(argv[1], "hwsim")) {
		if (argc == 2 || (argc == 3 && !strcmp(argv[2], "transition"))) {
			mode = FRAMES_ONLY;
			radios.transition = argc == 3;
		} else if (argc == 4) {
			char *end;
			unsigned long n = strtoul(argv[3], &end, 10);
			if (!*argv[3] || *end || n > UINT32_MAX)
				return 1;
			seed = n;
			if (!strcmp(argv[2], "dhcp"))
				mode = DHCP_ONLY;
			else if (!strcmp(argv[2], "reconnect"))
				mode = RECONNECT;
			else if (!strcmp(argv[2], "kill"))
				mode = KILL;
			else
				return 1;
		} else
			return 1;
	} else
		return 1;
	sigemptyset(&signals);
	sigaddset(&signals, SIGINT);
	sigaddset(&signals, SIGTERM);
	sigaddset(&signals, SIGHUP);
	if (pthread_sigmask(SIG_BLOCK, &signals, NULL))
		return 1;
	wake = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
	if (wake < 0)
		return 1;
	int err = 1;
	pthread_t waiter;
	if (pthread_create(&waiter, NULL, wait_signal, NULL))
		goto out;
	lkl_host_ops.print = discard;
	uint8_t random;
	if (wifi_random(&random, 1) || lkl_init(&lkl_host_ops))
		goto done;
	if (!lkl_start_kernel(mode == SELFTEST ? "mem=128M ip=off" :
			      "mem=128M ip=off mac80211_hwsim.radios=2 "
			      "mac80211.beacon_loss_count=" HWSIM_BEACONS
			      " mac80211.probe_wait_ms=" HWSIM_PROBE_MS)) {
		err = mode == SELFTEST ? selftest() : wireless();
		if (lkl_sys_halt())
			err = 1;
	}
	lkl_cleanup();
done:
	if (!stopping && pthread_kill(waiter, SIGTERM))
		failed = true;
	join_thread(waiter);
out:
	if (close(wake) || failed || err)
		return puts("lkl-wifi: failed"), 1;
	puts("lkl-wifi: map=empty halted=1");
	return !!ferror(stdout);
}
