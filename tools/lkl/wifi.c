// SPDX-License-Identifier: GPL-2.0-only
/* One host owner sequences attachment, traffic and last close. The WPA
 * thread runs both radios and owns the descriptor map. */
#define _GNU_SOURCE
#include "pump.h"
#include "wifi.h"
#include <sys/random.h>

#define BOOT_LINE 128
#define BASE_BOOT "mem=128M ip=off"
/* Only the simulated radios can tolerate long gaps in simulated airtime.
 * 35000 * 100 TU fits usecs_to_jiffies(u32). The separate 30 s idle
 * monitor can still probe, so allow a delayed nullfunc TX status too.
 * Explicit deauthentication still takes effect immediately. */
#define HWSIM_BEACONS "35000"
#define HWSIM_PROBE_MS "3600000"
static struct radios radios;
static sigset_t signals;
static int wake = -1;
int wifi_stop_fd = -1;
static char first[64];
static _Atomic(const char *) device_reason;
static atomic_bool failed, stopping, loop_done, shutdown_requested, finishing;
/* A signal and an error can race. Publish only the first terminal reason. */
static atomic_flag reported = ATOMIC_FLAG_INIT;
static const char program[] = "lkl-wifi";

int wifi_cancel(void)
{
	return failed || stopping;
}

static void interrupt_input(void)
{
	if (wifi_stop_fd >= 0)
		(void)signal_eventfd(wifi_stop_fd, 1, true);
}

int wifi_stopping(void)
{
	return stopping;
}

int wifi_shutdown(void)
{
	return shutdown_requested;
}
static atomic_uint losses;
static unsigned handled;
static struct event queue[128];
static unsigned head, count;
static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;

/* Only constant labels and errno names cross the diagnostic boundary. */
static int latch(const char *name, const char *step, const char *reason)
{
	bool already_reported = atomic_flag_test_and_set(&reported);
	failed = true;
	if (already_reported)
		return -1;
	if (step)
		snprintf(first, sizeof(first), "%s (%s)", step, reason);
	else
		snprintf(first, sizeof(first), "device-error %s", reason);
	interrupt_input();
	if (step)
		printf("%s: FAIL %s\n", name, first);
	if (wake >= 0)
		(void)signal_eventfd(wake, 1, true);
	return -1;
}

void wifi_device_error(const char *reason)
{
	/* A reset during unwind still changes the owner's stop instructions. */
	const char *expected = NULL;
	if (!atomic_compare_exchange_strong(&device_reason, &expected, reason))
		return;
	latch(program, NULL, reason);
	if (radios.mode != SELFTEST)
		printf("%s%s: device-error %s\n", radios.console ? "\n" : "", program, reason);
}

const char *wifi_device_reason(void)
{
	return device_reason;
}

int wifi_fail(const char *step, const char *reason)
{
	return latch(program, step, reason);
}

static int wifi_errno(const char *step, int err)
{
	return wifi_fail(step, errno_name(err));
}

static void notify(void)
{
	if (signal_eventfd(wake, 1, true))
		wifi_fail("owner", "notification");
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
	bool full = count == COUNT(queue);
	if (!full)
		queue[(head + count++) % COUNT(queue)] = e;
	pthread_mutex_unlock(&lock);
	if (full)
		wifi_fail("owner", "event queue full");
	else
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
	int err = wait_signals(&signals);
	if (err)
		wifi_errno("sigwait", err);
	else if (!finishing) {
		/* Claim the reason before waking a cancelled reader. */
		atomic_flag_test_and_set(&reported);
		stopping = true;
		interrupt_input();
		puts(radios.prompt ? "\nlkl-wifi: interrupted" : "lkl-wifi: interrupted");
		notify();
	}
	return NULL;
}

int wifi_random(void *buf, size_t n)
{
	if (getrandom(buf, n, 0) == (ssize_t)n)
		return 0;
	return wifi_fail("random", "incomplete getrandom");
}

static int check_phy(const char *name, int phy)
{
	char path[96], value[16];
	snprintf(path, sizeof(path), "/sysfs/class/net/%s/phy80211/index", name);
	if (read_value(path, value, sizeof(value)) || value[0] != '0'+phy || value[1])
		return wifi_fail("radio", "unexpected wiphy");
	return 0;
}

static int probe(int tx, int rx, int index, const uint8_t *dst, const uint8_t *src,
		 int seq, const char **step)
{
	uint8_t data[64], buf[ETH_FRAME_LEN];
	memset(data, 0xa5, sizeof(data));
	memcpy(data, dst, ETH_ALEN);
	memcpy(data+6, src, ETH_ALEN);
	data[12] = 0x88;
	data[13] = 0xb5;
	data[14] = seq;
	*step = "frames send";
	int sent = lkl_sys_send(tx, data, sizeof(data), 0);
	if (sent != sizeof(data))
		return sent < 0 ? sent : -EIO;
	while (!cancelled()) {
		struct lkl_pollfd pfd = { rx, POLLIN, 0 };
		*step = "frames poll";
		int n = lkl_sys_poll(&pfd, 1, 100);
		if (!n || n == -EINTR)
			continue;
		if (n < 0 || !(pfd.revents & POLLIN))
			return n < 0 ? n : -EIO;
		struct sockaddr_ll from = {0};
		int len = sizeof(from);
		*step = "frames receive";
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
	int a = packet_socket(radios.ap_index, false);
	if (a < 0)
		return wifi_errno("frames AP socket", a);
	int s = packet_socket(radios.sta_index, false);
	const char *step = "frames station socket";
	int err = s < 0 ? s : probe(s, a, radios.ap_index, radios.bssid, radios.mac, 1, &step);
	if (!err)
		err = probe(a, s, radios.sta_index, radios.mac, radios.bssid, 2, &step);
	if (!err)
		err = probe(a, s, radios.sta_index, group, radios.bssid, 3, &step);
	int ap_close = lkl_sys_close(a);
	int sta_close = s >= 0 ? lkl_sys_close(s) : 0;
	if (err == -ECANCELED)
		return err;
	if (err)
		return wifi_errno(step, err);
	if (ap_close || sta_close)
		return wifi_errno("frames close", ap_close ? ap_close : sta_close);
	puts("lkl-wifi: frames sta-ap=1 ap-sta=1 broadcast=1");
	return 0;
}

/* A link loss cancels both the preflight and the exchange. A signal or
 * an earlier failure already supplies its own reason. */
static bool frames_lost(int err, bool failed_run, bool stopping_run)
{
	return err == -ECANCELED && !failed_run && !stopping_run;
}

struct owner {
	struct pump p;
	pthread_t server;
	unsigned generation, gtk, ptk, attached, detached;
	enum { NO_KEYS, PAIRWISE, GROUP } keys;
	enum command outstanding;
	bool command_read;
	int initialized, serving, workers, active, pending, completed, four, group, down, fake;
};

static bool rekeying(const struct owner *o)
{
	return o->outstanding == GTK || o->outstanding == PTK;
}

static void detach(struct owner *o)
{
	struct pump *p = &o->p;
	if (radios.console)
		wifi_client_close();
	o->keys = NO_KEYS;
	o->pending = o->completed = o->four = o->group = 0;
	if (o->active)
		o->detached++;
	o->active = 0;
	if (o->fake)
		return;
	if (o->workers || o->serving)
		stop_workers(p);
	join_workers(p, o->workers);
	if (o->serving)
		join_thread(p, o->server);
	if (o->workers)
		printf("lkl-wifi: joined=%d tx=%lu rx=%lu\n", o->workers,
		       atomic_load(&p->workers[TAP].forwarded),
		       atomic_load(&p->workers[PACKET].forwarded));
	cleanup_fds(p);
	o->serving = o->workers = 0;
}

static int carrier(void)
{
	char path[96], value[8];
	snprintf(path, sizeof(path), "/sysfs/class/net/%s/carrier", radios.sta);
	int err = read_value(path, value, sizeof(value));
	if (err)
		return err;
	if (!strcmp(value, "1"))
		return 1;
	if (!strcmp(value, "0"))
		return 0;
	return -EPROTO;
}

static int require_carrier(const char *step)
{
	int up = carrier();
	if (up < 0)
		return wifi_errno("carrier", up);
	return up ? 0 : wifi_fail(step, "lost carrier");
}

static int check_link(struct pump *p)
{
	uint8_t mac[ETH_ALEN];
	int index;
	int fd = lkl_sys_socket(AF_INET, SOCK_DGRAM, 0);
	if (fd < 0)
		return failure(p, "link socket", fd);
	int err = nic_identity(fd, radios.sta, &index, mac);
	if (!err && (index != p->nic.index || memcmp(mac, p->nic.mac, ETH_ALEN)))
		err = -ENODEV;
	if (!err)
		err = features(p, fd, true);
	int closed = lkl_sys_close(fd);
	if (err || closed)
		return failure(p, "link identity or features", err ? err : closed);
	err = no_addresses(p);
	if (err && err != -ECANCELED)
		return failure(p, "station addresses", err);
	return err;
}

static void reset_pump(struct pump *p)
{
	struct nic nic = p->nic;
	pump_init(p, program);
	p->nic = nic;
	p->fatal = latch;
	p->owner_wakes_on_failure = true;
	p->cancel = cancelled;
}

/* A spontaneous rekey queued before the reader runs cannot acknowledge
 * a request that is still in the eventfd. */
static void acknowledge(struct owner *o, enum command op)
{
	if (o->command_read && o->outstanding == op) {
		o->outstanding = NO_COMMAND;
		o->command_read = false;
	}
}

/* Serialize the nonblocking write with LOOP_EXIT, after which the loop
 * closes its command fd. STOP needs no delivery to a loop that has exited. */
static int write_command(enum command op)
{
	pthread_mutex_lock(&lock);
	int err = 0;
	if (!loop_done)
		err = signal_eventfd(radios.command_fd, op, false);
	else if (op != STOP)
		err = -ESHUTDOWN;
	pthread_mutex_unlock(&lock);
	return err;
}

static int submit(struct owner *o, enum command op)
{
	if (o->outstanding != NO_COMMAND) {
		puts("lkl-wifi: busy");
		return 1;
	}
	if (op == RESUME ? !o->down : !o->active)
		return wifi_fail("command", "wrong link state");
	int err = write_command(op);
	if (err == -ESHUTDOWN)
		return wifi_fail("supplicant", "early exit");
	if (err)
		return wifi_errno("command write", err);
	o->outstanding = op;
	return 0;
}

/* A refresh can begin while the initial authorization waits for carrier.
 * Leave the keys and pending attach intact until its COMPLETED event. */
enum { ATTACH_DEFERRED = 1 };

static int attach(struct owner *o)
{
	struct pump *p = &o->p;
	if (!o->pending || !o->completed || o->keys == NO_KEYS || o->active)
		return -ECANCELED;
	if (o->group || o->four || o->keys == GROUP)
		return ATTACH_DEFERRED;
	if (!o->fake) {
		reset_pump(p);
		if (cancelled())
			return -ECANCELED;
		int err = check_link(p);
		if (err)
			return err;
		if (radios.mode == FRAMES_ONLY)
			return frames();
		if (radios.simulated && !o->initialized && (err = wifi_ap_init(&radios)))
			return wifi_errno("AP network setup", err);
		o->initialized = 1;
		p->stop_fd[TAP] = eventfd(0, EFD_NONBLOCK);
		if (p->stop_fd[TAP] < 0)
			return failure(p, "TAP stop fd", errno);
		p->stop_fd[PACKET] = lkl_sys_eventfd2(0, LKL_O_NONBLOCK);
		if (p->stop_fd[PACKET] < 0)
			return failure(p, "packet stop fd", p->stop_fd[PACKET]);
		if ((err = bind_packet(p)))
			return failure(p, "packet bind", err);
		if (radios.simulated) {
			/* Install both capture sockets before TAP can emit its first Discover. */
			if ((err = wifi_ap_start(p)))
				return err;
			err = pthread_create(&o->server, NULL, wifi_serve, NULL);
			if (err) {
				(void)wifi_ap_close(); /* Preserve the launch error. */
				return wifi_errno("server thread", err);
			}
			o->serving = 1;
		}
		if (cancelled())
			return -ECANCELED;
		if ((err = open_tap(p)))
			return failure(p, "open TAP", err);
		if (memcmp(p->tap.ifr_hwaddr.sa_data, radios.mac, ETH_ALEN))
			return wifi_fail("TAP", "identity mismatch");
		printf("lkl-wifi: tap=%s mac=%02x:%02x:%02x:**:**:%02x addresses=none aggregation=off\n",
		       p->tap.ifr_name, radios.mac[0], radios.mac[1], radios.mac[2], radios.mac[5]);
		err = wait_tap(p);
		if (cancelled())
			return -ECANCELED;
		if (err)
			return failure(p, "TAP readiness", err);
		if (require_carrier("attach"))
			return -EIO;
		o->workers = start_workers(p);
		if (o->workers != END_COUNT)
			return -EIO; /* start_workers reported the failure. */
	}
	o->pending = o->down = 0;
	o->keys = NO_KEYS;
	o->active = 1;
	acknowledge(o, RESUME);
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
		if (rekeying(o))
			return wifi_fail("rekey", "link lost");
	} else if (e.kind == COMMAND_READ) {
		o->command_read = true;
	} else if (e.kind == DISABLED) {
		if (o->active || o->pending || o->serving || o->workers)
			return wifi_fail("disable", "still attached");
		o->down = 1;
		acknowledge(o, LOSS);
		puts("lkl-wifi: down");
	} else if (e.kind == TEMP_DISABLED) {
		if (o->fake)
			return -EACCES;
		puts("lkl-wifi: auth failed");
		return wifi_fail("authentication", "auth failed");
	} else if (e.kind == LOOP_EXIT) {
		return wifi_fail("supplicant", "early exit");
	} else if (e.kind == AUTHORIZED) {
		if (!o->completed || o->keys == NO_KEYS || o->active)
			return wifi_fail("authorize", "unexpected state");
		o->pending = 1;
	} else if (e.station && (e.kind == PAIR_KEYS || e.kind == GROUP_KEYS)) {
		o->keys = e.kind == PAIR_KEYS ? PAIRWISE : GROUP;
	} else if (e.station && e.kind == STATE) {
		o->four |= e.four_way;
		o->group |= e.group;
		if (!e.completed)
			return 0;
		if (!o->active) {
			if (o->completed && o->group && o->keys == GROUP)
				o->keys = PAIRWISE;
			if (o->keys != PAIRWISE)
				return wifi_fail("association", "missing pairwise keys");
			if (!o->completed)
				o->generation++;
		} else {
			if (o->four && o->keys == PAIRWISE) {
				o->ptk++;
				acknowledge(o, PTK);
			} else if (!o->four && o->group && o->keys == GROUP) {
				o->gtk++;
				acknowledge(o, GTK);
			} else {
				return wifi_fail("rekey", "unexpected handshake");
			}
			if (require_carrier("rekey"))
				return -EIO;
			printf("lkl-wifi: rekeys=%u gtk=%u ptk=%u generation=%u\n",
			       o->gtk+o->ptk, o->gtk, o->ptk, o->generation);
			o->keys = NO_KEYS;
		}
		o->completed = 1;
		o->group = o->four = 0;
	}
	return 0;
}

static int test_commands(void)
{
	struct owner o = { .active = 1 };
	reset_pump(&o.p);
	int fd = radios.command_fd = lkl_sys_eventfd2(0, LKL_O_NONBLOCK);
	if (fd < 0)
		return wifi_errno("selftest eventfd", fd);
	uint64_t bits;
	int err = submit(&o, GTK) || submit(&o, PTK) != 1 ||
		  lkl_sys_read(fd, (char *)&bits, sizeof(bits)) != sizeof(bits) || bits != GTK;
	acknowledge(&o, GTK); /* A completion queued before COMMAND_READ is stale. */
	err |= o.outstanding != GTK || event(&o, (struct event){ .kind = COMMAND_READ });
	acknowledge(&o, PTK);
	err |= o.outstanding != GTK;
	acknowledge(&o, GTK);
	err |= o.outstanding != NO_COMMAND || o.command_read || submit(&o, PTK) ||
	       lkl_sys_read(fd, (char *)&bits, sizeof(bits)) != sizeof(bits) || bits != PTK;
	if (lkl_sys_close(fd) || err)
		return wifi_fail("selftest", "overlapping commands");
	loop_done = true;
	err = write_command(GTK);
	int stop_err = write_command(STOP);
	loop_done = false;
	if (err != -ESHUTDOWN || stop_err)
		return wifi_fail("selftest", "command after loop exit");
	return 0;
}

static int test_pending_rekeys(void)
{
	struct owner o = { .fake = 1, .completed = 1, .pending = 1, .keys = PAIRWISE, .generation = 1 };
	/* Even without the group state, the key notification precludes attach. */
	o.keys = GROUP;
	if (attach(&o) != ATTACH_DEFERRED)
		return wifi_fail("selftest", "group keys before completion");
	o.keys = PAIRWISE;
	struct event refresh[] = {
		{ .kind = STATE, .station = 1, .group = 1 },
		{ .kind = GROUP_KEYS, .station = 1 },
		{ .kind = STATE, .station = 1, .completed = 1 },
		{ .kind = STATE, .station = 1, .four_way = 1 },
		{ .kind = PAIR_KEYS, .station = 1 },
		{ .kind = STATE, .station = 1, .completed = 1 },
	};
	for (size_t i = 0; i < COUNT(refresh); i++)
		wifi_event(refresh[i]);
	for (size_t i = 0; i < COUNT(refresh); i++) {
		struct event e;
		if (!pop(&e) || e.kind != refresh[i].kind)
			return wifi_fail("selftest", "rekey event order");
		if (event(&o, e))
			return -EIO;
		if (!e.completed && attach(&o) != ATTACH_DEFERRED)
			return wifi_fail("selftest", "mid-handshake attachment");
		if (e.completed && (o.generation != 1 || o.keys != PAIRWISE))
			return wifi_fail("selftest", "rekey changed association");
	}
	if (attach(&o) || o.attached != 1 || o.generation != 1 || o.gtk || o.ptk)
		return wifi_fail("selftest", "attachment after rekey");
	return 0;
}

static int parse_mode(struct radios *r, int argc, char **argv)
{
	static const struct wifi_target card = { "0000:00:14.3", "iwlwifi", 0x7a70, false };
	static const struct wifi_target order = { "0000:00:03.0", "igb", 0x10c9, true };
	*r = (struct radios){ .fixture = PSK };
	if (argc == 2 && !strcmp(argv[1], "--selftest")) {
		r->mode = SELFTEST;
		return 0;
	}
	if (argc == 3 && !strcmp(argv[1], "--scan-secret")) {
		if (strlen(argv[2]) != 8 || strspn(argv[2], "0123456789abcdef") != 8)
			return -1;
		r->id = strtoul(argv[2], NULL, 16);
		r->mode = AUDIT;
		return 0;
	}
	if (argc == 3 && !strcmp(argv[1], "igb-order")) {
		size_t n = strlen(argv[2]);
		if (!n || n > 48 || strspn(argv[2], "abcdefghijklmnopqrstuvwxyz-") != n)
			return -1;
		r->manifest = argv[2];
		r->target = &order;
		if (!strcmp(argv[2], "wrong-device"))
			r->inject = INJECT_WRONG_DEVICE;
		else if (!strcmp(argv[2], "device-error"))
			r->inject = INJECT_RESET;
		else if (!strcmp(argv[2], "late-device-error"))
			r->inject = INJECT_LATE_RESET;
		return 0;
	}
	if (argc >= 2 && !strcmp(argv[1], "hwsim")) {
		r->simulated = 1;
		argc--;
		argv++;
		if (argc == 1 || (argc == 2 && !strcmp(argv[1], "transition"))) {
			r->mode = FRAMES_ONLY;
			r->transition = argc == 2;
			return 0;
		}
		if (argc == 3 && !strcmp(argv[1], "prompt")) {
			static const char *const cases[] = {
				"psk", "twin", "open", "sae-only", "8021x-only", "tkip-only"
			};
			for (int i = 0; i < COUNT(cases); i++) {
				if (strcmp(argv[2], cases[i]))
					continue;
				r->fixture = i;
				r->prompt = r->console = 1;
				r->third = i == PSK || i == TWIN;
				r->server = htonl(AP_ADDR);
				return 0;
			}
			return -1;
		}
		if (argc == 3 && (!strcmp(argv[1], "dhcp") || !strcmp(argv[1], "kill") ||
				  !strcmp(argv[1], "reconnect"))) {
			char *end;
			unsigned long n = strtoul(argv[2], &end, 10);
			if (!*argv[2] || *end || n > UINT32_MAX)
				return -1;
			r->seed = n;
			if (!strcmp(argv[1], "kill"))
				r->mode = KILL;
			else if (!strcmp(argv[1], "reconnect"))
				r->mode = RECONNECT;
			return 0;
		}
		if (argc == 4 && !strcmp(argv[1], "scan") && !strcmp(argv[2], "--verbose")) {
			if (!strcmp(argv[3], "failure"))
				r->inject = INJECT_SCAN_FAILURE;
			else if (!strcmp(argv[3], "late-failure"))
				r->inject = INJECT_SCAN_RESET;
			else
				return -1;
			argc--;
		} else if (argc == 4 && !strcmp(argv[1], "join") && !strcmp(argv[3], "early-q")) {
			r->inject = INJECT_HOLD_JOIN;
			argc--;
		}
	} else {
		r->target = &card;
		r->manifest = "wifi-fw.manifest";
	}
	if ((argc == 2 || (argc == 3 && !strcmp(argv[2], "--verbose"))) && !strcmp(argv[1], "scan")) {
		r->scan = 1;
		r->third = r->simulated;
		r->verbose = argc == 3;
		return 0;
	}
	if (argc == 3 && !strcmp(argv[1], "join") &&
	    inet_pton(AF_INET, argv[2], &r->server) == 1 &&
	    (!r->simulated || r->server == htonl(AP_ADDR))) {
		r->console = 1;
		r->prompt = !r->simulated;
		return 0;
	}
	return -1;
}

static const char *boot_line(const struct radios *r, char line[BOOT_LINE])
{
	if (r->target) {
		snprintf(line, BOOT_LINE, BASE_BOOT "%s lkl_pci=vfio-noiommu0@%s",
			 real_card(r) ? " iwlwifi.fw_restart=0" : "", r->target->bdf);
	} else if (r->simulated) {
		snprintf(line, BOOT_LINE, BASE_BOOT " mac80211.beacon_loss_count=" HWSIM_BEACONS
			 " mac80211.probe_wait_ms=" HWSIM_PROBE_MS " mac80211_hwsim.radios=%d",
			 r->third ? 3 : 2);
	} else {
		return BASE_BOOT;
	}
	return line;
}

static int count_args(char **argv)
{
	int argc = 0;
	while (argv[argc])
		argc++;
	return argc;
}

static int test_modes(void)
{
	struct {
		char *argv[5];
		int scan, verbose, prompt;
	} real[] = {
		{{"wifi", "scan"}, 1, 0, 0},
		{{"wifi", "scan", "--verbose"}, 1, 1, 0},
		{{"wifi", "join", "192.0.2.1"}, 0, 0, 1},
	};
	char *mixed[][6] = {
		{"wifi", "hwsim", "igb-order", "ok"}, {"wifi", "scan", "hwsim"},
		{"wifi", "join", "192.0.2.1", "--verbose"}, {"wifi", "hwsim", "join", "10.0.0.1"},
		{"wifi", "scan", "--verbose", "failure"}, {"wifi", "prompt", "psk"},
		{"wifi", "scan", "--verbose", "late-failure"}, {"wifi", "join", "192.0.2.1", "early-q"},
		{"wifi", "--scan-secret", "c0ffee4"}, {"wifi", "--scan-secret", "C0FFEE42"},
	};
	struct radios r;
	char line[BOOT_LINE];
	for (size_t i = 0; i < COUNT(real); i++) {
		if (parse_mode(&r, count_args(real[i].argv), real[i].argv) ||
		    r.mode != NORMAL || r.simulated || !real_card(&r) || r.third || r.transition ||
		    r.inject != INJECT_NONE || r.fixture != PSK || r.scan != real[i].scan ||
		    r.verbose != real[i].verbose || r.prompt != real[i].prompt || r.console != r.prompt ||
		    r.target->id != 0x7a70 || strcmp(r.target->driver, "iwlwifi") ||
		    strcmp(boot_line(&r, line),
			   BASE_BOOT " iwlwifi.fw_restart=0 lkl_pci=vfio-noiommu0@0000:00:14.3"))
			return -1;
	}
	char *order[] = {"wifi", "igb-order", "ok", NULL};
	if (parse_mode(&r, count_args(order), order) || !r.target || real_card(&r) ||
	    r.simulated || r.inject != INJECT_NONE || r.target->id != 0x10c9 ||
	    strcmp(r.target->driver, "igb") || !r.manifest || strcmp(r.manifest, "ok") ||
	    strcmp(boot_line(&r, line), BASE_BOOT " lkl_pci=vfio-noiommu0@0000:00:03.0"))
		return -1;
	char *audit[] = {"wifi", "--scan-secret", "c0ffee42", NULL};
	if (parse_mode(&r, count_args(audit), audit) || r.mode != AUDIT || r.id != 0xc0ffee42 ||
	    r.target || strcmp(boot_line(&r, line), BASE_BOOT))
		return -1;
	for (size_t i = 0; i < COUNT(mixed); i++) {
		if (!parse_mode(&r, count_args(mixed[i]), mixed[i]))
			return -1;
	}
	return 0;
}

static int selftest(void)
{
	if (!frames_lost(-ECANCELED, false, false) || frames_lost(-ECANCELED, true, false) ||
	    frames_lost(-ECANCELED, false, true) || frames_lost(0, false, false))
		return wifi_fail("selftest", "frame cancellation");
	if (strcmp(errno_name(-EIO), "EIO") || strcmp(errno_name(100000), "unknown errno"))
		return wifi_fail("selftest", "errno names");
	if (test_modes())
		return wifi_fail("selftest", "real configuration");
	eventfd_t notices;
	int probe_error = wifi_probe_test();
	int console_error = wifi_console_test();
	int bad = !failed || !wifi_cancel() || strcmp(first, "device-error firmware-release") ||
		  !device_reason || strcmp(device_reason, "firmware-release") ||
		  eventfd_read(wake, &notices) || notices != 1 ||
		  eventfd_read(wifi_stop_fd, &notices) || notices != 1;
	/* The selftest has no driver or pump threads. Never reset a real fault. */
	failed = false;
	*first = 0;
	device_reason = NULL;
	atomic_flag_clear(&reported);
	if (probe_error)
		return wifi_fail("selftest", "probe");
	if (console_error)
		return wifi_fail("selftest", "console summary or VT");
	if (bad)
		return wifi_fail("selftest", "device latch or wake");
	puts("lkl-wifi: real defaults=1 latch=first vt-checks=ok");
	if (wifi_shim_test())
		return wifi_fail("selftest", "descriptor shim");
	if (wifi_wpa_test())
		return -EIO;
	if (test_commands())
		return -EIO;
	struct owner o = { .fake = 1 };
	reset_pump(&o.p);
	struct event e, previous = {0};
	enum event_kind expected[] = {PAIR_KEYS, STATE, DISCONNECT, STATE, PAIR_KEYS, STATE, TEMP_DISABLED};
	for (int i = 0; i < (int)COUNT(expected); i++) {
		if (!pop(&e) || !e.station || e.kind != expected[i])
			return wifi_fail("selftest", "event order");
		if (i == 6) {
			if (!event(&o, e))
				return wifi_fail("selftest", "temporary disable accepted");
			break;
		}
		if (event(&o, e))
			return -EIO;
		if (e.kind == STATE) {
			if (i != 1 && e.old != previous.state)
				return wifi_fail("selftest", "previous state");
			previous = e;
			if (i == 3 ? !e.below : !e.completed)
				return wifi_fail("selftest", "completion state");
			if (e.completed) {
				if (event(&o, (struct event){ .kind = AUTHORIZED }))
					return -EIO;
				if (attach(&o))
					return wifi_fail("selftest", "authorized attachment");
			}
		}
	}
	if (pop(&e) || o.generation != 2 || o.attached != 2 || o.detached != 1)
		return wifi_fail("selftest", "attachment counts");
	if (test_pending_rekeys())
		return -EIO;
	detach(&o);
	if (event(&o, (struct event){ .kind = PAIR_KEYS, .station = 1 }) ||
	    event(&o, previous) || event(&o, (struct event){ .kind = AUTHORIZED }) || !o.pending ||
	    event(&o, (struct event){ .kind = DISCONNECT, .station = 1 }) || o.pending ||
	    !attach(&o) || o.attached != 2 || o.detached != 2)
		return wifi_fail("selftest", "stale attachment");
	puts("lkl-wifi: shim ok radios=0 psk=3 busy=1 ordered=7 attaches=2 stale=0");
	return 0;
}

static int run_owner(struct owner *o)
{
	/* Do not race the supplicant for either credential or its fixture page. */
	bool commands_ready = !radios.prompt;
	char line[32];
	size_t len = 0;
	static const struct { const char *text; enum command op; } commands[] = {
		{ "gtk", GTK }, { "ptk", PTK }, { "loss", LOSS }, { "resume", RESUME }
	};
	while (!failed && !stopping) {
		struct event e;
		while (pop(&e)) {
			if (e.kind == PROMPT_DONE)
				commands_ready = true;
			if (e.kind == SCANNED && radios.scan)
				return 0;
			if (event(o, e))
				return -EIO;
		}
		if (o->pending && !cancelled()) {
			int up = carrier();
			if (up < 0)
				return wifi_errno("carrier", up);
			if (up) {
				int err = attach(o);
				if (radios.mode == FRAMES_ONLY && err != ATTACH_DEFERRED) {
					if (frames_lost(err, failed, stopping))
						return wifi_fail("frames", "link lost before proof");
					return err;
				}
				if (err < 0) {
					if (err != -ECANCELED)
						return err;
					if (!cancelled())
						return wifi_fail("attach", "unexpected state");
					detach(o);
				}
			}
		}
		if (radios.console && commands_ready) {
			int rc = wifi_client(&radios, wake, o->active);
			if (rc)
				return rc > 0 ? 0 : -1;
			continue;
		}
		struct pollfd fds[] = { { wake, POLLIN, 0 },
			{ radios.mode == FRAMES_ONLY || radios.scan || radios.console ? -1 : 0, POLLIN, 0 } };
		int n = poll(fds, 2, 100);
		if (n < 0 && errno == EINTR)
			continue;
		if (n < 0)
			return wifi_errno("owner poll", errno);
		if (fds[0].revents) {
			eventfd_t value;
			if (eventfd_read(wake, &value))
				return wifi_errno("owner wake", errno);
			continue;
		}
		if (rekeying(o)) {
			if (!o->active)
				return wifi_fail("rekey", "link lost");
			if (require_carrier("rekey"))
				return -EIO;
		}
		if (!fds[1].revents)
			continue;
		char ch;
		if (read(0, &ch, 1) != 1)
			return wifi_fail("command", "input closed");
		if (!ch || len == sizeof(line)-1)
			return wifi_fail("command", "invalid input");
		if (ch != '\n') {
			line[len++] = ch;
			continue;
		}
		line[len] = 0;
		len = 0;
		if (!strcmp(line, "q"))
			return 0;
		if (radios.mode != RECONNECT)
			return wifi_fail("command", "expected quit");
		size_t i = 0;
		while (i < COUNT(commands) && strcmp(line, commands[i].text))
			i++;
		if (i == COUNT(commands))
			return wifi_fail("command", "unknown request");
		if (submit(o, commands[i].op) < 0)
			return -EIO;
	}
	return -ECANCELED;
}

static int wireless(void)
{
	struct owner o = {0};
	char value[16];
	reset_pump(&o.p);
	if (lkl_mount_fs("sysfs") < 0)
		return wifi_fail("radio", "mount sysfs");
	if (!radios.simulated) {
		if (wifi_probe(&radios))
			return -1;
	} else {
		strcpy(radios.ap, "wlan0");
		strcpy(radios.sta, "wlan1");
		strcpy(radios.decoy, "wlan2");
		if (wifi_random(&radios.id, sizeof(radios.id)))
			return -1;
		if (radios.third && check_phy(radios.decoy, 2))
			return -1;
		if (read_value("/sysfs/module/mac80211/parameters/beacon_loss_count", value, sizeof(value)) ||
		    strcmp(value, HWSIM_BEACONS) ||
		    read_value("/sysfs/module/mac80211/parameters/probe_wait_ms", value, sizeof(value)) ||
		    strcmp(value, HWSIM_PROBE_MS))
			return wifi_fail("radio", "hwsim parameters");
		if (check_phy(radios.ap, 0) || check_phy(radios.sta, 1))
			return -ENODEV;
	}
	strcpy(o.p.nic.name, radios.sta);
	int fd = lkl_sys_socket(AF_INET, SOCK_DGRAM, 0);
	if (fd < 0)
		return wifi_errno("radio socket", fd);
	int err = radios.simulated ? nic_identity(fd, radios.ap, &radios.ap_index, radios.bssid) : 0;
	if (!err && radios.third) {
		uint8_t mac[6];
		err = nic_identity(fd, radios.decoy, &radios.decoy_index, mac);
	}
	if (!err)
		err = configure(&o.p, fd);
	if (!err)
		err = features(&o.p, fd, true);
	int closed = lkl_sys_close(fd);
	if (err || closed)
		failure(&o.p, "configure radios", err ? err : closed);
	/* Re-read rfkill even on a failed raise, after recording its errno. */
	if (real_card(&radios) && wifi_check_radio())
		return -1;
	if (err || closed)
		return -1;
	err = no_addresses(&o.p);
	if (err == -ECANCELED && (failed || stopping))
		return err;
	if (err)
		return failure(&o.p, "addresses after up", err);
	if (radios.target && radios.target->order_fixture) {
		while (!wifi_cancel()) {
			int up = carrier();
			if (up < 0)
				return wifi_errno("igb carrier", up);
			if (up) {
				puts("lkl-wifi: igb up carrier=1");
				return 0;
			}
			poll(NULL, 0, 100);
		}
		return -1;
	}
	radios.sta_index = o.p.nic.index;
	memcpy(radios.mac, o.p.nic.mac, ETH_ALEN);
	if (radios.simulated && (radios.ap_index == radios.sta_index || !memcmp(radios.mac, radios.bssid, ETH_ALEN)))
		return wifi_fail("radio", "duplicate identity");
	radios.command_fd = lkl_sys_eventfd2(0, LKL_O_NONBLOCK);
	if (radios.command_fd < 0)
		return wifi_errno("command eventfd", radios.command_fd);
	pthread_t thread;
	err = pthread_create(&thread, NULL, wifi_supplicant, &radios);
	if (err) {
		(void)lkl_sys_close(radios.command_fd); /* Preserve the launch error. */
		return wifi_errno("supplicant thread", err);
	}
	err = run_owner(&o);
	detach(&o);
	int stop_err = write_command(STOP);
	if (stop_err) {
		/* Wake the observer if the command fd is unavailable. */
		shutdown_requested = true;
		wifi_errno("stop command", stop_err);
	}
	void *result = join_thread(&o.p, thread);
	if (!wifi_map_empty())
		return wifi_fail("stop", "leaked descriptors");
	if (result)
		return -EIO; /* The supplicant reports its own failures. */
	return err;
}

int main(int argc, char **argv)
{
	setbuf(stdout, NULL);
	if (getenv("NLCB") || getenv("NLDBG")) {
		puts("lkl-wifi: unsafe libnl environment");
		return 1;
	}
	if (parse_mode(&radios, argc, argv)) {
		puts("lkl-wifi: invalid arguments");
		return 1;
	}
	if (radios.mode == AUDIT)
		return wifi_scan_secret(radios.id);
	if ((radios.console || radios.verbose) && wifi_vt())
		return 1;
	sigemptyset(&signals);
	sigaddset(&signals, SIGINT);
	sigaddset(&signals, SIGQUIT);
	sigaddset(&signals, SIGTSTP);
	sigaddset(&signals, SIGTTIN);
	sigaddset(&signals, SIGTTOU);
	sigaddset(&signals, SIGTERM);
	sigaddset(&signals, SIGHUP);
	int status = pthread_sigmask(SIG_BLOCK, &signals, NULL);
	if (status) {
		wifi_errno("signal mask", status);
		return 1;
	}
	wake = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
	wifi_stop_fd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
	if (wake < 0 || wifi_stop_fd < 0) {
		wifi_errno("owner eventfd", errno);
		return 1;
	}
	int err = 1;
	pthread_t waiter;
	status = pthread_create(&waiter, NULL, wait_signal, NULL);
	if (status) {
		wifi_errno("signal thread", status);
		goto out;
	}
	lkl_host_ops.print = wifi_print;
	wifi_init_output(&radios);
	if (wifi_cancel())
		goto done;
	uint8_t random;
	if (wifi_random(&random, 1))
		goto done;
	radios.rng_ready = 1;
	if (lkl_init(&lkl_host_ops)) {
		wifi_fail("LKL", "init");
		goto done;
	}
	bool pci = radios.target != NULL;
	char line[BOOT_LINE];
	if (pci && wifi_setup(&radios))
		goto cleanup;
	if (!lkl_start_kernel("%s", boot_line(&radios, line))) {
		puts("lkl-wifi: rng ready");
		err = radios.mode == SELFTEST ? selftest() : wireless();
		if (pci && wifi_unbind())
			err = 1;
		if (lkl_sys_halt())
			wifi_fail("LKL", "halt");
	} else {
		wifi_fail("LKL", "start");
	}
cleanup:
	if (pci)
		wifi_release();
	lkl_cleanup();
done:
	if (radios.verbose && wifi_diagnostics(&radios, true))
		err = 1;
	/* Distinguish the private wakeup from interruption before q or proof. */
	finishing = true;
	if (!stopping && (status = pthread_kill(waiter, SIGTERM)))
		wifi_errno("wake waiter", status);
	status = pthread_join(waiter, NULL);
	if (status) {
		wifi_errno("join waiter", status);
		_Exit(1);
	}
out:
	if (close(wifi_stop_fd))
		wifi_fail("owner", "close stop fd");
	wifi_stop_fd = -1;
	if (close(wake)) {
		wake = -1;
		wifi_fail("owner", "close wake fd");
	}
	/* Keep refusal and restore evidence visible in negative prompt fixtures. */
	bool refused = radios.prompt && radios.simulated && (failed || stopping || err);
	const char *reason = stopping ? "interrupted" : NULL;
	if ((radios.scan || radios.console) && !refused)
		wifi_summary(&radios, *first ? first : reason);
	if (failed || stopping || err)
		return 1;
	puts("lkl-wifi: map=empty halted=1");
	return !!ferror(stdout);
}
