// SPDX-License-Identifier: GPL-2.0-only
/* One host owner sequences attachment, traffic and last close. The WPA
 * thread runs both radios and owns the descriptor map. */
#define _GNU_SOURCE
#include "pump.h"
#include "wifi.h"
#include <sys/random.h>
#include <ctype.h>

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
static atomic_bool failed, stopping, loop_done, shutdown_requested, finishing;
/* A signal and an error can race. Publish only the first terminal reason. */
static atomic_flag reported = ATOMIC_FLAG_INIT;
static const char program[] = "lkl-wifi";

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
static int report_failure(const char *name, const char *step, const char *reason)
{
	failed = true;
	if (!atomic_flag_test_and_set(&reported)) {
		printf("%s: FAIL %s (%s)\n", name, step, reason);
		if (wake >= 0)
			(void)signal_eventfd(wake, 1, true); /* Owner also checks failed on poll timeout. */
	}
	return -1;
}

int wifi_fail(const char *step, const char *reason)
{
	return report_failure(program, step, reason);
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
		stopping = true;
		if (!atomic_flag_test_and_set(&reported))
			puts("lkl-wifi: interrupted");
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
	p->fatal = report_failure;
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
		if (mode == FRAMES_ONLY)
			return frames();
		if (!o->initialized && (err = wifi_ap_init(&radios, seed, mode == KILL)))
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
		/* Install both capture sockets before TAP can emit its first Discover. */
		if ((err = wifi_ap_start(p)))
			return err;
		err = pthread_create(&o->server, NULL, wifi_serve, NULL);
		if (err) {
			(void)wifi_ap_close(); /* Preserve the launch error. */
			return wifi_errno("server thread", err);
		}
		o->serving = 1;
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
		return wifi_fail("authentication", "temporarily disabled");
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

static bool fault_marker(const char *line, const char *marker)
{
	const char *p = strstr(line, marker);
	return p && (p == line || !isalnum((unsigned char)p[-1]));
}

static bool sensitive(const char *line)
{
	if (strcasestr(line, "ssid") || strcasestr(line, "psk") || strcasestr(line, "lumen-hwsim"))
		return true;
	int hex = 0;
	for (const char *p = line; *p; p++) {
		if (isxdigit((unsigned char)*p)) {
			if (++hex >= 12)
				return true;
		} else if (!strchr(":-. ", *p)) {
			hex = 0;
		}
	}
	return false;
}

/* LKL writes whole printk records. This WARN/BUG passthrough is hwsim-only.
 * WF3 must replace it with the §7 allowlist before using real radios. */
static void kernel_lines(const char *s, size_t len, void (*emit)(const char *, void *), void *ctx)
{
	while (len) {
		const char *end = memchr(s, '\n', len);
		size_t n = end ? (size_t)(end - s) : len;
		bool priority = n >= 3 && s[0] == '<' && s[1] >= '0' && s[1] <= '7' && s[2] == '>';
		char line[1024];
		bool withhold = !end || n >= sizeof(line) || memchr(s, 0, n);
		if (!withhold) {
			memcpy(line, s, n);
			line[n] = 0;
			bool warning = (priority && s[1] <= '4') ||
				       fault_marker(line, "BUG:") || fault_marker(line, "Oops");
			withhold = warning && sensitive(line);
			if (warning && !withhold)
				emit(line, ctx);
		}
		if (withhold) {
			char marker[] = "<?> withheld";
			if (priority)
				marker[1] = s[1];
			emit(marker, ctx);
		}
		if (!end)
			break;
		s = end + 1;
		len -= n + 1;
	}
}

static void print_line(const char *line, void *unused)
{
	printf("lkl-wifi: kernel %s\n", line);
}

static void kernel_print(const char *s, int len)
{
	if (mode != SELFTEST && len > 0)
		kernel_lines(s, len, print_line, NULL);
}

struct diagnostic_test {
	const char **next;
	bool mismatch;
};

static void expect_line(const char *line, void *ctx)
{
	struct diagnostic_test *test = ctx;
	if (!*test->next || strcmp(*test->next, line))
		test->mismatch = true;
	else
		test->next++;
}

static int test_diagnostics(void)
{
	static const char records[] =
		"<4>warning\n<0>fault\n<5>notice\n<7>DEBUG: trace\nBUG: fault\nOops\n"
		"<4>02:00:00:AA:bb:00\n<3>02-00-00-aa-bb-00\n<2>020000AAbb00\n"
		"<1>02 00 00  aa bb 00 ff\n<0>0200.00aa.bb00\n"
		"<1>SSID\n<2>PsK\n<3>Lumen-Hwsim\n<4>tail";
	const char *expected[] = {
		"<4>warning", "<0>fault", "BUG: fault", "Oops",
		"<4> withheld", "<3> withheld", "<2> withheld", "<1> withheld", "<0> withheld",
		"<1> withheld", "<2> withheld", "<3> withheld", "<4> withheld",
		"<2> withheld", "<3>after", NULL
	};
	struct diagnostic_test test = { .next = expected };
	kernel_lines(records, sizeof(records)-1, expect_line, &test);
	char large[1024 + sizeof("\n<3>after\n")];
	memset(large, 'x', 1024);
	memcpy(large, "<2>", 3);
	strcpy(large + 1024, "\n<3>after\n");
	kernel_lines(large, sizeof(large)-1, expect_line, &test);
	return test.mismatch || *test.next;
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

static int selftest(void)
{
	if (!frames_lost(-ECANCELED, false, false) || frames_lost(-ECANCELED, true, false) ||
	    frames_lost(-ECANCELED, false, true) || frames_lost(0, false, false))
		return wifi_fail("selftest", "frame cancellation");
	if (strcmp(errno_name(-EIO), "EIO") || strcmp(errno_name(100000), "unknown errno"))
		return wifi_fail("selftest", "errno names");
	if (test_diagnostics())
		return wifi_fail("selftest", "kernel diagnostics");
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
	char line[32];
	size_t len = 0;
	static const struct { const char *text; enum command op; } commands[] = {
		{ "gtk", GTK }, { "ptk", PTK }, { "loss", LOSS }, { "resume", RESUME }
	};
	while (!failed && !stopping) {
		struct event e;
		while (pop(&e))
			if (event(o, e))
				return -EIO;
		if (o->pending && !cancelled()) {
			int up = carrier();
			if (up < 0)
				return wifi_errno("carrier", up);
			if (up) {
				int err = attach(o);
				if (mode == FRAMES_ONLY && err != ATTACH_DEFERRED) {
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
		struct pollfd fds[] = { { wake, POLLIN, 0 }, { mode == FRAMES_ONLY ? -1 : 0, POLLIN, 0 } };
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
		if (mode != RECONNECT)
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
	strcpy(radios.ap, "wlan0");
	strcpy(radios.sta, "wlan1");
	if (lkl_mount_fs("sysfs") < 0)
		return wifi_fail("radio", "mount sysfs");
	if (read_value("/sysfs/module/mac80211/parameters/beacon_loss_count", value, sizeof(value)) ||
	    strcmp(value, HWSIM_BEACONS) ||
	    read_value("/sysfs/module/mac80211/parameters/probe_wait_ms", value, sizeof(value)) ||
	    strcmp(value, HWSIM_PROBE_MS))
		return wifi_fail("radio", "hwsim parameters");
	if (check_phy(radios.ap, 0) || check_phy(radios.sta, 1))
		return -ENODEV;
	strcpy(o.p.nic.name, radios.sta);
	int fd = lkl_sys_socket(AF_INET, SOCK_DGRAM, 0);
	if (fd < 0)
		return wifi_errno("radio socket", fd);
	int err = nic_identity(fd, radios.ap, &radios.ap_index, radios.bssid);
	if (!err)
		err = configure(&o.p, fd);
	if (!err)
		err = features(&o.p, fd, true);
	int closed = lkl_sys_close(fd);
	if (err || closed)
		return failure(&o.p, "configure radios", err ? err : closed);
	err = no_addresses(&o.p);
	if (err == -ECANCELED && (failed || stopping))
		return err;
	if (err)
		return failure(&o.p, "addresses after up", err);
	radios.sta_index = o.p.nic.index;
	memcpy(radios.mac, o.p.nic.mac, ETH_ALEN);
	if (radios.ap_index == radios.sta_index || !memcmp(radios.mac, radios.bssid, ETH_ALEN))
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

static int parse_mode(int argc, char **argv)
{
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
				return wifi_fail("arguments", "invalid seed");
			seed = n;
			if (!strcmp(argv[2], "dhcp"))
				mode = DHCP_ONLY;
			else if (!strcmp(argv[2], "reconnect"))
				mode = RECONNECT;
			else if (!strcmp(argv[2], "kill"))
				mode = KILL;
			else
				return wifi_fail("arguments", "unknown mode");
		} else
			return wifi_fail("arguments", "invalid hwsim options");
	} else
		return wifi_fail("arguments", "expected selftest or hwsim");
	return 0;
}

int main(int argc, char **argv)
{
	setbuf(stdout, NULL);
	if (getenv("NLCB") || getenv("NLDBG")) {
		puts("lkl-wifi: unsafe libnl environment");
		return 1;
	}
	if (parse_mode(argc, argv))
		return 1;
	sigemptyset(&signals);
	sigaddset(&signals, SIGINT);
	sigaddset(&signals, SIGTERM);
	sigaddset(&signals, SIGHUP);
	int status = pthread_sigmask(SIG_BLOCK, &signals, NULL);
	if (status) {
		wifi_errno("signal mask", status);
		return 1;
	}
	wake = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
	if (wake < 0) {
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
	lkl_host_ops.print = kernel_print;
	uint8_t random;
	if (wifi_random(&random, 1))
		goto done;
	if (lkl_init(&lkl_host_ops)) {
		wifi_fail("LKL", "init");
		goto done;
	}
	if (!lkl_start_kernel(mode == SELFTEST ? "mem=128M ip=off" :
			      "mem=128M ip=off console_msg_format=syslog mac80211_hwsim.radios=2 "
			      "mac80211.beacon_loss_count=" HWSIM_BEACONS
			      " mac80211.probe_wait_ms=" HWSIM_PROBE_MS)) {
		err = mode == SELFTEST ? selftest() : wireless();
		if (lkl_sys_halt())
			wifi_fail("LKL", "halt");
	} else {
		wifi_fail("LKL", "start");
	}
	lkl_cleanup();
done:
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
	if (close(wake)) {
		wake = -1;
		wifi_fail("owner", "close wake fd");
	}
	if (failed || stopping || err)
		return 1;
	puts("lkl-wifi: map=empty halted=1");
	return !!ferror(stdout);
}
