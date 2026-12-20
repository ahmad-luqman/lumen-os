// SPDX-License-Identifier: GPL-2.0-only
/* Outside the wrapped link. All descriptors in this file belong to Lumen. */
#define _GNU_SOURCE
#include "pump.h"
#include "wifi.h"
#include <termios.h>
#include <dirent.h>
#include <sys/stat.h>
#include <sha2.h>

#define CLEAR "\033[2J\033[H"
#define DIGEST "b9309a4e3616e7589d3df18ee90be35d470309aadb0e396adadf6515e9772ca2"
extern int pbkdf2_sha1(const char *, const uint8_t *, size_t, int, uint8_t *, size_t);

/* tty.rs TIOCGDEV encodes major 4, VT minors 1 through 4 (term::VTS). */
static int same_vt(unsigned in, unsigned out, int fg, int group)
{
	return in >= 0x401 && in <= 0x404 && in == out && fg > 0 && fg == group;
}

int wifi_vt(void)
{
	unsigned in, out;
	int fg, other;
	if (ioctl(0, TIOCGDEV, &in) || ioctl(1, TIOCGDEV, &out) ||
	    ioctl(0, TIOCGPGRP, &fg) || ioctl(1, TIOCGPGRP, &other) || fg != other ||
	    !same_vt(in, out, fg, getpgrp()))
		return wifi_fail("console", "foreground VT required");
	return 0;
}

enum { INVALID_LINE = -2 };

static bool input_stopped(bool diagnostic)
{
	return diagnostic ? wifi_stopping() : wifi_cancel();
}

/* Read one canonical line. Return its length (zero for an empty line),
 * INVALID_LINE for overflow or non-printable input, or -1 on EOF, error
 * or cancellation. A short unterminated read is VEOF. Drain overflow
 * under the same echo policy. Post-halt diagnostic pages ignore latched
 * failures and their stop fd, but still stop on a signal. */
static int input(char *s, size_t capacity, bool diagnostic)
{
	struct pollfd fds[] = {{0, POLLIN, 0}, {wifi_stop_fd, POLLIN, 0}};
	bool overflow = false;
	while (!input_stopped(diagnostic)) {
		int rc = poll(fds, diagnostic ? 1 : 2, 100);
		if (!rc || (rc < 0 && errno == EINTR))
			continue;
		if (rc < 0 || fds[1].revents || !(fds[0].revents & POLLIN) ||
		    input_stopped(diagnostic))
			return -1;
		ssize_t n = read(0, s, capacity);
		if (n <= 0)
			return -1;
		if (s[n-1] == '\n') {
			s[--n] = 0;
			for (int i = 0; i < n; i++)
				if (s[i] < ' ' || s[i] > '~')
					return INVALID_LINE;
			return overflow ? INVALID_LINE : (int)n;
		}
		int remaining;
		if ((size_t)n < capacity || ioctl(0, FIONREAD, &remaining) || remaining <= 0)
			return -1;
		overflow = true;
	}
	return -1;
}

/* The owner only prints the final summary after joining the supplicant.
 * Leave the last page visible on EOF or interruption. */
static bool page_cancelled;

bool wifi_page_cancelled(void)
{
	return page_cancelled || wifi_stopping();
}

int wifi_page(bool diagnostic)
{
	char line[16];
	if (wifi_page_cancelled())
		return -1;
	puts("lkl-wifi: more (Enter)");
	int n = input(line, sizeof(line), diagnostic);
	explicit_bzero(line, sizeof(line));
	if (n == -1) {
		page_cancelled = true;
		return wifi_fail("page", "cancelled");
	}
	printf(CLEAR);
	return 0;
}

void wifi_mask(char out[33], const uint8_t *name, size_t len)
{
	if (len > 32)
		len = 0;
	for (size_t i = 0; i < len; i++)
		out[i] = len > 2 && (!i || i == len-1) && name[i] >= 32 && name[i] <= 126 ?
			 name[i] : '*';
	out[len] = 0;
}

/* Linux TCGETS copies the kernel ABI prefix, not libc's speed fields. */
static int set_checked(struct termios *t)
{
	struct termios actual = {0};
	return ioctl(0, TCSETSF, t) || ioctl(0, TCGETS, &actual) || memcmp(&actual, t, 36);
}

/* The supplicant owns this single prompt until the restore or cancellation. */
static struct termios saved;
static bool restore_needed, restore_failed;

int wifi_restore(void)
{
	if (!restore_needed)
		return 0;
	restore_needed = false;
	restore_failed = set_checked(&saved);
	if (restore_failed) {
		puts("\nlkl-wifi: termios restore failed");
		return wifi_fail("console", "restore");
	}
	puts("\nlkl-wifi: termios restored");
	return 0;
}

int wifi_name(char name[33], const struct radios *r)
{
	if (wifi_vt() || ioctl(0, TCGETS, &saved) ||
	    (saved.c_lflag & (ICANON | ECHO)) != (ICANON | ECHO))
		return wifi_fail("console", "canonical echo required");
	printf(CLEAR);
	if (r->simulated)
		printf("lkl-wifi: fixture id=%08x\n", r->id);
	printf("lkl-wifi: SSID? ");
	int n = input(name, 33, false);
	/* Flush type-ahead and disable echo before the redraw and BSS selection. */
	struct termios quiet = saved;
	quiet.c_lflag &= ~(ECHO | ECHONL);
	restore_needed = true;
	int err = set_checked(&quiet);
	char mask[33];
	wifi_mask(mask, (uint8_t *)name, n > 0 ? n : 0);
	printf(CLEAR "lkl-wifi: SSID %s\n", mask);
	if (err)
		return wifi_fail("console", "echo off");
	return n > 0 ? n : wifi_fail("SSID", "invalid or cancelled");
}

int wifi_key(char key[64])
{
	struct termios actual = {0};
	if (!restore_needed || wifi_vt() || ioctl(0, TCGETS, &actual) ||
	    (actual.c_lflag & (ICANON | ECHO | ECHONL)) != ICANON)
		return wifi_fail("console", "echo off");
	if (wifi_cancel())
		return -1;
	printf("lkl-wifi: passphrase? ");
	int n = input(key, 64, false);
	if (wifi_restore() || n < 8 || wifi_cancel()) {
		explicit_bzero(key, 64);
		return wifi_fail("passphrase", "invalid or cancelled");
	}
	return 0;
}

/* Only a disposable random id crosses the fixture boundary. */
void wifi_fixture(uint32_t id, char name[33], char key[64], char decoy[33])
{
	char hex[65];
	uint32_t be = htonl(id);
	SHA256Data((uint8_t *)&be, sizeof(be), hex);
	snprintf(name, 33, "n%.10sz", hex);
	snprintf(decoy, 33, "d%.10sy", hex+10);
	snprintf(key, 64, "%.16s", hex+20);
	explicit_bzero(hex, sizeof(hex));
}

struct audit {
	char name[33], decoy[33], key[64], hex[65];
	uint8_t pmk[32];
	unsigned files, hits, errors;
	bool tmp, shm;
};

static int inspect_file(struct audit *a, const char *path)
{
	uint8_t buf[16384+64];
	int fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK);
	if (fd < 0)
		return -1;
	a->files++;
	size_t keep = 0;
	ssize_t n;
	while ((n = read(fd, buf+keep, sizeof(buf)-keep)) > 0) {
		size_t size = n+keep;
		if (memmem(buf, size, a->key, strlen(a->key)) || memmem(buf, size, a->pmk, 32) ||
		    memmem(buf, size, a->hex, 64) || memmem(buf, size, a->name, strlen(a->name)) ||
		    memmem(buf, size, a->decoy, strlen(a->decoy)))
			a->hits++;
		keep = size < 63 ? size : 63;
		memmove(buf, buf+size-keep, keep);
	}
	explicit_bzero(buf, sizeof(buf));
	return close(fd) || n < 0 ? -1 : 0;
}

static void walk(struct audit *a, const char *path, unsigned depth)
{
	DIR *d = depth < 64 ? opendir(path) : NULL;
	if (!d) {
		a->errors++;
		return;
	}
	a->tmp |= !strcmp(path, "/tmp");
	a->shm |= !strcmp(path, "/dev/shm");
	for (;;) {
		errno = 0;
		struct dirent *entry = readdir(d);
		if (!entry) {
			a->errors += errno != 0;
			break;
		}
		char child[512];
		struct stat st;
		if (!strcmp(entry->d_name, ".") || !strcmp(entry->d_name, ".."))
			continue;
		if (snprintf(child, sizeof(child), "%s/%s", depth ? path : "", entry->d_name)
		    >= sizeof(child)) {
			a->errors++;
			continue;
		}
		/* Skip pseudo filesystems and read-only /dev/boot.
		 * Walk /dev to include its tmpfs mount. */
		if (!strcmp(child, "/proc") || !strcmp(child, "/sys") ||
		    !strcmp(child, "/dev/pts") || !strcmp(child, "/dev/boot"))
			continue;
		if (lstat(child, &st))
			a->errors++;
		else if (S_ISDIR(st.st_mode))
			walk(a, child, depth+1);
		else if (S_ISREG(st.st_mode) && inspect_file(a, child))
			a->errors++;
	}
	a->errors += closedir(d) != 0;
}

int wifi_scan_secret(uint32_t id)
{
	struct audit a = {0};
	wifi_fixture(id, a.name, a.key, a.decoy);
	if (pbkdf2_sha1(a.key, (uint8_t *)a.name, strlen(a.name), 4096, a.pmk, sizeof(a.pmk)))
		a.errors++;
	else {
		for (int i = 0; i < 32; i++)
			snprintf(a.hex+i*2, 3, "%02x", a.pmk[i]);
		walk(&a, "/", 0);
		a.errors += !a.tmp + !a.shm;
	}
	int bad = !a.files || a.hits || a.errors;
	printf("lkl-wifi: secret-scan files=%u hits=%u errors=%u\n", a.files, a.hits, a.errors);
	explicit_bzero(&a, sizeof(a));
	return bad;
}

static char scan[4][78], lease[24];
static atomic_int pmf = -1, authorized = -1;
static unsigned hashes, failures;
void wifi_scan_line(int rank, const char *line)
{
	snprintf(scan[rank], sizeof(scan[rank]), "%s", line);
	puts(line);
}

void wifi_authorized(int index)
{
	authorized = index;
	printf("lkl-wifi: ap radio=%d authorized\n", index);
}

void wifi_connected(int negotiated)
{
	pmf = negotiated;
}

static void render_summary(FILE *out, const struct radios *r, const char *failure)
{
	fprintf(out, "lkl-wifi: rng %s mac=%02x:%02x:%02x:**:**:%02x\n",
	       r->rng_ready ? "ready" : "unavailable", r->mac[0], r->mac[1], r->mac[2], r->mac[5]);
	if (!r->simulated)
		wifi_radio_summary(out);
	for (int i = 0; i < (r->scan ? 4 : 1); i++)
		if (scan[i][0])
			fprintf(out, "%s\n", scan[i]);
	if (r->simulated && r->scan)
		fprintf(out, "lkl-wifi: fixture id=%08x\n", r->id);
	if (authorized >= 0)
		fprintf(out, "lkl-wifi: ap radio=%d authorized\n", (int)authorized);
	if (pmf >= 0)
		fprintf(out, "COMPLETED WPA2-PSK CCMP pmf=%d %s%s\n", (int)pmf,
		       *lease ? "tap eth0 up dhcp " : "no lease", lease);
	if (hashes || failures)
		fprintf(out, "fetch 65536 sha256 %s hashes=%u failures=%u\n", failures ? "failed" : "ok", hashes, failures);
	else if (r->console)
		fprintf(out, "fetch hashes=0 failures=0\n");
	if (restore_failed)
		fprintf(out, "lkl-wifi: termios restore failed\n");
	if (failure)
		fprintf(out, "first failure: %.60s\n", failure);
}

void wifi_summary(const struct radios *r, const char *failure)
{
	if (!r->verbose || !wifi_page_cancelled())
		printf(CLEAR);
	render_summary(stdout, r, failure);
}

static bool fits_summary(const char *text)
{
	unsigned rows = 0;
	while (*text) {
		const char *end = strchr(text, '\n');
		if (!end || end-text > 78 || ++rows > 12)
			return false;
		text = end+1;
	}
	return rows > 0;
}

/* Exercise the actual renderer with a full real-card scan and a failed
 * join. The probe selftest supplies the widest radio fields. */
static int summary_test(void)
{
	char text[2048], reason[64];
	memset(text, 'x', 79);
	strcpy(text+79, "\n");
	if (fits_summary(text))
		return -1;
	memset(text, '\n', 13);
	text[13] = 0;
	if (fits_summary(text))
		return -1;
	memset(reason, 'x', sizeof(reason)-1);
	reason[sizeof(reason)-1] = 0;
	memset(scan, 'x', sizeof(scan));
	for (size_t i = 0; i < COUNT(scan); i++)
		scan[i][sizeof(scan[i])-1] = 0;
	for (int join = 0; join <= 1; join++) {
		struct radios r = { .scan = !join, .console = join };
		if (join) {
			restore_failed = true;
			pmf = 1;
			strcpy(lease, "255.255.255.255");
			hashes = failures = UINT32_MAX;
		}
		FILE *out = fmemopen(text, sizeof(text), "w");
		if (!out)
			return -1;
		render_summary(out, &r, reason);
		if (fclose(out) || !fits_summary(text) || !strstr(text, "first failure: ") ||
		    (join && !strstr(text, "termios restore failed\n")) ||
		    !strstr(text, "unbind=failed driver released state=open bound=0 device-error=firmware-release\n"))
			return -1;
	}
	return 0;
}

int wifi_console_test(void)
{
	return summary_test() || !same_vt(0x401, 0x401, 1, 1) || same_vt(0x401, 0x402, 1, 1) ||
	       same_vt(0x440, 0x440, 1, 1) || same_vt(0x404, 0x404, 2, 1) ||
	       same_vt(0x405, 0x405, 1, 1);
}

/* One nonblocking host transaction. The pump owner polls this socket,
 * stdin and its eventfd together, even during connect and a held body. */
static struct {
	int fd;
	short events;
	size_t sent, received;
	char request[128];
	char bytes[4096+65536+1];
	bool traffic, a3, kill_pending, announced, in_body;
	char kill_line[64];
} client = { .fd = -1 };

void wifi_client_close(void)
{
	if (client.fd >= 0 && close(client.fd))
		wifi_fail("fetch", "close");
	client.fd = -1;
}

static int lease_ready(void)
{
	char row[1024], ip[16], extra;
	struct in_addr addr;
	int up = 0;
	FILE *f = fopen("/proc/lumen/net", "r");
	if (!f)
		return -1;
	while (fgets(row, sizeof(row), f)) {
		char *address = strstr(row, " mode=dhcp address=");
		if (strncmp(row, "tap attached=1 ", 15) || !strstr(row, " link=up ") ||
		    !strstr(row, " lease=active "))
			continue;
		if (!address || sscanf(address, " mode=dhcp address=%15[0-9.]%c", ip, &extra) != 2 ||
		    extra != '/' || inet_pton(AF_INET, ip, &addr) != 1) {
			up = -1;
			break;
		}
		strcpy(lease, ip);
		up = 1;
	}
	int err = ferror(f);
	return fclose(f) || err ? -1 : up;
}

static const char *start_fetch(struct radios *r)
{
	struct sockaddr_in addr = { .sin_family = AF_INET, .sin_port = htons(8080),
				    .sin_addr.s_addr = r->server };
	char ip[INET_ADDRSTRLEN];
	if (!inet_ntop(AF_INET, &addr.sin_addr, ip, sizeof(ip)))
		return "IP";
	snprintf(client.request, sizeof(client.request),
		 "GET /payload HTTP/1.0\r\nHost: %s:8080\r\nConnection: close\r\n\r\n", ip);
	client.sent = client.received = 0;
	client.in_body = false;
	client.events = POLLOUT;
	client.fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
	if (client.fd < 0)
		return "socket";
	if (connect(client.fd, (struct sockaddr *)&addr, sizeof(addr)) && errno != EINPROGRESS)
		return errno_name(errno);
	return NULL;
}

static const char *transfer(struct radios *r)
{
	if (client.events == POLLOUT) {
		int err;
		socklen_t len = sizeof(err);
		if (getsockopt(client.fd, SOL_SOCKET, SO_ERROR, &err, &len))
			return errno_name(errno);
		if (err)
			return errno_name(err);
		size_t total = strlen(client.request);
		ssize_t n = send(client.fd, client.request+client.sent, total-client.sent, MSG_NOSIGNAL);
		if (n < 0 && (errno == EAGAIN || errno == EINTR))
			return NULL;
		if (n <= 0)
			return n ? errno_name(errno) : "send closed";
		client.sent += n;
		if (client.sent == total)
			client.events = POLLIN;
		return NULL;
	}
	ssize_t n = recv(client.fd, client.bytes+client.received,
			 sizeof(client.bytes)-client.received, 0);
	if (n < 0)
		return errno == EAGAIN || errno == EINTR ? NULL : errno_name(errno);
	client.received += n;
	if (client.received == sizeof(client.bytes))
		return "length";
	char *body = memmem(client.bytes, client.received, "\r\n\r\n", 4);
	if (!body)
		return n && client.received < 4096 ? NULL : "header";
	body += 4;
	size_t bytes = client.received - (body-client.bytes);
	if (memcmp(client.bytes, "HTTP/1.0 200 ", 13) && memcmp(client.bytes, "HTTP/1.1 200 ", 13))
		return "HTTP status";
	if (bytes > 65536)
		return "length";
	if (n) {
		client.in_body = bytes > 0;
		if (client.traffic && bytes && !client.announced && (!client.a3 || hashes >= 2) &&
		    (!r->simulated || bytes >= 32768)) {
			printf("lkl-wifi: traffic prefix=%zu hashes=%u\n%s\n%s", bytes, hashes,
			       client.kill_line, client.a3 ? "a3> " : "wifi> ");
			client.announced = true;
		}
		if (client.kill_pending && bytes && kill(getpid(), SIGKILL))
			return "kill";
		return NULL;
	}
	if (bytes != 65536)
		return "length";
	char hex[65];
	if (!SHA256Data((uint8_t *)body, bytes, hex) || strcmp(hex, DIGEST))
		return "digest";
	wifi_client_close();
	hashes++;
	if (hashes == 1) {
		wifi_summary(r, NULL);
		printf("wifi> ");
	}
	return NULL;
}

static int reprompt(bool invalid)
{
	if (invalid)
		puts("lkl-wifi: invalid command");
	if (hashes && (!client.traffic || client.announced))
		printf("%s", client.a3 ? "a3> " : "wifi> ");
	return 0;
}

static int request(struct radios *r)
{
	char line[64];
	int n = input(line, sizeof(line), false);
	if (n == -1)
		return wifi_fail("command", "input");
	if (n == INVALID_LINE)
		return reprompt(true);
	if (!n)
		return reprompt(false);
	if (!strcmp(line, "q"))
		return 1;
	if (!hashes)
		return reprompt(true);
	if (!client.traffic && (!strcmp(line, "traffic") || !strcmp(line, "a3") ||
	    (r->simulated && !strcmp(line, "corrupt")))) {
		client.traffic = true;
		client.a3 = !strcmp(line, "a3");
		snprintf(client.kill_line, sizeof(client.kill_line), "linux busybox kill -9 %d", getpid());
		if (r->simulated && !strcmp(line, "corrupt"))
			wifi_response(CORRUPT);
	} else if (client.a3 && client.announced && !strcmp(line, client.kill_line)) {
		client.kill_pending = true;
		if (client.fd >= 0 && client.in_body && kill(getpid(), SIGKILL))
			return wifi_fail("command", "kill");
	} else {
		return reprompt(true);
	}
	return 0;
}

/* Return to the owner on every event so loss always precedes a new fetch. */
int wifi_client(struct radios *r, int wake, int active)
{
	const char *err = NULL;
	if (active && client.fd < 0 && (!hashes || client.traffic)) {
		int up = lease_ready();
		if (up < 0)
			return wifi_fail("dhcp", "lease read");
		if (up) {
			if (r->simulated && client.traffic && (!client.a3 || hashes >= 2))
				wifi_response(HOLD);
			err = start_fetch(r);
		}
	}
	if (!err) {
		struct pollfd fds[] = {{wake, POLLIN, 0}, {0, POLLIN, 0}, {client.fd, client.events, 0}};
		if (poll(fds, 3, 100) < 0)
			return errno == EINTR ? 0 : wifi_fail("fetch poll", errno_name(errno));
		if (fds[0].revents) {
			eventfd_t value;
			return eventfd_read(wake, &value) ? wifi_fail("owner", "wake") : 0;
		}
		if (fds[1].revents)
			return request(r);
		if (fds[2].revents)
			err = transfer(r);
	}
	if (!err)
		return 0;
	failures++;
	return wifi_fail("fetch", err);
}
