// SPDX-License-Identifier: GPL-2.0-only
/* The resource walk holds exactly one Intel device. Only the owner touches
 * sysfs. Driver callbacks publish observations, never call back into LKL. */
#define _GNU_SOURCE
#include "pump.h"
#include "wifi.h"
#include <sha2.h>

extern int lkl_vfio_noiommu_setup(unsigned, const char *, size_t);
extern void lkl_vfio_release_ram(void);
extern int lkl_vfio_irqs(int *, int *, int);
extern int lkl_vfio_stop_error(const char **);

#define PCI "/sysfs/bus/pci/"
#define DEV PCI "devices/"
#define API 89
#define STRINGIFY_RAW(n) #n
#define STRINGIFY(n) STRINGIFY_RAW(n)
#define REDUCED_UCODE "so-a0-gf-a0-" STRINGIFY(API) ".ucode"
#define UCODE "iwlwifi-" REDUCED_UCODE
#define PNVM "iwlwifi-so-a0-gf-a0.pnvm"
#define VERSION "89.d2579d43.0"
#define MAX_FILE (4u << 20)

/* LKL's one PCI function is always devfn 0 on guest bus zero. */
#define IWL_PREFIX "iwlwifi 0000:00:00.0: "

static const struct wifi_target *target;
static enum {
	UNBIND_INCOMPLETE, UNBIND_PENDING, UNBIND_OK, UNBIND_WRITE, UNBIND_LINK,
	UNBIND_READBACK, UNBIND_HOLD_LOST, UNBIND_RELEASED
} unbind_result;
static const char *const unbind_names[] = {
	[UNBIND_INCOMPLETE] = "incomplete",
	[UNBIND_PENDING] = "pending",
	[UNBIND_OK] = "ok state=open bound=0",
	[UNBIND_WRITE] = "failed unbind write",
	[UNBIND_LINK] = "failed driver link",
	[UNBIND_READBACK] = "failed passthrough readback",
	[UNBIND_HOLD_LOST] = "failed hold lost",
	[UNBIND_RELEASED] = "failed driver released state=open bound=0",
};
static char guest[16], phy[32];
static int hard = -1, soft = -1, entries, irq_mode;
static unsigned long long delivered;
static atomic_uint sku[3], api;
static atomic_int async_done, alive, file_source, loaded, complete;

static const char *observe_status(const char *event, unsigned a, unsigned b, unsigned c)
{
	const char *reason = NULL;
	if (!strcmp(event, "ucode"))
		api = a;
	else if (!strcmp(event, "mvm"))
		async_done = 1;
	else if (!strcmp(event, "alive")) {
		sku[0] = a;
		sku[1] = b;
		sku[2] = c;
		complete = 0;
		alive = 1;
	} else if (!strcmp(event, "file"))
		file_source = 1;
	else if (!strcmp(event, "loaded"))
		loaded = 1;
	else if (!strcmp(event, "complete")) {
		complete = !a;
		if (a)
			reason = "PNVM-status";
	} else if (!strcmp(event, "released"))
		reason = "firmware-release";
	else if (!strcmp(event, "restart"))
		reason = "firmware-restart";
	else if (!strcmp(event, "reset"))
		reason = "device-reset";
	else if (!strcmp(event, "vfio"))
		reason = "VFIO";
	else if (!strcmp(event, "incomplete"))
		reason = "incomplete-init";
	else if (!strcmp(event, "empty-sku"))
		reason = "empty-SKU";
	else if (!strcmp(event, "pnvm-failed"))
		reason = "PNVM";
	else
		reason = "unknown-event";
	return reason;
}

static void status(const char *event, unsigned a, unsigned b, unsigned c)
{
	const char *reason = observe_status(event, a, b, c);
	if (reason)
		wifi_device_error(reason);
	if (!strcmp(event, "released"))
		async_done = -1;
}

void wifi_release(void)
{
	if (!lkl_is_running())
		lkl_vfio_release_ram();
	if (lkl_vfio_stop_error(NULL))
		status("vfio", 0, 0, 0);
}

/* Require exactly one entry. Only ENOENT or an empty directory means
 * absent. Never confuse a short read or a directory error with absence. */
static int unique(const char *path, char *out, size_t size)
{
	int err = 0;
	struct lkl_dir *dir = lkl_opendir(path, &err);
	struct lkl_linux_dirent64 *entry;
	if (!dir)
		return err;
	out[0] = 0;
	while ((entry = lkl_readdir(dir))) {
		const char *name = entry->d_name;
		if (!strcmp(name, ".") || !strcmp(name, ".."))
			continue;
		if (*out || strlen(name) >= size) {
			err = -EINVAL;
			break;
		}
		strcpy(out, name);
	}
	if (!err)
		err = lkl_errdir(dir);
	int closed = lkl_closedir(dir);
	if (err || closed)
		return err ? err : closed;
	return *out ? 0 : -ENOENT;
}

static int attribute(const char *leaf, const char *expected)
{
	char path[128], value[64];
	snprintf(path, sizeof(path), DEV "%s/%s", guest, leaf);
	return read_value(path, value, sizeof(value)) || strcmp(value, expected);
}

static int driver_link(void)
{
	char path[128], link[256];
	snprintf(path, sizeof(path), DEV "%s/driver", guest);
	int n = lkl_sys_readlink(path, link, sizeof(link)-1);
	if (n < 0)
		return n;
	link[n] = 0;
	char *base = strrchr(link, '/');
	return base && !strcmp(base+1, target->driver) ? 0 : -EINVAL;
}

static int held(void)
{
	char path[96], name[16];
	snprintf(path, sizeof(path), DEV "%s/net", guest);
	if (attribute("driver_override", "lumen-hold") || driver_link() != -ENOENT ||
	    unique(path, name, sizeof(name)) != -ENOENT)
		return wifi_fail("hold", "unexpected driver or netdev");
	puts("lkl-wifi: lumen-hold driver=none netdev=none");
	return 0;
}

static int write_file(const char *path, const void *data, size_t n, bool create)
{
	int flags = LKL_O_WRONLY | (create ? LKL_O_CREAT | LKL_O_EXCL : 0);
	int fd = lkl_sys_open(path, flags, 0600);
	if (fd < 0)
		return fd;
	size_t pos = 0;
	while (pos < n) {
		int k = lkl_sys_write(fd, (const char *)data+pos, n-pos);
		if (k <= 0 || (!create && k != n))
			break;
		pos += k;
	}
	return lkl_sys_close(fd) || pos != n ? -EIO : 0;
}

static int compare(const char *path, const uint8_t *data, size_t n)
{
	char buf[4096];
	int fd = lkl_sys_open(path, LKL_O_RDONLY, 0);
	if (fd < 0)
		return fd;
	int k;
	while ((k = lkl_sys_read(fd, buf, sizeof(buf))) > 0) {
		if ((size_t)k > n || memcmp(buf, data, k))
			break;
		n -= k;
		data += k;
	}
	return lkl_sys_close(fd) || k || n ? -EIO : 0;
}

static int version(const uint8_t *data, size_t n)
{
	if (n < 88 || memcmp(data, "\0\0\0\0IWL\n", 8))
		return -1;
	static const uint32_t tuple[] = {API, 0xd2579d43, 0};
	unsigned found = 0;
	for (size_t pos = 88; pos < n;) {
		uint32_t hdr[2];
		if (n-pos < 8)
			return -1;
		memcpy(hdr, data+pos, 8);
		pos += 8;
		size_t len = ((size_t)hdr[1]+3) & ~(size_t)3;
		if (len > n-pos)
			return -1;
		if (hdr[0] == 36 && (++found != 1 || hdr[1] != sizeof(tuple) ||
		    memcmp(data+pos, tuple, sizeof(tuple))))
			return -1;
		pos += len;
	}
	return found != 1;
}

static int host_file(const char *name, void *data, size_t capacity)
{
	char path[128];
	snprintf(path, sizeof(path), "/dev/boot/%s", name);
	int fd = open(path, O_RDONLY | O_NOFOLLOW);
	if (fd < 0)
		return -1;
	size_t used = 0;
	int n = 0;
	while (used < capacity && (n = read(fd, (char *)data+used, capacity-used)) > 0)
		used += n;
	if (close(fd) || n < 0 || used == capacity)
		return -1;
	return used;
}

static int stage(const struct radios *r)
{
	char manifest[512], name[80], hex[65], actual[65], path[128];
	const char *files[] = { UCODE, PNVM };
	const char *hash[] = {
		"698c913f938d9a8adce7ab9c049b1cd37daaa7473d8185f93e98f22733092f6b",
		"776606c7b5d0f582b5ec78a591fb1e5e621a6efa670e8261f29114bbf1b0f8d1",
	};
	int len = host_file(r->manifest, manifest, sizeof(manifest));
	if (len <= 0 || memchr(manifest, 0, len))
		return wifi_fail("firmware", "manifest");
	manifest[len] = 0;
	char *cursor = manifest;
	if (strcmp(strsep(&cursor, "\n"), "version " VERSION))
		return wifi_fail("firmware", "version");
	if ((lkl_sys_mkdir("/lib", 0755) && lkl_sys_access("/lib", 0)) ||
	    lkl_sys_mkdir("/lib/firmware", 0755) || (target->order_fixture && lkl_mount_fs("devtmpfs") < 0))
		return wifi_fail("firmware", "ramfs");
	for (int i = 0; i < 2; i++) {
		char *line = strsep(&cursor, "\n");
		unsigned size;
		int end = 0;
		if (!line || sscanf(line, "%79[a-zA-Z0-9_.-] %8u %64[0-9a-f]%n",
				    name, &size, hex, &end) != 3 || line[end] || strlen(hex) != 64 ||
		    !size || size > MAX_FILE)
			return wifi_fail("firmware", "entry");
		char expected[80];
		if (target->order_fixture)
			snprintf(expected, sizeof(expected), "%s.%s", r->manifest, i ? "pnvm" : "ucode");
		else
			strcpy(expected, files[i]);
		if (strcmp(name, expected) || (real_card(r) && strcmp(hash[i], hex)))
			return wifi_fail("firmware", "pin");
		uint8_t *data = malloc(size+1);
		if (!data)
			return wifi_fail("firmware", "memory");
		int n = host_file(name, data, size+1);
		const char *error = NULL;
		snprintf(path, sizeof(path), "/lib/firmware/%s", name);
		if (n < 0)
			error = "file";
		else if (n != size)
			error = "size";
		else if (!SHA256Data(data, size, actual) || strcmp(hex, actual))
			error = "hash";
		else if (!i && version(data, size))
			error = "version";
		else if (write_file(path, data, size, true) || compare(path, data, size))
			error = "readback";
		else if (target->order_fixture) {
			if (write_file("/sysfs/class/misc/test_firmware/trigger_request",
				       name, strlen(name), false) ||
			    compare("/devtmpfs/test_firmware", data, size))
				error = "request";
			else
				printf("lkl-wifi: test_firmware %s bytes=%u ok\n", name, size);
		}
		free(data);
		if (error)
			return wifi_fail("firmware", error);
		if (wifi_cancel())
			return -1;
	}
	return !cursor || *cursor ? wifi_fail("firmware", "extra or truncated entry") : 0;
}

static int control(const char *operation)
{
	char path[128];
	snprintf(path, sizeof(path), PCI "drivers/%s/%s", target->driver, operation);
	return write_file(path, guest, strlen(guest), false);
}

static int radio_blocked(void)
{
	return hard || soft;
}

static int rfkill(void)
{
	char path[128], entry[32], value[8];
	/* cfg80211 names its rfkill device after the wiphy. */
	if (unique("/sysfs/class/rfkill", entry, sizeof(entry)))
		return wifi_fail("rfkill", "missing or ambiguous");
	snprintf(path, sizeof(path), "/sysfs/class/rfkill/%s/name", entry);
	if (read_value(path, value, sizeof(value)) || strcmp(value, phy))
		return wifi_fail("rfkill", "wrong wiphy");
	for (int i = 0; i < 2; i++) {
		snprintf(path, sizeof(path), "/sysfs/class/rfkill/%s/%s", entry, i ? "soft" : "hard");
		if (read_value(path, value, sizeof(value)) || (strcmp(value, "0") && strcmp(value, "1")))
			return wifi_fail("rfkill", "read");
		*(i ? &soft : &hard) = value[0]-'0';
	}
	printf("lkl-wifi: rfkill hard=%d soft=%d\n", hard, soft);
	return radio_blocked() ? wifi_fail("rfkill", "blocked") : 0;
}

static int sample(bool open, int expected)
{
	FILE *in = fopen("/proc/lumen/passthrough", "r");
	char line[1024], prefix[64], count[32];
	snprintf(prefix, sizeof(prefix), "noiommu-0 %s state=%s ", target->bdf, open ? "open" : "free");
	snprintf(count, sizeof(count), " bound=%d ", expected);
	if (!in)
		return -1;
	int ok = 0;
	while (fgets(line, sizeof(line), in)) {
		if (strncmp(line, prefix, strlen(prefix)) || (open && !strstr(line, count)))
			continue;
		if (!open) {
			ok++;
			continue;
		}
		char *p = strstr(line, " delivered=");
		if (!p)
			break;
		p += strlen(" delivered=");
		unsigned long long sum = 0;
		for (int i = 0; i < 8; i++) {
			char *end;
			sum += strtoull(p, &end, 10);
			if (end == p || *end != (i == 7 ? ' ' : ','))
				goto out;
			p = end+1;
		}
		delivered = sum;
		ok++;
	}
out: ;
	int err = ferror(in);
	return fclose(in) || err || ok != 1 ? -1 : 0;
}

int wifi_setup(struct radios *r)
{
	target = r->target;
	/* Opening the group reserves DMA before VFIO checks the device name. */
	if (sample(false, 0))
		return wifi_fail("VFIO", "not reserved or busy");
	if (!lkl_host_ops.pci_ops)
		return wifi_fail("PCI", "no backend");
	lkl_host_ops.pci_ops->hold_device = target->id;
	/* Exercise the resource walk's mismatch refusal before driver addition. */
	if (target->order_fixture && r->inject == INJECT_WRONG_DEVICE)
		lkl_host_ops.pci_ops->hold_device = 0xffff;
	lkl_host_ops.pci_ops->wifi_status = status;
	if (lkl_vfio_noiommu_setup(0, target->bdf, RAM_MIB << 20))
		return wifi_fail("VFIO", "group zero");
	return 0;
}

static bool radio_ready(void)
{
	return api == API && alive && file_source && loaded && complete;
}

int wifi_check_radio(void)
{
	int irqs[8];
	if (rfkill() || wifi_cancel())
		return -1;
	if (!radio_ready()) {
		status("incomplete", 0, 0, 0);
		return -1;
	}
	entries = lkl_vfio_irqs(&irq_mode, irqs, COUNT(irqs));
	if (entries <= 0 || (irq_mode != LKL_PCI_IRQ_MSIX && irq_mode != LKL_PCI_IRQ_MSI))
		return wifi_fail("IRQ", "mode");
	for (int i = 0; i < entries; i++) {
		if (irqs[i] <= 0)
			return wifi_fail("IRQ", "unbound");
		for (int j = 0; j < i; j++)
			if (irqs[i] == irqs[j])
				return wifi_fail("IRQ", "duplicate");
	}
	if (sample(true, entries) || !delivered)
		return wifi_fail("IRQ", "readback");
	return 0;
}

void wifi_radio_summary(FILE *out)
{
	const char *irq = "-";
	if (irq_mode == LKL_PCI_IRQ_MSIX)
		irq = "msix";
	else if (irq_mode == LKL_PCI_IRQ_MSI)
		irq = "msi-fallback";
	fprintf(out, "firmware api=%u version=%s alive=%d\n", (unsigned)api, api ? VERSION : "-", (int)alive);
	fprintf(out, "SKU %08x %08x %08x intel=%d source=%s pnvm=%s complete=%d\n",
	       (unsigned)sku[0], (unsigned)sku[1], (unsigned)sku[2], alive && !sku[2],
	       file_source ? "file" : "-", loaded ? "loaded" : "skipped", (int)complete);
	fprintf(out, "UefiCnvCommonSTEP=unavailable\n");
	fprintf(out, "reduce_power=defaults SAR=defaults PPAG=defaults SGOM=defaults\n");
	fprintf(out, "irq=%s bound=%d delivered=%llu rfkill hard=%d soft=%d\n",
	       irq, entries, delivered, hard, soft);
	const char *reason = wifi_device_reason();
	fprintf(out, "unbind=%s%s%s\n", unbind_names[unbind_result],
		reason ? " device-error=" : "", reason ? reason : "");
}

int wifi_probe(struct radios *r)
{
	char path[128], device[16];
	snprintf(device, sizeof(device), "0x%04x", target->id);
	if (wifi_cancel() || unique(DEV, guest, sizeof(guest)) || attribute("vendor", "0x8086") ||
	    attribute("device", device) || held())
		return wifi_fail("PCI", "identity or hold");
	if (stage(r) || wifi_cancel()) {
		if (held()) {
			unbind_result = UNBIND_HOLD_LOST;
			puts("lkl-wifi: hold lost");
			if (sample(true, 0))
				puts("lkl-wifi: passthrough unknown");
		}
		return -1;
	}
	snprintf(path, sizeof(path), DEV "%s/driver_override", guest);
	if (held() || wifi_cancel() || write_file(path, "\n", 1, false) ||
	    wifi_cancel() || control("bind"))
		return wifi_fail("PCI", "bind");
	unbind_result = UNBIND_PENDING;
	printf("lkl-wifi: bind %s\n", target->driver);
	if (target->order_fixture && r->inject == INJECT_LATE_RESET)
		wifi_fail("PCI", "fixture");
	if (target->order_fixture && (r->inject == INJECT_RESET || r->inject == INJECT_LATE_RESET)) {
		status("reset", 0, 0, 0);
		status("vfio", 0, 0, 0); /* A second callback must not print again. */
	}
	/* Do not race device_release_driver, even on signal or reset. */
	while (real_card(r) && !async_done)
		poll(NULL, 0, 100);
	if (async_done < 0)
		return wifi_fail("firmware", "driver released");
	if (wifi_cancel() || driver_link())
		return wifi_fail("PCI", "driver link");
	snprintf(path, sizeof(path), DEV "%s/net", guest);
	if (unique(path, r->sta, sizeof(r->sta)))
		return wifi_fail("PCI", "station");
	if (real_card(r)) {
		snprintf(path, sizeof(path), DEV "%s/ieee80211", guest);
		if (unique(path, phy, sizeof(phy)) || rfkill())
			return wifi_fail("PCI", "wiphy");
	}
	return 0;
}

int wifi_unbind(void)
{
	if (unbind_result != UNBIND_PENDING)
		return 0;
	/* The async failure callback publishes release after device_release_driver.
	 * Only the write is redundant. Both readbacks still precede halt. */
	bool released = async_done < 0;
	int err = released ? 0 : control("unbind");
	int gone = driver_link() == -ENOENT;
	int clear = !sample(true, 0);
	printf("lkl-wifi: unbind %s driver=%s %s\n", target->driver, gone ? "none" : "present",
	       clear ? "state=open bound=0" : "passthrough=unknown");
	if (err)
		unbind_result = UNBIND_WRITE;
	else if (!gone)
		unbind_result = UNBIND_LINK;
	else if (!clear)
		unbind_result = UNBIND_READBACK;
	else if (released)
		unbind_result = UNBIND_RELEASED;
	else {
		unbind_result = UNBIND_OK;
		return 0;
	}
	return wifi_fail("PCI", "unbind");
}

/* Only materialize recognized fields. Keep all host I/O out of printk,
 * including paging, which must run on a caller that may block. */
static pthread_mutex_t diagnostics = PTHREAD_MUTEX_INITIALIZER;
static char partial[512], messages[32][78];
static size_t used, recorded, shown, dropped;
static bool discard, verbose;

static void record(const char *line)
{
	if (recorded == COUNT(messages))
		dropped++;
	else
		snprintf(messages[recorded++], sizeof(messages[0]), "%s", line);
}

static void accept_line(const char *line)
{
	static const char *const known[] = {
		"Master Disable Timed Out, 100 usec",
		"loaded firmware version " VERSION " " REDUCED_UCODE " op_mode iwlmvm",
		"Loaded ucode is not valid!",
		"Timeout waiting for PNVM load!",
		"Direct firmware load for " UCODE " failed with error -2",
		"Direct firmware load for " PNVM " failed with error -2",
	};
	if (line[0] == '<' && line[1] >= '0' && line[1] <= '7' && line[2] == '>')
		line += 3;
	if (*line == '[') {
		size_t n = strspn(++line, " 0123456789.");
		if (strncmp(line+n, "] ", 2))
			return;
		line += n+2;
	}
	const char *prefix = IWL_PREFIX;
	if (strncmp(line, prefix, strlen(prefix)))
		return;
	line += strlen(prefix);
	for (size_t i = 0; i < COUNT(known); i++) {
		if (!strcmp(line, known[i])) {
			record(known[i]);
			return;
		}
	}
	if (strncmp(line, "base HW address: ", 17))
		return;
	line += 17;
	for (int i = 0; i < 6; i++) {
		if (strspn(line+i*3, "0123456789abcdefABCDEF") != 2 ||
		    (i < 5 && line[i*3+2] != ':'))
			return;
	}
	const char *tail = line+17;
	const char *otp = ", OTP minor version: 0x";
	if (*tail) {
		size_t prefix_len = strlen(otp);
		if (strncmp(tail, otp, prefix_len))
			return;
		const char *hex = tail + prefix_len;
		size_t n = strlen(hex);
		if (!n || n > 8 || strspn(hex, "0123456789abcdefABCDEF") != n)
			return;
	}
	char masked[sizeof(messages[0])];
	snprintf(masked, sizeof(masked), "base HW address: %.8s:**:**:%.2s%s", line, line+15, tail);
	record(masked);
}

void wifi_print(const char *data, int len)
{
	if (!verbose)
		return;
	pthread_mutex_lock(&diagnostics);
	for (int i = 0; i < len; i++) {
		if (data[i] == '\n') {
			partial[used] = 0;
			if (!discard)
				accept_line(partial);
			used = 0;
			discard = false;
		} else if (!data[i] || used == sizeof(partial)-1)
			discard = true;
		else
			partial[used++] = data[i];
	}
	pthread_mutex_unlock(&diagnostics);
}

int wifi_diagnostics(const struct radios *r, bool final)
{
	/* Only post-halt pages can wait for Enter after a fault. During the
	 * scan the owner must be able to join this thread and unbind. */
	size_t lines = 0;
	if (wifi_page_cancelled())
		goto skipped;
	for (;;) {
		pthread_mutex_lock(&diagnostics);
		const char *line = shown < recorded ? messages[shown] : NULL;
		size_t lost = dropped;
		pthread_mutex_unlock(&diagnostics);
		if (!line && !lost)
			break;
		if (lines && lines % 10 == 0 && wifi_page(final))
			goto skipped;
		if (!line) {
			printf("lkl-wifi: %zu more lines dropped\n", lost);
			pthread_mutex_lock(&diagnostics);
			dropped -= lost;
			pthread_mutex_unlock(&diagnostics);
			break;
		}
		puts(line);
		shown++;
		lines++;
	}
	if (wifi_page(final))
		goto skipped;
	if (!final && r->inject == INJECT_SCAN_RESET) {
		/* Leave a new record for the owner to page after unwind. */
		static const char line[] = IWL_PREFIX "Timeout waiting for PNVM load!\n";
		wifi_print(line, sizeof(line)-1);
		status("reset", 0, 0, 0);
	}
	return 0;
skipped:
	/* Only the owner after halt knows how many lines remain. */
	if (final)
		printf("lkl-wifi: diagnostics skipped=%zu\n", recorded - shown + dropped);
	return -1;
}

static void inject_printk_fixture(int failure)
{
	static const char example[] =
		"<6>[    1.000001] " IWL_PREFIX "base HW address: aa:bb:cc:dd:ee:ff\n"
		IWL_PREFIX "base HW address: aa:bb:cc:dd:ee:ff, OTP minor version: 0x42\n"
		IWL_PREFIX "Direct firmware load for " UCODE " failed with error -2\n"
		"cfg80211: rejected-record\n<3>mac80211: rejected-record\n"
		"wlan0: associated with aa:bb:cc:dd:ee:ff\n"
		IWL_PREFIX "base HW address: aa:bb:cc:dd:ee:ff rejected-record\n"
		IWL_PREFIX "rejected-record\n";
	/* Force a split inside the first address. */
	size_t split = strstr(example, "cc:dd") - example;
	lkl_host_ops.print(example, split);
	lkl_host_ops.print(example+split, sizeof(example)-1-split);
	if (failure) {
		/* Three initial records plus 32 distinct ones exercise every page and the cap. */
		for (int i = 0; i < 32; i++) {
			char line[96];
			int len = snprintf(line, sizeof(line), IWL_PREFIX "base HW address: aa:bb:cc:dd:ee:%02x\n", i);
			lkl_host_ops.print(line, len);
		}
		status("reset", 0, 0, 0);
	}
}

void wifi_init_output(const struct radios *r)
{
	verbose = r->scan && r->verbose;
	if (r->scan && r->simulated)
		inject_printk_fixture(r->inject == INJECT_SCAN_FAILURE);
}

int wifi_probe_test(void)
{
	static const struct { const char *event, *reason; } errors[] = {
		{"complete", "PNVM-status"}, {"released", "firmware-release"},
		{"restart", "firmware-restart"}, {"reset", "device-reset"}, {"vfio", "VFIO"},
		{"incomplete", "incomplete-init"}, {"empty-sku", "empty-SKU"},
		{"pnvm-failed", "PNVM"}, {"unknown", "unknown-event"},
	};
	for (size_t i = 0; i < COUNT(errors); i++) {
		const char *why = observe_status(errors[i].event, 1, 0, 0);
		if (!why || strcmp(why, errors[i].reason))
			return -1;
	}
	for (int i = 0; i < 4; i++) {
		hard = i & 1;
		soft = i >> 1;
		if (!!radio_blocked() != !!i)
			return -1;
	}
	status("ucode", API, 0, 0);
	status("alive", 1, 2, 3);
	status("file", 0, 0, 0);
	status("loaded", 0, 0, 0);
	status("complete", 0, 0, 0);
	if (!radio_ready() || sku[0] != 1 || sku[1] != 2 || sku[2] != 3)
		return -1;
	atomic_int *gates[] = { &alive, &file_source, &loaded, &complete };
	for (size_t i = 0; i < COUNT(gates); i++) {
		*gates[i] = 0;
		if (radio_ready())
			return -1;
		*gates[i] = 1;
	}
	status("ucode", API-1, 0, 0);
	if (radio_ready())
		return -1;
	/* Leave the widest radio fields for the console summary test. */
	irq_mode = LKL_PCI_IRQ_MSI;
	entries = 8;
	delivered = UINT64_MAX;
	hard = soft = -1;
	loaded = 0;
	unbind_result = UNBIND_RELEASED;
	status("released", 0, 0, 0);
	status("reset", 0, 0, 0);
	return async_done != -1;
}
