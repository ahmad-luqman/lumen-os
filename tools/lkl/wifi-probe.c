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
#define UCODE "iwlwifi-so-a0-gf-a0-89.ucode"
#define PNVM "iwlwifi-so-a0-gf-a0.pnvm"
#define VERSION "89.d2579d43.0"
#define MAX_FILE (4u << 20)

static const char *host_bdf, *driver;
static char guest[16], phy[32];
static int bound, unbound, hard = -1, soft = -1, entries, irq_mode;
static unsigned long long delivered;
static atomic_uint sku[3], api;
static atomic_int async_done, alive, file_source, loaded, complete;
static _Atomic(const char *) fault;

static void status(const char *event, unsigned a, unsigned b, unsigned c)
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
	} else if (!strcmp(event, "released")) {
		reason = "firmware-release";
	} else if (!strcmp(event, "restart"))
		reason = "firmware-restart";
	else if (!strcmp(event, "reset"))
		reason = "device-reset";
	else if (!strcmp(event, "vfio"))
		reason = "VFIO";
	else if (!strcmp(event, "incomplete"))
		reason = "incomplete-init";
	else if (!strcmp(event, "empty-sku"))
		reason = "empty-SKU";
	else
		reason = "PNVM";
	if (reason) {
		const char *empty = NULL;
		if (atomic_compare_exchange_strong(&fault, &empty, reason))
			wifi_device_error(reason);
		if (!strcmp(event, "released"))
			async_done = -1;
	}
}

int wifi_setup(struct radios *r)
{
	host_bdf = r->order ? "0000:00:03.0" : "0000:00:14.3";
	driver = r->order ? "igb" : "iwlwifi";
	if (!lkl_host_ops.pci_ops)
		return wifi_fail("PCI", "no backend");
	lkl_host_ops.pci_ops->hold_device = r->order ? 0x10c9 : 0x7a70;
	lkl_host_ops.pci_ops->wifi_status = status;
	if (lkl_vfio_noiommu_setup(0, host_bdf, RAM_MIB << 20))
		return wifi_fail("VFIO", "group zero");
	return 0;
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
	return err ? err : closed ? closed : *out ? 0 : -ENOENT;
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
	return base && !strcmp(base+1, driver) ? 0 : -EINVAL;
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
	unsigned found = 0;
	for (size_t pos = 88; pos < n;) {
		uint32_t hdr[2], tuple[] = {89, 0xd2579d43, 0};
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
	    lkl_sys_mkdir("/lib/firmware", 0755) || (r->order && lkl_mount_fs("devtmpfs") < 0))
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
		if (r->order)
			snprintf(expected, sizeof(expected), "%s.%s", r->manifest, i ? "pnvm" : "ucode");
		else
			strcpy(expected, files[i]);
		if (strcmp(name, expected) || (!r->order && strcmp(hash[i], hex)))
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
		else if (r->order) {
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
	snprintf(path, sizeof(path), PCI "drivers/%s/%s", driver, operation);
	return write_file(path, guest, strlen(guest), false);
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
	return hard || soft ? wifi_fail("rfkill", "blocked") : 0;
}

static int sample(int expected)
{
	FILE *in = fopen("/proc/lumen/passthrough", "r");
	char line[1024], prefix[64], count[32];
	snprintf(prefix, sizeof(prefix), "noiommu-0 %s state=open ", host_bdf);
	snprintf(count, sizeof(count), " bound=%d ", expected);
	if (!in)
		return -1;
	int ok = 0;
	while (fgets(line, sizeof(line), in)) {
		if (strncmp(line, prefix, strlen(prefix)) || !strstr(line, count))
			continue;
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

int wifi_check_radio(void)
{
	int irqs[8];
	if (rfkill() || wifi_cancel())
		return -1;
	if (api != 89 || !alive || !file_source || !loaded || !complete) {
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
	if (sample(entries) || !delivered)
		return wifi_fail("IRQ", "readback");
	return 0;
}

void wifi_radio_summary(void)
{
	printf("firmware api=%u version=%s alive=%d\n", (unsigned)api, api ? VERSION : "-", (int)alive);
	printf("SKU %08x %08x %08x intel=%d source=%s pnvm=%s complete=%d\n",
	       (unsigned)sku[0], (unsigned)sku[1], (unsigned)sku[2], alive && !sku[2],
	       file_source ? "file" : "-", loaded ? "loaded" : "skipped", (int)complete);
	puts("UefiCnvCommonSTEP=unavailable");
	puts("reduce_power=defaults SAR=defaults PPAG=defaults SGOM=defaults");
	printf("irq=%s bound=%d delivered=%llu rfkill hard=%d soft=%d\n",
	       irq_mode == LKL_PCI_IRQ_MSIX ? "msix" : irq_mode == LKL_PCI_IRQ_MSI ? "msi-fallback" : "-",
	       entries, delivered, hard, soft);
	printf("unbind=%s\n", unbound ? "ok state=open bound=0" : bound ? "pending" : "incomplete");
}

int wifi_probe(struct radios *r)
{
	char path[128];
	if (wifi_cancel() || unique(DEV, guest, sizeof(guest)) || attribute("vendor", "0x8086") ||
	    attribute("device", r->order ? "0x10c9" : "0x7a70") || held())
		return wifi_fail("PCI", "identity or hold");
	if (stage(r) || wifi_cancel()) {
		held();
		return -1;
	}
	snprintf(path, sizeof(path), DEV "%s/driver_override", guest);
	if (held() || wifi_cancel() || write_file(path, "\n", 1, false) ||
	    wifi_cancel() || control("bind"))
		return wifi_fail("PCI", "bind");
	bound = 1;
	printf("lkl-wifi: bind %s\n", driver);
	/* Do not race device_release_driver, even on signal or reset. */
	while (!r->order && !async_done)
		poll(NULL, 0, 100);
	if (async_done < 0) {
		bound = 0;
		return wifi_fail("firmware", "driver released");
	}
	if (wifi_cancel() || driver_link())
		return wifi_fail("PCI", "driver link");
	snprintf(path, sizeof(path), DEV "%s/net", guest);
	if (unique(path, r->sta, sizeof(r->sta)))
		return wifi_fail("PCI", "station");
	if (!r->order) {
		snprintf(path, sizeof(path), DEV "%s/ieee80211", guest);
		if (unique(path, phy, sizeof(phy)) || rfkill())
			return wifi_fail("PCI", "wiphy");
	}
	return 0;
}

int wifi_unbind(void)
{
	if (!bound)
		return 0;
	int err = control("unbind");
	int gone = driver_link() == -ENOENT;
	int clear = !sample(0);
	printf("lkl-wifi: unbind %s driver=%s state=open bound=%s\n",
	       driver, gone ? "none" : "present", clear ? "0" : "unknown");
	unbound = !err && gone && clear;
	return unbound ? 0 : wifi_fail("PCI", "unbind");
}

/* Only materialize recognized fields. Keep all host I/O out of printk,
 * including paging, which must run on a caller that may block. */
static pthread_mutex_t diagnostics = PTHREAD_MUTEX_INITIALIZER;
static char partial[512], messages[32][78];
static size_t used, recorded, shown;
static bool discard, verbose;

static void accept_line(const char *line)
{
	static const char *const known[] = {
		"Master Disable Timed Out, 100 usec",
		"loaded firmware version " VERSION " so-a0-gf-a0-89.ucode op_mode iwlmvm",
		"Loaded ucode is not valid!",
		"Timeout waiting for PNVM load!",
		"Direct firmware load for " UCODE " failed with error -2",
		"Direct firmware load for " PNVM " failed with error -2",
	};
	if (recorded == COUNT(messages))
		return;
	if (line[0] == '<' && line[1] >= '0' && line[1] <= '7' && line[2] == '>')
		line += 3;
	if (*line == '[') {
		size_t n = strspn(++line, " 0123456789.");
		if (strncmp(line+n, "] ", 2))
			return;
		line += n+2;
	}
	const char *prefix = "iwlwifi 0000:00:00.0: ";
	if (strncmp(line, prefix, strlen(prefix)))
		return;
	line += strlen(prefix);
	for (size_t i = 0; i < COUNT(known); i++) {
		if (!strcmp(line, known[i])) {
			snprintf(messages[recorded++], sizeof(messages[0]), "%s", known[i]);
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
	if (*tail && (strncmp(tail, otp, strlen(otp)) ||
	    !tail[strlen(otp)] || strlen(tail+strlen(otp)) > 8 ||
	    strspn(tail+strlen(otp), "0123456789abcdefABCDEF") != strlen(tail+strlen(otp))))
		return;
	snprintf(messages[recorded++], sizeof(messages[0]),
		 "base HW address: %.8s:**:**:%.2s%s", line, line+15, tail);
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

void wifi_diagnostics(void)
{
	for (int n = 0;; n++) {
		pthread_mutex_lock(&diagnostics);
		const char *line = shown < recorded ? messages[shown++] : NULL;
		pthread_mutex_unlock(&diagnostics);
		if (!line)
			break;
		puts(line);
		if (n % 10 == 9 && wifi_page())
			return;
	}
}

void wifi_output(const struct radios *r)
{
	verbose = r->scan && r->verbose;
	if (!r->scan || !r->simulated)
		return;
#define TEST_PREFIX "iwlwifi 0000:00:00.0: "
	static const char example[] =
		"<6>[    1.000001] " TEST_PREFIX "base HW address: aa:bb:cc:dd:ee:ff\n"
		TEST_PREFIX "base HW address: aa:bb:cc:dd:ee:ff, OTP minor version: 0x42\n"
		TEST_PREFIX "Direct firmware load for " UCODE " failed with error -2\n"
		"cfg80211: rejected-record\n<3>mac80211: rejected-record\n"
		"wlan0: associated with aa:bb:cc:dd:ee:ff\n"
		TEST_PREFIX "base HW address: aa:bb:cc:dd:ee:ff rejected-record\n"
		TEST_PREFIX "rejected-record\n";
	lkl_host_ops.print(example, 44);
	lkl_host_ops.print(example+44, sizeof(example)-45);
}

int wifi_probe_test(void)
{
	/* The callback and the first-error slot are the production ones. */
	status("reset", 0, 0, 0);
	status("vfio", 0, 0, 0);
	return !fault || strcmp(fault, "device-reset");
}
