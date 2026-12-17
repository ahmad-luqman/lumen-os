// SPDX-License-Identifier: GPL-2.0-only
/* Lumen owns Ethernet and IP. LKL owns the PCI driver and one packet socket.
 * The two fd spaces are independent, even when the numbers happen to match.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/ethtool.h>
#include <linux/if.h>
#include <linux/if_arp.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <linux/if_tun.h>
#include <linux/rtnetlink.h>
#include <linux/sockios.h>
#include <poll.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/eventfd.h>
#include <sys/ioctl.h>
#include <sys/resource.h>
#include <unistd.h>
#include <lkl_host.h>

extern int lkl_vfio_noiommu_setup(unsigned int group, const char *bdf, size_t mem);
extern void lkl_vfio_release_ram(void);
extern int lkl_vfio_irqs(int *type, int *irqs, int capacity);
extern int lkl_vfio_msix_error(const char **operation);
extern int lkl_vfio_stop_error(const char **operation);
extern int lkl_vfio_test_bind(int errors);
extern void lkl_vfio_test_fail_poll(void);
extern int lkl_vfio_test_stop(void);

enum { RAM_MIB = 128, QUEUES = 3, FEATURE_WORDS = 2 };
enum end { TAP, PACKET };
enum reason { SHORT, OVERSIZE, VLAN, EAPOL, OUTGOING, TRUNCATED, CONTROL,
	      NO_AUX, BAD_AUX, REASONS };
static const char *const reasons[] = {
	"short", "oversize", "vlan", "eapol", "outgoing", "truncated",
	"control", "missing_aux", "bad_aux"
};
static const char *const aggregation[] = {
	"rx-gro", "rx-gro-hw", "rx-lro", "rx-gro-list", "rx-udp-gro-forwarding"
};
#define COUNT(a) (sizeof(a) / sizeof((a)[0]))

struct nic {
	char name[LKL_IFNAMSIZ];
	int index, irq[QUEUES];
	uint8_t mac[ETH_ALEN];
	uint32_t mask[FEATURE_WORDS];
};

struct frame {
	uint8_t data[ETH_FRAME_LEN + 1];
	struct sockaddr_ll from;
	struct lkl_user_msghdr msg;
	union {
		struct cmsghdr header;
		unsigned char bytes[CMSG_SPACE(sizeof(struct tpacket_auxdata))];
	} control;
};

struct worker {
	struct pump *pump;
	enum end input;
	pthread_t thread;
	uint64_t drops[REASONS];
};

struct pump {
	struct nic nic;
	struct ifreq tap;
	int fd[2], stop_fd[2];
	atomic_bool stop, failed;
	pthread_t coordinator;
	struct worker workers[2];
	struct script *test;
};

enum scenario {
	REAL, INIT_FAIL, SETUP_FAIL, START_FAIL, IPV6_FAIL, EARLY_ADDRESS, LATE_ADDRESS,
	MSI_FALLBACK, MISSING_IRQ, REBOUND_IRQ, SET_FAIL, GET_FAIL, MISSING_NAME, STILL_ACTIVE, FRAMES,
	SHORT_WRITE, READ_FAIL, WRITE_FAIL, BUSY, DISCARD, INTERRUPTED, HALT_FAIL, STOP_FAIL,
	CHANGED_IRQ, SAMPLE_FAIL, VFIO_FAIL, MSIX_ALLOC_FAIL, CARRIER_FAIL
};

struct stream {
	int reads, writes, outputs, polls, lkl_polls;
	atomic_bool ready;
};

struct script {
	enum scenario scenario;
	int inject;
	char trace[32];
	int step, checks, joined, handshakes, up_checks, success, vfio_error;
	int writable_polls, live_error, post_close_error, startup_error, carrier_reads, socket_error;
	const char *operation;
	FILE *errors;
	char report[512];
	char sample[128];
	struct stream stream[2];
	atomic_bool mismatch;
};

static sigset_t signals;
static int scripted_io(struct worker *, enum end, bool, struct frame *, int, int);
static void scripted_poll(struct worker *, enum end, int, short, int, short);
static int scripted_ethtool(struct script *, void *);

static int failure(struct pump *p, const char *op, int err)
{
	FILE *out = p->test ? p->test->errors : stderr;
	if (out)
		fprintf(out, "lkl-net: FAIL %s (%d)\n", op, err);
	p->failed = true;
	return -1;
}

/* Return negative errno on either side. No stop event is ever consumed. */
static int host(int result)
{
	return result < 0 ? -errno : result;
}

enum { TEST_NETLINK_FD = -2 };

/* The carrier wait has no data fd. Release the MSI thread while the
 * link is still down, before the watchdog can report it up.
 */
static lkl_long_t scripted_lkl_poll(struct lkl_pollfd *fds, int count, int timeout)
{
	if (count != 2 || timeout <= 0)
		return -EINVAL;
	if (fds[0].fd == -1) {
		lkl_vfio_test_fail_poll();
		return 0;
	}
	if (fds[0].fd == TEST_NETLINK_FD) {
		fds[0].revents = POLLERR;
		return 1;
	}
	struct pollfd host_fds[] = {
		{fds[0].fd, fds[0].events, 0}, {fds[1].fd, fds[1].events, 0}
	};
	int n = host(poll(host_fds, count, timeout));
	fds[0].revents = host_fds[0].revents;
	fds[1].revents = host_fds[1].revents;
	return n;
}

static int wait_fd(struct pump *p, enum end end, int fd, short events, int timeout,
		   struct worker *worker)
{
	int stop = p->stop_fd[end];
	/* A stop write can fail before it reaches the eventfd (even -EAGAIN
	 * when LKL creates a host task). Recheck stop on both kernels.
	 */
	int interval = timeout < 0 ? 100 : timeout;
	for (;;) {
		int n;
		short ready, stopped;

		if (p->stop)
			return -ECANCELED;
		if (end == TAP) {
			struct pollfd fds[] = { {fd, events, 0}, {stop, POLLIN, 0} };
			if (p->test && worker)
				scripted_poll(worker, end, fds[0].fd, fds[0].events,
					      fds[1].fd, fds[1].events);
			n = host(poll(fds, 2, interval));
			ready = fds[0].revents;
			stopped = fds[1].revents;
		} else {
			struct lkl_pollfd fds[] = { {fd, events, 0}, {stop, LKL_POLLIN, 0} };
			lkl_long_t (*poll_fn)(struct lkl_pollfd *, int, int) =
				p->test ? scripted_lkl_poll : lkl_sys_poll;
			if (p->test && worker) {
				p->test->stream[worker->input].lkl_polls++;
				scripted_poll(worker, end, fds[0].fd, fds[0].events,
					      fds[1].fd, fds[1].events);
			}
			n = poll_fn(fds, 2, interval);
			if (p->test && n == -EINVAL)
				p->test->mismatch = true;
			ready = fds[0].revents;
			stopped = fds[1].revents;
		}
		if (n == -EINTR)
			continue;
		if (p->stop || (stopped & POLLIN))
			return -ECANCELED;
		if (!n && timeout < 0)
			continue;
		if (n <= 0)
			return n;
		if (end == PACKET && (ready & POLLERR)) {
			int error = 0, len = sizeof(error);
			if (p->test)
				error = p->test->socket_error;
			else {
				int err = lkl_sys_getsockopt(fd, SOL_SOCKET, SO_ERROR,
							     (char *)&error, &len);
				if (err)
					return err;
			}
			return len == sizeof(error) && error > 0 ? -error : -EIO;
		}
		if (!(ready & events))
			return -EIO;
		if (p->test && !worker && end == TAP && fd == p->fd[TAP] && events == POLLOUT)
			p->test->writable_polls++;
		return 0;
	}
}

static void *coordinate(void *arg)
{
	struct pump *p = arg;
	uint64_t one = 1;
	int sig, err;

	do {
		err = sigwait(&signals, &sig);
	} while (err == EINTR);
	if (err)
		failure(p, "sigwait", err);
	p->stop = true;
	for (int end = TAP; end <= PACKET; end++) {
		int fd = p->stop_fd[end], n;
		do {
			if (p->test && p->test->scenario == STOP_FAIL)
				n = p->test->inject ? -EAGAIN : -ENOMEM;
			else if (end == TAP || p->test)
				n = host(write(fd, &one, sizeof(one)));
			else
				n = lkl_sys_write(fd, (char *)&one, sizeof(one));
		} while (n == -EINTR);
		if (n != sizeof(one))
			failure(p, "stop eventfd", n);
	}
	return NULL;
}

static void request_stop(struct pump *p, int sig)
{
	if (!p->stop) {
		int err = pthread_kill(p->coordinator, sig);
		if (err && !p->stop) {
			failure(p, "pthread_kill", err);
			/* The coordinator cannot safely be abandoned in sigwait. */
			if (kill(getpid(), SIGTERM))
				_Exit(1);
		}
	}
}

static int find_nic(struct nic *nic)
{
	struct lkl_linux_dirent64 *entry;
	struct lkl_dir *dir;
	int err, closed;

	err = lkl_mount_fs("sysfs");
	if (err < 0)
		return err;
	dir = lkl_opendir("/sysfs/class/net", &err);
	if (!dir)
		return err;
	while ((entry = lkl_readdir(dir))) {
		const char *name = entry->d_name;
		char path[96], driver[128];
		int n;

		if (!strcmp(name, ".") || !strcmp(name, "..") || !strcmp(name, "lo"))
			continue;
		if (strlen(name) >= sizeof(nic->name)) {
			err = -ENAMETOOLONG;
			break;
		}
		/* Virtual interfaces such as sit0 have no PCI driver link. */
		snprintf(path, sizeof(path), "/sysfs/class/net/%s/device/driver", name);
		n = lkl_sys_readlink(path, driver, sizeof(driver));
		if (n == -ENOENT)
			continue;
		if (n < 0 || (size_t)n == sizeof(driver)) {
			err = n < 0 ? n : -ENAMETOOLONG;
			break;
		}
		if (n < 4 || memcmp(driver + n - 4, "/igb", 4))
			continue;
		if (nic->name[0]) {
			err = -EEXIST;
			break;
		}
		strcpy(nic->name, name);
	}
	if (!err)
		err = lkl_errdir(dir);
	closed = lkl_closedir(dir);
	if (err || closed)
		return err ? err : closed;
	return nic->name[0] ? 0 : -ENODEV;
}

static int read_value(const char *path, char *buf, size_t size)
{
	int fd = lkl_sys_open(path, LKL_O_RDONLY, 0);
	int n, err;

	if (fd < 0)
		return fd;
	n = lkl_sys_read(fd, buf, size - 1);
	err = lkl_sys_close(fd);
	if (n < 0)
		return n;
	if (!n || buf[n - 1] != '\n')
		return -EIO;
	buf[n - 1] = 0;
	return err;
}

static int disable_ipv6(struct pump *p)
{
	char path[96], value[8];
	int fd, n, err;

	if (p->test) {
		strcpy(value, p->test->scenario == IPV6_FAIL ? "0" : "1");
	} else {
		/* Only a missing protocol family excuses a missing sysctl. */
		fd = lkl_sys_socket(LKL_AF_INET6, LKL_SOCK_DGRAM, 0);
		if (fd == -EAFNOSUPPORT)
			return 0;
		if (fd < 0)
			return fd;
		err = lkl_sys_close(fd);
		if (err)
			return err;
		err = lkl_mount_fs("proc");
		if (err < 0)
			return err;
		snprintf(path, sizeof(path), "/proc/sys/net/ipv6/conf/%s/disable_ipv6",
			 p->nic.name);
		fd = lkl_sys_open(path, LKL_O_WRONLY, 0);
		if (fd < 0)
			return fd;
		n = lkl_sys_write(fd, "1\n", 2);
		err = lkl_sys_close(fd);
		if (n != 2)
			return n < 0 ? n : -EIO;
		if (err)
			return err;
		err = read_value(path, value, sizeof(value));
		if (err)
			return err;
	}
	return strcmp(value, "1") ? -EIO : 0;
}

/* One datagram. Return 1 for more, zero for a complete dump or -errno. */
static int address_reply(struct nlmsghdr *h, int n, unsigned int index)
{
	for (; NLMSG_OK(h, (unsigned)n); h = NLMSG_NEXT(h, n)) {
		struct ifaddrmsg *addr = NLMSG_DATA(h);
		if (NLMSG_ALIGN(h->nlmsg_len) > (unsigned)n ||
		    h->nlmsg_seq != 1 || (h->nlmsg_flags & NLM_F_DUMP_INTR))
			return -EIO;
		if (h->nlmsg_type == NLMSG_ERROR || h->nlmsg_type == NLMSG_DONE) {
			int status;
			if (h->nlmsg_type == NLMSG_ERROR) {
				struct nlmsgerr *error = NLMSG_DATA(h);
				if (h->nlmsg_len < NLMSG_LENGTH(sizeof(*error)) ||
				    error->msg.nlmsg_seq != 1 || error->msg.nlmsg_type != RTM_GETADDR)
					return -EIO;
				status = error->error;
			} else {
				if (h->nlmsg_len < NLMSG_LENGTH(sizeof(status)))
					return -EIO;
				memcpy(&status, NLMSG_DATA(h), sizeof(status));
				if (!status)
					return 0;
			}
			/* A zero ACK cannot terminate a dump. */
			return status < 0 && status >= -4095 ? status : -EIO;
		}
		if (h->nlmsg_type != RTM_NEWADDR ||
		    h->nlmsg_len < NLMSG_LENGTH(sizeof(*addr)))
			return -EIO;
		if (addr->ifa_index == index)
			return -EADDRINUSE;
	}
	if (n)
		return -EIO;
	return 1;
}

/* RTM_GETADDR with AF_UNSPEC includes secondary and link-local addresses.
 * Accept only a complete, uninterrupted dump with a successful terminator.
 */
static int address_dump(struct pump *p, int fd)
{
	struct {
		struct nlmsghdr hdr;
		struct ifaddrmsg addr;
	} request = {
		.hdr = { .nlmsg_len = sizeof(request), .nlmsg_type = RTM_GETADDR,
			 .nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP, .nlmsg_seq = 1 },
	};
	int n;
	for (;;) {
		if (p->stop)
			return -ECANCELED;
		n = lkl_sys_send(fd, &request, sizeof(request), 0);
		if (n == -EINTR)
			continue;
		if (n != -EAGAIN)
			break;
		int err = wait_fd(p, PACKET, fd, POLLOUT, -1, NULL);
		if (err)
			return err;
	}
	if (n != sizeof(request))
		return n < 0 ? n : -EIO;
	for (;;) {
		_Alignas(struct nlmsghdr) char buf[8192];
		struct nlmsghdr *h = (void *)buf;
		int err = wait_fd(p, PACKET, fd, POLLIN, -1, NULL);
		if (err)
			return err;
		n = lkl_sys_recv(fd, buf, sizeof(buf), MSG_TRUNC);
		if (n == -EINTR || n == -EAGAIN)
			continue;
		if (n <= 0 || n > (int)sizeof(buf))
			return n < 0 ? n : -EIO;
		err = address_reply(h, n, p->nic.index);
		if (err <= 0)
			return err;
	}
}

static int scripted_addresses(struct pump *p)
{
	struct script *t = p->test;
	bool present = t->scenario == (++t->checks == 1 ? EARLY_ADDRESS : LATE_ADDRESS);
	/* A link-local address on another interface must not block startup. */
	struct {
		struct nlmsghdr hdr;
		struct ifaddrmsg addr;
		struct rtattr attr;
		unsigned char ip[16];
		struct nlmsghdr done;
		int status;
	} reply = {
		.hdr = { .nlmsg_len = NLMSG_LENGTH(sizeof(reply.addr) + RTA_LENGTH(16)),
			 .nlmsg_type = RTM_NEWADDR, .nlmsg_seq = 1 },
		.addr = { .ifa_family = AF_INET6, .ifa_scope = RT_SCOPE_LINK,
			  .ifa_prefixlen = 64, .ifa_index = p->nic.index + !present },
		.attr = { .rta_len = RTA_LENGTH(16), .rta_type = IFA_ADDRESS },
		.ip = { 0xfe, 0x80, [15] = 1 },
		.done = { .nlmsg_len = NLMSG_LENGTH(sizeof(int)),
			  .nlmsg_type = NLMSG_DONE, .nlmsg_seq = 1 },
	};
	int err = address_reply(&reply.hdr, sizeof(reply), p->nic.index);
	if (err != (present ? -EADDRINUSE : 0))
		t->mismatch = true;
	return err;
}

static int no_addresses(struct pump *p)
{
	if (p->test)
		return scripted_addresses(p);
	int fd = lkl_sys_socket(LKL_AF_NETLINK, LKL_SOCK_DGRAM | LKL_O_NONBLOCK,
				LKL_NETLINK_ROUTE);
	if (fd < 0)
		return fd;
	int err = address_dump(p, fd);
	int closed = lkl_sys_close(fd);
	return err ? err : closed;
}

/* Linux x86-64 and 64-bit LKL share the ifreq and ethtool UAPI layout. */
static int ethtool(struct pump *p, int fd, void *cmd)
{
	struct ifreq ifr = {0};
	_Static_assert(sizeof(ifr) == sizeof(struct lkl_ifreq), "ifreq ABI");
	if (p->test)
		return scripted_ethtool(p->test, cmd);
	strcpy(ifr.ifr_name, p->nic.name);
	ifr.ifr_data = cmd;
	return lkl_sys_ioctl(fd, SIOCETHTOOL, (lkl_ulong_t)&ifr);
}

/* Linux 6.18's netdev_features_t is u64. GSTRINGS returns the entire
 * string set regardless of the input length. Resolve names, never assume
 * the position of a feature or infer active bits from the requested ones.
 */
struct feature_count {
	uint32_t cmd, reserved;
	uint64_t mask;
	uint32_t count;
};
struct feature_names {
	uint32_t cmd, string_set, len;
	char names[32 * FEATURE_WORDS][ETH_GSTRING_LEN];
};
struct get_features {
	uint32_t cmd, size;
	struct ethtool_get_features_block blocks[FEATURE_WORDS];
};
struct set_features {
	uint32_t cmd, size;
	struct ethtool_set_features_block blocks[FEATURE_WORDS];
};

static int features(struct pump *p, int fd, bool verify)
{
	struct get_features get = { .cmd = ETHTOOL_GFEATURES, .size = FEATURE_WORDS };
	struct set_features set = { .cmd = ETHTOOL_SFEATURES, .size = FEATURE_WORDS };
	int err = ethtool(p, fd, &get);

	if (err || get.size != FEATURE_WORDS)
		return err ? err : -EIO;
	if (verify) {
		for (int i = 0; i < FEATURE_WORDS; i++)
			if (get.blocks[i].active & p->nic.mask[i])
				return -EIO;
		return 0;
	}

	struct feature_names names = { .cmd = ETHTOOL_GSTRINGS, .string_set = ETH_SS_FEATURES };
	struct feature_count info = {
		.cmd = ETHTOOL_GSSET_INFO, .mask = 1ULL << ETH_SS_FEATURES,
	};
	err = ethtool(p, fd, &info);
	if (err || info.mask != (1ULL << ETH_SS_FEATURES) ||
	    !info.count || info.count > COUNT(names.names))
		return err ? err : -EIO;
	err = ethtool(p, fd, &names);
	if (err || names.len != info.count)
		return err ? err : -EIO;
	for (unsigned i = 0; i < COUNT(aggregation); i++) {
		int found = 0;
		for (unsigned j = 0; j < names.len; j++) {
			if (!strncmp(names.names[j], aggregation[i], ETH_GSTRING_LEN)) {
				p->nic.mask[j / 32] |= 1u << (j % 32);
				found++;
			}
		}
		if (found != 1)
			return -ENODATA;
	}
	for (int i = 0; i < FEATURE_WORDS; i++)
		set.blocks[i].valid = p->nic.mask[i] & get.blocks[i].available;
	return ethtool(p, fd, &set);
}

static int configure(struct pump *p, int fd)
{
	struct nic *nic = &p->nic;
	struct lkl_ifreq ifr = {0};
	int err;

	if (!p->test) {
		err = find_nic(nic);
		if (err)
			return err;
		strcpy(ifr.lkl_ifr_name, nic->name);
		err = lkl_sys_ioctl(fd, LKL_SIOCGIFINDEX, (lkl_ulong_t)&ifr);
		if (err)
			return err;
		nic->index = ifr.lkl_ifr_ifindex;
		err = lkl_sys_ioctl(fd, LKL_SIOCGIFHWADDR, (lkl_ulong_t)&ifr);
		if (err)
			return err;
		memcpy(nic->mac, ifr.lkl_ifr_hwaddr.sa_data, ETH_ALEN);
	}
	err = features(p, fd, false);
	if (!err)
		err = disable_ipv6(p);
	if (err || p->test)
		return err;
	err = lkl_sys_ioctl(fd, LKL_SIOCGIFFLAGS, (lkl_ulong_t)&ifr);
	if (err)
		return err;
	ifr.lkl_ifr_flags |= LKL_IFF_UP;
	return lkl_sys_ioctl(fd, LKL_SIOCSIFFLAGS, (lkl_ulong_t)&ifr);
}

static int startup_backend_error(const char **step)
{
	int err = lkl_vfio_stop_error(NULL);
	if (err)
		*step = NULL; /* Cleanup reports the saved operation and errno once. */
	return -err;
}

static int read_irqs(struct pump *p, const char **step)
{
	int count, type, irq[QUEUES];

	if (p->test && p->test->scenario != VFIO_FAIL && p->test->scenario != CARRIER_FAIL) {
		count = QUEUES;
		type = p->test->scenario == MSI_FALLBACK || p->test->scenario == MSIX_ALLOC_FAIL ?
		       LKL_PCI_IRQ_MSI : LKL_PCI_IRQ_MSIX;
		irq[0] = 10;
		irq[1] = 11;
		irq[2] = p->test->scenario == MISSING_IRQ ? 0 : 12;
		if ((p->test->scenario == REBOUND_IRQ && p->test->checks == 2) ||
		    (p->test->scenario == CHANGED_IRQ && p->test->joined == 2 &&
		     (!p->test->inject || p->fd[TAP] < 0)))
			irq[2] = 99;
	} else {
		count = lkl_vfio_irqs(&type, irq, QUEUES);
	}
	/* The thread saves a poll failure before marking itself done. */
	if (step) {
		int err = startup_backend_error(step);
		if (err)
			return err;
	}
	if (count != QUEUES || type != LKL_PCI_IRQ_MSIX) {
		int err = lkl_vfio_msix_error(NULL);
		if (err && step)
			*step = NULL; /* Cleanup reports the saved setup error. */
		return err ? -err : -ENODEV;
	}
	for (int i = 0; i < QUEUES; i++) {
		if (irq[i] <= 0 || (p->nic.irq[i] && irq[i] != p->nic.irq[i]))
			return -ENODEV;
		for (int j = 0; j < i; j++)
			if (irq[i] == irq[j])
				return -EINVAL;
	}
	memcpy(p->nic.irq, irq, sizeof(irq));
	return 0;
}

static int bind_packet(struct pump *p)
{
	struct sockaddr_ll addr = {
		.sll_family = LKL_AF_PACKET,
		.sll_protocol = htons(ETH_P_ALL),
		.sll_ifindex = p->nic.index,
	};
	int one = 1, err;
	int fd = lkl_sys_socket(LKL_AF_PACKET, LKL_SOCK_RAW | LKL_O_NONBLOCK, 0);
	if (fd < 0)
		return fd;
	p->fd[PACKET] = fd;
	err = lkl_sys_setsockopt(fd, SOL_PACKET, PACKET_AUXDATA, (char *)&one, sizeof(one));
	if (err)
		return err;
	return lkl_sys_bind(fd, (struct lkl_sockaddr *)&addr, sizeof(addr));
}

static int carrier(struct pump *p, const char **step)
{
	char path[96], value[32];
	snprintf(path, sizeof(path), "/sysfs/class/net/%s/operstate", p->nic.name);
	for (;;) {
		int err = startup_backend_error(step);
		if (err)
			return err;
		if (p->test) {
			struct script *t = p->test;
			bool down = t->scenario == CARRIER_FAIL && !t->inject && !t->carrier_reads;
			t->carrier_reads++;
			strcpy(value, down ? "down" : "up");
		} else {
			err = read_value(path, value, sizeof(value));
		}
		if (err || !strcmp(value, "up"))
			return err;
		err = wait_fd(p, PACKET, -1, 0, 100, NULL);
		if (err)
			return err;
	}
}

static int open_tap(struct pump *p)
{
	struct ifreq *req = &p->tap;
	int fd = open("/dev/net/tun", O_RDWR | O_NONBLOCK);
	if (fd < 0)
		return -errno;
	p->fd[TAP] = fd;
	req->ifr_flags = IFF_TAP | IFF_NO_PI;
	if (ioctl(fd, TUNSETIFF, req) || ioctl(fd, TUNSETOFFLOAD, 0))
		return -errno;
	req->ifr_hwaddr.sa_family = ARPHRD_ETHER;
	memcpy(req->ifr_hwaddr.sa_data, p->nic.mac, ETH_ALEN);
	if (ioctl(fd, SIOCSIFHWADDR, req))
		return -errno;
	memset(&req->ifr_hwaddr, 0, sizeof(req->ifr_hwaddr));
	if (ioctl(fd, SIOCGIFHWADDR, req))
		return -errno;
	return 0;
}

#define MAC_FMT "%02x:%02x:%02x:%02x:%02x:%02x"
#define MAC(m) (m)[0], (m)[1], (m)[2], (m)[3], (m)[4], (m)[5]

static int handshake(struct pump *p)
{
	struct nic *n = &p->nic;
	uint8_t *mac = (void *)p->tap.ifr_hwaddr.sa_data;
	if (memcmp(n->mac, mac, ETH_ALEN))
		return -EIO;
	if (p->test) {
		/* Saturate a real eventfd to represent a down TAP. Make it
		 * writable only after the handshake, before the IFF_UP race.
		 */
		uint64_t value = UINT64_MAX - 1;
		int fd = p->fd[TAP] = eventfd(0, EFD_NONBLOCK);
		if (fd < 0 || write(fd, &value, sizeof(value)) != sizeof(value))
			return -EIO;
		struct pollfd down = { fd, POLLOUT, 0 };
		if (poll(&down, 1, 0) != 0)
			return -EIO;
		p->test->handshakes++;
		if (read(fd, &value, sizeof(value)) != sizeof(value))
			return -EIO;
		/* Both data fds are readable and writable for the retry script.
		 * Leave them empty for scripts waiting for stop on input.
		 */
		bool frames = p->test->scenario == FRAMES;
		if (frames && eventfd_write(fd, 1))
			return -errno;
		p->fd[PACKET] = host(eventfd(frames, EFD_NONBLOCK));
		return p->fd[PACKET] < 0 ? p->fd[PACKET] : 0;
	}
	if (printf("lkl-net: tap=%s nic=%s index=%d mac=" MAC_FMT " tap_mac=" MAC_FMT
		   " addresses=none aggregation=off msix=0:%d,1:%d,2:%d\n",
		   p->tap.ifr_name, n->name, n->index, MAC(n->mac), MAC(mac),
		   n->irq[0], n->irq[1], n->irq[2]) < 0 || fflush(stdout))
		return -EIO;
	return 0;
}

static int wait_tap(struct pump *p)
{
	struct ifreq req = p->tap;
	int fd = p->test ? -1 : socket(AF_INET, SOCK_DGRAM, 0);
	int err;
	if (!p->test && fd < 0)
		return -errno;
	do {
		err = wait_fd(p, TAP, p->fd[TAP], POLLOUT, -1, NULL);
		if (err)
			break;
		if (p->test) {
			/* First writable indication races an administrative down. */
			req.ifr_flags = ++p->test->up_checks == 1 ? 0 : IFF_UP;
		} else {
			err = host(ioctl(fd, SIOCGIFFLAGS, &req));
			if (err)
				break;
		}
	} while (!(req.ifr_flags & IFF_UP));
	if (p->test)
		return err;
	int closed = host(close(fd));
	return err ? err : closed;
}

static int startup(struct pump *p)
{
	int fd = p->test ? -1 : lkl_sys_socket(LKL_AF_INET, LKL_SOCK_DGRAM, 0);
	if (!p->test && fd < 0)
		return failure(p, "control socket", fd);
	const char *step = "configure";
	int err = configure(p, fd);
#define STEP(label, expr) do { if (!err) { step = label; err = (expr); } } while (0)
	STEP("addresses after up", no_addresses(p));
	if (p->test && p->test->scenario == VFIO_FAIL)
		STEP("test binding", lkl_vfio_test_bind(p->test->inject));
	if (p->test && p->test->scenario == CARRIER_FAIL)
		STEP("test binding", lkl_vfio_test_bind(4));
	STEP("MSI-X", read_irqs(p, &step));
	if (!p->test)
		STEP("packet", bind_packet(p));
	STEP("carrier", carrier(p, &step));
	STEP("addresses after carrier", no_addresses(p));
	STEP("aggregation readback", features(p, fd, true));
	if (!p->test) {
		int closed = lkl_sys_close(fd);
		STEP("control close", closed);
		STEP("TAP", open_tap(p));
	} else if (!err && p->test->scenario == CARRIER_FAIL && p->test->inject) {
		lkl_vfio_test_fail_poll();
	}
	STEP("live MSI-X", read_irqs(p, &step));
	STEP("handshake", handshake(p));
	STEP("TAP up", wait_tap(p));
#undef STEP
	if (p->test)
		p->test->startup_error = err;
	if (!step)
		return -1;
	return err ? failure(p, step, err) : 0;
}

static enum reason classify(enum end input, const struct frame *f, int n)
{
	if (n > ETH_FRAME_LEN)
		return OVERSIZE;
	if (input == PACKET) {
		const struct cmsghdr *c = &f->control.header;
		struct tpacket_auxdata aux;

		if (f->msg.msg_namelen != sizeof(f->from) || f->from.sll_family != AF_PACKET)
			return BAD_AUX;
		if (f->from.sll_pkttype == PACKET_OUTGOING)
			return OUTGOING;
		if (f->msg.msg_flags & MSG_TRUNC)
			return TRUNCATED;
		if (f->msg.msg_flags & MSG_CTRUNC)
			return CONTROL;
		if (!f->msg.msg_controllen)
			return NO_AUX;
		if (f->msg.msg_controllen != sizeof(f->control.bytes) ||
		    c->cmsg_level != SOL_PACKET || c->cmsg_type != PACKET_AUXDATA ||
		    c->cmsg_len != CMSG_LEN(sizeof(aux)))
			return BAD_AUX;
		memcpy(&aux, CMSG_DATA(c), sizeof(aux));
		if (aux.tp_status & TP_STATUS_VLAN_VALID)
			return VLAN;
		if (aux.tp_len != (unsigned)n || aux.tp_snaplen != (unsigned)n)
			return BAD_AUX;
	}
	if (n < ETH_HLEN)
		return SHORT;
	switch ((f->data[12] << 8) | f->data[13]) {
	case ETH_P_8021Q:
	case ETH_P_8021AD:
		return VLAN;
	case ETH_P_PAE:
		return EAPOL;
	default:
		return REASONS;
	}
}

/* A retry never advances the buffer. Only recvmsg's in/out fields need
 * resetting across calls. One worker owns each frame until delivery.
 */
static int transfer(struct worker *w, struct frame *f, bool sending, int length)
{
	struct pump *p = w->pump;
	enum end end = sending ? 1 - w->input : w->input;
	int fd = p->fd[end];
	short events = sending ? POLLOUT : POLLIN;
	int size = sending ? length : (end == TAP ? (int)sizeof(f->data) : ETH_FRAME_LEN);
	int flags = !sending && end == PACKET ? MSG_TRUNC : 0;
	struct lkl_iovec iov = { .iov_base = f->data, .iov_len = size };

	while (!p->stop) {
		int n;
		if (!sending && end == PACKET) {
			f->msg = (struct lkl_user_msghdr) {
				.msg_name = &f->from, .msg_namelen = sizeof(f->from),
				.msg_control = f->control.bytes,
				.msg_controllen = sizeof(f->control.bytes),
				.msg_iov = &iov, .msg_iovlen = 1,
			};
		}
		if (p->test)
			n = scripted_io(w, end, sending, f, size, flags);
		else if (end == TAP)
			n = host(sending ? write(fd, f->data, size) : read(fd, f->data, size));
		else if (sending)
			n = lkl_sys_send(fd, f->data, size, flags);
		else
			n = lkl_sys_recvmsg(fd, &f->msg, flags);
		if (n == -EINTR)
			continue;
		if (n == -EAGAIN) {
			if (p->stop)
				break;
			n = wait_fd(p, end, fd, events, -1, w);
			if (!n)
				continue;
		}
		if (sending && n >= 0 && n != length)
			return -EIO;
		return n;
	}
	return -ECANCELED;
}

static void *forward(void *arg)
{
	struct worker *w = arg;
	struct pump *p = w->pump;
	struct frame frame;
	while (!p->stop) {
		int n = transfer(w, &frame, false, 0);
		if (n >= 0) {
			enum reason why = classify(w->input, &frame, n);
			if (why != REASONS) {
				w->drops[why]++;
				continue;
			}
			n = transfer(w, &frame, true, n);
		}
		if (n < 0) {
			if (n != -ECANCELED || !p->stop) {
				failure(p, w->input == TAP ? "TAP to igb" : "igb to TAP", n);
				request_stop(p, SIGTERM);
			}
			break;
		}
	}
	return NULL;
}

static void join_thread(pthread_t thread)
{
	int err = pthread_join(thread, NULL);
	if (err) {
		/* A worker could still be inside LKL or referencing the stack. */
		fprintf(stderr, "lkl-net: FAIL pthread_join (%d)\n", err);
		_Exit(1);
	}
}

static int run_workers(struct pump *p)
{
	int started = 0;
	for (int end = TAP; end <= PACKET; end++) {
		struct worker *w = &p->workers[end];
		w->pump = p;
		w->input = end;
		int err = pthread_create(&w->thread, NULL, forward, w);
		if (err) {
			failure(p, "worker", err);
			request_stop(p, SIGTERM);
			break;
		}
		started++;
	}
	for (int i = 0; i < started; i++) {
		join_thread(p->workers[i].thread);
		if (p->test)
			p->test->joined++;
	}
	return started;
}

static void cleanup_fds(struct pump *p)
{
	for (int end = TAP; end <= PACKET; end++) {
		if (p->fd[end] >= 0) {
			int err = end == TAP || p->test ? host(close(p->fd[end])) :
				  lkl_sys_close(p->fd[end]);
			if (err)
				failure(p, "close data fd", err);
			p->fd[end] = -1;
		}
		int fd = p->stop_fd[end];
		if (fd < 0)
			continue;
		if (p->test && p->test->joined == 2) {
			uint64_t value;
			int n = host(read(fd, &value, sizeof(value)));
			if (p->test->scenario == STOP_FAIL ? n != -EAGAIN :
			    n != sizeof(value) || value != 1)
				p->test->mismatch = true;
		}
		int err = end == TAP || p->test ? host(close(fd)) : lkl_sys_close(fd);
		if (err)
			failure(p, "close stop fd", err);
		p->stop_fd[end] = -1;
	}
}

/* Keys include the leading space and values the trailing space. */
static bool sample_field(const char *line, const char *key, const char *value)
{
	const char *field = strstr(line, key);
	if (!field)
		return false;
	field += strlen(key);
	return !strncmp(field, value, strlen(value)) && !strstr(field, key);
}

/* Read all claims before selecting the unique group-0 record for this BDF.
 * Reserve one extra byte to distinguish a full snapshot from an overrun.
 */
static int read_passthrough(FILE *in, const char *bdf, char *snapshot, size_t size,
			    const char **op)
{
	char prefix[sizeof("noiommu-0 0000:00:00.0 ")];
	char *own = NULL, *save;
	errno = 0;
	size_t n = fread(snapshot, 1, size, in);

	if (ferror(in)) {
		*op = "post-close read";
		return errno ? -errno : -EIO;
	}
	if (!n) {
		*op = "post-close empty sample";
		return -EIO;
	}
	if (n == size) {
		*op = "post-close overlong line";
		return -EIO;
	}
	if (snapshot[n - 1] != '\n') {
		*op = "post-close missing newline";
		return -EIO;
	}
	*op = "post-close bad content";
	if (memchr(snapshot, 0, n))
		return -EIO;
	snapshot[n] = 0;
	snprintf(prefix, sizeof(prefix), "noiommu-0 %s ", bdf);
	for (char *line = strtok_r(snapshot, "\n", &save); line; line = strtok_r(NULL, "\n", &save)) {
		if (strncmp(line, prefix, strlen(prefix)))
			continue;
		if (own)
			return -EIO;
		own = line;
	}
	if (!own)
		return -EIO;
	/* Delimit even the last field with a space for whole-token matches. */
	n = strlen(own);
	memmove(snapshot, own, n);
	snapshot[n] = ' ';
	snapshot[n + 1] = 0;
	if (!sample_field(snapshot, " state=", "open ") || !sample_field(snapshot, " block=", "held "))
		return -EIO;
	snapshot[n] = '\n';
	return 0;
}

/* Print only our claim, even when other groups share the snapshot.
 * Linux has no /proc/lumen, so ENOENT emits a missing-file record.
 * Preserve host errors and distinguish framing, content and stdout failures
 * by operation even when they all return -EIO.
 */
static int print_passthrough(FILE *in, FILE *out, const char *bdf, const char **op)
{
	char line[4096 + 1];
	const char *record = "/proc/lumen/passthrough missing\n";

	if (!in) {
		if (errno != ENOENT) {
			*op = "post-close open";
			return -errno;
		}
	} else {
		int err = read_passthrough(in, bdf, line, sizeof(line), op);
		if (fclose(in) && !err) {
			*op = "post-close close";
			return -errno;
		}
		if (err)
			return err;
		record = line;
	}
	*op = "post-close stdout";
	return fprintf(out, "lkl-net: post-close %s", record) < 0 || fflush(out) || ferror(out) ?
	       -EIO : 0;
}

static const struct {
	char *text;
	const char *label;
} bad_samples[] = {
	{ "", "empty sample" },
	{ "noiommu-0 0000:00:03.0 state=open block=held", "missing newline" },
	{ "garbage\n", "bad content" },
	{ "noiommu-0 0000:00:04.0 state=open block=held\n", "bad content" },
	{ "noiommu-0 0000:00:03.0 state=closed block=held\n", "bad content" },
	{ "noiommu-0 0000:00:03.0 state=open block=free\n", "bad content" },
	{ "noiommu-1 0000:00:04.0 state=free block=held\n"
	  "noiommu-2 0000:00:05.0 state=free block=held\n", "bad content" },
	{ "noiommu-0 0000:00:03.0 state=open block=held\n"
	  "noiommu-0 0000:00:03.0 state=open block=held\n", "bad content" },
	{ "noiommu-0 0000:00:03.0 state=free state=open block=held\n", "bad content" },
	{ "noiommu-0 0000:00:03.0 state=open block=held block=held\n", "bad content" },
};

static int post_close(struct pump *p, const char *bdf, const char **op)
{
	struct script *t = p->test;
	if (!t)
		return print_passthrough(fopen("/proc/lumen/passthrough", "r"), stdout, bdf, op);

	char *sample = t->scenario == SAMPLE_FAIL ? bad_samples[t->inject].text :
		       "noiommu-0 0000:00:03.0 state=open block=held\n";
	if (t->scenario == FRAMES)
		sample = "noiommu-1 0000:00:04.0 state=free block=held\n"
			 "noiommu-0 0000:00:03.0 state=open block=held\n"
			 "noiommu-2 0000:00:05.0 state=free block=held\n";
	*op = "post-close stdout";
	FILE *out = fmemopen(t->sample, sizeof(t->sample), "w");
	if (!out)
		return -errno;
	if (t->joined != 2 || p->fd[TAP] >= 0 || p->fd[PACKET] >= 0 ||
	    p->stop_fd[TAP] >= 0 || p->stop_fd[PACKET] >= 0)
		t->mismatch = true;
	else
		t->trace[t->step++] = 'P';
	FILE *in = NULL;
	if (t->scenario == BUSY)
		errno = ENOENT;
	else if (!*sample)
		in = fmemopen(NULL, 1, "w+");
	else
		in = fmemopen(sample, strlen(sample), "r");
	int err = print_passthrough(in, out, bdf, op);
	return fclose(out) && !err ? -EIO : err;
}

static void report(struct pump *p)
{
	FILE *out = p->test ? fmemopen(p->test->report, sizeof(p->test->report), "w") : stdout;
	if (!out) {
		failure(p, "drop report", -errno);
		return;
	}
	for (int i = TAP; i <= PACKET; i++) {
		fprintf(out, "lkl-net: drops from=%s", i == TAP ? "tap" : "igb");
		for (int j = 0; j < REASONS; j++)
			fprintf(out, " %s=%llu", reasons[j], (unsigned long long)p->workers[i].drops[j]);
		fputc('\n', out);
	}
	if (p->test) {
		if (fclose(out))
			p->test->mismatch = true;
		p->test->success++;
		return;
	}
	if (ferror(stdout) || puts("lkl-net: joined=2 halted=1") == EOF || fflush(stdout))
		failure(p, "stdout", -EIO);
}

/* The script substitutes kernel lifecycle calls. All paths share the same
 * unwind, including the error read after cleanup and the success record.
 */
static int record(struct script *t, char step, enum scenario fails)
{
	t->trace[t->step++] = step;
	return t->scenario == fails ? -EIO : 0;
}

static int raise_memlock(void)
{
	struct rlimit limit;
	rlim_t needed = RAM_MIB << 20;

	if (getrlimit(RLIMIT_MEMLOCK, &limit))
		return -errno;
	/* Type1 pins guest RAM. CAP_IPC_LOCK can still permit the mapping
	 * when the hard limit is smaller than RAM.
	 */
	if (needed > limit.rlim_max)
		needed = limit.rlim_max;
	if (limit.rlim_cur < needed) {
		limit.rlim_cur = needed;
		return host(setrlimit(RLIMIT_MEMLOCK, &limit));
	}
	return 0;
}

static int run_pump(struct pump *p, const char *bdf, bool noiommu)
{
	struct script *t = p->test;
	const char *operation;
	int joined = 0, err;

	p->fd[TAP] = p->fd[PACKET] = p->stop_fd[TAP] = p->stop_fd[PACKET] = -1;
	err = t ? record(t, 'I', INIT_FAIL) : lkl_init(&lkl_host_ops);
	if (err)
		return failure(p, "init", err);
	if (noiommu) {
		err = t ? record(t, 'V', SETUP_FAIL) :
		      host(lkl_vfio_noiommu_setup(0, bdf, RAM_MIB << 20));
		if (err) {
			failure(p, "VFIO setup", err);
			goto cleanup;
		}
	} else {
		err = raise_memlock();
		if (err) {
			failure(p, "RLIMIT_MEMLOCK", err);
			goto cleanup;
		}
	}
	err = t ? record(t, 'S', START_FAIL) :
	      lkl_start_kernel("mem=%dM ip=off lkl_pci=vfio%s%s", RAM_MIB,
			       noiommu ? "-noiommu0@" : "", bdf);
	if (err) {
		failure(p, "start", err);
		goto cleanup;
	}

	if (t && t->scenario == MSIX_ALLOC_FAIL && lkl_vfio_test_bind(16))
		t->mismatch = true;
	p->stop_fd[TAP] = t && t->scenario == MSIX_ALLOC_FAIL && t->inject ?
			  -EMFILE : host(eventfd(0, EFD_NONBLOCK));
	p->stop_fd[PACKET] = t ? host(eventfd(0, EFD_NONBLOCK)) :
			     lkl_sys_eventfd2(0, LKL_O_NONBLOCK);
	if (p->stop_fd[TAP] < 0 || p->stop_fd[PACKET] < 0) {
		failure(p, "stop fd", p->stop_fd[TAP] < 0 ? p->stop_fd[TAP] : p->stop_fd[PACKET]);
		goto halt;
	}
	err = pthread_create(&p->coordinator, NULL, coordinate, p);
	if (err) {
		failure(p, "coordinator", err);
		goto halt;
	}
	if (startup(p))
		request_stop(p, SIGTERM);
	else
		joined = run_workers(p);
	join_thread(p->coordinator);
	/* /proc/lumen/passthrough shows vectors and bound, but no per-entry
	 * index-to-IRQ bindings. Check all three before closing either endpoint.
	 */
	if (joined == 2 && !p->failed) {
		err = read_irqs(p, NULL);
		if (t)
			t->live_error = err;
		if (err)
			failure(p, "live MSI-X", err);
	}
halt:
	cleanup_fds(p);
	if (joined == 2 && !p->failed) {
		/* A count alone cannot detect a changed binding after TAP close. */
		err = read_irqs(p, NULL);
		if (t)
			t->post_close_error = err;
		if (err)
			failure(p, "post-close MSI-X", err);
		else if ((err = post_close(p, bdf, &operation)))
			failure(p, operation, err);
	}
	if (t && (t->scenario == VFIO_FAIL || t->scenario == CARRIER_FAIL) && lkl_vfio_test_stop())
		t->mismatch = true;
	err = t ? record(t, 'H', HALT_FAIL) : lkl_sys_halt();
	if (err)
		failure(p, "halt", err);
cleanup:
	if (t)
		record(t, 'C', REAL);
	else {
		/* A failed halt may leave CPUs using the mapping. In that
		 * case only process exit can safely reclaim it.
		 */
		if (!lkl_is_running())
			lkl_vfio_release_ram();
		lkl_cleanup();
	}
	/* Startup can fail before read_irqs sees the fallback. */
	if (!joined) {
		err = lkl_vfio_msix_error(&operation);
		if (err)
			failure(p, operation, -err);
	}
	err = lkl_vfio_stop_error(&operation);
	if (err) {
		if (t) {
			t->vfio_error = err;
			t->operation = operation;
		}
		failure(p, operation, err);
	}
	if (joined == 2 && !p->failed)
		report(p);
	return p->failed || joined != 2;
}

/* --selftest. Spread the five aggregation bits across both words. */
static int scripted_ethtool(struct script *t, void *cmd)
{
	static const unsigned bits[] = { 1, 33, 31, 47, 63 };
	uint32_t mask[] = { 0x80000002, 0x80008002 };
	switch (*(uint32_t *)cmd) {
	case ETHTOOL_GSSET_INFO:
		((struct feature_count *)cmd)->count = 64;
		return 0;
	case ETHTOOL_GSTRINGS: {
		struct feature_names *names = cmd;
		names->len = 64;
		for (unsigned i = 0; i < COUNT(bits); i++)
			strcpy(names->names[bits[i]], aggregation[i]);
		if (t->scenario == MISSING_NAME)
			names->names[bits[0]][0] = 0;
		return 0;
	}
	case ETHTOOL_GFEATURES: {
		struct get_features *get = cmd;
		for (int i = 0; i < FEATURE_WORDS; i++) {
			get->blocks[i].available = UINT32_MAX;
			get->blocks[i].active = t->checks ? 1 : mask[i];
		}
		if (t->checks && t->scenario == GET_FAIL)
			return -EIO;
		if (t->checks && t->scenario == STILL_ACTIVE) {
			unsigned bit = bits[t->inject];
			get->blocks[bit / 32].active |= 1u << (bit % 32);
		}
		return 0;
	}
	case ETHTOOL_SFEATURES: {
		struct set_features *set = cmd;
		for (int i = 0; i < FEATURE_WORDS; i++)
			if (set->blocks[i].valid != mask[i] || set->blocks[i].requested)
				t->mismatch = true;
		return t->scenario == SET_FAIL ? -EIO : 0;
	}
	default:
		return -EINVAL;
	}
}

enum sample {
	MINIMUM, RUNT, LARGE, PAE, DOT1Q, DOT1AD, Q_PAE, AD_PAE, MAXIMUM,
	STRIPPED, CUT, CUT_CONTROL, ABSENT, MALFORMED, WRONG_LEVEL, WRONG_TYPE,
	WRONG_CONTROL_LENGTH, WRONG_LENGTH, WRONG_SNAPLEN, ECHO, SAMPLES
};

static void ordinary(uint8_t *data, enum end input, int n)
{
	for (int i = 0; i < n; i++)
		data[i] = i + n + input;
	data[12] = 8;
	data[13] = 0;
}

static int sample_frame(struct frame *f, enum end input, enum sample sample)
{
	int n = sample == MINIMUM ? 14 : sample == RUNT ? 13 :
		sample == LARGE ? 1515 : 1514;
	ordinary(f->data, input, n);
	if (sample == PAE || sample == Q_PAE || sample == AD_PAE) {
		int at = sample == PAE ? 12 : 16;
		f->data[at] = 0x88;
		f->data[at + 1] = 0x8e;
	}
	if (sample == DOT1Q || sample == Q_PAE) {
		f->data[12] = 0x81;
		f->data[13] = 0;
	}
	if (sample == DOT1AD || sample == AD_PAE) {
		f->data[12] = 0x88;
		f->data[13] = 0xa8;
	}
	if (input == TAP)
		return n;
	struct cmsghdr *c = &f->control.header;
	struct tpacket_auxdata aux = { .tp_len = n, .tp_snaplen = n };
	f->from = (struct sockaddr_ll){ .sll_family = AF_PACKET };
	c->cmsg_len = CMSG_LEN(sizeof(aux));
	c->cmsg_level = SOL_PACKET;
	c->cmsg_type = PACKET_AUXDATA;
	switch (sample) {
	case STRIPPED:
		/* Original 1518, stripped priority tag with TCI and VID zero. */
		aux.tp_status = TP_STATUS_USER | TP_STATUS_VLAN_VALID | TP_STATUS_VLAN_TPID_VALID;
		aux.tp_vlan_tpid = ETH_P_8021Q;
		break;
	case CUT: f->msg.msg_flags = MSG_TRUNC; break;
	case CUT_CONTROL: f->msg.msg_flags = MSG_CTRUNC; break;
	case ABSENT: f->msg.msg_controllen = 0; break;
	case MALFORMED: c->cmsg_len--; break;
	case WRONG_LEVEL: c->cmsg_level = SOL_SOCKET; break;
	case WRONG_TYPE: c->cmsg_type = 0; break;
	case WRONG_CONTROL_LENGTH: f->msg.msg_controllen--; break;
	case WRONG_LENGTH: aux.tp_len++; break;
	case WRONG_SNAPLEN: aux.tp_snaplen--; break;
	case ECHO: f->from.sll_pkttype = PACKET_OUTGOING; break;
	default: break;
	}
	memcpy(CMSG_DATA(c), &aux, sizeof(aux));
	return n;
}

/* Synchronize on effects. A worker that reaches its boundary first keeps
 * running until the coordinator accepts SIGINT, even on the retry path.
 */
static void boundary(struct worker *w)
{
	struct stream *s = w->pump->test->stream;
	if (!atomic_exchange(&s[w->input].ready, true) && s[1 - w->input].ready)
		request_stop(w->pump, SIGINT);
}

static void scripted_poll(struct worker *w, enum end end, int fd, short events,
			  int stop_fd, short stop_events)
{
	struct pump *p = w->pump;
	struct script *t = p->test;
	struct stream *s = &t->stream[w->input];
	bool output = t->scenario == FRAMES && s->polls == 1;
	enum end expected = output ? 1 - w->input : w->input;

	if (end != expected || fd != p->fd[expected] || events != (output ? POLLOUT : POLLIN) ||
	    stop_fd != p->stop_fd[expected] || stop_events != POLLIN)
		t->mismatch = true;
	s->polls++;
	if (t->scenario == STOP_FAIL)
		boundary(w);
	else if (t->scenario != FRAMES)
		s->ready = true;
}

static int scripted_io(struct worker *w, enum end end, bool sending,
		       struct frame *f, int length, int flags)
{
	struct script *t = w->pump->test;
	enum end input = w->input;
	struct stream *s = &t->stream[input];
	int call = sending ? s->writes++ : s->reads++;
	if (t->writable_polls != 2 || t->up_checks != 2 || t->handshakes != 1 ||
	    end != (sending ? 1 - input : input))
		t->mismatch = true;
	if (flags != (!sending && input == PACKET ? MSG_TRUNC : 0) ||
	    (!sending && input == TAP && length != 1515))
		t->mismatch = true;
	if (!sending && input == PACKET &&
	    (f->msg.msg_name != &f->from || f->msg.msg_namelen != sizeof(f->from) ||
	     f->msg.msg_iovlen != 1 || f->msg.msg_iov->iov_base != f->data ||
	     f->msg.msg_iov->iov_len != 1514 || f->msg.msg_control != f->control.bytes ||
	     f->msg.msg_controllen != CMSG_SPACE(sizeof(struct tpacket_auxdata))))
		t->mismatch = true;

	if (t->scenario == STOP_FAIL)
		return -EAGAIN;
	if (t->scenario == FRAMES) {
		if (sending) {
			uint8_t expected[ETH_FRAME_LEN];
			int n = s->outputs == 0 ? 14 : 1514;
			ordinary(expected, input, n);
			if (s->outputs > 1 || length != n || memcmp(expected, f->data, n))
				t->mismatch = true;
		}
		if (call < 2)
			return call ? -EAGAIN : -EINTR;
		if (sending) {
			s->outputs++;
			return length;
		}
		if (call - 2 >= (input == TAP ? STRIPPED : SAMPLES)) {
			boundary(w);
			return -EINTR;
		}
		return sample_frame(f, input, call - 2);
	}
	if (t->scenario == SHORT_WRITE || t->scenario == READ_FAIL || t->scenario == WRITE_FAIL) {
		if ((int)input != t->inject)
			return -EAGAIN;
		if (!sending && t->scenario != READ_FAIL)
			return sample_frame(f, input, MINIMUM);
		while (!t->stream[1 - input].ready && !w->pump->stop)
			sched_yield();
		return t->scenario == SHORT_WRITE ? length - 1 : -EIO;
	}
	if (t->scenario == INTERRUPTED) {
		if (t->inject && !sending)
			return sample_frame(f, input, MINIMUM);
		if (call >= 16)
			boundary(w);
		return -EINTR;
	}
	if (sending) {
		if (t->scenario == VFIO_FAIL && (t->inject & 4) && input == TAP && s->outputs == 8)
			lkl_vfio_test_fail_poll();
		if (++s->outputs >= 16)
			boundary(w);
		return length;
	}
	if (t->scenario == DISCARD) {
		if (call >= 16)
			boundary(w);
		return sample_frame(f, input, PAE);
	}
	return sample_frame(f, input, MINIMUM);
}

#define CHECK(expr) do { if (!(expr)) { \
	fprintf(stderr, "lkl-net: selftest %d/%d failed line %d: %s\n", \
		scenario, inject, __LINE__, #expr); return 1; } } while (0)

static int check_run(enum scenario scenario, int inject)
{
	struct script t = { .scenario = scenario, .inject = inject };
	struct pump p = { .test = &t, .nic.index = 2 };
	if (scenario == MSIX_ALLOC_FAIL || scenario == SAMPLE_FAIL) {
		t.errors = fmemopen(t.report, sizeof(t.report), "w");
		CHECK(t.errors);
	}
	int result = run_pump(&p, "0000:00:03.0", true);
	if (t.errors)
		CHECK(!fclose(t.errors));
	bool ok = scenario == FRAMES || scenario == BUSY || scenario == DISCARD ||
		  scenario == INTERRUPTED;
	CHECK((result == 0) == ok && t.success == ok);
	CHECK(!t.mismatch);
	bool sampled = ok || scenario == HALT_FAIL || scenario == SAMPLE_FAIL ||
		       (scenario == VFIO_FAIL && !(inject & 4));
	CHECK(!strcmp(t.trace, scenario == INIT_FAIL ? "I" : scenario == SETUP_FAIL ? "IVC" :
		      scenario == START_FAIL ? "IVSC" : sampled ? "IVSPHC" : "IVSHC"));
	if (scenario == BUSY)
		CHECK(!strcmp(t.sample, "lkl-net: post-close /proc/lumen/passthrough missing\n"));
	if (scenario == FRAMES)
		CHECK(!strcmp(t.sample, "lkl-net: post-close noiommu-0 0000:00:03.0 state=open block=held\n"));
	if (scenario == SAMPLE_FAIL) {
		char expected[128];
		snprintf(expected, sizeof(expected), "lkl-net: FAIL post-close %s (%d)\n",
			 bad_samples[inject].label, -EIO);
		CHECK(!strcmp(t.report, expected));
		CHECK(!t.sample[0]);
	}
	if (scenario == CARRIER_FAIL) {
		CHECK(t.carrier_reads == 1 && t.checks == 1 + inject);
		CHECK(t.startup_error == -EINVAL);
		CHECK(t.vfio_error == EINVAL && !strcmp(t.operation, "MSI poll"));
	}
	if (scenario == MSIX_ALLOC_FAIL) {
		CHECK(!t.vfio_error && t.startup_error == (inject ? 0 : -ENOMEM));
		CHECK(!strcmp(t.report, inject ?
			"lkl-net: FAIL stop fd (-24)\nlkl-net: FAIL MSI-X poll allocation (-12)\n" :
			"lkl-net: FAIL MSI-X poll allocation (-12)\n"));
	}
	if (scenario == REBOUND_IRQ)
		CHECK(t.checks == 2 && t.startup_error == -ENODEV);
	if (scenario < FRAMES || scenario == CARRIER_FAIL || scenario == MSIX_ALLOC_FAIL) {
		CHECK(!t.handshakes && !t.joined);
		return 0;
	}
	CHECK(t.handshakes == 1 && t.checks == 2 && t.up_checks == 2 && t.joined == 2);
	if (scenario == CHANGED_IRQ) {
		CHECK(t.live_error == (inject ? 0 : -ENODEV));
		CHECK(t.post_close_error == (inject ? -ENODEV : 0));
	}
	if (scenario == FRAMES)
		CHECK(!strcmp(t.report,
			"lkl-net: drops from=tap short=1 oversize=1 vlan=4 eapol=1 outgoing=0 "
			"truncated=0 control=0 missing_aux=0 bad_aux=0\n"
			"lkl-net: drops from=igb short=1 oversize=1 vlan=5 eapol=1 outgoing=1 "
			"truncated=1 control=1 missing_aux=1 bad_aux=6\n"));
	for (int i = TAP; i <= PACKET; i++) {
		struct stream *s = &t.stream[i];
		uint64_t *drops = p.workers[i].drops;
		if (scenario == FRAMES) {
			const uint64_t expected[2][REASONS] = {
				[TAP] = {1, 1, 4, 1, 0, 0, 0, 0, 0},
				[PACKET] = {1, 1, 5, 1, 1, 1, 1, 1, 6},
			};
			CHECK(s->polls == 2 && s->outputs == 2 && s->writes == 4);
			CHECK(!memcmp(drops, expected[i], sizeof(expected[i])));
		} else if (scenario == STOP_FAIL) {
			CHECK(s->ready && s->polls && s->reads == 1 && !s->writes);
			CHECK(s->lkl_polls == (i == PACKET ? s->polls : 0));
		} else if (scenario == SHORT_WRITE || scenario == READ_FAIL || scenario == WRITE_FAIL) {
			CHECK(s->reads == 1 && s->writes == (i == inject && scenario != READ_FAIL));
			CHECK((s->polls > 0) == (i != inject));
		} else {
			CHECK(!s->polls && s->ready);
			if (scenario == DISCARD)
				CHECK(!s->writes && drops[EAPOL] >= 16);
			else if (scenario == INTERRUPTED)
				CHECK(inject ? s->reads == 1 && s->writes >= 16 :
					       !s->writes && s->reads >= 16);
			else
				CHECK(s->outputs >= 16);
		}
	}
	if (scenario == VFIO_FAIL) {
		/* A poll error precedes any join or disable failure. */
		int error = inject & 4 ? EINVAL : inject & 8 ? EAGAIN :
			    inject & 1 ? EDEADLK : EIO;
		const char *op = inject & 4 ? "MSI poll" : inject & 8 ? "INTx restart" :
				 inject & 1 ? "MSI thread join" : "IRQ disable";
		CHECK(t.live_error == (inject & 4 ? -ENODEV : 0));
		CHECK(t.vfio_error == error);
		CHECK(!strcmp(t.operation, op));
	}
	return 0;
}

/* A NULL cookie fails the read without setting errno. Otherwise supply
 * a valid record so a close failure is the first error.
 */
static ssize_t sample_read(void *cookie, char *buf, size_t size)
{
	if (!cookie) {
		errno = 0;
		return -1;
	}
	const char **text = cookie;
	size_t n = strlen(*text);
	if (n > size)
		n = size;
	memcpy(buf, *text, n);
	*text += n;
	return n;
}

static int sample_close(void *cookie)
{
	(void)cookie;
	errno = EIO;
	return -1;
}

static int check_sample_errors(void)
{
	char snapshot[4096 + 1];
	char nul[] = "noiommu-0 0000:00:03.0 state=open block=held \0junk\n";
	const char *valid = snapshot;
	const char *op;
	int err;

	errno = EACCES;
	err = print_passthrough(NULL, stdout, "0000:00:03.0", &op);
	if (err != -EACCES || strcmp(op, "post-close open"))
		goto failed;

	err = print_passthrough(fmemopen(nul, sizeof(nul) - 1, "r"), stdout, "0000:00:03.0", &op);
	if (err != -EIO || strcmp(op, "post-close bad content"))
		goto failed;

	/* Only the extra byte is overlong. At exactly 4096 bytes the valid
	 * record must pass validation and reach the injected close failure.
	 */
	memset(snapshot, 'x', sizeof(snapshot));
	const char *start = "noiommu-0 0000:00:03.0 state=open block=held\nnoiommu-1 0000:00:04.0 ";
	memcpy(snapshot, start, strlen(start));
	snapshot[4095] = snapshot[4096] = '\n';
	err = print_passthrough(fmemopen(snapshot, sizeof(snapshot), "r"), stdout,
				"0000:00:03.0", &op);
	if (err != -EIO || strcmp(op, "post-close overlong line"))
		goto failed;
	snapshot[4096] = 0;
	cookie_io_functions_t io = { .read = sample_read, .close = sample_close };
	err = print_passthrough(fopencookie(&valid, "r", io), stdout, "0000:00:03.0", &op);
	if (err != -EIO || strcmp(op, "post-close close"))
		goto failed;

	/* Reading a write-only stream must retain EBADF through fclose. */
	err = print_passthrough(fopen("/dev/null", "w"), stdout, "0000:00:03.0", &op);
	if (err != -EBADF || strcmp(op, "post-close read"))
		goto failed;

	/* A read failure takes precedence over the close failure. */
	err = print_passthrough(fopencookie(NULL, "r", io), stdout, "0000:00:03.0", &op);
	if (err != -EIO || strcmp(op, "post-close read"))
		goto failed;

	/* Open read-only so writing the missing-file record fails. */
	FILE *out = fopen("/dev/null", "r");
	if (!out) {
		perror("lkl-net: open /dev/null for reading");
		return 1;
	}
	errno = ENOENT;
	err = print_passthrough(NULL, out, "0000:00:03.0", &op);
	fclose(out);
	if (err == -EIO && !strcmp(op, "post-close stdout"))
		return 0;
failed:
	fprintf(stderr, "lkl-net: unexpected sample result: %s (%d)\n", op, err);
	return 1;
}

static int check_dump_errors(void)
{
	struct {
		struct nlmsghdr hdr;
		struct nlmsgerr error;
	} reply = {
		.hdr = { .nlmsg_len = sizeof(reply), .nlmsg_type = NLMSG_ERROR,
			 .nlmsg_flags = NLM_F_CAPPED, .nlmsg_seq = 1 },
		.error = { .error = -ENOBUFS, .msg = { .nlmsg_type = RTM_GETADDR,
			   .nlmsg_len = NLMSG_LENGTH(sizeof(struct ifaddrmsg)), .nlmsg_seq = 1 } },
	};
	int error = address_reply(&reply.hdr, sizeof(reply), 2);
	reply.hdr.nlmsg_len = NLMSG_LENGTH(sizeof(int));
	int truncated = address_reply(&reply.hdr, reply.hdr.nlmsg_len, 2);
	reply.hdr.nlmsg_type = NLMSG_DONE;
	reply.hdr.nlmsg_flags = NLM_F_MULTI;
	reply.error.error = -ENOMEM;
	int done = address_reply(&reply.hdr, reply.hdr.nlmsg_len, 2);
	reply.error.error = 0;
	reply.hdr.nlmsg_flags |= NLM_F_DUMP_INTR;
	int interrupted = address_reply(&reply.hdr, reply.hdr.nlmsg_len, 2);
	reply.hdr.nlmsg_flags = NLM_F_MULTI;
	reply.error.error = 1;
	if (error != -ENOBUFS || truncated != -EIO || done != -ENOMEM || interrupted != -EIO ||
	    address_reply(&reply.hdr, reply.hdr.nlmsg_len, 2) != -EIO) {
		fprintf(stderr, "lkl-net: address dump error=%d truncated=%d done=%d interrupted=%d\n",
			error, truncated, done, interrupted);
		return 1;
	}
	struct script t = { .socket_error = ENOBUFS };
	struct pump p = { .test = &t };
	int pending = wait_fd(&p, PACKET, TEST_NETLINK_FD, POLLIN, -1, NULL);
	if (pending != -ENOBUFS || t.mismatch) {
		fprintf(stderr, "lkl-net: pending netlink error=%d\n", pending);
		return 1;
	}
	return 0;
}

static int check_memlock(void)
{
	struct rlimit limit, raised;
	if (getrlimit(RLIMIT_MEMLOCK, &limit))
		return 1;
	limit.rlim_cur = 0;
	rlim_t expected = limit.rlim_max < (RAM_MIB << 20) ? limit.rlim_max : RAM_MIB << 20;
	if (setrlimit(RLIMIT_MEMLOCK, &limit) || raise_memlock() ||
	    getrlimit(RLIMIT_MEMLOCK, &raised) || raised.rlim_max != limit.rlim_max ||
	    raised.rlim_cur != expected) {
		fprintf(stderr, "lkl-net: memlock adjustment failed\n");
		return 1;
	}
	return 0;
}

static int selftest(void)
{
	if (check_dump_errors() || check_memlock() || check_sample_errors())
		return 1;
	for (enum scenario s = INIT_FAIL; s <= CARRIER_FAIL; s++) {
		int cases = s == STILL_ACTIVE ? COUNT(aggregation) :
			    s == SAMPLE_FAIL ? COUNT(bad_samples) :
			    s == VFIO_FAIL ? 9 :
			    (s >= SHORT_WRITE && s <= WRITE_FAIL) || s == INTERRUPTED ||
			    s == STOP_FAIL || s == MSIX_ALLOC_FAIL || s == CARRIER_FAIL ||
			    s == CHANGED_IRQ ? 2 : 1;
		for (int i = s == VFIO_FAIL; i < cases; i++)
			if (check_run(s, i))
				return 1;
	}
	return puts("lkl-net: selftest passed") == EOF;
}

static int valid_bdf(const char *bdf)
{
	const char *hex = "0123456789abcdef";

	return strlen(bdf) == 12 && strspn(bdf, hex) == 4 && bdf[4] == ':' &&
	       strspn(bdf + 5, hex) == 2 && bdf[7] == ':' &&
	       strspn(bdf + 8, hex) == 2 && bdf[8] <= '1' && bdf[10] == '.' &&
	       bdf[11] >= '0' && bdf[11] <= '7';
}

int main(int argc, char **argv)
{
	struct pump pump = {0};
	const char *prefix = "noiommu0@";
	setbuf(stdout, NULL);
	sigemptyset(&signals);
	sigaddset(&signals, SIGTERM);
	sigaddset(&signals, SIGINT);
	int err = pthread_sigmask(SIG_BLOCK, &signals, NULL);
	if (err)
		return failure(&pump, "signal mask", err);
	if (argc == 2 && !strcmp(argv[1], "--selftest"))
		return selftest();
	if (argc == 3 && !strcmp(argv[1], "-n")) {
		bool noiommu = !strncmp(argv[2], prefix, strlen(prefix));
		const char *bdf = argv[2] + (noiommu ? strlen(prefix) : 0);
		if (valid_bdf(bdf))
			return run_pump(&pump, bdf, noiommu) != 0;
	}
	fprintf(stderr, "usage: lkl-net -n [noiommu0@]BDF | --selftest\n");
	return 1;
}
