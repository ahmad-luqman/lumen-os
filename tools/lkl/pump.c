// SPDX-License-Identifier: GPL-2.0-only
/* Lumen owns Ethernet and IP. LKL owns the PCI driver and one packet socket.
 * The two fd spaces are independent, even when the numbers happen to match.
 */
#define _GNU_SOURCE
#include "pump.h"
extern void lkl_vfio_test_fail_poll(void);
const char *const aggregation[5] = {
	"rx-gro", "rx-gro-hw", "rx-lro", "rx-gro-list", "rx-udp-gro-forwarding"
};
int failure(struct pump *p, const char *op, int err)
{
	FILE *out = p->test ? p->test->errors : stderr;
	if (out)
		fprintf(out, "%s: FAIL %s (%d)\n", p->fatal ? "lkl-wifi" : "lkl-net", op, err);
	p->failed = true;
	return -1;
}

/* Return negative errno on either side. No stop event is ever consumed. */
int host(int result)
{
	return result < 0 ? -errno : result;
}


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

int wait_fd(struct pump *p, enum end end, int fd, short events, int timeout,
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

		if (p->stop || (!worker && p->cancel && p->cancel()))
			return -ECANCELED;
		if (end == TAP) {
			struct pollfd fds[] = { {fd, events, 0}, {stop, POLLIN, 0} };
			if (p->test && worker)
				p->test->poll(worker, end, fds[0].fd, fds[0].events,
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
				p->test->poll(worker, end, fds[0].fd, fds[0].events,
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

void stop_workers(struct pump *p)
{
	uint64_t one = 1;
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
}

void request_stop(struct pump *p, int sig)
{
	if (p->fatal) {
		p->fatal();
		return;
	}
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

int read_value(const char *path, char *buf, size_t size)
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
int address_reply(struct nlmsghdr *h, int n, unsigned int index)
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
		if (p->stop || (p->cancel && p->cancel()))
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

int no_addresses(struct pump *p)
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
		return p->test->ethtool(p->test, cmd);
	strcpy(ifr.ifr_name, p->nic.name);
	ifr.ifr_data = cmd;
	return lkl_sys_ioctl(fd, SIOCETHTOOL, (lkl_ulong_t)&ifr);
}

/* Linux 6.18's netdev_features_t is u64. GSTRINGS returns the entire
 * string set regardless of the input length. Resolve names, never assume
 * the position of a feature or infer active bits from the requested ones.
 */
int features(struct pump *p, int fd, bool verify)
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

int configure(struct pump *p, int fd)
{
	struct nic *nic = &p->nic;
	struct lkl_ifreq ifr = {0};
	int err;

	if (!p->test) {
		strcpy(ifr.lkl_ifr_name, nic->name);
		err = lkl_sys_ioctl(fd, LKL_SIOCGIFINDEX, (lkl_ulong_t)&ifr);
		if (err)
			return err;
		if (nic->index && nic->index != ifr.lkl_ifr_ifindex)
			return -ENODEV;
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

int bind_packet(struct pump *p)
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

int open_tap(struct pump *p)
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

int wait_tap(struct pump *p)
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
			n = p->test->io(w, end, sending, f, size, flags);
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
			if (n >= 0)
				w->forwarded++;
		}
		if (n < 0) {
			if (n != -ECANCELED || !p->stop) {
				failure(p, w->input == TAP ? "TAP to packet" : "packet to TAP", n);
				request_stop(p, SIGTERM);
			}
			break;
		}
	}
	return NULL;
}

void join_thread(pthread_t thread)
{
	int err = pthread_join(thread, NULL);
	if (err) {
		/* A worker could still be inside LKL or referencing the stack. */
		fprintf(stderr, "lkl-net: FAIL pthread_join (%d)\n", err);
		_Exit(1);
	}
}

int start_workers(struct pump *p)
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
	return started;
}

int join_workers(struct pump *p, int started)
{
	for (int i = 0; i < started; i++) {
		join_thread(p->workers[i].thread);
		if (p->test)
			p->test->joined++;
	}
	return started;
}

void cleanup_fds(struct pump *p)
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
