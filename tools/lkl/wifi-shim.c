// SPDX-License-Identifier: GPL-2.0-only
/* Only wpa-in.a and libnl go through these wrappers.
 * Single supplicant thread, x86-64 Linux/glibc and 64-bit little-endian
 * LKL. Both use the generic Linux socket, ioctl, fcntl and errno values.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <net/if.h>
#include <poll.h>
#include <stdarg.h>
#include <stddef.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>
#include <lkl_host.h>
#include <stdint.h>
#include "wifi.h"

#define OFFSET(a, b, field) _Static_assert(offsetof(struct a, field) == offsetof(struct b, field), #field)
OFFSET(iovec, lkl_iovec, iov_base);
OFFSET(iovec, lkl_iovec, iov_len);
OFFSET(msghdr, lkl_user_msghdr, msg_name);
OFFSET(msghdr, lkl_user_msghdr, msg_namelen);
OFFSET(msghdr, lkl_user_msghdr, msg_iov);
OFFSET(msghdr, lkl_user_msghdr, msg_iovlen);
OFFSET(msghdr, lkl_user_msghdr, msg_control);
OFFSET(msghdr, lkl_user_msghdr, msg_controllen);
_Static_assert(offsetof(struct ifreq, ifr_hwaddr) ==
	       offsetof(struct lkl_ifreq, lkl_ifr_hwaddr), "ifreq union");
_Static_assert(sizeof(struct sockaddr) == sizeof(struct lkl_sockaddr), "sockaddr ABI");

_Static_assert(sizeof(struct ifreq) == sizeof(struct lkl_ifreq), "ifreq ABI");
_Static_assert(sizeof(struct iovec) == sizeof(struct lkl_iovec), "iovec ABI");
_Static_assert(sizeof(struct msghdr) == sizeof(struct lkl_user_msghdr), "msg ABI");
_Static_assert(offsetof(struct msghdr, msg_flags) ==
	       offsetof(struct lkl_user_msghdr, msg_flags), "msg flags");
_Static_assert(sizeof(socklen_t) == sizeof(int), "socklen ABI");

static long result(long n)
{
	if (n >= 0)
		return n;
	errno = -n;
	return -1;
}

/* Reserve each public socket number in the host fd table so a subsequent
 * fopen can never alias it. Zero means host, even when LKL returns fd 0.
 */
enum { LIMIT = 1024 };
static int sockets[LIMIT];

static int guest(int fd)
{
	return (unsigned)fd < LIMIT ? sockets[fd] - 1 : -1;
}

static int reserve(int sock, int limit)
{
	if (sock < 0)
		return result(sock);
	int fd = open("/dev/null", O_RDWR | O_CLOEXEC);
	if (fd < 0 || fd >= limit) {
		int err = fd < 0 ? errno : EMFILE;
		if (fd >= 0)
			close(fd);
		(void)lkl_sys_close(sock); /* Preserve the reservation error. */
		return result(-err);
	}
	sockets[fd] = sock + 1;
	return fd;
}

int wifi_command_fd(int fd)
{
	return reserve(fd, LIMIT);
}

int __wrap_socket(int domain, int type, int protocol)
{
	return reserve(lkl_sys_socket(domain, type, protocol), LIMIT);
}

int __wrap_dup(int fd)
{
	return guest(fd) < 0 ? dup(fd) : result(-EOPNOTSUPP);
}

int __wrap_dup2(int fd, int to)
{
	return guest(fd) < 0 && guest(to) < 0 ? dup2(fd, to) : result(-EOPNOTSUPP);
}

int __wrap_dup3(int fd, int to, int flags)
{
	return guest(fd) < 0 && guest(to) < 0 ? dup3(fd, to, flags) : result(-EOPNOTSUPP);
}

int __wrap_close(int fd)
{
	int sock = guest(fd);
	if (sock < 0)
		return close(fd);
	sockets[fd] = 0;
	int err = lkl_sys_close(sock);
	int ret = close(fd);
	return err ? result(err) : ret;
}

ssize_t __wrap_read(int fd, void *buf, size_t n)
{
	int s = guest(fd);
	return s < 0 ? read(fd, buf, n) : result(lkl_sys_read(s, buf, n));
}

ssize_t __wrap_write(int fd, const void *buf, size_t n)
{
	int s = guest(fd);
	return s < 0 ? write(fd, buf, n) : result(lkl_sys_write(s, buf, n));
}

int __wrap_ioctl(int fd, unsigned long op, ...)
{
	/* All ioctl callers here supply an interface request or name pointer. */
	va_list ap;
	va_start(ap, op);
	void *arg = va_arg(ap, void *);
	va_end(ap);
	int s = guest(fd);
	return s < 0 ? ioctl(fd, op, arg) : result(lkl_sys_ioctl(s, op, (lkl_ulong_t)arg));
}

int __wrap_fdatasync(int fd)
{
	/* os_fdatasync uses a real host stream. Never sync a placeholder. */
	return guest(fd) < 0 ? fdatasync(fd) : result(-EOPNOTSUPP);
}

int __wrap_fcntl(int fd, int op, ...)
{
	int s = guest(fd);
	if (op == F_GETFL || op == F_GETFD)
		return s < 0 ? fcntl(fd, op) : result(lkl_sys_fcntl(s, op, 0));
	if (s >= 0) {
		if (op == F_DUPFD || op == F_DUPFD_CLOEXEC)
			return result(-EOPNOTSUPP);
		if (op != F_SETFL && op != F_SETFD)
			return result(-EINVAL);
	}
	if (op == F_GETOWN || op == F_GETSIG || op == F_GETLEASE ||
	    op == F_GETPIPE_SZ || op == F_GET_SEALS)
		return fcntl(fd, op);
	va_list ap;
	va_start(ap, op);
	int ret;
	switch (op) {
	case F_SETFL: case F_SETFD: case F_DUPFD: case F_DUPFD_CLOEXEC:
	case F_SETOWN: case F_SETSIG: case F_SETLEASE: case F_SETPIPE_SZ: case F_ADD_SEALS: {
		int arg = va_arg(ap, int);
		ret = s < 0 ? fcntl(fd, op, arg) : result(lkl_sys_fcntl(s, op, arg));
		break;
	}
	default:
		/* Remaining Linux commands pass a pointer or word on x86-64. */
		ret = fcntl(fd, op, va_arg(ap, unsigned long));
	}
	va_end(ap);
	return ret;
}
extern __typeof(__wrap_fcntl) __wrap_fcntl64 __attribute__((alias("__wrap_fcntl")));

/* No control sockets or entropy-pool fd in this build. Refuse mixed sets
 * rather than polling /dev/null or silently losing wakeups.
 */
int __wrap_poll(struct pollfd *fds, nfds_t n, int timeout)
{
	struct lkl_pollfd set[LIMIT];
	int host = 0, lkl = 0;

	if (n > LIMIT)
		return result(-EINVAL);
	for (nfds_t i = 0; i < n; i++) {
		int s = guest(fds[i].fd);
		host |= s < 0 && fds[i].fd >= 0;
		lkl |= s >= 0;
		set[i] = (struct lkl_pollfd){ s >= 0 ? s : fds[i].fd, fds[i].events, 0 };
	}
	if (!lkl)
		return poll(fds, n, timeout);
	if (host)
		return result(-EOPNOTSUPP);
	int ret = lkl_sys_poll(set, n, timeout);
	for (nfds_t i = 0; i < n; i++)
		fds[i].revents = set[i].revents;
	return result(ret);
}

int __wrap_getpeername(int fd, struct sockaddr *addr, socklen_t *len)
{
	if (guest(fd) < 0)
		return getpeername(fd, addr, len);
	return result(lkl_sys_getpeername(guest(fd), (struct lkl_sockaddr *)addr, (int *)len));
}

int __wrap_bind(int fd, const struct sockaddr *addr, socklen_t len)
{
	if (guest(fd) < 0)
		return bind(fd, addr, len);
	return result(lkl_sys_bind(guest(fd), (struct lkl_sockaddr *)addr, len));
}

int __wrap_connect(int fd, const struct sockaddr *addr, socklen_t len)
{
	if (guest(fd) < 0)
		return connect(fd, addr, len);
	return result(lkl_sys_connect(guest(fd), (struct lkl_sockaddr *)addr, len));
}

int __wrap_getsockname(int fd, struct sockaddr *addr, socklen_t *len)
{
	if (guest(fd) < 0)
		return getsockname(fd, addr, len);
	return result(lkl_sys_getsockname(guest(fd), (struct lkl_sockaddr *)addr, (int *)len));
}

int __wrap_getsockopt(int fd, int level, int opt, void *value, socklen_t *len)
{
	if (guest(fd) < 0)
		return getsockopt(fd, level, opt, value, len);
	return result(lkl_sys_getsockopt(guest(fd), level, opt, value, (int *)len));
}

int __wrap_setsockopt(int fd, int level, int opt, const void *value, socklen_t len)
{
	if (guest(fd) < 0)
		return setsockopt(fd, level, opt, value, len);
	return result(lkl_sys_setsockopt(guest(fd), level, opt, (char *)value, len));
}

ssize_t __wrap_send(int fd, const void *buf, size_t n, int flags)
{
	if (guest(fd) < 0)
		return send(fd, buf, n, flags);
	return result(lkl_sys_send(guest(fd), (void *)buf, n, flags));
}

ssize_t __wrap_recv(int fd, void *buf, size_t n, int flags)
{
	if (guest(fd) < 0)
		return recv(fd, buf, n, flags);
	return result(lkl_sys_recv(guest(fd), buf, n, flags));
}

ssize_t __wrap_sendto(int fd, const void *buf, size_t n, int flags,
		      const struct sockaddr *addr, socklen_t len)
{
	if (guest(fd) < 0)
		return sendto(fd, buf, n, flags, addr, len);
	return result(lkl_sys_sendto(guest(fd), (void *)buf, n, flags,
				     (struct lkl_sockaddr *)addr, len));
}

ssize_t __wrap_recvfrom(int fd, void *buf, size_t n, int flags,
			struct sockaddr *addr, socklen_t *len)
{
	if (guest(fd) < 0)
		return recvfrom(fd, buf, n, flags, addr, len);
	return result(lkl_sys_recvfrom(guest(fd), buf, n, flags,
				       (struct lkl_sockaddr *)addr, (int *)len));
}

ssize_t __wrap_sendmsg(int fd, const struct msghdr *msg, int flags)
{
	if (guest(fd) < 0)
		return sendmsg(fd, msg, flags);
	return result(lkl_sys_sendmsg(guest(fd), (struct lkl_user_msghdr *)msg, flags));
}

ssize_t __wrap_recvmsg(int fd, struct msghdr *msg, int flags)
{
	if (guest(fd) < 0)
		return recvmsg(fd, msg, flags);
	return result(lkl_sys_recvmsg(guest(fd), (struct lkl_user_msghdr *)msg, flags));
}

static int lookup(struct ifreq *ifr, unsigned long op)
{
	int s = lkl_sys_socket(AF_INET, SOCK_DGRAM, 0);
	if (s < 0)
		return result(s);
	int ret = lkl_sys_ioctl(s, op, (lkl_ulong_t)ifr);
	int closed = lkl_sys_close(s);
	return result(ret ? ret : closed);
}

unsigned int __wrap_if_nametoindex(const char *name)
{
	struct ifreq ifr = {0};
	if (strlen(name) >= IFNAMSIZ) {
		errno = ENODEV;
		return 0;
	}
	strcpy(ifr.ifr_name, name);
	return lookup(&ifr, SIOCGIFINDEX) ? 0 : ifr.ifr_ifindex;
}

char *__wrap_if_indextoname(unsigned int index, char *name)
{
	struct ifreq ifr = {0};
	ifr.ifr_ifindex = index;
	return lookup(&ifr, SIOCGIFNAME) ? NULL : strcpy(name, ifr.ifr_name);
}

int wifi_map_empty(void)
{
	int empty = 1;
	for (int i = 0; i < LIMIT; i++)
		if (sockets[i]) {
			empty = 0;
			__wrap_close(i);
		}
	return empty;
}

/* Before the supplicant starts, deliberately collide the two zero slots.
 * A zero admission limit excludes even fd 0 and forces exhaustion.
 */
int wifi_shim_test(void)
{
	int saved = dup(0), ret = -1;
	/* A boot console, if present, can occupy the first guest slot. */
	int err = lkl_sys_close(0);
	if (err && err != -EBADF)
		goto out;
	int raw = lkl_sys_eventfd2(0, LKL_O_NONBLOCK);
	if (saved < 0 || raw != 0 || close(0)) {
		if (raw >= 0)
			lkl_sys_close(raw);
		goto out;
	}
	int fd = wifi_command_fd(raw);
	if (fd != 0 || guest(fd) != 0 || !(fcntl(fd, F_GETFD) & FD_CLOEXEC))
		goto restore;
	uint64_t n = 1;
	struct pollfd set[] = { { -7, POLLIN, -1 }, { fd, POLLIN, -1 }, { saved, POLLIN, 0 } };
	if (__wrap_fcntl(-1, F_GETPIPE_SZ) != -1 || errno != EBADF ||
	    __wrap_fdatasync(fd) != -1 || errno != EOPNOTSUPP ||
	    __wrap_read(fd, &n, 8) != -1 || errno != EAGAIN ||
	    __wrap_dup(fd) != -1 || errno != EOPNOTSUPP ||
	    __wrap_fcntl64(fd, F_DUPFD_CLOEXEC, 0) != -1 || errno != EOPNOTSUPP ||
	    __wrap_poll(set, 3, 0) != -1 || errno != EOPNOTSUPP ||
	    __wrap_write(fd, &n, 8) != 8 || __wrap_poll(set, 2, 0) != 1 ||
	    set[0].fd != -7 || set[0].revents || set[1].fd || set[1].revents != POLLIN ||
	    __wrap_read(fd, &n, 8) != 8 || n != 1 || __wrap_close(fd) || guest(fd) >= 0)
		goto restore;
	raw = lkl_sys_eventfd2(0, 0);
	if (raw != 0 || reserve(raw, 0) != -1 || errno != EMFILE ||
	    lkl_sys_close(raw) != -EBADF || fcntl(0, F_GETFD) != -1 || errno != EBADF)
		goto restore;
	/* Host fd zero and LKL socket zero now designate different objects. */
	int host_fd = open("/dev/null", O_RDONLY);
	fd = __wrap_socket(PF_PACKET, SOCK_RAW | SOCK_NONBLOCK, 0);
	struct ifreq req = { .ifr_name = "lo" };
	char name[IFNAMSIZ];
	struct pollfd host_set = { host_fd, POLLIN, 0 };
	if (host_fd || fd <= 0 || guest(fd) != 0 ||
	    __wrap_poll(&host_set, 1, 0) != 1 || !(host_set.revents & POLLIN) ||
	    __wrap_read(host_fd, &n, 1) != 0 ||
	    __wrap_ioctl(fd, SIOCGIFINDEX, &req) || req.ifr_ifindex <= 0 ||
	    __wrap_if_nametoindex("lo") != req.ifr_ifindex ||
	    !__wrap_if_indextoname(req.ifr_ifindex, name) || strcmp(name, "lo") ||
	    __wrap_ioctl(fd, SIOCGIFHWADDR, &req) ||
	    __wrap_recv(fd, &n, 8, 0) != -1 || errno != EAGAIN ||
	    __wrap_close(fd) || __wrap_close(host_fd))
		goto restore;
	ret = 0;
restore:
	if (!wifi_map_empty())
		ret = -1;
	if (dup2(saved, 0) != 0)
		ret = -1;
out:
	if (saved >= 0)
		close(saved);
	return ret;
}
