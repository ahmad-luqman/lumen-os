// SPDX-License-Identifier: GPL-2.0-only
/* SPIKE(#729-p5) Only wpa-in.o and libnl go through these wrappers.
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

int __wrap_socket(int domain, int type, int protocol)
{
	int sock = lkl_sys_socket(domain, type, protocol);
	if (sock < 0)
		return result(sock);
	int fd = open("/dev/null", O_RDWR | O_CLOEXEC);
	if (fd < 0 || fd >= LIMIT) {
		int err = fd < 0 ? errno : EMFILE;
		if (fd >= 0)
			close(fd);
		lkl_sys_close(sock);
		return result(-err);
	}
	sockets[fd] = sock + 1;
	return fd;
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

int __wrap_fcntl(int fd, int op, ...)
{
	int arg = 0;
	if (op == F_SETFL || op == F_SETFD) {
		va_list ap;
		va_start(ap, op);
		arg = va_arg(ap, int);
		va_end(ap);
	} else if (op != F_GETFL && op != F_GETFD) {
		return result(-EINVAL);
	}
	int s = guest(fd);
	return s < 0 ? fcntl(fd, op, arg) : result(lkl_sys_fcntl(s, op, arg));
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
		set[i] = (struct lkl_pollfd){ s, fds[i].events, 0 };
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

/* Every socket in these two libraries was created by __wrap_socket. */
int __wrap_bind(int fd, const struct sockaddr *addr, socklen_t len)
{
	return result(lkl_sys_bind(guest(fd), (struct lkl_sockaddr *)addr, len));
}

int __wrap_connect(int fd, const struct sockaddr *addr, socklen_t len)
{
	return result(lkl_sys_connect(guest(fd), (struct lkl_sockaddr *)addr, len));
}

int __wrap_getsockname(int fd, struct sockaddr *addr, socklen_t *len)
{
	return result(lkl_sys_getsockname(guest(fd), (struct lkl_sockaddr *)addr, (int *)len));
}

int __wrap_getsockopt(int fd, int level, int opt, void *value, socklen_t *len)
{
	return result(lkl_sys_getsockopt(guest(fd), level, opt, value, (int *)len));
}

int __wrap_setsockopt(int fd, int level, int opt, const void *value, socklen_t len)
{
	return result(lkl_sys_setsockopt(guest(fd), level, opt, (char *)value, len));
}

ssize_t __wrap_send(int fd, const void *buf, size_t n, int flags)
{
	return result(lkl_sys_send(guest(fd), (void *)buf, n, flags));
}

ssize_t __wrap_recv(int fd, void *buf, size_t n, int flags)
{
	return result(lkl_sys_recv(guest(fd), buf, n, flags));
}

ssize_t __wrap_sendto(int fd, const void *buf, size_t n, int flags,
		      const struct sockaddr *addr, socklen_t len)
{
	return result(lkl_sys_sendto(guest(fd), (void *)buf, n, flags,
				     (struct lkl_sockaddr *)addr, len));
}

ssize_t __wrap_recvfrom(int fd, void *buf, size_t n, int flags,
			struct sockaddr *addr, socklen_t *len)
{
	return result(lkl_sys_recvfrom(guest(fd), buf, n, flags,
				       (struct lkl_sockaddr *)addr, (int *)len));
}

ssize_t __wrap_sendmsg(int fd, const struct msghdr *msg, int flags)
{
	return result(lkl_sys_sendmsg(guest(fd), (struct lkl_user_msghdr *)msg, flags));
}

ssize_t __wrap_recvmsg(int fd, struct msghdr *msg, int flags)
{
	return result(lkl_sys_recvmsg(guest(fd), (struct lkl_user_msghdr *)msg, flags));
}

static int lookup(struct ifreq *ifr, unsigned long op)
{
	int s = lkl_sys_socket(AF_INET, SOCK_DGRAM, 0);
	if (s < 0)
		return result(s);
	int ret = lkl_sys_ioctl(s, op, (lkl_ulong_t)ifr);
	lkl_sys_close(s);
	return result(ret);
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
