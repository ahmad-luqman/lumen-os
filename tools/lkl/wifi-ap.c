// SPDX-License-Identifier: GPL-2.0-only
/* The two radios share a namespace. Bind services to the AP and witness
 * actual peer ingress at both packet taps, independently of socket I/O.
 */
#define _GNU_SOURCE
#include "pump.h"
#include "wifi.h"
#include <sha2.h>

#define AP_ADDR 0xc0000201
#define CLIENT_ADDR 0xc0000202
enum { DHCP, HTTP, AP_CAPTURE, STA_CAPTURE, CLIENT, SOCKETS };
struct server {
	int fd[SOCKETS];
	unsigned discover, request, offer, ack, tcp, reply;
	char request_line[1024];
	size_t used, sent, length;
	uint8_t response[65536 + 128];
};

static struct server server = { .fd = { [0 ... SOCKETS-1] = -1 } };
static struct pump *pump;
static const struct radios *devices;
static uint32_t seed;
static int hold;
static atomic_int response;
void wifi_response(enum response mode)
{
	if (response != CORRUPT)
		response = mode;
}

int wifi_ap_init(const struct radios *r, uint32_t input, int kill_mode)
{
	devices = r;
	seed = input;
	hold = kill_mode;
	int err = lkl_mount_fs("proc");
	if (err < 0)
		return err;
	err = write_value("/proc/sys/net/ipv4/ip_forward", "0");
	if (!err)
		err = write_value("/proc/sys/net/ipv4/conf/all/arp_ignore", "1");
	if (!err)
		err = lkl_if_set_ipv4(r->ap_index, htonl(AP_ADDR), 24);
	return err;
}

static int bind_service(int type, int port)
{
	struct sockaddr_in addr = { .sin_family = AF_INET, .sin_port = htons(port) };
	int fd = lkl_sys_socket(AF_INET, type | SOCK_NONBLOCK, 0);
	int one = 1;
	if (fd < 0)
		return fd;
	int err = lkl_sys_setsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE, (char *)devices->ap,
				     strlen(devices->ap)+1);
	if (!err)
		err = lkl_sys_setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, (char *)&one, sizeof(one));
	if (!err)
		err = lkl_sys_bind(fd, (struct lkl_sockaddr *)&addr, sizeof(addr));
	if (!err)
		err = type == SOCK_STREAM ? lkl_sys_listen(fd, 4) :
		      lkl_sys_setsockopt(fd, SOL_SOCKET, SO_BROADCAST, (char *)&one, sizeof(one));
	if (err) {
		(void)lkl_sys_close(fd); /* Preserve the bind failure. */
		return err;
	}
	return fd;
}

static int dhcp_type(const uint8_t *p, size_t n)
{
	if (n < 240 || p[1] != 1 || p[2] != 6 || memcmp(p+28, devices->mac, ETH_ALEN) ||
	    memcmp(p+236, "\x63\x82\x53\x63", 4))
		return -1;
	for (size_t i = 240; i < n;) {
		int code = p[i++];
		if (!code)
			continue;
		if (code == 255 || i == n)
			break;
		size_t len = p[i++];
		if (len > n-i)
			break;
		if (code == 53 && len == 1)
			return p[i];
		i += len;
	}
	return -1;
}

static int dhcp(void)
{
	uint8_t in[1500], out[300] = { 2, 1, 6 };
	int fd = server.fd[DHCP];
	int n = lkl_sys_recv(fd, in, sizeof(in), 0);
	if (n < 0)
		return n == -EAGAIN || n == -EINTR ? 0 : n;
	/* Once HTTP has crossed this link, only a new generation may
	 * acquire another lease. In particular rekey must preserve it.
	 */
	if (server.tcp)
		return -EPROTO;
	int type = dhcp_type(in, n);
	if ((type != 1 && type != 3) || in[0] != 1)
		return -EPROTO;
	memcpy(out+4, in+4, 4);
	memcpy(out+10, in+10, 2);
	memcpy(out+28, devices->mac, ETH_ALEN);
	uint32_t addresses[] = { htonl(CLIENT_ADDR), htonl(AP_ADDR) };
	memcpy(out+16, addresses, sizeof(addresses));
	const uint8_t options[] = {
		99,130,83,99, 53,1,type == 1 ? 2 : 5, 54,4,192,0,2,1,
		1,4,255,255,255,0, 51,4,0,2,163,0, 58,4,0,1,81,128, 255
	};
	memcpy(out+236, options, sizeof(options));
	struct sockaddr_in dest = { .sin_family = AF_INET, .sin_port = htons(68),
				    .sin_addr.s_addr = INADDR_BROADCAST };
	n = lkl_sys_sendto(fd, out, sizeof(out), 0, (struct lkl_sockaddr *)&dest, sizeof(dest));
	if (n == sizeof(out))
		return 0;
	return n < 0 ? n : -EIO;
}

static int capture(int which)
{
	uint8_t data[1514];
	struct sockaddr_ll from = {0};
	int len = sizeof(from), station = which == STA_CAPTURE;
	int n = lkl_sys_recvfrom(server.fd[which], data, sizeof(data), 0,
				 (struct lkl_sockaddr *)&from, &len);
	if (n < 0)
		return n == -EAGAIN || n == -EINTR ? 0 : n;
	if (from.sll_pkttype == PACKET_OUTGOING || n < 42 ||
	    from.sll_ifindex != (station ? devices->sta_index : devices->ap_index) ||
	    memcmp(data+6, station ? devices->bssid : devices->mac, ETH_ALEN) ||
	    data[12] != 8 || data[13] || data[14] != 0x45)
		return 0;
	const uint8_t *l4 = data + 34;
	int src = l4[0]*256 + l4[1], dst = l4[2]*256 + l4[3];
	if (data[23] == IPPROTO_TCP && (station ? src : dst) == 8080 && n >= 54 &&
	    n > 34 + (l4[12] >> 4)*4) {
		if (station)
			server.reply++;
		else
			server.tcp++;
	}
	if (data[23] != IPPROTO_UDP || src != 68-station || dst != 67+station)
		return 0;
	int type = dhcp_type(l4+8, n-42);
	if (!station && type == 1)
		server.discover++;
	if (!station && type == 3)
		server.request++;
	if (station && type == 2)
		server.offer++;
	if (station && type == 5)
		server.ack++;
	return 0;
}

static int read_request(void)
{
	struct server *s = &server;
	int n = lkl_sys_recv(s->fd[CLIENT], s->request_line+s->used,
			     sizeof(s->request_line)-s->used-1, 0);
	if (n < 0)
		return n == -EAGAIN || n == -EINTR ? 0 : n;
	if (!n)
		return -EPIPE;
	s->used += n;
	s->request_line[s->used] = 0;
	if (!strstr(s->request_line, "\r\n\r\n"))
		return s->used == sizeof(s->request_line)-1 ? -EMSGSIZE : 0;
	unsigned pass;
	char version;
	if (devices->console) {
		if (strncmp(s->request_line, "GET /payload HTTP/1.0\r\n", 23))
			return -EPROTO;
		pass = 0;
		hold = response == HOLD;
	} else if (sscanf(s->request_line, "GET /payload?pass=%9u HTTP/1.%c", &pass, &version) != 2 ||
	    (version != '0' && version != '1'))
		return -EPROTO;
	static const char header[] = "HTTP/1.1 200 OK\r\nContent-Length: 65536\r\nConnection: close\r\n\r\n";
	memcpy(s->response, header, sizeof(header)-1);
	s->length = sizeof(header)-1;
	for (unsigned i = 0; i < 2048; i++) {
		uint32_t words[] = { htonl(seed), htonl(pass), htonl(i) };
		SHA2_CTX ctx;
		SHA256Init(&ctx);
		SHA256Update(&ctx, (const uint8_t *)(devices->console ? &words[2] : words),
			     devices->console ? sizeof(words[2]) : sizeof(words));
		SHA256Final(s->response+s->length, &ctx);
		s->length += 32;
	}
	if (response == CORRUPT)
		s->response[s->length-1] ^= 1;
	if (hold)
		s->length -= 32768;
	return 0;
}

static int send_response(void)
{
	struct server *s = &server;
	int n = lkl_sys_send(s->fd[CLIENT], s->response+s->sent, s->length-s->sent, MSG_NOSIGNAL);
	if (n < 0)
		return n == -EAGAIN || n == -EINTR ? 0 : n;
	if (!n)
		return -EPIPE;
	s->sent += n;
	if (s->sent < s->length)
		return 0;
	if (hold) {
		puts("lkl-wifi: holding body after 32768");
		return 0;
	}
	int err = lkl_sys_close(s->fd[CLIENT]);
	s->fd[CLIENT] = -1;
	s->length = s->sent = s->used = 0;
	return err;
}

int wifi_ap_start(struct pump *p)
{
	pump = p;
	server = (struct server){ .fd = { [0 ... SOCKETS-1] = -1 } };
	for (int i = 0; i < CLIENT; i++) {
		int fd;
		switch (i) {
		case DHCP: fd = bind_service(SOCK_DGRAM, 67); break;
		case HTTP: fd = bind_service(SOCK_STREAM, 8080); break;
		case AP_CAPTURE: fd = packet_socket(devices->ap_index, false); break;
		default: fd = packet_socket(devices->sta_index, false); break;
		}
		if (fd < 0) {
			static const char *const steps[] = { "DHCP bind", "HTTP bind", "AP capture", "station capture" };
			failure(p, steps[i], fd);
			(void)wifi_ap_close(); /* Preserve the setup error. */
			return fd;
		}
		server.fd[i] = fd;
	}
	return 0;
}

static int serve(void)
{
	struct server *s = &server;
	while (!pump->stop) {
		struct lkl_pollfd fds[SOCKETS+1];
		for (int i = 0; i < SOCKETS; i++)
			fds[i] = (struct lkl_pollfd){ s->fd[i], POLLIN, 0 };
		if (s->fd[CLIENT] >= 0)
			fds[HTTP].fd = -1;
		if (s->length)
			fds[CLIENT].events = POLLOUT;
		if (s->length && s->sent == s->length)
			fds[CLIENT].fd = -1;
		fds[SOCKETS] = (struct lkl_pollfd){ pump->stop_fd[PACKET], POLLIN, 0 };
		int n = lkl_sys_poll(fds, SOCKETS+1, 100);
		if (n == -EINTR)
			continue;
		if (n < 0)
			return failure(pump, "AP poll", n);
		for (int i = 0; i < SOCKETS && !pump->stop; i++) {
			if (!fds[i].revents)
				continue;
			if (!(fds[i].revents & fds[i].events))
				return wifi_fail("AP", "unexpected poll events");
			int err;
			switch (i) {
			case HTTP: {
				int fd = lkl_sys_accept4(s->fd[i], NULL, NULL, SOCK_NONBLOCK);
				if (fd >= 0)
					s->fd[CLIENT] = fd;
				else if (fd != -EAGAIN && fd != -EINTR)
					return failure(pump, "HTTP accept", fd);
				break;
			}
			case CLIENT: {
				bool sending = s->length != 0;
				err = sending ? send_response() : read_request();
				if (err)
					return failure(pump, sending ? "HTTP response" : "HTTP request", err);
				break;
			}
			case DHCP:
				err = dhcp();
				if (err)
					return failure(pump, s->tcp ? "DHCP after HTTP" : "DHCP", err);
				break;
			default:
				err = capture(i);
				if (err)
					return failure(pump, "capture receive", err);
			}
		}
	}
	return 0;
}

int wifi_ap_close(void)
{
	int err = 0;
	for (int i = 0; i < SOCKETS; i++) {
		int fd = server.fd[i];
		server.fd[i] = -1;
		if (fd >= 0) {
			int closed = lkl_sys_close(fd);
			if (!err)
				err = closed;
		}
	}
	return err;
}

void *wifi_serve(void *unused)
{
	int err = serve();
	int closed = wifi_ap_close();
	if (!err && closed)
		failure(pump, "AP close", closed);
	printf("lkl-wifi: capture discover=%u offer=%u request=%u ack=%u tcp=%u reply=%u\n",
	       server.discover, server.offer, server.request, server.ack, server.tcp, server.reply);
	return NULL;
}
