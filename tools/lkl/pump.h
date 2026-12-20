// SPDX-License-Identifier: GPL-2.0-only
#ifndef LUMEN_PUMP_H
#define LUMEN_PUMP_H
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

enum { RAM_MIB = 128, QUEUES = 3, FEATURE_WORDS = 2 };
enum end { TAP, PACKET, END_COUNT };
enum reason { SHORT, OVERSIZE, VLAN, EAPOL, OUTGOING, TRUNCATED, CONTROL,
	      NO_AUX, BAD_AUX, REASONS };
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
	atomic_ulong forwarded;
};

struct pump {
	const char *name;
	struct nic nic;
	struct ifreq tap;
	/* Host for TAP and scripted fds, LKL for PACKET. -1 means absent. */
	int fd[END_COUNT], stop_fd[END_COUNT];
	atomic_bool stop, failed;
	pthread_t coordinator;
	struct worker workers[END_COUNT];
	struct script *test;
	int (*fatal)(const char *name, const char *step, const char *reason);
	/* When failure already wakes the owner, request_stop must not signal
	 * a separate coordinator. This is independent of the log callback. */
	bool owner_wakes_on_failure;
	bool (*cancel)(void);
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
	lkl_long_t (*lkl_poll)(struct lkl_pollfd *, int, int);
	int (*io)(struct worker *, enum end, bool, struct frame *, int, int);
	void (*poll)(struct worker *, enum end, int, short, int, short);
	int (*ethtool)(struct script *, void *);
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


extern const char *const aggregation[5];
void pump_init(struct pump *, const char *name);
int wait_signals(const sigset_t *);
int signal_eventfd(int fd, uint64_t value, bool host_fd);
int write_value(const char *path, const char *value);
int nic_identity(int fd, const char *name, int *index, uint8_t *mac);
/* Caller owns the returned LKL fd. Failure returns negative errno. */
int packet_socket(int index, bool auxdata);
const char *errno_name(int err);
int failure(struct pump *, const char *, int);
int host(int);
int wait_fd(struct pump *, enum end, int, short, int, struct worker *);
void request_stop(struct pump *, int);
void stop_workers(struct pump *);
int read_value(const char *, char *, size_t);
int address_reply(struct nlmsghdr *, int, unsigned);
int no_addresses(struct pump *);
int features(struct pump *, int, bool);
int configure(struct pump *, int);
int bind_packet(struct pump *);
int open_tap(struct pump *);
int wait_tap(struct pump *);
void *join_thread(struct pump *, pthread_t);
int start_workers(struct pump *);
int join_workers(struct pump *, int);
void cleanup_fds(struct pump *);
#endif
