/*
 * M12 (#695) deterministic Wayland wire-protocol test client (`wl_probe`).
 *
 * Speaks the Wayland core (v1.23.1) and xdg-shell (v1.38) wire protocols by
 * hand over $XDG_RUNTIME_DIR/$WAYLAND_DISPLAY with no libwayland, so it can
 * both drive deterministic pixel/frame checks and send malformed protocol
 * messages that libwayland refuses to emit.
 *
 * Modes (ARCHITECTURE section 11, "The GUI image and the probe (I)"):
 *   wl_probe paint       64x48 XRGB8888 toplevel titled "wl_probe" in four
 *                        solid quadrants (#ff0000, #00ff00, #0000ff, #ffffff);
 *                        waits for the first frame callback, prints
 *                        "ready wl_probe", then waits until socket EOF, peer
 *                        reset (EPIPE/ECONNRESET on send or receive),
 *                        xdg_toplevel.close, or SIGHUP/SIGTERM/SIGINT (exit 0).
 *                        On SIGUSR1 (an early SIGUSR1 arriving before ready is
 *                        kept pending and handled after it), repaints the
 *                        top-left quadrant (32x24) in #ffff00 and the
 *                        bottom-right quadrant (32x24 at 32,24) in #ff00ff,
 *                        damages only the top-left rectangle with
 *                        damage_buffer, commits with a frame callback, and
 *                        prints "wl_probe: damaged" once done.
 *                        Exits 1 on setup, protocol, poll, read, or any other
 *                        send error; exits 2 on a malformed incoming event.
 *   wl_probe frames N    commits N frames, waiting for both the frame callback
 *                        and wl_buffer.release before rewriting the buffer,
 *                        then prints "frames N" and exits 0. Exits 1 on
 *                        setup, protocol, or I/O error; exits 2 on usage or
 *                        malformed event.
 *   wl_probe bad <case>  sends one bad request (ARCHITECTURE case table) then
 *                        wl_display.sync:
 *                        - error cases: prints "error <iface>#<id> <code> <msg>"
 *                          or "closed" and exits 0; a sync done with no error
 *                          prints "no error" and exits 1.
 *                        - remap: prints "remapped" and exits 0; prints
 *                          "error ...", "closed", or "no configure" and exits 1.
 *                        - all cases: exits 1 on connection or setup failure;
 *                          exits 2 on usage error, malformed incoming event,
 *                          local send error, or an incomplete sync wait (poll
 *                          error or signal).
 *
 *   wl_probe seat        paints as `paint` does, then binds `wl_seat` (v5),
 *                        requests `wl_keyboard` and `wl_pointer`, mmaps the
 *                        received keymap fd (`MAP_PRIVATE`, `PROT_READ`),
 *                        checks `map[size-1] == 0` and `"xkb_keymap {"`, and
 *                        prints `keymap <size> ok` plus one line per seat
 *                        event (`kbd-enter`, `kbd-leave`, `ptr-enter`,
 *                        `ptr-leave`, `key <evdev> <state>`, `button <code>
 *                        <state>`, `modifiers <depressed> <locked>`). Exits 0
 *                        on EOF/reset, toplevel close, or SIGHUP/SIGTERM/
 *                        SIGINT; 1 on setup/protocol/I/O error; 2 on malformed
 *                        event.
 *
 *   wl_probe sub         opaque red and half-transparent premultiplied green children; prints ready sub.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#define MAX_OBJECTS 4096
#define MAX_MSG_BYTES 4096
#define RX_BUF_BYTES 16384
#define RX_FD_CAP 32

/* Wayland core opcodes (wayland.xml 1.23.1). */
#define WL_DISPLAY_ID 1U
#define WL_DISPLAY_SYNC 0U
#define WL_DISPLAY_GET_REGISTRY 1U
#define WL_DISPLAY_EVENT_ERROR 0U
#define WL_DISPLAY_EVENT_DELETE_ID 1U

#define WL_REGISTRY_BIND 0U
#define WL_REGISTRY_EVENT_GLOBAL 0U

#define WL_CALLBACK_EVENT_DONE 0U

#define WL_COMPOSITOR_CREATE_SURFACE 0U

#define WL_SHM_CREATE_POOL 0U
#define WL_SHM_FORMAT_ARGB8888 0U
#define WL_SHM_FORMAT_XRGB8888 1U

#define WL_SHM_POOL_CREATE_BUFFER 0U
#define WL_SHM_POOL_RESIZE 2U

#define WL_BUFFER_EVENT_RELEASE 0U

#define WL_SURFACE_ATTACH 1U
#define WL_SURFACE_FRAME 3U
#define WL_SURFACE_COMMIT 6U
#define WL_SURFACE_SET_BUFFER_TRANSFORM 7U
#define WL_SURFACE_SET_BUFFER_SCALE 8U
#define WL_SURFACE_DAMAGE_BUFFER 9U

#define WL_OUTPUT_EVENT_MODE 1U

#define WL_SEAT_GET_POINTER 0U
#define WL_SEAT_GET_KEYBOARD 1U
#define WL_SEAT_EVENT_CAPABILITIES 0U
#define WL_SEAT_EVENT_NAME 1U

#define WL_POINTER_EVENT_ENTER 0U
#define WL_POINTER_EVENT_LEAVE 1U
#define WL_POINTER_EVENT_MOTION 2U
#define WL_POINTER_EVENT_BUTTON 3U
#define WL_POINTER_EVENT_FRAME 5U

#define WL_KEYBOARD_EVENT_KEYMAP 0U
#define WL_KEYBOARD_EVENT_ENTER 1U
#define WL_KEYBOARD_EVENT_LEAVE 2U
#define WL_KEYBOARD_EVENT_KEY 3U
#define WL_KEYBOARD_EVENT_MODIFIERS 4U
#define WL_KEYBOARD_EVENT_REPEAT_INFO 5U

/* xdg-shell opcodes (xdg-shell.xml 1.38). */
#define XDG_WM_BASE_GET_XDG_SURFACE 2U
#define XDG_WM_BASE_PONG 3U
#define XDG_WM_BASE_EVENT_PING 0U

#define XDG_SURFACE_GET_TOPLEVEL 1U
#define XDG_SURFACE_ACK_CONFIGURE 4U
#define XDG_SURFACE_EVENT_CONFIGURE 0U

#define XDG_TOPLEVEL_SET_TITLE 2U
#define XDG_TOPLEVEL_SET_APP_ID 3U
#define XDG_TOPLEVEL_EVENT_CLOSE 1U

/* Target bind versions from ARCHITECTURE section 11 ("Globals and versions"). */
#define VER_WL_COMPOSITOR 4U
#define VER_WL_SHM 1U
#define VER_XDG_WM_BASE 5U
#define VER_WL_OUTPUT 4U
#define VER_WL_SEAT 5U

static volatile sig_atomic_t g_stop_signal = 0;
static volatile sig_atomic_t g_usr1_signal = 0;
static sigset_t g_wait_mask;
static sigset_t g_paint_wait_mask;

static void on_stop_signal(int sig) {
    (void)sig;
    g_stop_signal = 1;
}

static void on_usr1_signal(int sig) {
    (void)sig;
    g_usr1_signal = 1;
}

static bool install_signal_handlers(void) {
    struct sigaction ign;
    memset(&ign, 0, sizeof(ign));
    ign.sa_handler = SIG_IGN;
    sigemptyset(&ign.sa_mask);
    if (sigaction(SIGPIPE, &ign, NULL) < 0) {
        fprintf(stderr, "wl_probe: sigaction(SIGPIPE) failed: errno=%d\n", errno);
        return false;
    }

    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = on_stop_signal;
    sigemptyset(&sa.sa_mask);
    /* SA_RESTART is irrelevant: ppoll() is never restarted, and recvmsg()
     * runs only with signals blocked. */
    sa.sa_flags = 0;
    const int stop_sigs[] = {SIGHUP, SIGTERM, SIGINT};
    for (size_t i = 0; i < sizeof(stop_sigs) / sizeof(stop_sigs[0]); i++) {
        if (sigaction(stop_sigs[i], &sa, NULL) < 0) {
            fprintf(stderr, "wl_probe: sigaction(%d) failed: errno=%d\n", stop_sigs[i], errno);
            return false;
        }
    }

    sa.sa_handler = on_usr1_signal;
    if (sigaction(SIGUSR1, &sa, NULL) < 0) {
        fprintf(stderr, "wl_probe: sigaction(SIGUSR1) failed: errno=%d\n", errno);
        return false;
    }

    /* Block stop signals and SIGUSR1 outside ppoll() so none can be lost
     * between checking the flag and entering the wait. */
    sigset_t block;
    sigemptyset(&block);
    sigaddset(&block, SIGHUP);
    sigaddset(&block, SIGTERM);
    sigaddset(&block, SIGINT);
    sigaddset(&block, SIGUSR1);
    if (sigprocmask(SIG_BLOCK, &block, &g_wait_mask) < 0) {
        fprintf(stderr, "wl_probe: sigprocmask failed: errno=%d\n", errno);
        return false;
    }
    sigdelset(&g_wait_mask, SIGHUP);
    sigdelset(&g_wait_mask, SIGTERM);
    sigdelset(&g_wait_mask, SIGINT);
    /* Keep SIGUSR1 blocked during general waits (pump_until) so EINTR there
     * always means a stop signal; unblock SIGUSR1 only in paint's idle wait. */
    sigaddset(&g_wait_mask, SIGUSR1);

    g_paint_wait_mask = g_wait_mask;
    sigdelset(&g_paint_wait_mask, SIGUSR1);
    return true;
}

/* --- Wire message encoder --------------------------------------------------- */

struct msg_buf {
    uint8_t data[MAX_MSG_BYTES];
    size_t len;
};

static void msg_begin(struct msg_buf *b) {
    memset(b->data, 0, 8);
    b->len = 8;
}

static void msg_put_u32(struct msg_buf *b, uint32_t v) {
    if (b->len + 4 > sizeof(b->data)) {
        fprintf(stderr, "wl_probe: outgoing message overflow\n");
        _exit(2);
    }
    memcpy(b->data + b->len, &v, 4);
    b->len += 4;
}

static void msg_put_i32(struct msg_buf *b, int32_t v) {
    uint32_t u = 0;
    memcpy(&u, &v, 4);
    msg_put_u32(b, u);
}

static void msg_put_str(struct msg_buf *b, const char *s) {
    size_t slen = strlen(s) + 1;
    size_t pad = (4 - (slen & 3U)) & 3U;
    if (b->len + 4 + slen + pad > sizeof(b->data)) {
        fprintf(stderr, "wl_probe: outgoing string overflow\n");
        _exit(2);
    }
    msg_put_u32(b, (uint32_t)slen);
    memcpy(b->data + b->len, s, slen);
    if (pad > 0) {
        memset(b->data + b->len + slen, 0, pad);
    }
    b->len += slen + pad;
}

static void msg_finish(struct msg_buf *b, uint32_t obj_id, uint16_t opcode) {
    uint32_t w0 = obj_id;
    uint32_t w1 = ((uint32_t)b->len << 16) | (uint32_t)opcode;
    memcpy(b->data, &w0, 4);
    memcpy(b->data + 4, &w1, 4);
}

static int send_raw(int sock, const void *buf, size_t len, int send_fd) {
    const uint8_t *p = (const uint8_t *)buf;
    size_t sent = 0;
    bool fd_pending = (send_fd >= 0);

    while (sent < len) {
        struct iovec iov;
        iov.iov_base = (void *)(p + sent);
        iov.iov_len = len - sent;

        struct msghdr hdr;
        memset(&hdr, 0, sizeof(hdr));
        hdr.msg_iov = &iov;
        hdr.msg_iovlen = 1;

        union {
            char buf[CMSG_SPACE(sizeof(int))];
            struct cmsghdr align;
        } ctrl;

        if (fd_pending) {
            memset(&ctrl, 0, sizeof(ctrl));
            hdr.msg_control = ctrl.buf;
            hdr.msg_controllen = sizeof(ctrl.buf);
            struct cmsghdr *cm = CMSG_FIRSTHDR(&hdr);
            cm->cmsg_level = SOL_SOCKET;
            cm->cmsg_type = SCM_RIGHTS;
            cm->cmsg_len = CMSG_LEN(sizeof(int));
            memcpy(CMSG_DATA(cm), &send_fd, sizeof(int));
        }

        ssize_t n = sendmsg(sock, &hdr, MSG_NOSIGNAL);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        if (n == 0) {
            errno = EPIPE;
            return -1;
        }
        sent += (size_t)n;
        fd_pending = false;
    }
    return 0;
}

/* --- Wire decoder helpers --------------------------------------------------- */

static bool dec_u32(const uint8_t *p, size_t len, size_t *off, uint32_t *out) {
    if (*off + 4 > len) {
        return false;
    }
    memcpy(out, p + *off, 4);
    *off += 4;
    return true;
}

static bool dec_i32(const uint8_t *p, size_t len, size_t *off, int32_t *out) {
    uint32_t u = 0;
    if (!dec_u32(p, len, off, &u)) {
        return false;
    }
    memcpy(out, &u, 4);
    return true;
}

static bool dec_str(const uint8_t *p, size_t len, size_t *off, char *dst, size_t dst_cap) {
    uint32_t slen = 0;
    if (!dec_u32(p, len, off, &slen)) {
        return false;
    }
    if (slen == 0) {
        dst[0] = '\0';
        return true;
    }
    size_t padded = ((size_t)slen + 3U) & ~(size_t)3U;
    if (*off + padded > len) {
        return false;
    }
    if (p[*off + (size_t)slen - 1U] != '\0') {
        return false;
    }
    size_t copy = (size_t)slen - 1U;
    if (copy >= dst_cap) {
        copy = dst_cap - 1U;
    }
    memcpy(dst, p + *off, copy);
    dst[copy] = '\0';
    *off += padded;
    return true;
}

static bool dec_array(const uint8_t *p, size_t len, size_t *off) {
    uint32_t alen = 0;
    if (!dec_u32(p, len, off, &alen)) {
        return false;
    }
    size_t padded = ((size_t)alen + 3U) & ~(size_t)3U;
    if (*off + padded > len) {
        return false;
    }
    *off += padded;
    return true;
}

/* --- Client state ----------------------------------------------------------- */

enum global_idx {
    GLOBAL_COMPOSITOR = 0,
    GLOBAL_SHM = 1,
    GLOBAL_XDG_WM_BASE = 2,
    GLOBAL_OUTPUT = 3,
    GLOBAL_SEAT = 4,
    GLOBAL_SUBCOMPOSITOR = 5,
    GLOBAL_COUNT = 6,
};

struct global {
    const char *iface;
    uint32_t max_ver;
    bool required;
    bool has;
    uint32_t name;
    uint32_t ver;
    uint32_t id;
};

struct wl_client {
    int fd;
    uint8_t rx[RX_BUF_BYTES];
    size_t rx_len;

    const char *iface_by_id[MAX_OBJECTS];
    uint32_t next_id;
    uint32_t free_ids[MAX_OBJECTS];
    size_t free_count;

    uint32_t registry_id;
    struct global globals[GLOBAL_COUNT];

    bool has_output_mode;
    int32_t output_w;
    int32_t output_h;

    /* Active watched objects for event waits. */
    uint32_t watch_cb_id;
    bool watch_cb_done;

    uint32_t watch_buf_id;
    bool watch_buf_released;

    uint32_t watch_xdg_surface_id;
    uint32_t last_configure_serial;
    uint32_t configure_count;
    uint32_t watch_configure_before;
    bool auto_ack_configure;

    uint32_t watch_toplevel_id;
    bool toplevel_closed;

    /* Seat mode objects (W3). */
    uint32_t keyboard_id;
    uint32_t pointer_id;
    bool print_seat_events;
    int rx_fds[RX_FD_CAP];
    size_t rx_fd_head;
    size_t rx_fd_count;

    /* Terminal conditions and recorded errors. */
    bool closed;
    bool rx_drain_on_close;
    bool malformed;
    int send_errno;
    int recv_errno;
    int poll_errno;

    bool got_error;
    uint32_t err_obj;
    uint32_t err_code;
    const char *err_iface;
    char err_msg[512];
};

static void client_init(struct wl_client *c, int fd) {
    memset(c, 0, sizeof(*c));
    c->fd = fd;
    for (size_t i = 0; i < RX_FD_CAP; i++) {
        c->rx_fds[i] = -1;
    }
    c->iface_by_id[WL_DISPLAY_ID] = "wl_display";
    c->next_id = 2U;
    c->globals[GLOBAL_COMPOSITOR] = (struct global){
        .iface = "wl_compositor",
        .max_ver = VER_WL_COMPOSITOR,
        .required = true,
    };
    c->globals[GLOBAL_SHM] = (struct global){
        .iface = "wl_shm",
        .max_ver = VER_WL_SHM,
        .required = true,
    };
    c->globals[GLOBAL_XDG_WM_BASE] = (struct global){
        .iface = "xdg_wm_base",
        .max_ver = VER_XDG_WM_BASE,
        .required = true,
    };
    c->globals[GLOBAL_OUTPUT] = (struct global){
        .iface = "wl_output",
        .max_ver = VER_WL_OUTPUT,
        .required = false,
    };
    c->globals[GLOBAL_SUBCOMPOSITOR] = (struct global){ .iface = "wl_subcompositor", .max_ver = 1U };
    c->globals[GLOBAL_SEAT] = (struct global){
        .iface = "wl_seat",
        .max_ver = VER_WL_SEAT,
        .required = false,
    };
}

static bool push_rx_fd(struct wl_client *c, int fd) {
    if (c->rx_fd_count >= RX_FD_CAP) {
        return false;
    }
    size_t slot = (c->rx_fd_head + c->rx_fd_count) % RX_FD_CAP;
    c->rx_fds[slot] = fd;
    c->rx_fd_count++;
    return true;
}

static int pop_rx_fd(struct wl_client *c) {
    if (c->rx_fd_count == 0) {
        return -1;
    }
    int fd = c->rx_fds[c->rx_fd_head];
    c->rx_fds[c->rx_fd_head] = -1;
    c->rx_fd_head = (c->rx_fd_head + 1U) % RX_FD_CAP;
    c->rx_fd_count--;
    return fd;
}

static void client_close_rx_fds(struct wl_client *c) {
    while (c->rx_fd_count > 0) {
        int fd = pop_rx_fd(c);
        if (fd >= 0) {
            close(fd);
        }
    }
}

static uint32_t alloc_id(struct wl_client *c, const char *iface) {
    uint32_t id = 0;
    if (c->free_count > 0) {
        id = c->free_ids[--c->free_count];
    } else {
        if (c->next_id >= MAX_OBJECTS) {
            fprintf(stderr, "wl_probe: object table exhausted\n");
            _exit(2);
        }
        id = c->next_id++;
    }
    c->iface_by_id[id] = iface;
    return id;
}

static const char *lookup_iface(const struct wl_client *c, uint32_t id) {
    if (id < MAX_OBJECTS && c->iface_by_id[id] != NULL) {
        return c->iface_by_id[id];
    }
    return "unknown";
}

static uint32_t min_u32(uint32_t a, uint32_t b) {
    return a < b ? a : b;
}

static void print_wl_error(FILE *out, const char *prefix, const struct wl_client *c) {
    fprintf(
        out,
        "%serror %s#%u %u %s\n",
        prefix,
        c->err_iface,
        c->err_obj,
        c->err_code,
        c->err_msg
    );
}

static void report_setup_failure(const struct wl_client *c, const char *what) {
    fprintf(stderr, "wl_probe: %s\n", what);
    if (c->got_error) {
        print_wl_error(stderr, "wl_probe: ", c);
    } else if (c->send_errno != 0) {
        fprintf(stderr, "wl_probe: sendmsg failed: errno=%d\n", c->send_errno);
    }
}

static int setup_failed(const struct wl_client *c, const char *what) {
    report_setup_failure(c, what);
    return c->malformed ? 2 : 1;
}

static int report_incomplete(const struct wl_client *c, const char *what) {
    if (c->poll_errno != 0) {
        /* Already printed to stderr in pump_once(). */
    } else if (g_stop_signal) {
        fprintf(stderr, "wl_probe: interrupted by signal\n");
    } else {
        fprintf(stderr, "wl_probe: %s did not complete\n", what);
    }
    return 2;
}

static void mark_closed(struct wl_client *c) {
    c->closed = true;
    c->rx_drain_on_close = false;
}

static bool is_local_send_error(const struct wl_client *c) {
    return c->send_errno != 0 && c->send_errno != EPIPE && c->send_errno != ECONNRESET;
}

static void mark_malformed(
    struct wl_client *c,
    const char *reason,
    uint32_t obj_id,
    uint16_t op,
    uint16_t size
) {
    if (!c->malformed) {
        c->malformed = true;
        fprintf(
            stderr,
            "wl_probe: malformed event (%s): obj=%u op=%u size=%u\n",
            reason,
            obj_id,
            (unsigned)op,
            (unsigned)size
        );
    }
}

/* Consistent send-failure policy: record the first send errno and mark the
 * client closed. When the peer already closed (EPIPE/ECONNRESET), allow the
 * receive pump to drain any wl_display.error queued before the peer closed. */
static void send_bytes(struct wl_client *c, const void *buf, size_t len, int fd) {
    if (c->closed) {
        return;
    }
    if (send_raw(c->fd, buf, len, fd) < 0) {
        int err = errno;
        if (c->send_errno == 0) {
            c->send_errno = err;
        }
        c->closed = true;
        if (err == EPIPE || err == ECONNRESET) {
            c->rx_drain_on_close = true;
        }
    }
}

static void send_msg_fd(
    struct wl_client *c,
    struct msg_buf *b,
    uint32_t obj_id,
    uint16_t opcode,
    int fd
) {
    msg_finish(b, obj_id, opcode);
    send_bytes(c, b->data, b->len, fd);
}

static void send_msg(struct wl_client *c, struct msg_buf *b, uint32_t obj_id, uint16_t opcode) {
    send_msg_fd(c, b, obj_id, opcode, -1);
}

/* --- Wayland protocol request helpers --------------------------------------- */

static uint32_t req_display_sync(struct wl_client *c) {
    uint32_t cb = alloc_id(c, "wl_callback");
    struct msg_buf b;
    msg_begin(&b);
    msg_put_u32(&b, cb);
    send_msg(c, &b, WL_DISPLAY_ID, WL_DISPLAY_SYNC);
    return cb;
}

static uint32_t req_display_get_registry(struct wl_client *c) {
    uint32_t reg = alloc_id(c, "wl_registry");
    struct msg_buf b;
    msg_begin(&b);
    msg_put_u32(&b, reg);
    send_msg(c, &b, WL_DISPLAY_ID, WL_DISPLAY_GET_REGISTRY);
    return reg;
}

static uint32_t req_registry_bind(
    struct wl_client *c,
    uint32_t name,
    const char *iface,
    uint32_t version
) {
    uint32_t id = alloc_id(c, iface);
    struct msg_buf b;
    msg_begin(&b);
    msg_put_u32(&b, name);
    msg_put_str(&b, iface);
    msg_put_u32(&b, version);
    msg_put_u32(&b, id);
    send_msg(c, &b, c->registry_id, WL_REGISTRY_BIND);
    return id;
}

static uint32_t req_compositor_create_surface(struct wl_client *c) {
    uint32_t id = alloc_id(c, "wl_surface");
    struct msg_buf b;
    msg_begin(&b);
    msg_put_u32(&b, id);
    send_msg(c, &b, c->globals[GLOBAL_COMPOSITOR].id, WL_COMPOSITOR_CREATE_SURFACE);
    return id;
}

static uint32_t req_shm_create_pool(struct wl_client *c, int fd, int32_t size) {
    uint32_t id = alloc_id(c, "wl_shm_pool");
    struct msg_buf b;
    msg_begin(&b);
    msg_put_u32(&b, id);
    msg_put_i32(&b, size);
    send_msg_fd(c, &b, c->globals[GLOBAL_SHM].id, WL_SHM_CREATE_POOL, fd);
    return id;
}

static uint32_t req_pool_create_buffer(
    struct wl_client *c,
    uint32_t pool_id,
    int32_t offset,
    int32_t width,
    int32_t height,
    int32_t stride,
    uint32_t format
) {
    uint32_t id = alloc_id(c, "wl_buffer");
    struct msg_buf b;
    msg_begin(&b);
    msg_put_u32(&b, id);
    msg_put_i32(&b, offset);
    msg_put_i32(&b, width);
    msg_put_i32(&b, height);
    msg_put_i32(&b, stride);
    msg_put_u32(&b, format);
    send_msg(c, &b, pool_id, WL_SHM_POOL_CREATE_BUFFER);
    return id;
}

static void req_pool_resize(struct wl_client *c, uint32_t pool_id, int32_t size) {
    struct msg_buf b;
    msg_begin(&b);
    msg_put_i32(&b, size);
    send_msg(c, &b, pool_id, WL_SHM_POOL_RESIZE);
}

static void req_surface_attach(
    struct wl_client *c,
    uint32_t surf_id,
    uint32_t buf_id,
    int32_t x,
    int32_t y
) {
    struct msg_buf b;
    msg_begin(&b);
    msg_put_u32(&b, buf_id);
    msg_put_i32(&b, x);
    msg_put_i32(&b, y);
    send_msg(c, &b, surf_id, WL_SURFACE_ATTACH);
}

static void req_surface_damage_buffer(
    struct wl_client *c,
    uint32_t surf_id,
    int32_t x,
    int32_t y,
    int32_t w,
    int32_t h
) {
    struct msg_buf b;
    msg_begin(&b);
    msg_put_i32(&b, x);
    msg_put_i32(&b, y);
    msg_put_i32(&b, w);
    msg_put_i32(&b, h);
    send_msg(c, &b, surf_id, WL_SURFACE_DAMAGE_BUFFER);
}

static uint32_t req_surface_frame(struct wl_client *c, uint32_t surf_id) {
    uint32_t cb = alloc_id(c, "wl_callback");
    struct msg_buf b;
    msg_begin(&b);
    msg_put_u32(&b, cb);
    send_msg(c, &b, surf_id, WL_SURFACE_FRAME);
    return cb;
}

static void req_surface_commit(struct wl_client *c, uint32_t surf_id) {
    struct msg_buf b;
    msg_begin(&b);
    send_msg(c, &b, surf_id, WL_SURFACE_COMMIT);
}

static void req_surface_set_buffer_transform(
    struct wl_client *c,
    uint32_t surf_id,
    int32_t transform
) {
    struct msg_buf b;
    msg_begin(&b);
    msg_put_i32(&b, transform);
    send_msg(c, &b, surf_id, WL_SURFACE_SET_BUFFER_TRANSFORM);
}

static void req_surface_set_buffer_scale(struct wl_client *c, uint32_t surf_id, int32_t scale) {
    struct msg_buf b;
    msg_begin(&b);
    msg_put_i32(&b, scale);
    send_msg(c, &b, surf_id, WL_SURFACE_SET_BUFFER_SCALE);
}

static uint32_t req_xdg_get_surface(struct wl_client *c, uint32_t surf_id) {
    uint32_t id = alloc_id(c, "xdg_surface");
    struct msg_buf b;
    msg_begin(&b);
    msg_put_u32(&b, id);
    msg_put_u32(&b, surf_id);
    send_msg(c, &b, c->globals[GLOBAL_XDG_WM_BASE].id, XDG_WM_BASE_GET_XDG_SURFACE);
    return id;
}

static void req_xdg_pong(struct wl_client *c, uint32_t serial) {
    struct msg_buf b;
    msg_begin(&b);
    msg_put_u32(&b, serial);
    send_msg(c, &b, c->globals[GLOBAL_XDG_WM_BASE].id, XDG_WM_BASE_PONG);
}

static uint32_t req_xdg_surface_get_toplevel(struct wl_client *c, uint32_t xdg_surf_id) {
    uint32_t id = alloc_id(c, "xdg_toplevel");
    struct msg_buf b;
    msg_begin(&b);
    msg_put_u32(&b, id);
    send_msg(c, &b, xdg_surf_id, XDG_SURFACE_GET_TOPLEVEL);
    return id;
}

static void req_xdg_surface_ack_configure(
    struct wl_client *c,
    uint32_t xdg_surf_id,
    uint32_t serial
) {
    struct msg_buf b;
    msg_begin(&b);
    msg_put_u32(&b, serial);
    send_msg(c, &b, xdg_surf_id, XDG_SURFACE_ACK_CONFIGURE);
}

static void req_xdg_toplevel_set_title(
    struct wl_client *c,
    uint32_t toplevel_id,
    const char *title
) {
    struct msg_buf b;
    msg_begin(&b);
    msg_put_str(&b, title);
    send_msg(c, &b, toplevel_id, XDG_TOPLEVEL_SET_TITLE);
}

static void req_xdg_toplevel_set_app_id(
    struct wl_client *c,
    uint32_t toplevel_id,
    const char *app_id
) {
    struct msg_buf b;
    msg_begin(&b);
    msg_put_str(&b, app_id);
    send_msg(c, &b, toplevel_id, XDG_TOPLEVEL_SET_APP_ID);
}

static uint32_t req_seat_get_pointer(struct wl_client *c) {
    uint32_t id = alloc_id(c, "wl_pointer");
    struct msg_buf b;
    msg_begin(&b);
    msg_put_u32(&b, id);
    send_msg(c, &b, c->globals[GLOBAL_SEAT].id, WL_SEAT_GET_POINTER);
    return id;
}

static uint32_t req_seat_get_keyboard(struct wl_client *c) {
    uint32_t id = alloc_id(c, "wl_keyboard");
    struct msg_buf b;
    msg_begin(&b);
    msg_put_u32(&b, id);
    send_msg(c, &b, c->globals[GLOBAL_SEAT].id, WL_SEAT_GET_KEYBOARD);
    return id;
}

static uint32_t commit_buffer_rect(
    struct wl_client *c,
    uint32_t surf_id,
    uint32_t buf_id,
    int32_t x,
    int32_t y,
    int32_t w,
    int32_t h,
    bool want_frame
) {
    req_surface_attach(c, surf_id, buf_id, 0, 0);
    req_surface_damage_buffer(c, surf_id, x, y, w, h);
    uint32_t cb = want_frame ? req_surface_frame(c, surf_id) : 0;
    req_surface_commit(c, surf_id);
    return cb;
}

static uint32_t commit_buffer(
    struct wl_client *c,
    uint32_t surf_id,
    uint32_t buf_id,
    int32_t w,
    int32_t h,
    bool want_frame
) {
    return commit_buffer_rect(c, surf_id, buf_id, 0, 0, w, h, want_frame);
}

/* --- Incoming event dispatch ------------------------------------------------ */

static void dispatch_event(
    struct wl_client *c,
    uint32_t obj_id,
    uint16_t opcode,
    const uint8_t *payload,
    size_t payload_len
) {
    size_t off = 0;
    uint16_t full_size = (uint16_t)(payload_len + 8U);

    if (obj_id == WL_DISPLAY_ID) {
        if (opcode == WL_DISPLAY_EVENT_ERROR) {
            uint32_t err_obj = 0;
            uint32_t err_code = 0;
            if (!dec_u32(payload, payload_len, &off, &err_obj)
                || !dec_u32(payload, payload_len, &off, &err_code)
                || !dec_str(payload, payload_len, &off, c->err_msg, sizeof(c->err_msg))) {
                mark_malformed(c, "undecodable wl_display.error", obj_id, opcode, full_size);
                return;
            }
            c->got_error = true;
            c->err_obj = err_obj;
            c->err_code = err_code;
            c->err_iface = lookup_iface(c, err_obj);
            return;
        }
        if (opcode == WL_DISPLAY_EVENT_DELETE_ID) {
            uint32_t dead = 0;
            if (!dec_u32(payload, payload_len, &off, &dead)) {
                mark_malformed(c, "undecodable wl_display.delete_id", obj_id, opcode, full_size);
                return;
            }
            if (dead >= 2U && dead < MAX_OBJECTS) {
                c->iface_by_id[dead] = NULL;
                if (c->free_count < MAX_OBJECTS) {
                    c->free_ids[c->free_count++] = dead;
                }
            }
            return;
        }
        return;
    }

    if (c->registry_id != 0 && obj_id == c->registry_id && opcode == WL_REGISTRY_EVENT_GLOBAL) {
        uint32_t name = 0;
        char iface[128];
        uint32_t version = 0;
        if (!dec_u32(payload, payload_len, &off, &name)
            || !dec_str(payload, payload_len, &off, iface, sizeof(iface))
            || !dec_u32(payload, payload_len, &off, &version)) {
            mark_malformed(c, "undecodable wl_registry.global", obj_id, opcode, full_size);
            return;
        }
        for (size_t i = 0; i < GLOBAL_COUNT; i++) {
            if (strcmp(iface, c->globals[i].iface) == 0) {
                c->globals[i].has = true;
                c->globals[i].name = name;
                c->globals[i].ver = version;
                break;
            }
        }
        return;
    }

    uint32_t wm_base_id = c->globals[GLOBAL_XDG_WM_BASE].id;
    if (wm_base_id != 0 && obj_id == wm_base_id && opcode == XDG_WM_BASE_EVENT_PING) {
        uint32_t serial = 0;
        if (!dec_u32(payload, payload_len, &off, &serial)) {
            mark_malformed(c, "undecodable xdg_wm_base.ping", obj_id, opcode, full_size);
            return;
        }
        req_xdg_pong(c, serial);
        return;
    }

    uint32_t output_id = c->globals[GLOBAL_OUTPUT].id;
    if (output_id != 0 && obj_id == output_id && opcode == WL_OUTPUT_EVENT_MODE) {
        uint32_t flags = 0;
        int32_t w = 0;
        int32_t h = 0;
        int32_t refresh = 0;
        if (!dec_u32(payload, payload_len, &off, &flags)
            || !dec_i32(payload, payload_len, &off, &w)
            || !dec_i32(payload, payload_len, &off, &h)
            || !dec_i32(payload, payload_len, &off, &refresh)) {
            mark_malformed(c, "undecodable wl_output.mode", obj_id, opcode, full_size);
            return;
        }
        {
            (void)flags;
            (void)refresh;
            if (w > 0 && h > 0) {
                c->has_output_mode = true;
                c->output_w = w;
                c->output_h = h;
            }
        }
        return;
    }

    if (c->watch_xdg_surface_id != 0
        && obj_id == c->watch_xdg_surface_id
        && opcode == XDG_SURFACE_EVENT_CONFIGURE) {
        uint32_t serial = 0;
        if (!dec_u32(payload, payload_len, &off, &serial)) {
            mark_malformed(c, "undecodable xdg_surface.configure", obj_id, opcode, full_size);
            return;
        }
        {
            c->last_configure_serial = serial;
            c->configure_count++;
            if (c->auto_ack_configure) {
                req_xdg_surface_ack_configure(c, obj_id, serial);
            }
        }
        return;
    }

    if (c->watch_toplevel_id != 0
        && obj_id == c->watch_toplevel_id
        && opcode == XDG_TOPLEVEL_EVENT_CLOSE) {
        c->toplevel_closed = true;
        return;
    }

    if (c->watch_buf_id != 0 && obj_id == c->watch_buf_id && opcode == WL_BUFFER_EVENT_RELEASE) {
        c->watch_buf_released = true;
        return;
    }

    if (c->watch_cb_id != 0 && obj_id == c->watch_cb_id && opcode == WL_CALLBACK_EVENT_DONE) {
        uint32_t callback_data = 0;
        if (!dec_u32(payload, payload_len, &off, &callback_data)) {
            mark_malformed(c, "undecodable wl_callback.done", obj_id, opcode, full_size);
            return;
        }
        (void)callback_data;
        c->watch_cb_done = true;
        return;
    }

    uint32_t seat_id = c->globals[GLOBAL_SEAT].id;
    if (seat_id != 0 && obj_id == seat_id) {
        if (opcode == WL_SEAT_EVENT_CAPABILITIES) {
            uint32_t caps = 0;
            if (!dec_u32(payload, payload_len, &off, &caps)) {
                mark_malformed(c, "undecodable wl_seat.capabilities", obj_id, opcode, full_size);
            }
            (void)caps;
            return;
        }
        if (opcode == WL_SEAT_EVENT_NAME) {
            char name[128];
            if (!dec_str(payload, payload_len, &off, name, sizeof(name))) {
                mark_malformed(c, "undecodable wl_seat.name", obj_id, opcode, full_size);
            }
            return;
        }
        return;
    }

    if (c->keyboard_id != 0 && obj_id == c->keyboard_id) {
        if (opcode == WL_KEYBOARD_EVENT_KEYMAP) {
            uint32_t format = 0;
            uint32_t size = 0;
            if (!dec_u32(payload, payload_len, &off, &format)
                || !dec_u32(payload, payload_len, &off, &size)) {
                mark_malformed(c, "undecodable wl_keyboard.keymap", obj_id, opcode, full_size);
                return;
            }
            int kfd = pop_rx_fd(c);
            if (kfd < 0) {
                mark_malformed(c, "wl_keyboard.keymap missing fd", obj_id, opcode, full_size);
                return;
            }
            if (format != 1U || size == 0U) {
                close(kfd);
                mark_malformed(c, "invalid wl_keyboard.keymap format or size", obj_id, opcode, full_size);
                return;
            }
            void *map = mmap(NULL, (size_t)size, PROT_READ, MAP_PRIVATE, kfd, 0);
            close(kfd);
            if (map == MAP_FAILED) {
                fprintf(stderr, "wl_probe: mmap keymap failed: errno=%d\n", errno);
                mark_malformed(c, "keymap mmap failed", obj_id, opcode, full_size);
                return;
            }
            const char *text = (const char *)map;
            bool ok = (text[size - 1U] == '\0') && (strstr(text, "xkb_keymap {") != NULL);
            (void)munmap(map, (size_t)size);
            if (!ok) {
                mark_malformed(c, "invalid keymap contents", obj_id, opcode, full_size);
                return;
            }
            if (c->print_seat_events) {
                printf("keymap %u ok\n", size);
            }
            return;
        }
        if (opcode == WL_KEYBOARD_EVENT_ENTER) {
            uint32_t serial = 0;
            uint32_t surf = 0;
            if (!dec_u32(payload, payload_len, &off, &serial)
                || !dec_u32(payload, payload_len, &off, &surf)
                || !dec_array(payload, payload_len, &off)) {
                mark_malformed(c, "undecodable wl_keyboard.enter", obj_id, opcode, full_size);
                return;
            }
            (void)serial;
            (void)surf;
            if (c->print_seat_events) {
                printf("kbd-enter\n");
            }
            return;
        }
        if (opcode == WL_KEYBOARD_EVENT_LEAVE) {
            uint32_t serial = 0;
            uint32_t surf = 0;
            if (!dec_u32(payload, payload_len, &off, &serial)
                || !dec_u32(payload, payload_len, &off, &surf)) {
                mark_malformed(c, "undecodable wl_keyboard.leave", obj_id, opcode, full_size);
                return;
            }
            (void)serial;
            (void)surf;
            if (c->print_seat_events) {
                printf("kbd-leave\n");
            }
            return;
        }
        if (opcode == WL_KEYBOARD_EVENT_KEY) {
            uint32_t serial = 0;
            uint32_t time_ms = 0;
            uint32_t key = 0;
            uint32_t state = 0;
            if (!dec_u32(payload, payload_len, &off, &serial)
                || !dec_u32(payload, payload_len, &off, &time_ms)
                || !dec_u32(payload, payload_len, &off, &key)
                || !dec_u32(payload, payload_len, &off, &state)) {
                mark_malformed(c, "undecodable wl_keyboard.key", obj_id, opcode, full_size);
                return;
            }
            (void)serial;
            (void)time_ms;
            if (c->print_seat_events) {
                printf("key %u %u\n", key, state);
            }
            return;
        }
        if (opcode == WL_KEYBOARD_EVENT_MODIFIERS) {
            uint32_t serial = 0;
            uint32_t depressed = 0;
            uint32_t latched = 0;
            uint32_t locked = 0;
            uint32_t group = 0;
            if (!dec_u32(payload, payload_len, &off, &serial)
                || !dec_u32(payload, payload_len, &off, &depressed)
                || !dec_u32(payload, payload_len, &off, &latched)
                || !dec_u32(payload, payload_len, &off, &locked)
                || !dec_u32(payload, payload_len, &off, &group)) {
                mark_malformed(c, "undecodable wl_keyboard.modifiers", obj_id, opcode, full_size);
                return;
            }
            (void)serial;
            (void)latched;
            (void)group;
            if (c->print_seat_events) {
                printf("modifiers %u %u\n", depressed, locked);
            }
            return;
        }
        if (opcode == WL_KEYBOARD_EVENT_REPEAT_INFO) {
            int32_t rate = 0;
            int32_t delay = 0;
            if (!dec_i32(payload, payload_len, &off, &rate)
                || !dec_i32(payload, payload_len, &off, &delay)) {
                mark_malformed(c, "undecodable wl_keyboard.repeat_info", obj_id, opcode, full_size);
            }
            (void)rate;
            (void)delay;
            return;
        }
        return;
    }

    if (c->pointer_id != 0 && obj_id == c->pointer_id) {
        if (opcode == WL_POINTER_EVENT_ENTER) {
            uint32_t serial = 0;
            uint32_t surf = 0;
            int32_t sx = 0;
            int32_t sy = 0;
            if (!dec_u32(payload, payload_len, &off, &serial)
                || !dec_u32(payload, payload_len, &off, &surf)
                || !dec_i32(payload, payload_len, &off, &sx)
                || !dec_i32(payload, payload_len, &off, &sy)) {
                mark_malformed(c, "undecodable wl_pointer.enter", obj_id, opcode, full_size);
                return;
            }
            (void)serial;
            (void)surf;
            (void)sx;
            (void)sy;
            if (c->print_seat_events) {
                printf("ptr-enter\n");
            }
            return;
        }
        if (opcode == WL_POINTER_EVENT_LEAVE) {
            uint32_t serial = 0;
            uint32_t surf = 0;
            if (!dec_u32(payload, payload_len, &off, &serial)
                || !dec_u32(payload, payload_len, &off, &surf)) {
                mark_malformed(c, "undecodable wl_pointer.leave", obj_id, opcode, full_size);
                return;
            }
            (void)serial;
            (void)surf;
            if (c->print_seat_events) {
                printf("ptr-leave\n");
            }
            return;
        }
        if (opcode == WL_POINTER_EVENT_MOTION) {
            uint32_t time_ms = 0;
            int32_t sx = 0;
            int32_t sy = 0;
            if (!dec_u32(payload, payload_len, &off, &time_ms)
                || !dec_i32(payload, payload_len, &off, &sx)
                || !dec_i32(payload, payload_len, &off, &sy)) {
                mark_malformed(c, "undecodable wl_pointer.motion", obj_id, opcode, full_size);
            }
            (void)time_ms;
            (void)sx;
            (void)sy;
            return;
        }
        if (opcode == WL_POINTER_EVENT_BUTTON) {
            uint32_t serial = 0;
            uint32_t time_ms = 0;
            uint32_t button = 0;
            uint32_t state = 0;
            if (!dec_u32(payload, payload_len, &off, &serial)
                || !dec_u32(payload, payload_len, &off, &time_ms)
                || !dec_u32(payload, payload_len, &off, &button)
                || !dec_u32(payload, payload_len, &off, &state)) {
                mark_malformed(c, "undecodable wl_pointer.button", obj_id, opcode, full_size);
                return;
            }
            (void)serial;
            (void)time_ms;
            if (c->print_seat_events) {
                printf("button %u %u\n", button, state);
            }
            return;
        }
        if (opcode == WL_POINTER_EVENT_FRAME) {
            return;
        }
        return;
    }
}

static void drain_buffered_events(struct wl_client *c) {
    while (c->rx_len >= 8) {
        uint32_t obj_id = 0;
        uint32_t size_op = 0;
        memcpy(&obj_id, c->rx, 4);
        memcpy(&size_op, c->rx + 4, 4);
        uint16_t size = (uint16_t)(size_op >> 16);
        uint16_t opcode = (uint16_t)(size_op & 0xffffU);
        if (size < 8 || size > MAX_MSG_BYTES) {
            mark_malformed(c, "bad header size", obj_id, opcode, size);
            return;
        }
        if (c->rx_len < (size_t)size) {
            return;
        }
        uint8_t payload[MAX_MSG_BYTES];
        size_t payload_len = (size_t)size - 8U;
        if (payload_len > 0) {
            memcpy(payload, c->rx + 8, payload_len);
        }
        memmove(c->rx, c->rx + size, c->rx_len - size);
        c->rx_len -= size;

        dispatch_event(c, obj_id, opcode, payload, payload_len);
        if (c->got_error || c->malformed) {
            return;
        }
    }
}

/* Wait with ppoll() (atomically unblocking `wait_mask`), read one chunk from
 * the socket, close any received fds, and dispatch complete buffered events.
 *
 * Returns:
 *   1  bytes arrived (and were drained; check c->got_error / c->malformed);
 *   0  EOF, any non-EINTR recvmsg error (sets c->closed; unexpected errnos
 *      also record c->recv_errno and print to stderr), MSG_CTRUNC (sets
 *      c->malformed), or full rx buffer (rx_len >= sizeof(c->rx), sets
 *      c->closed);
 *  -1  signal interrupted ppoll/recvmsg (EINTR), or ppoll() failed (sets
 *      c->poll_errno and prints to stderr). */
static int pump_once(struct wl_client *c, const sigset_t *wait_mask) {
    if (c->rx_len >= sizeof(c->rx)) {
        mark_closed(c);
        return 0;
    }

    struct pollfd pfd;
    pfd.fd = c->fd;
    pfd.events = POLLIN;
    pfd.revents = 0;
    int prc = ppoll(&pfd, 1, NULL, wait_mask);
    if (prc < 0) {
        if (errno == EINTR) {
            return -1;
        }
        c->poll_errno = errno;
        fprintf(stderr, "wl_probe: ppoll failed: errno=%d\n", c->poll_errno);
        return -1;
    }
    if (g_stop_signal) {
        return -1;
    }

    struct iovec iov;
    iov.iov_base = c->rx + c->rx_len;
    iov.iov_len = sizeof(c->rx) - c->rx_len;

    union {
        char buf[CMSG_SPACE(sizeof(int) * 32)];
        struct cmsghdr align;
    } ctrl;

    struct msghdr hdr;
    memset(&hdr, 0, sizeof(hdr));
    hdr.msg_iov = &iov;
    hdr.msg_iovlen = 1;
    hdr.msg_control = ctrl.buf;
    hdr.msg_controllen = sizeof(ctrl.buf);

    ssize_t n = recvmsg(c->fd, &hdr, MSG_CMSG_CLOEXEC);
    if (n < 0) {
        if (errno == EINTR) {
            return -1;
        }
        int err = errno;
        mark_closed(c);
        if (err != ECONNRESET && err != EPIPE) {
            c->recv_errno = err;
            fprintf(stderr, "wl_probe: recvmsg failed: errno=%d\n", err);
        }
        return 0;
    }

    /* Close any fds sent by the server (e.g., keymaps in future lanes).
     * musl's CMSG_NXTHDR compares a size_t with a ptrdiff_t inside the
     * macro, so -Wsign-compare is silenced for this loop only. */
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wsign-compare"
    for (struct cmsghdr *cm = CMSG_FIRSTHDR(&hdr); cm != NULL; cm = CMSG_NXTHDR(&hdr, cm)) {
        if (cm->cmsg_level == SOL_SOCKET
            && cm->cmsg_type == SCM_RIGHTS
            && cm->cmsg_len >= CMSG_LEN(0)) {
            size_t data_len = (size_t)(cm->cmsg_len - CMSG_LEN(0));
            size_t nfds = data_len / sizeof(int);
            const uint8_t *fdp = (const uint8_t *)CMSG_DATA(cm);
            for (size_t i = 0; i < nfds; i++) {
                int rfd = -1;
                memcpy(&rfd, fdp + i * sizeof(int), sizeof(int));
                if (rfd >= 0) {
                    if (c->print_seat_events) {
                        if (!push_rx_fd(c, rfd)) {
                            close(rfd);
                            if (!c->malformed) {
                                c->malformed = true;
                                fprintf(stderr, "wl_probe: malformed event: rx fd queue overflow\n");
                            }
                        }
                    } else {
                        close(rfd);
                    }
                }
            }
        }
    }
#pragma clang diagnostic pop

    if ((hdr.msg_flags & MSG_CTRUNC) != 0) {
        if (!c->malformed) {
            c->malformed = true;
            fprintf(stderr, "wl_probe: malformed event: control message truncated (MSG_CTRUNC)\n");
        }
        return 0;
    }

    if (n == 0) {
        mark_closed(c);
        return 0;
    }
    c->rx_len += (size_t)n;
    drain_buffered_events(c);
    return 1;
}

typedef bool (*pump_pred_fn)(const struct wl_client *c);

static bool pump_until(struct wl_client *c, pump_pred_fn done) {
    drain_buffered_events(c);
    /* A toplevel close also ends the wait: paint's callback and release waits
     * must not outlive a closed window (it exits 0, as documented). */
    while (!done(c)
           && !c->got_error
           && !c->malformed
           && !c->toplevel_closed
           && (!c->closed || c->rx_drain_on_close)) {
        if (pump_once(c, &g_wait_mask) <= 0) {
            break;
        }
    }
    return done(c) && !c->got_error && !c->malformed;
}

static bool pred_cb_done(const struct wl_client *c) {
    return c->watch_cb_done;
}

static bool pred_configure(const struct wl_client *c) {
    return c->configure_count > c->watch_configure_before;
}

static bool pred_remap(const struct wl_client *c) {
    return c->configure_count > c->watch_configure_before || c->watch_cb_done;
}

static bool pred_buf_released(const struct wl_client *c) {
    return c->watch_buf_released;
}

static bool pred_frame_and_release(const struct wl_client *c) {
    return c->watch_cb_done && c->watch_buf_released;
}

static bool wait_callback(struct wl_client *c, uint32_t cb_id) {
    c->watch_cb_id = cb_id;
    c->watch_cb_done = false;
    bool ok = pump_until(c, pred_cb_done);
    c->watch_cb_id = 0;
    return ok;
}

static bool roundtrip(struct wl_client *c) {
    uint32_t cb = req_display_sync(c);
    return wait_callback(c, cb);
}

static bool wait_configure(struct wl_client *c, uint32_t xdg_surf_id, uint32_t prev_count) {
    c->watch_xdg_surface_id = xdg_surf_id;
    c->watch_configure_before = prev_count;
    return pump_until(c, pred_configure);
}

/* --- Connection, global binding, and SHM helpers ---------------------------- */

static int connect_wayland(void) {
    const char *display = getenv("WAYLAND_DISPLAY");
    if (!display || display[0] == '\0') {
        fprintf(stderr, "wl_probe: WAYLAND_DISPLAY is not set\n");
        return -1;
    }

    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;

    int written = 0;
    if (display[0] == '/') {
        written = snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", display);
    } else {
        const char *runtime = getenv("XDG_RUNTIME_DIR");
        if (!runtime || runtime[0] == '\0') {
            fprintf(stderr, "wl_probe: XDG_RUNTIME_DIR is not set\n");
            return -1;
        }
        written = snprintf(addr.sun_path, sizeof(addr.sun_path), "%s/%s", runtime, display);
    }
    if (written <= 0 || (size_t)written >= sizeof(addr.sun_path)) {
        fprintf(stderr, "wl_probe: Wayland socket path too long\n");
        return -1;
    }

    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) {
        fprintf(stderr, "wl_probe: socket failed: errno=%d\n", errno);
        return -1;
    }
    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        fprintf(stderr, "wl_probe: connect(%s) failed: errno=%d\n", addr.sun_path, errno);
        close(fd);
        return -1;
    }
    return fd;
}

static bool bind_globals(struct wl_client *c) {
    c->registry_id = req_display_get_registry(c);
    if (!roundtrip(c)) {
        report_setup_failure(c, "registry discovery failed");
        return false;
    }
    for (size_t i = 0; i < GLOBAL_COUNT; i++) {
        if (c->globals[i].required && !c->globals[i].has) {
            fprintf(
                stderr,
                "wl_probe: missing required globals (compositor=%d shm=%d xdg_wm_base=%d)\n",
                (int)c->globals[GLOBAL_COMPOSITOR].has,
                (int)c->globals[GLOBAL_SHM].has,
                (int)c->globals[GLOBAL_XDG_WM_BASE].has
            );
            return false;
        }
    }
    for (size_t i = 0; i < GLOBAL_COUNT; i++) {
        if (c->globals[i].has && i != GLOBAL_SEAT && i != GLOBAL_SUBCOMPOSITOR) {
            c->globals[i].id = req_registry_bind(
                c,
                c->globals[i].name,
                c->globals[i].iface,
                min_u32(c->globals[i].ver, c->globals[i].max_ver)
            );
        }
    }
    if (!roundtrip(c)) {
        report_setup_failure(c, "post-bind roundtrip failed");
        return false;
    }
    return true;
}

static int create_memfd_sized(size_t size) {
    int fd = memfd_create("wl_probe", MFD_CLOEXEC);
    if (fd < 0) {
        fprintf(stderr, "wl_probe: memfd_create failed: errno=%d\n", errno);
        return -1;
    }
    if (ftruncate(fd, (off_t)size) < 0) {
        fprintf(stderr, "wl_probe: ftruncate(%zu) failed: errno=%d\n", size, errno);
        close(fd);
        return -1;
    }
    return fd;
}

static uint32_t pool_from_memfd(struct wl_client *c, size_t size, int *out_mfd) {
    if (out_mfd != NULL) {
        *out_mfd = -1;
    }
    int mfd = create_memfd_sized(size);
    if (mfd < 0) {
        return 0;
    }
    uint32_t pool = req_shm_create_pool(c, mfd, (int32_t)size);
    if (out_mfd != NULL) {
        *out_mfd = mfd;
    } else {
        close(mfd);
    }
    return pool;
}

struct shm_buffer {
    int memfd;
    uint32_t *pixels;
    size_t size;
    uint32_t pool_id;
    uint32_t buf_id;
    int32_t w;
    int32_t h;
    int32_t stride;
};

static bool create_shm_buffer(struct wl_client *c, int32_t w, int32_t h, uint32_t format, struct shm_buffer *out) {
    memset(out, 0, sizeof(*out));
    out->memfd = -1;
    out->w = w;
    out->h = h;
    out->stride = w * 4;
    out->size = (size_t)out->stride * (size_t)h;

    out->memfd = create_memfd_sized(out->size);
    if (out->memfd < 0) {
        return false;
    }
    void *map = mmap(NULL, out->size, PROT_READ | PROT_WRITE, MAP_SHARED, out->memfd, 0);
    if (map == MAP_FAILED) {
        fprintf(stderr, "wl_probe: mmap failed: errno=%d\n", errno);
        close(out->memfd);
        out->memfd = -1;
        return false;
    }
    out->pixels = (uint32_t *)map;
    out->pool_id = req_shm_create_pool(c, out->memfd, (int32_t)out->size);
    out->buf_id = req_pool_create_buffer(
        c, out->pool_id, 0, w, h, out->stride, format
    );
    return true;
}

static void destroy_shm_buffer_local(struct shm_buffer *b) {
    if (b->pixels != NULL) {
        (void)munmap(b->pixels, b->size);
        b->pixels = NULL;
    }
    if (b->memfd >= 0) {
        close(b->memfd);
        b->memfd = -1;
    }
}

static void fill_quadrants(uint32_t *pixels, int32_t w, int32_t h) {
    int32_t hw = w / 2;
    int32_t hh = h / 2;
    for (int32_t y = 0; y < h; y++) {
        for (int32_t x = 0; x < w; x++) {
            uint32_t color;
            if (y < hh) {
                color = (x < hw) ? 0x00ff0000U : 0x0000ff00U;
            } else {
                color = (x < hw) ? 0x000000ffU : 0x00ffffffU;
            }
            pixels[(size_t)y * (size_t)w + (size_t)x] = color;
        }
    }
}

static void fill_rect(
    uint32_t *pixels,
    int32_t stride_px,
    int32_t rx,
    int32_t ry,
    int32_t rw,
    int32_t rh,
    uint32_t color
) {
    for (int32_t y = ry; y < ry + rh; y++) {
        for (int32_t x = rx; x < rx + rw; x++) {
            pixels[(size_t)y * (size_t)stride_px + (size_t)x] = color;
        }
    }
}

static void fill_solid(uint32_t *pixels, int32_t w, int32_t h, uint32_t color) {
    size_t count = (size_t)w * (size_t)h;
    for (size_t i = 0; i < count; i++) {
        pixels[i] = color;
    }
}

struct toplevel_window {
    uint32_t surf_id;
    uint32_t xdg_surf_id;
    uint32_t toplevel_id;
};

static bool create_configured_toplevel(
    struct wl_client *c,
    const char *title,
    struct toplevel_window *win
) {
    win->surf_id = req_compositor_create_surface(c);
    win->xdg_surf_id = req_xdg_get_surface(c, win->surf_id);
    win->toplevel_id = req_xdg_surface_get_toplevel(c, win->xdg_surf_id);
    if (title != NULL) {
        req_xdg_toplevel_set_title(c, win->toplevel_id, title);
        req_xdg_toplevel_set_app_id(c, win->toplevel_id, title);
    }
    c->watch_xdg_surface_id = win->xdg_surf_id;
    c->watch_toplevel_id = win->toplevel_id;
    uint32_t before = c->configure_count;
    req_surface_commit(c, win->surf_id);
    if (!wait_configure(c, win->xdg_surf_id, before)) {
        return false;
    }
    req_xdg_surface_ack_configure(c, win->xdg_surf_id, c->last_configure_serial);
    return true;
}

static bool open_window(
    struct wl_client *c,
    int32_t w,
    int32_t h,
    struct toplevel_window *win,
    struct shm_buffer *buf
) {
    client_init(c, -1);
    int fd = connect_wayland();
    if (fd < 0) {
        return false;
    }
    c->fd = fd;
    if (!bind_globals(c)) {
        close(c->fd);
        c->fd = -1;
        return false;
    }
    if (!create_configured_toplevel(c, "wl_probe", win)) {
        report_setup_failure(c, "configure failed");
        close(c->fd);
        c->fd = -1;
        return false;
    }
    if (!create_shm_buffer(c, w, h, WL_SHM_FORMAT_XRGB8888, buf)) {
        close(c->fd);
        c->fd = -1;
        return false;
    }
    return true;
}

/* --- W4 subsurface helpers and mode ----------------------------------------- */

static bool bind_subcompositor(struct wl_client *c) {
    struct global *g = &c->globals[GLOBAL_SUBCOMPOSITOR];
    if (!g->has) { fprintf(stderr, "wl_probe: missing wl_subcompositor\n"); return false; }
    g->id = req_registry_bind(c, g->name, g->iface, 1);
    return roundtrip(c);
}

static uint32_t req_subsurface(struct wl_client *c, uint32_t surface, uint32_t parent) {
    uint32_t sub = alloc_id(c, "wl_subsurface");
    struct msg_buf b;
    msg_begin(&b);
    msg_put_u32(&b, sub);
    msg_put_u32(&b, surface);
    msg_put_u32(&b, parent);
    send_msg(c, &b, c->globals[GLOBAL_SUBCOMPOSITOR].id, 1);
    return sub;
}

static int run_sub(void) {
    struct wl_client c;
    struct toplevel_window win;
    struct shm_buffer root, opaque, alpha;
    if (!open_window(&c, 64, 48, &win, &root)) return c.malformed ? 2 : 1;
    int rc = 1;
    memset(&opaque, 0, sizeof(opaque)); opaque.memfd = -1;
    memset(&alpha, 0, sizeof(alpha)); alpha.memfd = -1;
    if (!bind_subcompositor(&c) || !create_shm_buffer(&c, 32, 32, WL_SHM_FORMAT_XRGB8888, &opaque)
        || !create_shm_buffer(&c, 48, 32, WL_SHM_FORMAT_ARGB8888, &alpha)) goto out;
    fill_solid(root.pixels, 64, 48, 0x000000ff);
    fill_solid(opaque.pixels, 32, 32, 0x00ff0000);
    fill_solid(alpha.pixels, 48, 32, 0x80008000);
    uint32_t children[2] = {req_compositor_create_surface(&c), req_compositor_create_surface(&c)};
    for (int i = 0; i < 2; i++) {
        uint32_t sub = req_subsurface(&c, children[i], win.surf_id);
        struct msg_buf b;
        msg_begin(&b); msg_put_i32(&b, i == 0 ? 8 : 24); msg_put_i32(&b, 8);
        send_msg(&c, &b, sub, 1);
        commit_buffer(&c, children[i], i == 0 ? opaque.buf_id : alpha.buf_id, i == 0 ? 32 : 48, 32, false);
    }
    c.auto_ack_configure = true;
    uint32_t cb = commit_buffer(&c, win.surf_id, root.buf_id, 64, 48, true);
    if (!wait_callback(&c, cb)) { report_setup_failure(&c, "sub frame failed"); goto out; }
    printf("ready sub\n");
    while (!g_stop_signal && (!c.closed || c.rx_drain_on_close) && !c.got_error && !c.malformed && !c.toplevel_closed) {
        if (pump_once(&c, &g_wait_mask) <= 0) break;
    }
    rc = c.malformed ? 2 : (c.got_error || c.poll_errno || c.recv_errno || is_local_send_error(&c) ? 1 : 0);
    if (c.got_error) print_wl_error(stderr, "wl_probe: ", &c);
out:
    destroy_shm_buffer_local(&alpha); destroy_shm_buffer_local(&opaque); destroy_shm_buffer_local(&root);
    close(c.fd);
    return rc;
}

/* --- Mode: paint ------------------------------------------------------------ */

static int run_paint(void) {
    struct wl_client c;
    struct toplevel_window win;
    struct shm_buffer buf;
    if (!open_window(&c, 64, 48, &win, &buf)) {
        return c.malformed ? 2 : 1;
    }

    fill_quadrants(buf.pixels, 64, 48);
    c.auto_ack_configure = true;
    c.watch_buf_id = buf.buf_id;
    c.watch_buf_released = false;
    uint32_t frame_cb = commit_buffer(&c, win.surf_id, buf.buf_id, 64, 48, true);

    if (!wait_callback(&c, frame_cb)) {
        int rc = c.malformed ? 2 : 1;
        if (!c.malformed) {
            if (g_stop_signal) {
                rc = 0;
            } else {
                report_setup_failure(&c, "first frame callback failed");
            }
        }
        destroy_shm_buffer_local(&buf);
        close(c.fd);
        return rc;
    }

    /* SIGUSR1 stays blocked until the idle ppoll() below, so an early SIGUSR1
     * is kept pending and handled after "ready wl_probe". */
    printf("ready wl_probe\n");

    while (!g_stop_signal
           && (!c.closed || c.rx_drain_on_close)
           && !c.got_error
           && !c.malformed
           && !c.toplevel_closed) {
        int rc = pump_once(&c, &g_paint_wait_mask);
        if (g_stop_signal
            || (c.closed && !c.rx_drain_on_close)
            || c.got_error
            || c.malformed
            || c.toplevel_closed) {
            break;
        }
        if (g_usr1_signal && !c.closed) {
            g_usr1_signal = 0;
            if (!c.watch_buf_released && !pump_until(&c, pred_buf_released)) {
                break;
            }
            fill_rect(buf.pixels, 64, 0, 0, 32, 24, 0x00ffff00U);
            /* Also repaint bottom-right (rows 24..47, outside every damaged
             * row) with #ff00ff so W2 can prove the server honoured damage. */
            fill_rect(buf.pixels, 64, 32, 24, 32, 24, 0x00ff00ffU);
            c.watch_buf_released = false;
            uint32_t dmg_cb = commit_buffer_rect(&c, win.surf_id, buf.buf_id, 0, 0, 32, 24, true);
            if (!wait_callback(&c, dmg_cb)) {
                break;
            }
            printf("wl_probe: damaged\n");
            continue;
        }
        if (rc <= 0) {
            break;
        }
    }

    int exit_rc = 0;
    if (c.malformed) {
        exit_rc = 2;
    } else if (c.got_error) {
        print_wl_error(stderr, "wl_probe: ", &c);
        exit_rc = 1;
    } else if (c.poll_errno != 0 || c.recv_errno != 0) {
        /* Already printed to stderr in pump_once(). */
        exit_rc = 1;
    } else if (is_local_send_error(&c)) {
        fprintf(stderr, "wl_probe: sendmsg failed: errno=%d\n", c.send_errno);
        exit_rc = 1;
    }

    destroy_shm_buffer_local(&buf);
    close(c.fd);
    return exit_rc;
}

/* --- Mode: seat (W3) -------------------------------------------------------- */

static int run_seat(void) {
    struct wl_client c;
    struct toplevel_window win;
    struct shm_buffer buf;
    if (!open_window(&c, 64, 48, &win, &buf)) {
        return c.malformed ? 2 : 1;
    }
    if (!c.globals[GLOBAL_SEAT].has) {
        fprintf(stderr, "wl_probe: missing wl_seat global\n");
        destroy_shm_buffer_local(&buf);
        close(c.fd);
        return 1;
    }

    fill_quadrants(buf.pixels, 64, 48);
    c.auto_ack_configure = true;
    c.watch_buf_id = buf.buf_id;
    c.watch_buf_released = false;
    uint32_t frame_cb = commit_buffer(&c, win.surf_id, buf.buf_id, 64, 48, true);

    if (!wait_callback(&c, frame_cb)) {
        int rc = c.malformed ? 2 : 1;
        if (!c.malformed) {
            if (g_stop_signal) {
                rc = 0;
            } else {
                report_setup_failure(&c, "first frame callback failed");
            }
        }
        destroy_shm_buffer_local(&buf);
        close(c.fd);
        return rc;
    }

    printf("ready wl_probe\n");

    c.print_seat_events = true;
    c.globals[GLOBAL_SEAT].id = req_registry_bind(
        &c,
        c.globals[GLOBAL_SEAT].name,
        c.globals[GLOBAL_SEAT].iface,
        min_u32(c.globals[GLOBAL_SEAT].ver, c.globals[GLOBAL_SEAT].max_ver)
    );
    c.keyboard_id = req_seat_get_keyboard(&c);
    c.pointer_id = req_seat_get_pointer(&c);

    while (!g_stop_signal
           && (!c.closed || c.rx_drain_on_close)
           && !c.got_error
           && !c.malformed
           && !c.toplevel_closed) {
        int rc = pump_once(&c, &g_wait_mask);
        if (g_stop_signal
            || (c.closed && !c.rx_drain_on_close)
            || c.got_error
            || c.malformed
            || c.toplevel_closed
            || rc <= 0) {
            break;
        }
    }

    int exit_rc = 0;
    if (c.malformed) {
        exit_rc = 2;
    } else if (c.got_error) {
        print_wl_error(stderr, "wl_probe: ", &c);
        exit_rc = 1;
    } else if (c.poll_errno != 0 || c.recv_errno != 0) {
        exit_rc = 1;
    } else if (is_local_send_error(&c)) {
        fprintf(stderr, "wl_probe: sendmsg failed: errno=%d\n", c.send_errno);
        exit_rc = 1;
    }

    client_close_rx_fds(&c);
    destroy_shm_buffer_local(&buf);
    close(c.fd);
    return exit_rc;
}

/* --- Mode: frames N --------------------------------------------------------- */

static int run_frames(const char *count_arg) {
    char *end = NULL;
    errno = 0;
    long n_long = strtol(count_arg, &end, 10);
    if (errno != 0 || end == count_arg || *end != '\0' || n_long < 0 || n_long > INT_MAX) {
        fprintf(stderr, "wl_probe: invalid frame count '%s'\n", count_arg);
        return 2;
    }
    int n_frames = (int)n_long;

    struct wl_client c;
    struct toplevel_window win;
    struct shm_buffer buf;
    if (!open_window(&c, 64, 48, &win, &buf)) {
        return c.malformed ? 2 : 1;
    }

    c.auto_ack_configure = true;
    c.watch_buf_id = buf.buf_id;
    for (int i = 0; i < n_frames; i++) {
        uint32_t color = (uint32_t)((i * 37) & 0xff) << 16
            | (uint32_t)((i * 73) & 0xff) << 8
            | (uint32_t)((i * 109) & 0xff);
        fill_solid(buf.pixels, 64, 48, color);
        c.watch_buf_released = false;
        uint32_t cb = commit_buffer(&c, win.surf_id, buf.buf_id, 64, 48, true);
        c.watch_cb_id = cb;
        c.watch_cb_done = false;
        bool ok = pump_until(&c, pred_frame_and_release);
        c.watch_cb_id = 0;
        if (!ok) {
            int rc = c.malformed ? 2 : 1;
            if (!c.malformed) {
                if (c.got_error) {
                    print_wl_error(stderr, "wl_probe: ", &c);
                } else {
                    char msg[64];
                    snprintf(msg, sizeof(msg), "frame %d did not complete", i);
                    report_setup_failure(&c, msg);
                }
            }
            destroy_shm_buffer_local(&buf);
            close(c.fd);
            return rc;
        }
    }

    printf("frames %d\n", n_frames);
    destroy_shm_buffer_local(&buf);
    close(c.fd);
    return 0;
}

/* --- Mode: bad <case> ------------------------------------------------------- */

static int wait_bad_result(struct wl_client *c) {
    uint32_t cb = req_display_sync(c);
    bool done = wait_callback(c, cb);
    if (c->malformed) {
        return 2;
    }
    if (c->got_error) {
        print_wl_error(stdout, "", c);
        return 0;
    }
    if (c->closed) {
        if (is_local_send_error(c)) {
            fprintf(stderr, "wl_probe: sendmsg failed: errno=%d\n", c->send_errno);
            return 2;
        }
        printf("closed\n");
        return 0;
    }
    if (done) {
        printf("no error\n");
        return 1;
    }
    return report_incomplete(c, "sync");
}

static int bad_opcode(struct wl_client *c) {
    struct msg_buf b;
    msg_begin(&b);
    send_msg(c, &b, WL_DISPLAY_ID, 9);
    return wait_bad_result(c);
}

static int bad_object(struct wl_client *c) {
    struct msg_buf b;
    msg_begin(&b);
    send_msg(c, &b, 999U, 0);
    return wait_bad_result(c);
}

static int bad_newid(struct wl_client *c) {
    struct msg_buf b;
    msg_begin(&b);
    msg_put_u32(&b, 50U);
    send_msg(c, &b, WL_DISPLAY_ID, WL_DISPLAY_GET_REGISTRY);
    return wait_bad_result(c);
}

static int bad_size(struct wl_client *c) {
    uint32_t raw[2];
    raw[0] = WL_DISPLAY_ID;
    raw[1] = (6U << 16) | WL_DISPLAY_SYNC;
    send_bytes(c, raw, sizeof(raw), -1);
    return wait_bad_result(c);
}

static int bad_huge(struct wl_client *c) {
    uint32_t raw[2];
    raw[0] = WL_DISPLAY_ID;
    raw[1] = (8192U << 16) | WL_DISPLAY_SYNC;
    send_bytes(c, raw, sizeof(raw), -1);
    return wait_bad_result(c);
}

static int bad_fd(struct wl_client *c) {
    (void)req_shm_create_pool(c, -1, 4096);
    return wait_bad_result(c);
}

static int bad_pipe(struct wl_client *c) {
    int pfd[2];
    if (pipe(pfd) < 0) {
        fprintf(stderr, "wl_probe: pipe failed: errno=%d\n", errno);
        return 1;
    }
    (void)req_shm_create_pool(c, pfd[0], 4096);
    close(pfd[0]);
    close(pfd[1]);
    return wait_bad_result(c);
}

static int bad_stride(struct wl_client *c) {
    uint32_t pool = pool_from_memfd(c, 4096, NULL);
    if (pool == 0) {
        return 1;
    }
    (void)req_pool_create_buffer(c, pool, 0, 16, 16, 32, WL_SHM_FORMAT_XRGB8888);
    return wait_bad_result(c);
}

static int bad_format(struct wl_client *c) {
    uint32_t pool = pool_from_memfd(c, 4096, NULL);
    if (pool == 0) {
        return 1;
    }
    (void)req_pool_create_buffer(c, pool, 0, 16, 16, 64, 0x34325258U);
    return wait_bad_result(c);
}

static int bad_shrink(struct wl_client *c) {
    uint32_t pool = pool_from_memfd(c, 8192, NULL);
    if (pool == 0) {
        return 1;
    }
    req_pool_resize(c, pool, 4096);
    return wait_bad_result(c);
}

static int bad_truncate(struct wl_client *c) {
    struct toplevel_window win;
    if (!create_configured_toplevel(c, "wl_probe", &win)) {
        return setup_failed(c, "truncate configure failed");
    }
    int mfd = -1;
    uint32_t pool = pool_from_memfd(c, 4096, &mfd);
    if (pool == 0) {
        return 1;
    }
    uint32_t buf = req_pool_create_buffer(c, pool, 0, 16, 16, 64, WL_SHM_FORMAT_XRGB8888);
    /* Ensure create_pool + create_buffer succeeded while the memfd is 4096
     * bytes before truncating under the live buffer. */
    if (!roundtrip(c)) {
        close(mfd);
        return setup_failed(c, "truncate pool/buffer setup failed");
    }
    if (ftruncate(mfd, 0) < 0) {
        fprintf(stderr, "wl_probe: ftruncate(0) failed: errno=%d\n", errno);
        close(mfd);
        return 1;
    }
    (void)commit_buffer(c, win.surf_id, buf, 16, 16, false);
    close(mfd);
    return wait_bad_result(c);
}

static int bad_scale(struct wl_client *c) {
    uint32_t surf = req_compositor_create_surface(c);
    req_surface_set_buffer_scale(c, surf, 0);
    return wait_bad_result(c);
}

static int bad_transform(struct wl_client *c) {
    uint32_t surf = req_compositor_create_surface(c);
    req_surface_set_buffer_transform(c, surf, -1);
    return wait_bad_result(c);
}

static int bad_unconfigured(struct wl_client *c) {
    uint32_t surf = req_compositor_create_surface(c);
    uint32_t xdg_surf = req_xdg_get_surface(c, surf);
    (void)req_xdg_surface_get_toplevel(c, xdg_surf);
    uint32_t pool = pool_from_memfd(c, 4096, NULL);
    if (pool == 0) {
        return 1;
    }
    uint32_t buf = req_pool_create_buffer(c, pool, 0, 16, 16, 64, WL_SHM_FORMAT_XRGB8888);
    req_surface_attach(c, surf, buf, 0, 0);
    req_surface_commit(c, surf);
    return wait_bad_result(c);
}

static int bad_serial(struct wl_client *c) {
    uint32_t surf = req_compositor_create_surface(c);
    uint32_t xdg_surf = req_xdg_get_surface(c, surf);
    (void)req_xdg_surface_get_toplevel(c, xdg_surf);
    req_xdg_surface_ack_configure(c, xdg_surf, 0xdeadbeefU);
    return wait_bad_result(c);
}

static int bad_remap(struct wl_client *c) {
    struct toplevel_window win;
    if (!create_configured_toplevel(c, "wl_probe", &win)) {
        return setup_failed(c, "remap initial configure failed");
    }
    struct shm_buffer buf;
    if (!create_shm_buffer(c, 64, 48, WL_SHM_FORMAT_XRGB8888, &buf)) {
        return 1;
    }
    fill_quadrants(buf.pixels, 64, 48);

    /* 1. Map the window. */
    (void)commit_buffer(c, win.surf_id, buf.buf_id, 64, 48, false);
    if (!roundtrip(c)) {
        destroy_shm_buffer_local(&buf);
        return setup_failed(c, "remap map roundtrip failed");
    }

    /* 2. Unmap via null-attach + commit, then sync to drain any prior configures. */
    req_surface_attach(c, win.surf_id, 0, 0, 0);
    req_surface_commit(c, win.surf_id);
    if (!roundtrip(c)) {
        destroy_shm_buffer_local(&buf);
        return setup_failed(c, "remap unmap roundtrip failed");
    }

    /* 3. Bufferless commit must elicit a fresh configure. */
    c->watch_xdg_surface_id = win.xdg_surf_id;
    uint32_t before = c->configure_count;
    c->watch_configure_before = before;
    req_surface_commit(c, win.surf_id);
    uint32_t sync_cb = req_display_sync(c);
    c->watch_cb_id = sync_cb;
    c->watch_cb_done = false;
    (void)pump_until(c, pred_remap);
    c->watch_cb_id = 0;

    destroy_shm_buffer_local(&buf);
    if (c->malformed) {
        return 2;
    }
    if (c->got_error) {
        print_wl_error(stdout, "", c);
        return 1;
    }
    if (c->closed) {
        if (is_local_send_error(c)) {
            fprintf(stderr, "wl_probe: sendmsg failed: errno=%d\n", c->send_errno);
            return 2;
        }
        printf("closed\n");
        return 1;
    }
    if (c->configure_count > before) {
        req_xdg_surface_ack_configure(c, win.xdg_surf_id, c->last_configure_serial);
        printf("remapped\n");
        return 0;
    }
    if (c->watch_cb_done) {
        printf("no configure\n");
        return 1;
    }
    return report_incomplete(c, "remap wait");
}

static int bad_windows(struct wl_client *c) {
    struct shm_buffer buf;
    if (!create_shm_buffer(c, 32, 32, WL_SHM_FORMAT_XRGB8888, &buf)) {
        return 1;
    }
    fill_solid(buf.pixels, 32, 32, 0x004080c0U);

    for (int i = 0; i < 4; i++) {
        struct toplevel_window w;
        if (!create_configured_toplevel(c, "wl_probe", &w)) {
            char msg[64];
            snprintf(msg, sizeof(msg), "window %d configure failed", i + 1);
            destroy_shm_buffer_local(&buf);
            return setup_failed(c, msg);
        }
        (void)commit_buffer(c, w.surf_id, buf.buf_id, 32, 32, false);
        if (!roundtrip(c)) {
            char msg[64];
            snprintf(msg, sizeof(msg), "window %d map failed", i + 1);
            destroy_shm_buffer_local(&buf);
            return setup_failed(c, msg);
        }
    }

    struct toplevel_window w5;
    if (!create_configured_toplevel(c, "wl_probe", &w5)) {
        destroy_shm_buffer_local(&buf);
        return setup_failed(c, "window 5 configure failed");
    }
    (void)commit_buffer(c, w5.surf_id, buf.buf_id, 32, 32, false);
    int rc = wait_bad_result(c);
    destroy_shm_buffer_local(&buf);
    return rc;
}

static int bad_fds(struct wl_client *c) {
    /* Each pool gets its own memfd so the limit trips whether the server
     * counts descriptors or distinct referenced files. Sync after each pool
     * to stay under the 28-fd-per-receive cap. */
    for (int i = 0; i < 64; i++) {
        if (pool_from_memfd(c, 4096, NULL) == 0) {
            return 1;
        }
        if (!roundtrip(c)) {
            char msg[64];
            snprintf(msg, sizeof(msg), "pool %d failed early", i + 1);
            return setup_failed(c, msg);
        }
    }
    if (pool_from_memfd(c, 4096, NULL) == 0) {
        return 1;
    }
    return wait_bad_result(c);
}

static int bad_big(struct wl_client *c) {
    if (!c->has_output_mode) {
        fprintf(stderr, "wl_probe: no output mode\n");
        return 1;
    }
    int32_t bw = c->output_w + 1;
    int32_t bh = 16;
    struct toplevel_window win;
    if (!create_configured_toplevel(c, "wl_probe", &win)) {
        return setup_failed(c, "big configure failed");
    }
    struct shm_buffer buf;
    if (!create_shm_buffer(c, bw, bh, WL_SHM_FORMAT_XRGB8888, &buf)) {
        return 1;
    }
    fill_solid(buf.pixels, bw, bh, 0x00112233U);
    (void)commit_buffer(c, win.surf_id, buf.buf_id, bw, bh, false);
    int rc = wait_bad_result(c);
    destroy_shm_buffer_local(&buf);
    return rc;
}

static int bad_cycle(struct wl_client *c) {
    if (!bind_subcompositor(c)) return setup_failed(c, "subcompositor bind failed");
    uint32_t a = req_compositor_create_surface(c), b = req_compositor_create_surface(c);
    req_subsurface(c, b, a);
    if (!roundtrip(c)) return setup_failed(c, "first subsurface failed");
    req_subsurface(c, a, b);
    int rc = wait_bad_result(c);
    /* wl_subcompositor.error.bad_parent is 1 in the protocol XML. */
    return rc == 0 && c->err_code != 1 ? 1 : rc;
}

static int bad_subsurfaces(struct wl_client *c) {
    if (!bind_subcompositor(c)) return setup_failed(c, "subcompositor bind failed");
    uint32_t root = req_compositor_create_surface(c);
    for (int i = 0; i < 16; i++) {
        req_subsurface(c, req_compositor_create_surface(c), root);
        if (!roundtrip(c)) return setup_failed(c, "subsurface limit tripped early");
    }
    req_subsurface(c, req_compositor_create_surface(c), root);
    return wait_bad_result(c);
}

struct bad_case {
    const char *name;
    int (*run)(struct wl_client *c);
    bool needs_globals;
};

static const struct bad_case BAD_CASES[] = {
    {"opcode", bad_opcode, false},
    {"object", bad_object, false},
    {"newid", bad_newid, false},
    {"fd", bad_fd, true},
    {"pipe", bad_pipe, true},
    {"size", bad_size, false},
    {"huge", bad_huge, false},
    {"stride", bad_stride, true},
    {"format", bad_format, true},
    {"shrink", bad_shrink, true},
    {"truncate", bad_truncate, true},
    {"scale", bad_scale, true},
    {"transform", bad_transform, true},
    {"unconfigured", bad_unconfigured, true},
    {"serial", bad_serial, true},
    {"remap", bad_remap, true},
    {"windows", bad_windows, true},
    {"fds", bad_fds, true},
    {"big", bad_big, true},
    {"cycle", bad_cycle, true},
    {"subsurfaces", bad_subsurfaces, true},
};

static int run_bad(const char *kind) {
    const struct bad_case *selected = NULL;
    for (size_t i = 0; i < sizeof(BAD_CASES) / sizeof(BAD_CASES[0]); i++) {
        if (strcmp(kind, BAD_CASES[i].name) == 0) {
            selected = &BAD_CASES[i];
            break;
        }
    }
    if (selected == NULL) {
        fprintf(stderr, "wl_probe: unknown bad case '%s'\n", kind);
        return 2;
    }

    int fd = connect_wayland();
    if (fd < 0) {
        return 1;
    }
    struct wl_client c;
    client_init(&c, fd);
    int rc;
    if (selected->needs_globals && !bind_globals(&c)) {
        rc = c.malformed ? 2 : 1;
    } else {
        rc = selected->run(&c);
    }
    close(fd);
    return rc;
}

int main(int argc, char **argv) {
    setbuf(stdout, NULL);
    if (!install_signal_handlers()) {
        return 2;
    }

    if (argc < 2) {
        fprintf(stderr, "usage: wl_probe paint | seat | sub | frames <N> | bad <case>\n");
        return 2;
    }
    if (strcmp(argv[1], "sub") == 0) {
        if (argc != 2) return 2;
        return run_sub();
    }
    if (strcmp(argv[1], "paint") == 0) {
        if (argc != 2) {
            fprintf(stderr, "usage: wl_probe paint\n");
            return 2;
        }
        return run_paint();
    }
    if (strcmp(argv[1], "seat") == 0) {
        if (argc != 2) {
            fprintf(stderr, "usage: wl_probe seat\n");
            return 2;
        }
        return run_seat();
    }
    if (strcmp(argv[1], "frames") == 0) {
        if (argc != 3) {
            fprintf(stderr, "usage: wl_probe frames <N>\n");
            return 2;
        }
        return run_frames(argv[2]);
    }
    if (strcmp(argv[1], "bad") == 0) {
        if (argc != 3) {
            fprintf(stderr, "usage: wl_probe bad <case>\n");
            return 2;
        }
        return run_bad(argv[2]);
    }
    fprintf(stderr, "wl_probe: unknown mode '%s'\n", argv[1]);
    return 2;
}
