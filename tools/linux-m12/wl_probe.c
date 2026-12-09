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
 *                        "ready wl_probe", then waits until socket close,
 *                        toplevel close, or SIGHUP.
 *   wl_probe frames N    commits N frames, each after the previous frame
 *                        callback, prints "frames N", exits 0.
 *   wl_probe bad <case>  sends one bad request (ARCHITECTURE case table) then
 *                        wl_display.sync, prints the wl_display.error line
 *                        ("error <iface>#<id> <code> <message>"), "closed",
 *                        or "remapped" (for `remap`), and exits 0; a sync done
 *                        with no error prints "no error" and exits 1.
 *
 * `seat` (W3) and `sub` (W4) are later lanes' modes.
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
#include <sys/syscall.h>
#include <sys/un.h>
#include <unistd.h>

#ifndef MFD_CLOEXEC
#define MFD_CLOEXEC 0x0001U
#endif

#define MAX_OBJECTS 4096
#define MAX_MSG_BYTES 4096
#define RX_BUF_BYTES 16384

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
#define WL_SHM_FORMAT_XRGB8888 1U

#define WL_SHM_POOL_CREATE_BUFFER 0U
#define WL_SHM_POOL_DESTROY 1U
#define WL_SHM_POOL_RESIZE 2U

#define WL_SURFACE_DESTROY 0U
#define WL_SURFACE_ATTACH 1U
#define WL_SURFACE_DAMAGE 2U
#define WL_SURFACE_FRAME 3U
#define WL_SURFACE_COMMIT 6U
#define WL_SURFACE_SET_BUFFER_TRANSFORM 7U
#define WL_SURFACE_SET_BUFFER_SCALE 8U
#define WL_SURFACE_DAMAGE_BUFFER 9U

#define WL_OUTPUT_EVENT_MODE 1U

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

static volatile sig_atomic_t g_stop_signal = 0;

static void on_stop_signal(int sig) {
    (void)sig;
    g_stop_signal = 1;
}

static void install_signal_handlers(void) {
    signal(SIGPIPE, SIG_IGN);
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = on_stop_signal;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0; /* Do not set SA_RESTART so poll() wakes on SIGHUP. */
    (void)sigaction(SIGHUP, &sa, NULL);
    (void)sigaction(SIGTERM, &sa, NULL);
    (void)sigaction(SIGINT, &sa, NULL);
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
    if (!s) {
        msg_put_u32(b, 0);
        return;
    }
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

static int send_msg_fd(int sock, struct msg_buf *b, uint32_t obj_id, uint16_t opcode, int fd) {
    msg_finish(b, obj_id, opcode);
    return send_raw(sock, b->data, b->len, fd);
}

static int send_msg(int sock, struct msg_buf *b, uint32_t obj_id, uint16_t opcode) {
    return send_msg_fd(sock, b, obj_id, opcode, -1);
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
        if (dst_cap > 0) {
            dst[0] = '\0';
        }
        return true;
    }
    size_t padded = ((size_t)slen + 3U) & ~(size_t)3U;
    if (*off + padded > len) {
        return false;
    }
    if (dst_cap > 0) {
        size_t copy = slen - 1U;
        if (copy >= dst_cap) {
            copy = dst_cap - 1U;
        }
        memcpy(dst, p + *off, copy);
        dst[copy] = '\0';
    }
    *off += padded;
    return true;
}

/* --- Client state ----------------------------------------------------------- */

struct wl_client {
    int fd;
    uint8_t rx[RX_BUF_BYTES];
    size_t rx_len;

    const char *iface_by_id[MAX_OBJECTS];
    uint32_t next_id;
    uint32_t free_ids[MAX_OBJECTS];
    size_t free_count;

    uint32_t registry_id;

    /* Discovered globals. */
    bool has_compositor;
    uint32_t compositor_name;
    uint32_t compositor_ver;
    uint32_t compositor_id;

    bool has_shm;
    uint32_t shm_name;
    uint32_t shm_ver;
    uint32_t shm_id;

    bool has_xdg_wm_base;
    uint32_t xdg_wm_base_name;
    uint32_t xdg_wm_base_ver;
    uint32_t xdg_wm_base_id;

    bool has_output;
    uint32_t output_name;
    uint32_t output_ver;
    uint32_t output_id;

    bool has_output_mode;
    int32_t output_w;
    int32_t output_h;

    /* Active watched objects for event waits. */
    uint32_t watch_cb_id;
    bool watch_cb_done;

    uint32_t watch_xdg_surface_id;
    uint32_t last_configure_serial;
    uint32_t configure_count;
    bool auto_ack_configure;

    uint32_t watch_toplevel_id;
    bool toplevel_closed;

    /* Terminal conditions. */
    bool closed;
    bool got_error;
    uint32_t err_obj;
    uint32_t err_code;
    const char *err_iface;
    char err_msg[512];
};

static void client_init(struct wl_client *c, int fd) {
    memset(c, 0, sizeof(*c));
    c->fd = fd;
    c->iface_by_id[WL_DISPLAY_ID] = "wl_display";
    c->next_id = 2U;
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

/* --- Wayland protocol request helpers --------------------------------------- */

static uint32_t req_display_sync(struct wl_client *c) {
    uint32_t cb = alloc_id(c, "wl_callback");
    struct msg_buf b;
    msg_begin(&b);
    msg_put_u32(&b, cb);
    (void)send_msg(c->fd, &b, WL_DISPLAY_ID, WL_DISPLAY_SYNC);
    return cb;
}

static uint32_t req_display_get_registry(struct wl_client *c) {
    uint32_t reg = alloc_id(c, "wl_registry");
    struct msg_buf b;
    msg_begin(&b);
    msg_put_u32(&b, reg);
    if (send_msg(c->fd, &b, WL_DISPLAY_ID, WL_DISPLAY_GET_REGISTRY) < 0) {
        return 0;
    }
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
    if (send_msg(c->fd, &b, c->registry_id, WL_REGISTRY_BIND) < 0) {
        return 0;
    }
    return id;
}

static uint32_t req_compositor_create_surface(struct wl_client *c) {
    uint32_t id = alloc_id(c, "wl_surface");
    struct msg_buf b;
    msg_begin(&b);
    msg_put_u32(&b, id);
    if (send_msg(c->fd, &b, c->compositor_id, WL_COMPOSITOR_CREATE_SURFACE) < 0) {
        return 0;
    }
    return id;
}

static uint32_t req_shm_create_pool(struct wl_client *c, int fd, int32_t size) {
    uint32_t id = alloc_id(c, "wl_shm_pool");
    struct msg_buf b;
    msg_begin(&b);
    msg_put_u32(&b, id);
    msg_put_i32(&b, size);
    (void)send_msg_fd(c->fd, &b, c->shm_id, WL_SHM_CREATE_POOL, fd);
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
    (void)send_msg(c->fd, &b, pool_id, WL_SHM_POOL_CREATE_BUFFER);
    return id;
}

static void req_pool_resize(struct wl_client *c, uint32_t pool_id, int32_t size) {
    struct msg_buf b;
    msg_begin(&b);
    msg_put_i32(&b, size);
    (void)send_msg(c->fd, &b, pool_id, WL_SHM_POOL_RESIZE);
}

static void req_surface_attach(struct wl_client *c, uint32_t surf_id, uint32_t buf_id, int32_t x, int32_t y) {
    struct msg_buf b;
    msg_begin(&b);
    msg_put_u32(&b, buf_id);
    msg_put_i32(&b, x);
    msg_put_i32(&b, y);
    (void)send_msg(c->fd, &b, surf_id, WL_SURFACE_ATTACH);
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
    (void)send_msg(c->fd, &b, surf_id, WL_SURFACE_DAMAGE_BUFFER);
}

static uint32_t req_surface_frame(struct wl_client *c, uint32_t surf_id) {
    uint32_t cb = alloc_id(c, "wl_callback");
    struct msg_buf b;
    msg_begin(&b);
    msg_put_u32(&b, cb);
    (void)send_msg(c->fd, &b, surf_id, WL_SURFACE_FRAME);
    return cb;
}

static void req_surface_commit(struct wl_client *c, uint32_t surf_id) {
    struct msg_buf b;
    msg_begin(&b);
    (void)send_msg(c->fd, &b, surf_id, WL_SURFACE_COMMIT);
}

static void req_surface_set_buffer_transform(struct wl_client *c, uint32_t surf_id, int32_t transform) {
    struct msg_buf b;
    msg_begin(&b);
    msg_put_i32(&b, transform);
    (void)send_msg(c->fd, &b, surf_id, WL_SURFACE_SET_BUFFER_TRANSFORM);
}

static void req_surface_set_buffer_scale(struct wl_client *c, uint32_t surf_id, int32_t scale) {
    struct msg_buf b;
    msg_begin(&b);
    msg_put_i32(&b, scale);
    (void)send_msg(c->fd, &b, surf_id, WL_SURFACE_SET_BUFFER_SCALE);
}

static uint32_t req_xdg_get_surface(struct wl_client *c, uint32_t surf_id) {
    uint32_t id = alloc_id(c, "xdg_surface");
    struct msg_buf b;
    msg_begin(&b);
    msg_put_u32(&b, id);
    msg_put_u32(&b, surf_id);
    (void)send_msg(c->fd, &b, c->xdg_wm_base_id, XDG_WM_BASE_GET_XDG_SURFACE);
    return id;
}

static void req_xdg_pong(struct wl_client *c, uint32_t serial) {
    struct msg_buf b;
    msg_begin(&b);
    msg_put_u32(&b, serial);
    (void)send_msg(c->fd, &b, c->xdg_wm_base_id, XDG_WM_BASE_PONG);
}

static uint32_t req_xdg_surface_get_toplevel(struct wl_client *c, uint32_t xdg_surf_id) {
    uint32_t id = alloc_id(c, "xdg_toplevel");
    struct msg_buf b;
    msg_begin(&b);
    msg_put_u32(&b, id);
    (void)send_msg(c->fd, &b, xdg_surf_id, XDG_SURFACE_GET_TOPLEVEL);
    return id;
}

static void req_xdg_surface_ack_configure(struct wl_client *c, uint32_t xdg_surf_id, uint32_t serial) {
    struct msg_buf b;
    msg_begin(&b);
    msg_put_u32(&b, serial);
    (void)send_msg(c->fd, &b, xdg_surf_id, XDG_SURFACE_ACK_CONFIGURE);
}

static void req_xdg_toplevel_set_title(struct wl_client *c, uint32_t toplevel_id, const char *title) {
    struct msg_buf b;
    msg_begin(&b);
    msg_put_str(&b, title);
    (void)send_msg(c->fd, &b, toplevel_id, XDG_TOPLEVEL_SET_TITLE);
}

static void req_xdg_toplevel_set_app_id(struct wl_client *c, uint32_t toplevel_id, const char *app_id) {
    struct msg_buf b;
    msg_begin(&b);
    msg_put_str(&b, app_id);
    (void)send_msg(c->fd, &b, toplevel_id, XDG_TOPLEVEL_SET_APP_ID);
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

    if (obj_id == WL_DISPLAY_ID) {
        if (opcode == WL_DISPLAY_EVENT_ERROR) {
            uint32_t err_obj = 0;
            uint32_t err_code = 0;
            if (dec_u32(payload, payload_len, &off, &err_obj)
                && dec_u32(payload, payload_len, &off, &err_code)
                && dec_str(payload, payload_len, &off, c->err_msg, sizeof(c->err_msg))) {
                c->got_error = true;
                c->err_obj = err_obj;
                c->err_code = err_code;
                c->err_iface = lookup_iface(c, err_obj);
            }
            return;
        }
        if (opcode == WL_DISPLAY_EVENT_DELETE_ID) {
            uint32_t dead = 0;
            if (dec_u32(payload, payload_len, &off, &dead)
                && dead >= 2U
                && dead < MAX_OBJECTS) {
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
        if (dec_u32(payload, payload_len, &off, &name)
            && dec_str(payload, payload_len, &off, iface, sizeof(iface))
            && dec_u32(payload, payload_len, &off, &version)) {
            if (strcmp(iface, "wl_compositor") == 0) {
                c->has_compositor = true;
                c->compositor_name = name;
                c->compositor_ver = version;
            } else if (strcmp(iface, "wl_shm") == 0) {
                c->has_shm = true;
                c->shm_name = name;
                c->shm_ver = version;
            } else if (strcmp(iface, "xdg_wm_base") == 0) {
                c->has_xdg_wm_base = true;
                c->xdg_wm_base_name = name;
                c->xdg_wm_base_ver = version;
            } else if (strcmp(iface, "wl_output") == 0) {
                c->has_output = true;
                c->output_name = name;
                c->output_ver = version;
            }
        }
        return;
    }

    if (c->xdg_wm_base_id != 0 && obj_id == c->xdg_wm_base_id && opcode == XDG_WM_BASE_EVENT_PING) {
        uint32_t serial = 0;
        if (dec_u32(payload, payload_len, &off, &serial)) {
            req_xdg_pong(c, serial);
        }
        return;
    }

    if (c->output_id != 0 && obj_id == c->output_id && opcode == WL_OUTPUT_EVENT_MODE) {
        uint32_t flags = 0;
        int32_t w = 0;
        int32_t h = 0;
        int32_t refresh = 0;
        if (dec_u32(payload, payload_len, &off, &flags)
            && dec_i32(payload, payload_len, &off, &w)
            && dec_i32(payload, payload_len, &off, &h)
            && dec_i32(payload, payload_len, &off, &refresh)) {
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
        if (dec_u32(payload, payload_len, &off, &serial)) {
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

    if (c->watch_cb_id != 0 && obj_id == c->watch_cb_id && opcode == WL_CALLBACK_EVENT_DONE) {
        c->watch_cb_done = true;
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
        if (size < 8 || size > sizeof(c->rx)) {
            c->closed = true;
            return;
        }
        if (c->rx_len < (size_t)size) {
            return;
        }
        uint8_t payload[MAX_MSG_BYTES];
        size_t payload_len = (size_t)size - 8U;
        if (payload_len > sizeof(payload)) {
            c->closed = true;
            return;
        }
        if (payload_len > 0) {
            memcpy(payload, c->rx + 8, payload_len);
        }
        memmove(c->rx, c->rx + size, c->rx_len - size);
        c->rx_len -= size;

        dispatch_event(c, obj_id, opcode, payload, payload_len);
        if (c->got_error) {
            return;
        }
    }
}

/* Read one chunk from the socket and dispatch all complete buffered events.
 * Returns 1 if bytes arrived, 0 on EOF/reset, -1 on unexpected error or EINTR. */
static int pump_once(struct wl_client *c) {
    if (c->rx_len >= sizeof(c->rx)) {
        c->closed = true;
        return 0;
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

    ssize_t n = recvmsg(c->fd, &hdr, 0);
    if (n < 0) {
        if (errno == EINTR) {
            return -1;
        }
        if (errno == ECONNRESET || errno == EPIPE) {
            c->closed = true;
            return 0;
        }
        return -1;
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
                    close(rfd);
                }
            }
        }
    }
#pragma clang diagnostic pop

    if (n == 0) {
        c->closed = true;
        return 0;
    }
    c->rx_len += (size_t)n;
    drain_buffered_events(c);
    return 1;
}

static bool wait_callback(struct wl_client *c, uint32_t cb_id) {
    c->watch_cb_id = cb_id;
    c->watch_cb_done = false;
    drain_buffered_events(c);
    while (!c->watch_cb_done && !c->got_error && !c->closed) {
        int rc = pump_once(c);
        if (rc < 0) {
            if (errno == EINTR && !g_stop_signal) {
                continue;
            }
            return false;
        }
        if (rc == 0) {
            break;
        }
    }
    c->watch_cb_id = 0;
    return c->watch_cb_done && !c->got_error;
}

static bool roundtrip(struct wl_client *c) {
    uint32_t cb = req_display_sync(c);
    return wait_callback(c, cb);
}

static bool wait_configure(struct wl_client *c, uint32_t xdg_surf_id, uint32_t prev_count) {
    c->watch_xdg_surface_id = xdg_surf_id;
    drain_buffered_events(c);
    while (c->configure_count == prev_count && !c->got_error && !c->closed) {
        int rc = pump_once(c);
        if (rc < 0) {
            if (errno == EINTR && !g_stop_signal) {
                continue;
            }
            return false;
        }
        if (rc == 0) {
            break;
        }
    }
    return c->configure_count > prev_count && !c->got_error;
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
    if (c->registry_id == 0 || !roundtrip(c)) {
        fprintf(stderr, "wl_probe: registry discovery failed\n");
        return false;
    }
    if (!c->has_compositor || !c->has_shm || !c->has_xdg_wm_base) {
        fprintf(
            stderr,
            "wl_probe: missing required globals (compositor=%d shm=%d xdg_wm_base=%d)\n",
            (int)c->has_compositor,
            (int)c->has_shm,
            (int)c->has_xdg_wm_base
        );
        return false;
    }
    c->compositor_id = req_registry_bind(
        c, c->compositor_name, "wl_compositor", min_u32(c->compositor_ver, VER_WL_COMPOSITOR)
    );
    c->shm_id = req_registry_bind(
        c, c->shm_name, "wl_shm", min_u32(c->shm_ver, VER_WL_SHM)
    );
    c->xdg_wm_base_id = req_registry_bind(
        c, c->xdg_wm_base_name, "xdg_wm_base", min_u32(c->xdg_wm_base_ver, VER_XDG_WM_BASE)
    );
    if (c->has_output) {
        c->output_id = req_registry_bind(
            c, c->output_name, "wl_output", min_u32(c->output_ver, VER_WL_OUTPUT)
        );
    }
    if (c->compositor_id == 0 || c->shm_id == 0 || c->xdg_wm_base_id == 0) {
        fprintf(stderr, "wl_probe: bind failed\n");
        return false;
    }
    if (!roundtrip(c)) {
        fprintf(stderr, "wl_probe: post-bind roundtrip failed\n");
        return false;
    }
    return true;
}

static int create_memfd_sized(size_t size) {
    int fd = (int)syscall(SYS_memfd_create, "wl_probe", MFD_CLOEXEC);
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

static bool create_shm_buffer(struct wl_client *c, int32_t w, int32_t h, struct shm_buffer *out) {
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
        c, out->pool_id, 0, w, h, out->stride, WL_SHM_FORMAT_XRGB8888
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

/* --- Mode: paint ------------------------------------------------------------ */

static int run_paint(void) {
    int fd = connect_wayland();
    if (fd < 0) {
        return 1;
    }
    struct wl_client c;
    client_init(&c, fd);

    if (!bind_globals(&c)) {
        close(fd);
        return 1;
    }

    struct toplevel_window win;
    if (!create_configured_toplevel(&c, "wl_probe", &win)) {
        fprintf(stderr, "wl_probe: configure failed\n");
        close(fd);
        return 1;
    }

    struct shm_buffer buf;
    if (!create_shm_buffer(&c, 64, 48, &buf)) {
        close(fd);
        return 1;
    }
    fill_quadrants(buf.pixels, 64, 48);

    c.auto_ack_configure = true;
    req_surface_attach(&c, win.surf_id, buf.buf_id, 0, 0);
    req_surface_damage_buffer(&c, win.surf_id, 0, 0, 64, 48);
    uint32_t frame_cb = req_surface_frame(&c, win.surf_id);
    req_surface_commit(&c, win.surf_id);

    if (!wait_callback(&c, frame_cb)) {
        fprintf(stderr, "wl_probe: first frame callback failed\n");
        destroy_shm_buffer_local(&buf);
        close(fd);
        return 1;
    }

    printf("ready wl_probe\n");

    while (!g_stop_signal && !c.closed && !c.got_error && !c.toplevel_closed) {
        struct pollfd pfd;
        pfd.fd = c.fd;
        pfd.events = POLLIN;
        pfd.revents = 0;
        int rc = poll(&pfd, 1, -1);
        if (rc < 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }
        if (pfd.revents & (POLLIN | POLLHUP | POLLERR)) {
            if (pump_once(&c) <= 0) {
                break;
            }
        }
    }

    destroy_shm_buffer_local(&buf);
    close(fd);
    return 0;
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

    int fd = connect_wayland();
    if (fd < 0) {
        return 1;
    }
    struct wl_client c;
    client_init(&c, fd);

    if (!bind_globals(&c)) {
        close(fd);
        return 1;
    }

    struct toplevel_window win;
    if (!create_configured_toplevel(&c, "wl_probe", &win)) {
        fprintf(stderr, "wl_probe: configure failed\n");
        close(fd);
        return 1;
    }

    struct shm_buffer buf;
    if (!create_shm_buffer(&c, 64, 48, &buf)) {
        close(fd);
        return 1;
    }

    c.auto_ack_configure = true;
    for (int i = 0; i < n_frames; i++) {
        uint32_t color = (uint32_t)((i * 37) & 0xff) << 16
            | (uint32_t)((i * 73) & 0xff) << 8
            | (uint32_t)((i * 109) & 0xff);
        fill_solid(buf.pixels, 64, 48, color);
        req_surface_attach(&c, win.surf_id, buf.buf_id, 0, 0);
        req_surface_damage_buffer(&c, win.surf_id, 0, 0, 64, 48);
        uint32_t cb = req_surface_frame(&c, win.surf_id);
        req_surface_commit(&c, win.surf_id);
        if (!wait_callback(&c, cb)) {
            if (c.got_error) {
                fprintf(
                    stderr,
                    "wl_probe: error %s#%u %u %s\n",
                    c.err_iface,
                    c.err_obj,
                    c.err_code,
                    c.err_msg
                );
            } else {
                fprintf(stderr, "wl_probe: frame %d did not complete\n", i);
            }
            destroy_shm_buffer_local(&buf);
            close(fd);
            return 1;
        }
    }

    printf("frames %d\n", n_frames);
    destroy_shm_buffer_local(&buf);
    close(fd);
    return 0;
}

/* --- Mode: bad <case> ------------------------------------------------------- */

static int wait_bad_result(struct wl_client *c) {
    uint32_t cb = req_display_sync(c);
    (void)wait_callback(c, cb);
    if (c->got_error) {
        printf("error %s#%u %u %s\n", c->err_iface, c->err_obj, c->err_code, c->err_msg);
        return 0;
    }
    if (c->closed) {
        printf("closed\n");
        return 0;
    }
    printf("no error\n");
    return 1;
}

static int run_bad_remap(struct wl_client *c) {
    if (!bind_globals(c)) {
        return 1;
    }
    struct toplevel_window win;
    if (!create_configured_toplevel(c, "wl_probe", &win)) {
        fprintf(stderr, "wl_probe: remap initial configure failed\n");
        return 1;
    }
    struct shm_buffer buf;
    if (!create_shm_buffer(c, 64, 48, &buf)) {
        return 1;
    }
    fill_quadrants(buf.pixels, 64, 48);

    /* 1. Map the window. */
    req_surface_attach(c, win.surf_id, buf.buf_id, 0, 0);
    req_surface_damage_buffer(c, win.surf_id, 0, 0, 64, 48);
    req_surface_commit(c, win.surf_id);
    if (!roundtrip(c)) {
        fprintf(stderr, "wl_probe: remap map roundtrip failed\n");
        destroy_shm_buffer_local(&buf);
        return 1;
    }

    /* 2. Unmap via null-attach + commit, then sync to drain any prior configures. */
    req_surface_attach(c, win.surf_id, 0, 0, 0);
    req_surface_commit(c, win.surf_id);
    if (!roundtrip(c)) {
        fprintf(stderr, "wl_probe: remap unmap roundtrip failed\n");
        destroy_shm_buffer_local(&buf);
        return 1;
    }

    /* 3. Bufferless commit must elicit a fresh configure. */
    c->watch_xdg_surface_id = win.xdg_surf_id;
    uint32_t before = c->configure_count;
    req_surface_commit(c, win.surf_id);
    uint32_t sync_cb = req_display_sync(c);
    c->watch_cb_id = sync_cb;
    c->watch_cb_done = false;
    drain_buffered_events(c);
    while (c->configure_count == before && !c->watch_cb_done && !c->got_error && !c->closed) {
        int rc = pump_once(c);
        if (rc <= 0) {
            break;
        }
    }

    destroy_shm_buffer_local(&buf);
    if (c->got_error) {
        printf("error %s#%u %u %s\n", c->err_iface, c->err_obj, c->err_code, c->err_msg);
        return 1;
    }
    if (c->closed) {
        printf("closed\n");
        return 1;
    }
    if (c->configure_count > before) {
        req_xdg_surface_ack_configure(c, win.xdg_surf_id, c->last_configure_serial);
        printf("remapped\n");
        return 0;
    }
    printf("no configure\n");
    return 1;
}

static bool is_known_bad_case(const char *kind) {
    static const char *const cases[] = {
        "opcode",
        "object",
        "newid",
        "fd",
        "pipe",
        "size",
        "huge",
        "stride",
        "format",
        "shrink",
        "truncate",
        "scale",
        "transform",
        "unconfigured",
        "serial",
        "remap",
        "windows",
        "fds",
        "big",
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        if (strcmp(kind, cases[i]) == 0) {
            return true;
        }
    }
    return false;
}

static int run_bad(const char *kind) {
    if (!is_known_bad_case(kind)) {
        fprintf(stderr, "wl_probe: unknown bad case '%s'\n", kind);
        return 2;
    }

    int fd = connect_wayland();
    if (fd < 0) {
        return 1;
    }
    struct wl_client c;
    client_init(&c, fd);
    int rc = 1;

    if (strcmp(kind, "opcode") == 0) {
        struct msg_buf b;
        msg_begin(&b);
        (void)send_msg(c.fd, &b, WL_DISPLAY_ID, 9);
        rc = wait_bad_result(&c);
    } else if (strcmp(kind, "object") == 0) {
        struct msg_buf b;
        msg_begin(&b);
        (void)send_msg(c.fd, &b, 999U, 0);
        rc = wait_bad_result(&c);
    } else if (strcmp(kind, "newid") == 0) {
        struct msg_buf b;
        msg_begin(&b);
        msg_put_u32(&b, 50U);
        (void)send_msg(c.fd, &b, WL_DISPLAY_ID, WL_DISPLAY_GET_REGISTRY);
        rc = wait_bad_result(&c);
    } else if (strcmp(kind, "size") == 0) {
        uint32_t raw[2];
        raw[0] = WL_DISPLAY_ID;
        raw[1] = (6U << 16) | WL_DISPLAY_SYNC;
        (void)send_raw(c.fd, raw, sizeof(raw), -1);
        rc = wait_bad_result(&c);
    } else if (strcmp(kind, "huge") == 0) {
        uint32_t raw[2];
        raw[0] = WL_DISPLAY_ID;
        raw[1] = (8192U << 16) | WL_DISPLAY_SYNC;
        (void)send_raw(c.fd, raw, sizeof(raw), -1);
        rc = wait_bad_result(&c);
    } else if (strcmp(kind, "fd") == 0) {
        if (bind_globals(&c)) {
            (void)req_shm_create_pool(&c, -1, 4096);
            rc = wait_bad_result(&c);
        }
    } else if (strcmp(kind, "pipe") == 0) {
        if (bind_globals(&c)) {
            int pfd[2];
            if (pipe(pfd) < 0) {
                fprintf(stderr, "wl_probe: pipe failed: errno=%d\n", errno);
            } else {
                (void)req_shm_create_pool(&c, pfd[0], 4096);
                close(pfd[0]);
                close(pfd[1]);
                rc = wait_bad_result(&c);
            }
        }
    } else if (strcmp(kind, "stride") == 0) {
        if (bind_globals(&c)) {
            int mfd = create_memfd_sized(4096);
            if (mfd >= 0) {
                uint32_t pool = req_shm_create_pool(&c, mfd, 4096);
                (void)req_pool_create_buffer(&c, pool, 0, 16, 16, 32, WL_SHM_FORMAT_XRGB8888);
                close(mfd);
                rc = wait_bad_result(&c);
            }
        }
    } else if (strcmp(kind, "format") == 0) {
        if (bind_globals(&c)) {
            int mfd = create_memfd_sized(4096);
            if (mfd >= 0) {
                uint32_t pool = req_shm_create_pool(&c, mfd, 4096);
                (void)req_pool_create_buffer(&c, pool, 0, 16, 16, 64, 0x34325258U);
                close(mfd);
                rc = wait_bad_result(&c);
            }
        }
    } else if (strcmp(kind, "shrink") == 0) {
        if (bind_globals(&c)) {
            int mfd = create_memfd_sized(8192);
            if (mfd >= 0) {
                uint32_t pool = req_shm_create_pool(&c, mfd, 8192);
                req_pool_resize(&c, pool, 4096);
                close(mfd);
                rc = wait_bad_result(&c);
            }
        }
    } else if (strcmp(kind, "truncate") == 0) {
        if (bind_globals(&c)) {
            struct toplevel_window win;
            if (create_configured_toplevel(&c, "wl_probe", &win)) {
                int mfd = create_memfd_sized(4096);
                if (mfd >= 0) {
                    uint32_t pool = req_shm_create_pool(&c, mfd, 4096);
                    uint32_t buf = req_pool_create_buffer(
                        &c, pool, 0, 16, 16, 64, WL_SHM_FORMAT_XRGB8888
                    );
                    /* Ensure create_pool + create_buffer succeeded while the
                     * memfd is 4096 bytes before truncating under the live buffer. */
                    if (!roundtrip(&c)) {
                        fprintf(stderr, "wl_probe: truncate pool/buffer setup failed\n");
                    } else if (ftruncate(mfd, 0) < 0) {
                        fprintf(stderr, "wl_probe: ftruncate(0) failed: errno=%d\n", errno);
                    } else {
                        req_surface_attach(&c, win.surf_id, buf, 0, 0);
                        req_surface_damage_buffer(&c, win.surf_id, 0, 0, 16, 16);
                        req_surface_commit(&c, win.surf_id);
                        rc = wait_bad_result(&c);
                    }
                    close(mfd);
                }
            }
        }
    } else if (strcmp(kind, "scale") == 0) {
        if (bind_globals(&c)) {
            uint32_t surf = req_compositor_create_surface(&c);
            req_surface_set_buffer_scale(&c, surf, 0);
            rc = wait_bad_result(&c);
        }
    } else if (strcmp(kind, "transform") == 0) {
        if (bind_globals(&c)) {
            uint32_t surf = req_compositor_create_surface(&c);
            req_surface_set_buffer_transform(&c, surf, -1);
            rc = wait_bad_result(&c);
        }
    } else if (strcmp(kind, "unconfigured") == 0) {
        if (bind_globals(&c)) {
            uint32_t surf = req_compositor_create_surface(&c);
            uint32_t xdg_surf = req_xdg_get_surface(&c, surf);
            (void)req_xdg_surface_get_toplevel(&c, xdg_surf);
            int mfd = create_memfd_sized(4096);
            if (mfd >= 0) {
                uint32_t pool = req_shm_create_pool(&c, mfd, 4096);
                uint32_t buf = req_pool_create_buffer(
                    &c, pool, 0, 16, 16, 64, WL_SHM_FORMAT_XRGB8888
                );
                req_surface_attach(&c, surf, buf, 0, 0);
                req_surface_commit(&c, surf);
                close(mfd);
                rc = wait_bad_result(&c);
            }
        }
    } else if (strcmp(kind, "serial") == 0) {
        if (bind_globals(&c)) {
            uint32_t surf = req_compositor_create_surface(&c);
            uint32_t xdg_surf = req_xdg_get_surface(&c, surf);
            (void)req_xdg_surface_get_toplevel(&c, xdg_surf);
            req_xdg_surface_ack_configure(&c, xdg_surf, 0xdeadbeefU);
            rc = wait_bad_result(&c);
        }
    } else if (strcmp(kind, "remap") == 0) {
        rc = run_bad_remap(&c);
    } else if (strcmp(kind, "windows") == 0) {
        if (bind_globals(&c)) {
            struct shm_buffer buf;
            if (create_shm_buffer(&c, 32, 32, &buf)) {
                fill_solid(buf.pixels, 32, 32, 0x004080c0U);
                bool ok = true;
                for (int i = 0; i < 4; i++) {
                    struct toplevel_window w;
                    if (!create_configured_toplevel(&c, "wl_probe", &w)) {
                        fprintf(stderr, "wl_probe: window %d configure failed\n", i + 1);
                        ok = false;
                        break;
                    }
                    req_surface_attach(&c, w.surf_id, buf.buf_id, 0, 0);
                    req_surface_damage_buffer(&c, w.surf_id, 0, 0, 32, 32);
                    req_surface_commit(&c, w.surf_id);
                    if (!roundtrip(&c)) {
                        fprintf(stderr, "wl_probe: window %d map failed\n", i + 1);
                        ok = false;
                        break;
                    }
                }
                if (ok) {
                    struct toplevel_window w5;
                    if (create_configured_toplevel(&c, "wl_probe", &w5)) {
                        req_surface_attach(&c, w5.surf_id, buf.buf_id, 0, 0);
                        req_surface_damage_buffer(&c, w5.surf_id, 0, 0, 32, 32);
                        req_surface_commit(&c, w5.surf_id);
                        rc = wait_bad_result(&c);
                    }
                }
                destroy_shm_buffer_local(&buf);
            }
        }
    } else if (strcmp(kind, "fds") == 0) {
        if (bind_globals(&c)) {
            int mfd = create_memfd_sized(4096);
            if (mfd >= 0) {
                bool ok = true;
                /* Sync each pool so we stay well under the 28-fd-per-receive limit
                 * and hit the 64-held-descriptors limit on the 65th pool. */
                for (int i = 0; i < 64; i++) {
                    (void)req_shm_create_pool(&c, mfd, 4096);
                    if (!roundtrip(&c)) {
                        fprintf(stderr, "wl_probe: pool %d failed early\n", i + 1);
                        ok = false;
                        break;
                    }
                }
                if (ok) {
                    (void)req_shm_create_pool(&c, mfd, 4096);
                    rc = wait_bad_result(&c);
                }
                close(mfd);
            }
        }
    } else if (strcmp(kind, "big") == 0) {
        if (bind_globals(&c)) {
            int32_t screen_w = c.has_output_mode ? c.output_w : 1024;
            int32_t bw = screen_w + 1;
            int32_t bh = 16;
            struct toplevel_window win;
            if (create_configured_toplevel(&c, "wl_probe", &win)) {
                struct shm_buffer buf;
                if (create_shm_buffer(&c, bw, bh, &buf)) {
                    fill_solid(buf.pixels, bw, bh, 0x00112233U);
                    req_surface_attach(&c, win.surf_id, buf.buf_id, 0, 0);
                    req_surface_damage_buffer(&c, win.surf_id, 0, 0, bw, bh);
                    req_surface_commit(&c, win.surf_id);
                    rc = wait_bad_result(&c);
                    destroy_shm_buffer_local(&buf);
                }
            }
        }
    } else {
        fprintf(stderr, "wl_probe: unknown bad case '%s'\n", kind);
        rc = 2;
    }

    close(fd);
    return rc;
}

int main(int argc, char **argv) {
    setbuf(stdout, NULL);
    install_signal_handlers();

    if (argc < 2) {
        fprintf(stderr, "usage: wl_probe paint | frames <N> | bad <case>\n");
        return 2;
    }
    if (strcmp(argv[1], "paint") == 0) {
        if (argc != 2) {
            fprintf(stderr, "usage: wl_probe paint\n");
            return 2;
        }
        return run_paint();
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
