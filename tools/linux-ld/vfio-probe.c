// Exercise Lumen's no-IOMMU ABI from a static x86-64 Linux process.
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/capability.h>
#include <linux/vfio.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/eventfd.h>
#include <sys/ioctl.h>
#include <sys/inotify.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#define CHECK(expr) do { if (!(expr)) { fprintf(stderr, "FAIL line %d %s errno=%d\n", __LINE__, #expr, errno); _exit(2); } } while (0)
#define FAILS(expr, e) do { errno = 0; CHECK((expr) == -1 && errno == (e)); } while (0)
#define CONTAINER "/dev/vfio/vfio"
#define GROUP "/dev/vfio/noiommu-0"
#define REPORT "/proc/lumen/passthrough"
#define CONFIG ((off_t)7 << 40)
#define RW (PROT_READ | PROT_WRITE)
struct block { uint64_t phys, size; };
#define DMA_INFO _IOR('L', 1, struct block)
static int container, group, device;
static struct vfio_region_info bar;
static struct block dma;
static const char *bdf;

struct counters { unsigned long long releases, flrs; };

static struct counters report(const char *expected) {
    char buf[1024];
    int fd = open(REPORT, O_RDONLY);
    CHECK(fd >= 0);
    ssize_t n = read(fd, buf, sizeof(buf)-1);
    CHECK(n > 0);
    buf[n] = 0;
    fputs(buf, stdout);
    CHECK(strstr(buf, expected));
    const char *at = strstr(buf, " releases=");
    struct counters c;
    CHECK(at && sscanf(at, " releases=%llu flrs=%llu", &c.releases, &c.flrs) == 2);
    close(fd);
    return c;
}

static struct vfio_region_info region(unsigned index) {
    struct vfio_region_info r = { .argsz = sizeof(r), .index = index };
    CHECK(!ioctl(device, VFIO_DEVICE_GET_REGION_INFO, &r));
    CHECK(r.offset == ((uint64_t)index << 40) && !r.cap_offset);
    return r;
}

// Fork shares the open description. Either caller can win selection,
// including when the other enters SET_IOMMU during block zeroing.
static void select_iommu(void) {
    int pid = fork();
    CHECK(pid >= 0);
    int rc = ioctl(container, VFIO_SET_IOMMU, 8);
    CHECK(!rc || (rc == -1 && errno == EINVAL));
    if (!pid) _exit(rc == 0 ? 0 : 1);
    int status;
    CHECK(waitpid(pid, &status, 0) == pid && WIFEXITED(status));
    CHECK(WEXITSTATUS(status) == (rc == 0 ? 1 : 0));
}

static void immutable_node(const char *path) {
    struct stat before, after;
    CHECK(!stat(path, &before) && (before.st_mode & 0777) == 0600 && !before.st_uid && !before.st_gid);
    FAILS(chmod(path, 0666), EROFS);
    FAILS(chown(path, 1000, 1000), EROFS);
    CHECK(!stat(path, &after) && after.st_mode == before.st_mode);
    CHECK(after.st_uid == before.st_uid && after.st_gid == before.st_gid);
    CHECK(after.st_ctim.tv_sec == before.st_ctim.tv_sec && after.st_ctim.tv_nsec == before.st_ctim.tv_nsec);
}

static void setup(void) {
    immutable_node(CONTAINER);
    immutable_node(GROUP);
    container = open(CONTAINER, O_RDWR);
    group = open(GROUP, O_RDWR);
    CHECK(container >= 0 && group >= 0);
    FAILS(open(GROUP, O_RDWR), EBUSY);
    CHECK(ioctl(container, VFIO_GET_API_VERSION) == 0);
    CHECK(ioctl(container, VFIO_CHECK_EXTENSION, 8) == 1);
    CHECK(ioctl(container, VFIO_CHECK_EXTENSION, 1) == 0);
    FAILS(ioctl(container, VFIO_SET_IOMMU, 8), EINVAL);
    FAILS(ioctl(container, DMA_INFO, &dma), EINVAL);
    FAILS(ioctl(group, VFIO_GROUP_SET_CONTAINER, NULL), EFAULT);
    int path = open("/dev/null", O_PATH);
    int ordinary = open("/dev/null", O_RDONLY);
    CHECK(path >= 0 && ordinary >= 0);
    FAILS(ioctl(group, VFIO_GROUP_SET_CONTAINER, &path), EBADF);
    FAILS(ioctl(group, VFIO_GROUP_SET_CONTAINER, &ordinary), EBADFD);
    int bad = -1;
    FAILS(ioctl(group, VFIO_GROUP_SET_CONTAINER, &bad), EBADF);
    FAILS(ioctl(group, VFIO_GROUP_SET_CONTAINER, &group), EBADFD);
    struct vfio_group_status status = { .argsz = sizeof(status) };
    CHECK(!ioctl(group, VFIO_GROUP_GET_STATUS, &status) && status.flags == 1);
    CHECK(!ioctl(group, VFIO_GROUP_SET_CONTAINER, &container));
    CHECK(!ioctl(group, VFIO_GROUP_GET_STATUS, &status) && status.flags == 3);
    FAILS(ioctl(group, VFIO_GROUP_SET_CONTAINER, &container), EINVAL);
    FAILS(ioctl(group, VFIO_GROUP_SET_CONTAINER, &ordinary), EINVAL);
    FAILS(ioctl(group, VFIO_GROUP_SET_CONTAINER, &path), EBADF);
    CHECK(!close(path) && !close(ordinary));
    FAILS(ioctl(group, VFIO_GROUP_GET_DEVICE_FD, "0000:00:00.0"), ENODEV);
    FAILS(ioctl(group, VFIO_GROUP_GET_DEVICE_FD, bdf), EINVAL);
    FAILS(ioctl(container, VFIO_SET_IOMMU, 1), ENODEV);
    select_iommu();
    FAILS(ioctl(container, VFIO_SET_IOMMU, 8), EINVAL);
    FAILS(ioctl(container, VFIO_IOMMU_GET_INFO, NULL), ENOTTY);
    CHECK(!ioctl(container, DMA_INFO, &dma));
    CHECK(dma.size == (128u << 20) && dma.phys + dma.size <= (1ULL << 32));
    FAILS(ioctl(group, VFIO_GROUP_GET_DEVICE_FD, "0000:00:00.0"), ENODEV);
    struct flock lock = {.l_type = F_WRLCK, .l_whence = SEEK_SET};
    CHECK(!fcntl(group, F_SETLK, &lock));
    device = ioctl(group, VFIO_GROUP_GET_DEVICE_FD, bdf);
    CHECK(device >= 0 && (fcntl(device, F_GETFL) & O_ACCMODE) == O_RDWR);
    FAILS(ioctl(group, VFIO_GROUP_GET_DEVICE_FD, bdf), EBUSY);
    FAILS(ioctl(group, VFIO_GROUP_UNSET_CONTAINER), EBUSY);
    bar = region(0);
    CHECK(bar.flags == 7 && bar.size >= 4096);
}

static void reap(int pid) {
    int status;
    CHECK(pid > 0 && waitpid(pid, &status, 0) == pid && WIFEXITED(status) && !WEXITSTATUS(status));
}

static void send_byte(int fd) { CHECK(write(fd, "x", 1) == 1); }
static void receive(int fd) { char b; CHECK(read(fd, &b, 1) == 1 && b == 'x'); }

// A setup failure closes the last writer. EOF lets the parent reap
// the failed child without waiting for a byte that will never come.
static void await_ready(int pid, int ready[2], int go[2]) {
    CHECK(!close(ready[1]) && !close(go[0]));
    char b;
    ssize_t n = read(ready[0], &b, 1);
    CHECK(!close(ready[0]));
    if (n == 0) {
        CHECK(!close(go[1]));
        reap(pid);
    }
    CHECK(n == 1 && b == 'x');
}

static uint32_t config(unsigned off) {
    uint32_t value;
    CHECK(pread(device, &value, sizeof(value), CONFIG + off) == sizeof(value));
    return value;
}

static int bind_irqs(int start, int n, int a, int b) {
    uint32_t req[] = {20 + 4*n, VFIO_IRQ_SET_ACTION_TRIGGER | VFIO_IRQ_SET_DATA_EVENTFD,
                      VFIO_PCI_MSIX_IRQ_INDEX, start, n, a, b};
    return ioctl(device, VFIO_DEVICE_SET_IRQS, req);
}

static void probe(void) {
    setup();
    struct vfio_device_info info = {.argsz = 15};
    FAILS(ioctl(device, VFIO_DEVICE_GET_INFO, &info), EINVAL);
    FAILS(ioctl(device, VFIO_DEVICE_GET_INFO, NULL), EFAULT);
    info.argsz = sizeof(info);
    CHECK(!ioctl(device, VFIO_DEVICE_GET_INFO, &info));
    CHECK(info.flags == VFIO_DEVICE_FLAGS_PCI && info.num_regions == 9 && info.num_irqs == 5);
    uint32_t extended[] = {28, 0, 0, 0, ~0u, ~0u, ~0u};
    CHECK(!ioctl(device, VFIO_DEVICE_GET_INFO, extended));
    CHECK(!extended[4] && !extended[5] && extended[6] == ~0u);
    FAILS(ioctl(device, VFIO_DEVICE_RESET), EINVAL);
    for (unsigned i = 1; i < 7; i++) {
        struct vfio_region_info r = region(i);
        CHECK(!r.flags && !r.size);
    }
    struct vfio_region_info cfg = region(7);
    CHECK(cfg.flags == 3 && cfg.size == 4096);
    cfg.index = 8;
    FAILS(ioctl(device, VFIO_DEVICE_GET_REGION_INFO, &cfg), EINVAL);
    CHECK(config(0) == 0x00101b36 && (config(4) & 0x406) == 0x402);
    uint32_t original = config(0x10), sizing = UINT32_MAX;
    int watch = inotify_init1(IN_NONBLOCK);
    char path_fd[64];
    snprintf(path_fd, sizeof(path_fd), "/proc/self/fd/%d", device);
    int wd = inotify_add_watch(watch, path_fd, IN_ACCESS | IN_MODIFY);
    CHECK(watch >= 0 && wd >= 0);
    CHECK(pwrite(device, &sizing, 4, CONFIG+0x10) == 4);
    struct inotify_event event;
    CHECK(read(watch, &event, sizeof(event)) == sizeof(event) && event.wd == wd && event.mask == IN_MODIFY);
    FAILS(syscall(SYS_pread64, device, NULL, 4, CONFIG+0x10), EFAULT);
    void *bad_out = mmap(NULL, 4096, PROT_NONE, MAP_ANONYMOUS | MAP_PRIVATE, -1, 0);
    CHECK(bad_out != MAP_FAILED);
    FAILS(pread(device, bad_out, 4, CONFIG+0x10), EFAULT);
    CHECK(!munmap(bad_out, 4096));
    FAILS(read(watch, &event, sizeof(event)), EAGAIN);
    CHECK(config(0x10) == ((uint32_t)-bar.size | (original & 15)));
    CHECK(read(watch, &event, sizeof(event)) == sizeof(event) && event.wd == wd && event.mask == IN_ACCESS);
    CHECK(!close(watch));
    CHECK(config(0x10) == original);
    uint16_t command = 0;
    CHECK(pwrite(device, &command, 2, CONFIG+4) == 2 && (config(4) & 0x406) == 0x402);
    unsigned msix = 0, msi = 0;
    for (unsigned at = config(0x34) & 255, n = 0; at; n++) {
        CHECK(at >= 64 && !(at & 3) && n < 48);
        uint32_t cap = config(at);
        if ((cap & 255) == 0x11) msix = at;
        if ((cap & 255) == 5) msi = at;
        at = (cap >> 8) & 255;
    }
    CHECK(msix && ((config(msix) >> 16) & 0xc7ff) == 7);
    if (msi) CHECK(!(config(msi) & 0xf0000));
    for (unsigned i = 0; i <= 5; i++) {
        struct vfio_irq_info irq = {.argsz=sizeof(irq), .index=i};
        if (i == 5) {
            FAILS(ioctl(device, VFIO_DEVICE_GET_IRQ_INFO, &irq), EINVAL);
            break;
        }
        CHECK(!ioctl(device, VFIO_DEVICE_GET_IRQ_INFO, &irq));
        CHECK(irq.count == (i == 2 ? 8u : (unsigned)(i == 1 && msi)));
        CHECK(irq.flags == ((i == 1 || i == 2) ? 9u : 0u));
    }
    CHECK(mmap(NULL, bar.size, RW, MAP_PRIVATE, device, 0) == MAP_FAILED && errno == EINVAL);
    CHECK(mmap(NULL, bar.size+4096, RW, MAP_SHARED, device, 0) == MAP_FAILED && errno == EINVAL);
    CHECK(mmap(NULL, 4096, RW, MAP_SHARED, container, 0) == MAP_FAILED && errno == EINVAL);
    unsigned char *ram = mmap(NULL, dma.size, RW, MAP_SHARED, container, 0);
    CHECK(ram != MAP_FAILED && !ram[0] && !ram[dma.size-1]);
    ram[0] = ram[dma.size-1] = 1;
    CHECK(!munmap(ram, dma.size));
    CHECK(mmap(NULL, 4096, RW, MAP_SHARED_VALIDATE|MAP_SYNC, device, 0) == MAP_FAILED && errno == EOPNOTSUPP);
    volatile uint32_t *regs = mmap(NULL, bar.size, RW, MAP_SHARED_VALIDATE, device, 0);
    CHECK(regs != MAP_FAILED);
    uint32_t table = config(msix+4), pba = config(msix+8), value;
    CHECK(table != pba && !((table | pba) & 4095) && table+4096 <= bar.size && pba+4096 <= bar.size);
    CHECK(!regs[table/4+3] && !regs[pba/4]);
    int a = eventfd(0,0), b = eventfd(0,0);
    CHECK(a >= 0 && b >= 0 && !bind_irqs(0,2,a,b));
    CHECK((config(msix) >> 30) == 2);
    regs[table/4+3] = 1;
    CHECK(pread(device, &value, 4, table+12) == 4 && value == 1);
    CHECK(pwrite(device, &value, 4, pba) == 4 && regs[pba/4] == 1);
    FAILS(pread(device, &value, 4, table+1), EINVAL);
    report("msix=1 unmasked=2 ");
    int path = open("/dev/null", O_PATH);
    CHECK(path >= 0);
    FAILS(bind_irqs(0,2,-1,path), EBADF);
    CHECK(!close(path));
    FAILS(bind_irqs(0,2,-1,group), EINVAL);
    FAILS(bind_irqs(0,2,-1,99999), EBADF);
    report("msix=1 unmasked=2 ");
    CHECK(!bind_irqs(0,1,-1,0));
    report("msix=1 unmasked=1 ");
    CHECK(!bind_irqs(0,1,b,0));
    FAILS(bind_irqs(2,1,a,0), EINVAL);
    // Payload faults precede both unsupported actions and NORESIZE.
    char *edge = mmap(NULL, 8192, RW, MAP_ANONYMOUS | MAP_PRIVATE, -1, 0);
    CHECK(edge != MAP_FAILED && !munmap(edge + 4096, 4096));
    uint32_t *bad = (uint32_t *)(edge + 4096 - 20);
    memcpy(bad, (uint32_t[]){24, VFIO_IRQ_SET_ACTION_TRIGGER | VFIO_IRQ_SET_DATA_EVENTFD, 2, 2, 1}, 20);
    FAILS(ioctl(device, VFIO_DEVICE_SET_IRQS, bad), EFAULT);
    bad[1] = VFIO_IRQ_SET_ACTION_MASK | VFIO_IRQ_SET_DATA_BOOL;
    FAILS(ioctl(device, VFIO_DEVICE_SET_IRQS, bad), EFAULT);
    // Only one accessible byte follows the unaligned two-BOOL header.
    bad[4] = 2;
    memmove(edge+4096-21, bad, 20);
    FAILS(ioctl(device, VFIO_DEVICE_SET_IRQS, edge+4096-21), EFAULT);
    memcpy(edge+4096-16, (uint32_t[]){24,0,0,0}, 16);
    FAILS(ioctl(device, VFIO_DEVICE_GET_INFO, edge+4096-16), EFAULT);
    CHECK(!munmap(edge, 4096));
    report("msix=1 unmasked=2 ");
    uint32_t disable[] = {20, VFIO_IRQ_SET_ACTION_TRIGGER | VFIO_IRQ_SET_DATA_NONE, 2, 0, 0};
    CHECK(!ioctl(device, VFIO_DEVICE_SET_IRQS, disable));
    struct counters before = report("msix=0 unmasked=0 ");
    close(a); close(b);
    int ready[2], go[2];
    CHECK(!pipe(ready) && !pipe(go));
    int pid = fork();
    CHECK(pid >= 0);
    if (!pid) {
        CHECK(!close(ready[0]) && !close(go[1]));
        CHECK(!close(device) && !close(container));
        send_byte(ready[1]);
        receive(go[0]);
        // Parent closed only the device. Its group record lock must survive.
        struct flock lock = {.l_type = F_WRLCK, .l_whence = SEEK_SET};
        CHECK(!fcntl(group, F_GETLK, &lock) && lock.l_type == F_WRLCK && lock.l_pid == getppid());
        CHECK(!close(group));
        CHECK(regs[table/4+3] == 1);
        _exit(0);
    }
    await_ready(pid, ready, go);
    CHECK(!munmap((void *)regs, bar.size) && !close(device));
    FAILS(ioctl(group, VFIO_GROUP_UNSET_CONTAINER), EBUSY);
    FAILS(ioctl(group, VFIO_GROUP_GET_DEVICE_FD, bdf), EBUSY);
    struct counters held = report("state=open ");
    CHECK(held.releases == before.releases && held.flrs == before.flrs);
    send_byte(go[1]);
    CHECK(!close(go[1]));
    reap(pid);
    while (ioctl(group, VFIO_GROUP_UNSET_CONTAINER)) {
        CHECK(errno == EBUSY);
        sched_yield();
    }
    struct counters after = report("state=open bus_master=0 msix=0 unmasked=0 ");
    CHECK(after.releases == before.releases+1 && after.flrs == before.flrs+1);
    FAILS(ioctl(container, DMA_INFO, &dma), EINVAL);
    CHECK(!ioctl(group, VFIO_GROUP_SET_CONTAINER, &container));
    CHECK(!ioctl(container, VFIO_SET_IOMMU, 8));
    CHECK(!ioctl(group, VFIO_GROUP_UNSET_CONTAINER));
    puts("PASS device");
}

static int caps(int restore, unsigned capability) {
    struct __user_cap_header_struct h = {_LINUX_CAPABILITY_VERSION_3, 0};
    struct __user_cap_data_struct d[2] = {0};
    CHECK(!syscall(SYS_capget, &h, d));
    if (restore) d[0].effective |= (1 << CAP_SYS_RAWIO) | (1 << CAP_DAC_OVERRIDE);
    else d[0].effective &= ~(1u << capability);
    return syscall(SYS_capset, &h, d);
}

static int ready[2], go[2];
static char stack[65536] __attribute__((aligned(16)));
static int sharer(void *arg) {
    (void)arg;
    CHECK(!close(ready[0]) && !close(go[1]));
    if (caps(0, CAP_SYS_RAWIO)) return 1;
    send_byte(ready[1]);
    receive(go[0]);
    return 0;
}

static void access_checks(void) {
    setup();
    for (int test = 0; test < 4; test++) {
        int pid = fork();
        CHECK(pid >= 0);
        if (!pid) {
            if (test < 2) {
                if (test) CHECK(!prctl(PR_SET_KEEPCAPS, 1, 0, 0, 0));
                CHECK(!syscall(SYS_setuid, 1000));
                if (test) CHECK(!caps(1, CAP_SYS_RAWIO));
                FAILS(open(CONTAINER, O_RDWR), test ? EPERM : EACCES);
            } else if (test == 3) {
                struct rlimit limit = {4096,4096};
                CHECK(!setrlimit(RLIMIT_MEMLOCK, &limit));
                CHECK(!caps(0, CAP_IPC_LOCK));
                CHECK(mmap(NULL, 8192, RW, MAP_SHARED|MAP_LOCKED, device, 0) == MAP_FAILED && errno == EAGAIN);
                // The first admitted BAR must leave the whole budget available.
                for (int i = 0; i < 2; i++)
                    CHECK(mmap(NULL, 4096, RW, MAP_SHARED|MAP_LOCKED, device, 0) != MAP_FAILED);
                limit.rlim_cur = 0;
                CHECK(!setrlimit(RLIMIT_MEMLOCK, &limit));
                CHECK(mmap(NULL, dma.size, RW, MAP_SHARED|MAP_LOCKED, container, 0) == MAP_FAILED && errno == EINVAL);
                CHECK(mmap(NULL, bar.size, RW, MAP_SHARED|MAP_LOCKED, device, 0) == MAP_FAILED && errno == EPERM);
            } else {
                CHECK(!caps(0, CAP_SYS_RAWIO));
                FAILS(open(CONTAINER, O_RDWR), EPERM);
                FAILS(ioctl(container, VFIO_GET_API_VERSION), EPERM);
                FAILS(ioctl(group, VFIO_GROUP_GET_STATUS, NULL), EPERM);
                FAILS(ioctl(device, VFIO_DEVICE_GET_INFO, NULL), EPERM);
                int on = 1;
                FAILS(ioctl(device, FIONBIO, &on), EPERM);
                FAILS(ioctl(device, FIONCLEX), EPERM);
                CHECK(mmap(NULL, bar.size, RW, MAP_SHARED, device, 0) == MAP_FAILED && errno == EPERM);
                CHECK(mmap(NULL, dma.size, RW, MAP_SHARED, container, 0) == MAP_FAILED && errno == EPERM);
                int word = 0;
                FAILS(pread(device, &word, 4, CONFIG), EPERM);
                FAILS(pwrite(device, &word, 4, CONFIG), EPERM);
                FAILS(syscall(SYS_pread64, device, &word, 4, -1L), EPERM);
                FAILS(syscall(SYS_pwrite64, device, &word, 4, -1L), EPERM);
                FAILS(syscall(SYS_mmap, NULL, bar.size, RW, MAP_SHARED, device, 1L), EPERM);
            }
            _exit(0);
        }
        reap(pid);
    }
    CHECK(!pipe(ready) && !pipe(go));
    int pid = clone(sharer, stack+sizeof(stack), CLONE_VM|SIGCHLD, NULL);
    CHECK(pid > 0);
    await_ready(pid, ready, go);
    CHECK(mmap(NULL, bar.size, RW, MAP_SHARED, device, 0) == MAP_FAILED && errno == EPERM);
    send_byte(go[1]);
    CHECK(!close(go[1]));
    reap(pid);
    void *map = mmap(NULL, bar.size, RW, MAP_SHARED, device, 0);
    CHECK(map != MAP_FAILED);
    FAILS(caps(0, CAP_SYS_RAWIO), EPERM);
    FAILS(syscall(SYS_setuid, 1000), EPERM);
    FAILS(syscall(SYS_setresuid, -1, 1000, -1), EPERM);
    FAILS(syscall(SYS_setreuid, -1, 1000), EPERM);
    FAILS(syscall(SYS_setfsuid, 1000), EPERM);
    FAILS(unshare(CLONE_NEWUSER), EPERM);
    FAILS(clone(sharer, stack+sizeof(stack), CLONE_NEWUSER|SIGCHLD, NULL), EPERM);
    FAILS(clone(sharer, stack+sizeof(stack), CLONE_VM|CLONE_NEWUSER|SIGCHLD, NULL), EPERM);
    int ns = open("/proc/self/ns/user", O_RDONLY);
    CHECK(ns >= 0);
    FAILS(syscall(SYS_setns, ns, CLONE_NEWUSER), EPERM);
    int pair[2];
    CHECK(!socketpair(AF_UNIX, SOCK_STREAM, 0, pair));
    struct iovec iov = {(void *)"x", 1};
    union { struct cmsghdr align; char data[CMSG_SPACE(sizeof(int))]; } control = {0};
    struct msghdr msg = {.msg_iov=&iov, .msg_iovlen=1, .msg_control=control.data, .msg_controllen=sizeof(control)};
    struct cmsghdr *cm = CMSG_FIRSTHDR(&msg);
    cm->cmsg_level = SOL_SOCKET;
    cm->cmsg_type = SCM_RIGHTS;
    cm->cmsg_len = CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(cm), &device, sizeof(device));
    FAILS(sendmsg(pair[0], &msg, 0), EPERM);
    int files[] = {container, group, device};
    for (int i = 0; i < 3; i++) {
        int d = dup(files[i]);
        CHECK(d >= 0 && dup2(d, 40+i) == 40+i);
        CHECK(!fcntl(40+i, F_SETFD, 0) && !ioctl(40+i, FIONCLEX));
    }
    puts("PASS access");
    execl("/opt/lkl/vfio-probe", "vfio-probe", "exec", NULL);
    CHECK(0);
}

int main(int argc, char **argv) {
    setbuf(stdout, NULL);
    CHECK(argc >= 2);
    if (!strcmp(argv[1], "exec")) {
        for (int i = 40; i < 43; i++) FAILS(fcntl(i, F_GETFD), EBADF);
        puts("PASS exec");
    } else if (!strcmp(argv[1], "sandbox")) {
        DIR *dir = opendir("/dev");
        CHECK(dir);
        struct dirent *de;
        errno = 0;
        while ((de = readdir(dir))) CHECK(strcmp(de->d_name, "vfio"));
        CHECK(!errno);
        FAILS(open("/dev/vfio", O_RDONLY), ENOENT);
        FAILS(open(CONTAINER, O_RDWR), ENOENT);
        puts("PASS sandbox");
    } else if (!strcmp(argv[1], "full")) {
        // The boot devfs omits full. Mount a second view to obtain 1:7
        // without hiding the VFIO nodes required by the new image.
        CHECK(argc > 2 && !mkdir("/tmp/dev", 0755));
        CHECK(!mount("none", "/tmp/dev", "devfs", 0, "nodes=full"));
        int full = open("/tmp/dev/full", O_WRONLY);
        CHECK(full >= 0 && dup2(full, 1) == 1);
        fprintf(stderr, "stdout on full\n");
        execv(argv[2], &argv[2]);
        CHECK(0);
    } else {
        CHECK(argc == 3);
        bdf = argv[2];
        if (!strcmp(argv[1], "device")) probe();
        else if (!strcmp(argv[1], "access")) access_checks();
        else CHECK(0);
    }
    return 0;
}
