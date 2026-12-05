#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/capability.h>
#include <sched.h>
#include <signal.h>
#include <netinet/in.h>
#include <sys/auxv.h>
#include <sys/inotify.h>
#include <sys/ioctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <unistd.h>

static int failures;
static void denied(const char *name, long result, int expected) {
    int error = errno;
    printf("%s %s errno=%d\n", result == -1 && error == expected ? "ok" : "FAIL", name, error);
    failures += !(result == -1 && error == expected);
}
static void checked(const char *name, int condition) {
    printf("%s %s errno=0\n", condition ? "ok" : "FAIL", name);
    failures += !condition;
}
static void status(void) {
    uid_t r, e, s;
    if (getresuid(&r, &e, &s)) exit(2);
    printf("uid=%u euid=%u suid=%u\n", r, e, s);
    printf("secure=%lu dumpable=%d\n", getauxval(AT_SECURE), prctl(PR_GET_DUMPABLE));
    FILE *f = fopen("/proc/self/status", "r");
    if (!f) exit(2);
    char line[256];
    while (fgets(line, sizeof(line), f)) {
        if (!strncmp(line, "Cap", 3) || !strncmp(line, "NoNewPrivs:", 11) || !strncmp(line, "Uid:", 4)) fputs(line, stdout);
    }
    fclose(f);
}
int main(int argc, char **argv) {
    setbuf(stdout, NULL);
    if (argc > 1 && (!strcmp(argv[1], "--park") || !strcmp(argv[1], "--park-user"))) {
        if (!strcmp(argv[1], "--park-user")) {
            if (setgid(1000) || setuid(1000)) return 2;
        } else {
            mkdir("/root", 0700);
            mkdir("/cred-fixtures", 01777);
            if (chmod("/cred-fixtures", 01777)) return 2;
            int x = open("/root/x", O_CREAT|O_WRONLY, 0644);
            int sticky = open("/cred-fixtures/cred-sticky", O_CREAT|O_WRONLY, 0644);
            if (x < 0 || sticky < 0) return 2;
            close(x); close(sticky);
            mkdir("/cred-fixtures/cred-sgid", 0777);
            if (chown("/cred-fixtures/cred-sgid", 0, 42) || chmod("/cred-fixtures/cred-sgid", 02777)) return 2;
            int sock = socket(AF_UNIX, SOCK_STREAM, 0);
            struct sockaddr_un un = {.sun_family = AF_UNIX};
            strcpy(un.sun_path, "/cred-fixtures/cred-socket");
            unlink(un.sun_path);
            if (sock < 0 || bind(sock, (void *)&un, sizeof(un)) || chmod(un.sun_path, 0600) || listen(sock, 1)) return 2;
        }
        int p[2];
        if (pipe(p)) return 2;
        pid_t pid = fork();
        if (pid < 0) return 2;
        if (pid) { close(p[1]); char c; if (read(p[0], &c, 1) != 1) return 2; return 0; }
        close(p[0]);
        if (setsid() < 0) return 2;
        printf("ready %d\n", getpid());
        if (write(p[1], "x", 1) != 1) return 2;
        close(p[1]);
        for (;;) pause();
    }
    if (argc >= 5 && !strcmp(argv[1], "--as") && !strcmp(argv[3], "--")) {
        uid_t uid = (uid_t)strtoul(argv[2], NULL, 10);
        if (setresuid(uid, uid, uid)) return 2;
        execv(argv[4], &argv[4]);
        perror("execv"); return 2;
    }
    if (argc > 1 && !strcmp(argv[1], "--exec-self")) {
        execl("/usr/local/bin/m11_cred", "m11_cred", "--status", NULL);
        return 2;
    }
    status();
    if (argc < 3 || strcmp(argv[1], "--probe")) return 0;
    pid_t target = (pid_t)strtol(argv[2], NULL, 10);
    struct __user_cap_header_struct h = {_LINUX_CAPABILITY_VERSION_3, 0};
    struct __user_cap_data_struct caps[2] = {{0}};
    if (syscall(SYS_capget, &h, caps)) return 2;
    caps[0].permitted |= 1;
    denied("capset", syscall(SYS_capset, &h, caps), EPERM);
    denied("setuid", setuid(0), EPERM);
    denied("kill", kill(target, 0), EPERM);
    denied("tkill", syscall(SYS_tkill, target, 0), EPERM);
    denied("groupkill", kill(-target, 0), EPERM);
    denied("secret", open("/srv/secret", O_RDONLY), EACCES);
    denied("search", open("/root/x", O_RDONLY), EACCES);
    denied("create_search", open("/root/x", O_RDONLY|O_CREAT, 0644), EACCES);
    denied("create", open("/etc/cred-x", O_CREAT|O_WRONLY, 0644), EACCES);
    denied("mkdir", mkdir("/etc/cred-d", 0755), EACCES);
    denied("unlink", unlink("/etc/passwd"), EACCES);
    denied("rdwr", open("/etc/passwd", O_RDWR), EACCES);
    denied("truncate", truncate("/etc/passwd", 0), EACCES);
    denied("otrunc", open("/etc/passwd", O_RDONLY|O_TRUNC), EACCES);
    denied("faccessat", faccessat(AT_FDCWD, "/etc/passwd", W_OK, 0), EACCES);
    denied("sticky", unlink("/cred-fixtures/cred-sticky"), EPERM);
    struct timespec times[2] = {{1, 0}, {1, 0}};
    denied("utimensat", utimensat(AT_FDCWD, "/etc/passwd", times, 0), EPERM);
    denied("priority", setpriority(PRIO_PROCESS, target, 1), EPERM);
    struct sched_param param = {0};
    /* musl's public wrappers are ENOSYS stubs; exercise the kernel syscalls. */
    denied("setscheduler", syscall(SYS_sched_setscheduler, target, SCHED_OTHER, &param), EPERM);
    denied("setparam", syscall(SYS_sched_setparam, target, &param), EPERM);
    cpu_set_t mask; CPU_ZERO(&mask); CPU_SET(0, &mask);
    denied("affinity", sched_setaffinity(target, sizeof(mask), &mask), EPERM);
    int sock = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in address = {.sin_family = AF_INET, .sin_port = htons(80), .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    if (sock < 0) return 2;
    denied("bind", bind(sock, (void *)&address, sizeof(address)), EACCES);
    close(sock);
    denied("raw", socket(AF_INET, SOCK_RAW, IPPROTO_ICMP), EPERM);
    sock = socket(AF_UNIX, SOCK_STREAM, 0);
    struct sockaddr_un un = {.sun_family = AF_UNIX};
    strcpy(un.sun_path, "/cred-fixtures/cred-socket");
    if (sock < 0) return 2;
    denied("unix", connect(sock, (void *)&un, sizeof(un)), EACCES);
    close(sock);
    void *head; size_t len;
    denied("robust", syscall(SYS_get_robust_list, target, &head, &len), EPERM);
    int ino = inotify_init1(IN_CLOEXEC);
    if (ino < 0) return 2;
    denied("inotify", inotify_add_watch(ino, "/srv/secret", IN_ACCESS), EACCES);
    close(ino);
    pid_t tty_child = fork();
    if (tty_child < 0) return 2;
    if (!tty_child) {
        int master = posix_openpt(O_RDWR|O_NOCTTY);
        if (master < 0 || grantpt(master) || unlockpt(master) || setsid() < 0) _exit(2);
        int slave = open(ptsname(master), O_RDWR|O_NOCTTY);
        if (slave < 0) _exit(2);
        int ok = ioctl(slave, TIOCSCTTY, 1) == 0;
        signal(SIGHUP, SIG_IGN);
        close(slave); close(master);
        _exit(ok ? 0 : 1);
    }
    int tty_status;
    checked("tiocsctty", waitpid(tty_child, &tty_status, 0) == tty_child && tty_status == 0);
    int fd = open("/tmp/cred-owned", O_CREAT|O_RDWR|O_TRUNC, 0600);
    if (fd < 0) return 2;
    struct stat st;
    checked("owner", fstat(fd, &st) == 0 && st.st_uid == getuid());
    // A creator owns its file but cannot retain SGID for an unrelated group.
    denied("chown", fchown(fd, 0, (gid_t)-1), EPERM);
    int groupfd = open("/cred-fixtures/cred-sgid/x", O_CREAT|O_RDWR, 0600);
    if (groupfd < 0) return 2;
    checked("chmod_sgid", fchmod(groupfd, 02755) == 0 && fstat(groupfd, &st) == 0 && !(st.st_mode & S_ISGID));
    close(groupfd); unlink("/cred-fixtures/cred-sgid/x");
    close(fd); unlink("/tmp/cred-owned");
    char path[128], buf[128];
    snprintf(path, sizeof(path), "/proc/%d/exe", target);
    denied("exe", readlink(path, buf, sizeof(buf)), EACCES);
    snprintf(path, sizeof(path), "/proc/%d/ns/mnt", target);
    denied("namespace", open(path, O_RDONLY), EACCES);
    snprintf(path, sizeof(path), "/proc/%d/fd", target);
    denied("procfd", open(path, O_RDONLY|O_DIRECTORY), EACCES);
    snprintf(path, sizeof(path), "/proc/%d/maps", target);
    denied("maps", open(path, O_RDONLY), EACCES);
    return failures ? 1 : 0;
}
