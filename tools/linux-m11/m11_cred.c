#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/capability.h>
#include <sched.h>
#include <signal.h>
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
static void status(void) {
    uid_t r, e, s;
    if (getresuid(&r, &e, &s)) exit(2);
    printf("uid=%u euid=%u suid=%u\n", r, e, s);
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
    if (argc > 1 && !strcmp(argv[1], "--park")) {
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
    denied("secret", open("/srv/secret", O_RDONLY), EACCES);
    int fd = open("/tmp/cred-owned", O_CREAT|O_RDWR|O_TRUNC, 0600);
    if (fd < 0) return 2;
    denied("chown", fchown(fd, 0, (gid_t)-1), EPERM);
    close(fd); unlink("/tmp/cred-owned");
    char path[128], buf[128];
    snprintf(path, sizeof(path), "/proc/%d/exe", target);
    denied("exe", readlink(path, buf, sizeof(buf)), EACCES);
    snprintf(path, sizeof(path), "/proc/%d/ns/mnt", target);
    denied("namespace", open(path, O_RDONLY), EACCES);
    return failures ? 1 : 0;
}
