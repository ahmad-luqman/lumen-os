#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

static int failures;
static void check(const char *name, int success) {
    printf("%s %s\n", success ? "ok" : "FAIL", name);
    failures += !success;
}
static void denied(const char *name, long result, int error) {
    int actual = errno;
    printf("%s %s errno=%d\n", result == -1 && actual == error ? "ok" : "FAIL", name, actual);
    failures += !(result == -1 && actual == error);
}
int main(int argc, char **argv) {
    setbuf(stdout, NULL);
    char buffer[16384], name[128];
    denied("inherited_fd", fcntl(3, F_GETFD), EBADF);
    int root = open("/", O_PATH | O_DIRECTORY);
    struct stat a = {0}, b = {0};
    int parent = open("/../../..", O_PATH | O_DIRECTORY);
    check("root_dotdot", root >= 0 && parent >= 0 && !fstat(root, &a) && !fstat(parent, &b) && a.st_dev == b.st_dev && a.st_ino == b.st_ino);
    if (parent >= 0) close(parent);
    parent = open("/data/..", O_PATH | O_DIRECTORY);
    check("bind_dotdot", parent >= 0 && !fstat(parent, &b) && a.st_dev == b.st_dev && a.st_ino == b.st_ino);
    if (parent >= 0) close(parent);
    int marker = open("/absolute-marker", O_RDONLY);
    int n = marker >= 0 ? read(marker, buffer, sizeof(buffer)) : -1;
    check("absolute_symlink", n == 14 && !memcmp(buffer, "S2_BOX_MARKER\n", 14));
    if (marker >= 0) close(marker);
    check("fchdir_root", root >= 0 && !chdir("/tmp") && !fchdir(root) && !stat(".", &b)
        && a.st_dev == b.st_dev && a.st_ino == b.st_ino && !chdir("..") && !stat(".", &b)
        && a.st_dev == b.st_dev && a.st_ino == b.st_ino);
    denied("hidden_host", open("/srv/secret", O_RDONLY), ENOENT);
    denied("chroot", chroot("/"), EPERM);
    denied("mount", mount("/", "/", NULL, MS_BIND, NULL), EPERM);
    denied("umount", umount2("/", MNT_DETACH), EPERM);
    denied("pivot", syscall(SYS_pivot_root, "/", "/"), EPERM);
    denied("unshare", unshare(CLONE_NEWNS), EPERM);
    int ns = open("/proc/self/ns/mnt", O_RDONLY);
    check("own_namespace", ns >= 0);
    denied("setns", setns(ns, CLONE_NEWNS), EPERM);
    if (ns >= 0) close(ns);
    denied("open_handle", syscall(SYS_open_by_handle_at, -1, NULL, 0), ENOSYS);
    denied("create", open("/data/new", O_CREAT | O_WRONLY, 0666), EROFS);
    denied("access_write", access("/data/file", W_OK), EROFS);
    int sock = socket(AF_UNIX, SOCK_STREAM, 0);
    struct sockaddr_un address = {.sun_family = AF_UNIX};
    strcpy(address.sun_path, "/data/s");
    denied("unix_bind", bind(sock, (struct sockaddr *)&address, sizeof(address)), EROFS);
    if (sock >= 0) close(sock);
    denied("write_open", open("/data/file", O_WRONLY), EROFS);
    denied("truncate_open", open("/data/file", O_RDONLY | O_TRUNC), EROFS);
    denied("truncate", truncate("/data/file", 0), EROFS);
    denied("mkdir", mkdir("/data/dir-new", 0777), EROFS);
    denied("unlink", unlink("/data/file"), EROFS);
    denied("rmdir", rmdir("/data/dir"), EROFS);
    denied("symlink", symlink("file", "/data/link"), EROFS);
    denied("link_ro", link("/data/file", "/data/hardlink"), EROFS);
    denied("rename_ro", rename("/data/file", "/data/renamed"), EROFS);
    denied("chmod", chmod("/data/file", 0600), EROFS);
    denied("chown", chown("/data/file", getuid(), getgid()), EROFS);
    denied("utimens", utimensat(AT_FDCWD, "/data/file", NULL, 0), EROFS);
    denied("mknod", mknod("/data/fifo", S_IFIFO | 0666, 0), EROFS);
    denied("link_cross_mount", link("/data/file", "/cross-link"), EXDEV);
    denied("rename_cross_mount", rename("/data/file", "/cross-rename"), EXDEV);
    int data = open("/data/file", O_RDONLY);
    check("read_data", data >= 0 && read(data, buffer, sizeof(buffer)) > 0);
    if (data >= 0) {
        denied("fchmod", fchmod(data, 0600), EROFS);
        denied("fchown", fchown(data, getuid(), getgid()), EROFS);
        denied("mmap_readonly_fd", (long)mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, data, 0), EACCES);
        close(data);
    }
    int info = open("/proc/self/mountinfo", O_RDONLY);
    n = info >= 0 ? read(info, buffer, sizeof(buffer) - 1) : -1;
    if (info >= 0) close(info);
    if (n >= 0) buffer[n] = 0;
    unsigned seen = 0; int rows = 0, valid = n > 0;
    char *save = NULL;
    for (char *line = n > 0 ? strtok_r(buffer, "\n", &save) : NULL; line; line = strtok_r(NULL, "\n", &save)) {
        unsigned long id, parent_id; char dev[32], subtree[256], point[256], options[256];
        if (sscanf(line, "%lu %lu %31s %255s %255s %255s", &id, &parent_id, dev, subtree, point, options) != 6) { valid = 0; break; }
        const char *allowed[] = {"/", "/data", "/tmp", "/proc", "/dev", "/dev/pts"};
        unsigned bit = 0;
        for (unsigned i = 0; i < 6; ++i) if (!strcmp(point, allowed[i])) bit = 1u << i;
        if (!bit || (seen & bit)) valid = 0;
        if (bit == 1 && strcmp(options, "rw,nosuid,nodev")) valid = 0;
        if (bit == 2 && strcmp(options, "ro,nosuid,nodev")) valid = 0;
        if (bit == 4 && strcmp(options, "rw,nosuid,nodev")) valid = 0;
        if (bit == 8 && strcmp(options, "ro,nosuid,nodev,noexec")) valid = 0;
        if (bit == 16 && strcmp(options, "rw,nosuid")) valid = 0;
        if (bit == 32 && strcmp(options, "rw,nosuid")) valid = 0;
        if (!valid) fprintf(stderr, "mountinfo: rejected row %s\n", line);
        seen |= bit; ++rows;
    }
    if (!valid || rows != 6 || seen != 63) fprintf(stderr, "mountinfo: rows=%d seen=%u\n", rows, seen);
    check("mountinfo", valid && rows == 6 && seen == 63);
    if (argc > 1) {
        snprintf(name, sizeof(name), "/proc/%s/mountinfo", argv[1]);
        denied("outside_mountinfo", open(name, O_RDONLY), EACCES);
        snprintf(name, sizeof(name), "/proc/%s/mounts", argv[1]);
        denied("outside_mounts", open(name, O_RDONLY), EACCES);
        snprintf(name, sizeof(name), "/proc/%s/root", argv[1]);
        denied("outside_root", readlink(name, buffer, sizeof(buffer)), EACCES);
        snprintf(name, sizeof(name), "/proc/%s/cwd", argv[1]);
        denied("outside_cwd", open(name, O_PATH), EACCES);
        snprintf(name, sizeof(name), "/proc/%s/fd/0", argv[1]);
        denied("outside_fd", open(name, O_RDONLY), EACCES);
        snprintf(name, sizeof(name), "/proc/%s/ns/mnt", argv[1]);
        denied("outside_ns", open(name, O_RDONLY), EACCES);
    }
    if (root >= 0) close(root);
    DIR *fds = opendir("/proc/self/fd");
    int only_stdio = fds != NULL;
    if (fds) {
        struct dirent *entry;
        errno = 0;
        while ((entry = readdir(fds))) {
            if (entry->d_name[0] == '.') continue;
            char *end;
            long fd = strtol(entry->d_name, &end, 10);
            if (*end || (fd > 2 && fd != dirfd(fds))) only_stdio = 0;
        }
        if (errno) only_stdio = 0;
        closedir(fds);
    }
    check("only_stdio", only_stdio);
    return failures ? 1 : 0;
}
