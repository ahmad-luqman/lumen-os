/* #583: measurement only. Each mode runs in a fresh disposable guest.
 * MM_SCALE lines are JSON; ns are monotonic elapsed time, never
 * pass/fail ceilings. MemFree deltas include all kernel allocation, not just PTs.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <sched.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define PAGE 4096UL
#define MIB (1024UL * 1024)
#define GIB (1024UL * MIB)

static uint64_t now(void) {
    struct timespec t;
    if (clock_gettime(CLOCK_MONOTONIC, &t)) exit(2);
    return (uint64_t)t.tv_sec * 1000000000 + t.tv_nsec;
}

static unsigned long long since(uint64_t start) {
    return (unsigned long long)(now() - start);
}

static _Noreturn void fail(const char *metric) {
    printf("MM_SCALE {\"metric\":\"%s\",\"errno\":%d,\"complete\":false}\n", metric, errno);
    exit(10);
}

static void number_or_null(long value) {
    if (value < 0) fputs("null", stdout);
    else printf("%ld", value);
}

static void snapshot(const char *phase, size_t progress) {
    FILE *f = fopen("/proc/meminfo", "r");
    int error = f ? 0 : errno;
    long free_kb = -1, cached_kb = -1, available_kb = -1;
    char line[256];
    if (f) {
        while (fgets(line, sizeof line, f)) {
            if (sscanf(line, "MemFree: %ld kB", &free_kb) == 1) continue;
            if (sscanf(line, "Cached: %ld kB", &cached_kb) == 1) continue;
            if (sscanf(line, "MemAvailable: %ld kB", &available_kb) == 1) continue;
        }
        fclose(f);
    }
    printf("MM_SCALE {\"metric\":\"memory\",\"phase\":\"%s\",\"progress_bytes\":", phase);
    if (progress) printf("%zu", progress);
    else fputs("null", stdout);
    printf(",\"errno\":%d,\"free_kb\":", error);
    number_or_null(free_kb);
    fputs(",\"cached_kb\":", stdout);
    number_or_null(cached_kb);
    fputs(",\"available_kb\":", stdout);
    number_or_null(available_kb);
    puts("}");
}

static void sparse(size_t length) {
    snapshot("before_reserve", 0);
    uint64_t start = now();
    char *p = mmap(NULL, length, PROT_NONE,
                   MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
    int error = p == MAP_FAILED ? errno : 0;
    printf("MM_SCALE {\"metric\":\"reserve\",\"bytes\":%zu,\"errno\":%d,"
           "\"complete\":%s,\"ns\":%llu}\n", length, error, error ? "false" : "true", since(start));
    if (error) return;
    snapshot("after_reserve", 0);
    start = now();
    size_t touched = 0;
    /* Scatter timing includes 64 mprotect calls as well as the faults. */
    for (size_t i = 0; i < 64; i++) {
        volatile char *page = p + (length / PAGE * i / 64) * PAGE;
        if (mprotect((void *)page, PAGE, PROT_READ | PROT_WRITE)) {
            error = errno;
            break;
        }
        *page = (char)i;
        if (*page != (char)i) exit(3);
        touched++;
    }
    printf("MM_SCALE {\"metric\":\"scatter\",\"pages\":%zu,\"errno\":%d,"
           "\"complete\":%s,\"ns\":%llu}\n", touched, error, error ? "false" : "true", since(start));
    snapshot("after_touch", 0);
    if (munmap(p, length)) fail("sparse_cleanup");
}

static void vmas(void) {
    const size_t counts[] = {1, 128, 1024, 4096, 8192};
    for (size_t n = 0; n < sizeof counts / sizeof counts[0]; n++) {
        size_t count = counts[n], made = 0;
        char *p = mmap(NULL, count * 2 * PAGE, PROT_NONE,
                      MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (p == MAP_FAILED) {
            fail("vma_setup");
        }
        uint64_t start = now();
        int error = 0;
        /* vmas_intended assumes no merging of alternating protections. */
        for (; made < count; made++) {
            if (mprotect(p + made * 2 * PAGE, PAGE, PROT_READ | PROT_WRITE)) {
                error = errno;
                break;
            }
        }
        uint64_t setup_ns = since(start);
        if (error) {
            errno = error;
            fail("vma_setup");
        }
        start = now();
        for (size_t i = 0; i < made; i++) {
            size_t index = (i * 4051) % made;
            *(volatile char *)(p + index * 2 * PAGE) = 1;
        }
        printf("MM_SCALE {\"metric\":\"vma_fault_lookup\",\"vmas_intended\":%zu,"
               "\"faults\":%zu,\"setup_ns\":%llu,\"fault_ns\":%llu,\"errno\":%d}\n",
               made * 2, made, (unsigned long long)setup_ns,
               since(start), error);
        /* Includes fault handling and allocation, not a pure tree microbenchmark. */
        if (munmap(p, count * 2 * PAGE)) {
            fail("vma_cleanup");
        }
    }
}

static atomic_int ready, stop_readers;
static atomic_int affinity_error;
static volatile unsigned char *jit_page;
static int pin(int cpu) {
    cpu_set_t mask;
    CPU_ZERO(&mask);
    CPU_SET(cpu, &mask);
    return sched_setaffinity(0, sizeof mask, &mask);
}
static void *reader(void *arg) {
    if (pin((int)(intptr_t)arg)) atomic_store(&affinity_error, errno);
    (void)*jit_page;
    atomic_fetch_add(&ready, 1);
    while (!atomic_load(&stop_readers)) {
        (void)*jit_page; /* Read is legal in both RW and RX; keep the TLB populated. */
    }
    return NULL;
}
static void churn(void) {
    jit_page = mmap(NULL, PAGE, PROT_READ | PROT_WRITE,
                    MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (jit_page == MAP_FAILED) {
        fail("churn_setup");
    }
    *jit_page = 0xc3;
    const int cpu_counts[] = {1, 4};
    for (size_t c = 0; c < sizeof cpu_counts / sizeof cpu_counts[0]; c++) {
        int cpus = cpu_counts[c];
        atomic_store(&affinity_error, 0);
        atomic_store(&ready, 0);
        if (pin(0)) atomic_store(&affinity_error, errno);
        atomic_store(&stop_readers, 0);
        pthread_t threads[3];
        int created = 0, error = 0;
        if (cpus == 4) {
            for (int i = 1; i < 4; i++) {
                error = pthread_create(&threads[created], NULL, reader, (void *)(intptr_t)i);
                if (error) break;
                created++;
            }
            while (atomic_load(&ready) != created) sched_yield();
        }
        uint64_t start = now();
        size_t flips = 0;
        const int protections[] = {PROT_READ | PROT_EXEC, PROT_READ | PROT_WRITE};
        for (size_t i = 0; !error && i < 1000; i++) {
            for (size_t direction = 0; direction < 2; direction++) {
                if (mprotect((void *)jit_page, PAGE, protections[direction])) {
                    error = errno;
                    break;
                }
                flips++;
            }
        }
        uint64_t ns = since(start);
        atomic_store(&stop_readers, 1);
        for (int i = 0; i < created; i++) pthread_join(threads[i], NULL);
        printf("MM_SCALE {\"metric\":\"mprotect\",\"cpus_requested\":%d,\"readers\":%d,"
               "\"flips\":%zu,\"ns\":%llu,\"complete\":%s,\"flips_per_second\":",
               cpus, created, flips, (unsigned long long)ns, (error || atomic_load(&affinity_error)) ? "false" : "true");
        if (flips && ns) printf("%.3f", flips * 1e9 / ns);
        else fputs("null", stdout);
        fputs(",\"ns_per_flip\":", stdout);
        if (flips) printf("%.3f", (double)ns / flips);
        else fputs("null", stdout);
        printf(",\"errno\":%d,\"affinity_errno\":%d}\n", error, atomic_load(&affinity_error));
    }
    if (munmap((void *)jit_page, PAGE)) fail("churn_cleanup");
}

static void cache(void) {
    int fd = open("/mm-scale-data", O_RDONLY);
    if (fd < 0) {
        fail("cache_open");
    }
    static unsigned char buf[64 * 1024];
    size_t total = 0;
    int error = 0;
    snapshot("before_read", 0);
    uint64_t start = now();
    for (;;) {
        ssize_t n = read(fd, buf, sizeof buf);
        if (n < 0) { error = errno; break; }
        if (!n) break;
        /* Every byte was staged nonzero; holes must not masquerade as cache I/O. */
        for (ssize_t i = 0; i < n; i++) if (buf[i] != 0x5a) exit(4);
        total += (size_t)n;
        if (total % (256 * MIB) == 0) {
            printf("MM_SCALE {\"metric\":\"cache_progress\",\"bytes\":%zu}\n", total);
            snapshot("reading", total);
        }
    }
    printf("MM_SCALE {\"metric\":\"cache_read\",\"bytes\":%zu,\"errno\":%d,"
           "\"complete\":%s,\"ns\":%llu}\n", total, error, error ? "false" : "true", since(start));
    snapshot("after_read", total);
    close(fd);
}

static void big_fork(void) {
    volatile char *p = mmap(NULL, GIB, PROT_READ | PROT_WRITE,
                           MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED) {
        fail("rss_setup");
    }
    snapshot("before_rss", 0);
    uint64_t start = now();
    for (size_t i = 0; i < GIB; i += PAGE) p[i] = 1;
    printf("MM_SCALE {\"metric\":\"rss_populate\",\"bytes\":%lu,\"ns\":%llu}\n",
           GIB, since(start));
    snapshot("before_fork", 0);
    int gate[2];
    if (pipe(gate)) exit(5);
    start = now();
    pid_t child = fork();
    if (child < 0) fail("fork");
    int error = 0;
    if (!child) {
        close(gate[1]);
        char go;
        if (read(gate[0], &go, 1) != 1) _exit(6);
        close(gate[0]);
        execl("/mm-scale", "/mm-scale", "exec_child", (char *)NULL);
        _exit(7);
    }
    printf("MM_SCALE {\"metric\":\"fork\",\"ns\":%llu,\"errno\":%d}\n",
           since(start), error);
    if (child > 0) {
        snapshot("child_alive_before_exec", 0);
        close(gate[0]);
        start = now();
        if (write(gate[1], "x", 1) != 1) exit(8);
        close(gate[1]);
        int status;
        if (waitpid(child, &status, 0) != child) exit(9);
        int clean = WIFEXITED(status) && WEXITSTATUS(status) == 0;
        printf("MM_SCALE {\"metric\":\"exec_wait\",\"ns\":%llu,\"wait_status\":%d,"
               "\"errno\":0,\"complete\":%s,\"exit_code\":",
               since(start), status, clean ? "true" : "false");
        if (WIFEXITED(status)) printf("%d", WEXITSTATUS(status));
        else fputs("null", stdout);
        fputs(",\"signal\":", stdout);
        if (WIFSIGNALED(status)) printf("%d", WTERMSIG(status));
        else fputs("null", stdout);
        puts("}");
        if (!clean) exit(11);
        snapshot("after_child_exit", 0);
    } else { close(gate[0]); close(gate[1]); }
    if (munmap((void *)p, GIB)) fail("rss_cleanup");
}

int main(int argc, char **argv) {
    setvbuf(stdout, NULL, _IONBF, 0);
    if (argc < 2) return 1;
    if (!strcmp(argv[1], "exec_child")) {
        puts("MM_SCALE {\"metric\":\"exec_child\",\"errno\":0}");
        return 0;
    }
    printf("MM_SCALE {\"metric\":\"start\",\"mode\":\"%s\",\"pid\":%d,\"bytes\":", argv[1], (int)getpid());
    if (argc == 3) printf("%llu", strtoull(argv[2], NULL, 10));
    else fputs("null", stdout);
    puts("}");
    if (!strcmp(argv[1], "sparse") && argc == 3) sparse(strtoull(argv[2], NULL, 10));
    else if (!strcmp(argv[1], "vmas")) vmas();
    else if (!strcmp(argv[1], "churn")) churn();
    else if (!strcmp(argv[1], "cache")) cache();
    else if (!strcmp(argv[1], "fork")) big_fork();
    else return 1;
    puts("MM_SCALE {\"metric\":\"done\"}");
    return 0;
}
