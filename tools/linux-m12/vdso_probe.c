#define _GNU_SOURCE
/* Zig release optimization defines NDEBUG; probe checks must stay live. */
#undef NDEBUG
#include <assert.h>
#include <elf.h>
#include <errno.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/auxv.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

/* Resolve both libc discovery paths, including version definitions. */
static uintptr_t base;
static const Elf64_Sym *syms;
static const char *strings;
static const uint32_t *hash, *gnu;
static const uint16_t *versions;
static const Elf64_Verdef *defs;

static int matches(unsigned i, const char *name) {
    const Elf64_Sym *s = &syms[i];
    if (!s->st_shndx || strcmp(strings + s->st_name, name)) return 0;
    assert(ELF64_ST_BIND(s->st_info) == STB_GLOBAL || ELF64_ST_BIND(s->st_info) == STB_WEAK);
    const Elf64_Verdef *d = defs;
    for (;;) {
        if (!(d->vd_flags & VER_FLG_BASE) && d->vd_ndx == (versions[i] & 0x7fff)) break;
        assert(d->vd_next);
        d = (const void *)((const char *)d + d->vd_next);
    }
    const Elf64_Verdaux *a = (const void *)((const char *)d + d->vd_aux);
    assert(d->vd_hash == 0x03ae75f6 && !strcmp(strings + a->vda_name, "LINUX_2.6"));
    return 1;
}

static void *resolve(const char *name) {
    uintptr_t sysv = 0, gnures = 0;
    /* musl uses DT_HASH's symbol count, rather than its buckets. */
    for (unsigned i = 0; i < hash[1]; ++i)
        if (matches(i, name)) sysv = base + syms[i].st_value;
    uint32_t h = 5381;
    for (const unsigned char *p = (const void *)name; *p; ++p) h = h * 33 + *p;
    const uint32_t *bucket = gnu + 4 + 2 * gnu[2];
    const uint32_t *chain = bucket + gnu[0];
    unsigned i = bucket[h % gnu[0]];
    if (i >= gnu[1]) {
        for (;;) {
            uint32_t c = chain[i - gnu[1]];
            if ((c | 1) == (h | 1) && matches(i, name)) gnures = base + syms[i].st_value;
            if (c & 1) break;
            ++i;
        }
    }
    assert(sysv && sysv == gnures);
    return (void *)sysv;
}

static void discover(void) {
    const Elf64_Ehdr *e = (const void *)getauxval(AT_SYSINFO_EHDR);
    assert(e && !memcmp(e->e_ident, ELFMAG, SELFMAG));
    const Elf64_Phdr *ph = (const void *)((const char *)e + e->e_phoff);
    const Elf64_Dyn *dyn = NULL;
    for (unsigned i = 0; i < e->e_phnum; ++i) {
        if (ph[i].p_type == PT_LOAD) base = (uintptr_t)e + ph[i].p_offset - ph[i].p_vaddr;
        if (ph[i].p_type == PT_DYNAMIC) dyn = (const void *)((const char *)e + ph[i].p_offset);
    }
    assert(base && dyn);
    for (; dyn->d_tag; ++dyn) {
        const void *p = (const void *)(base + dyn->d_un.d_ptr);
        switch (dyn->d_tag) {
        case DT_SYMTAB: syms = p; break;
        case DT_STRTAB: strings = p; break;
        case DT_HASH: hash = p; break;
        case DT_GNU_HASH: gnu = p; break;
        case DT_VERSYM: versions = p; break;
        case DT_VERDEF: defs = p; break;
        }
    }
    assert(syms && strings && hash && gnu && versions && defs && gnu[0]);
    const char *names[] = {"clock_gettime", "gettimeofday", "time", "getcpu", "clock_getres"};
    for (unsigned i = 0; i < 5; ++i) {
        char prefixed[64];
        snprintf(prefixed, sizeof prefixed, "__vdso_%s", names[i]);
        assert(resolve(names[i]) == resolve(prefixed));
    }
}

static int before(struct timespec a, struct timespec b) {
    return a.tv_sec < b.tv_sec || (a.tv_sec == b.tv_sec && a.tv_nsec <= b.tv_nsec);
}
static void wait_line(void) { char line[32]; assert(fgets(line, sizeof line, stdin)); }

int main(int argc, char **argv) {
    int fast_getcpu = 0, expect_syscalls = 0;
    for (int i = 1; i < argc; ++i) {
        if (!strcmp(argv[i], "fast-getcpu")) fast_getcpu = 1;
        else { assert(!strcmp(argv[i], "expect-syscalls")); expect_syscalls = 1; }
    }
    setbuf(stdout, NULL);
    discover();
    int (*cgt)(clockid_t, struct timespec *) = resolve("__vdso_clock_gettime");
    int (*gtod)(struct timeval *, void *) = resolve("__vdso_gettimeofday");
    time_t (*tm)(time_t *) = resolve("__vdso_time");
    int (*cpu)(unsigned *, unsigned *, void *) = resolve("__vdso_getcpu");
    int (*res)(clockid_t, struct timespec *) = resolve("__vdso_clock_getres");
    printf("vdso: pid=%ld ready\n", (long)getpid());
    wait_line();
    struct timespec t;
    struct timeval tv;
    unsigned c, node;
    for (int i = 0; i < 1000; ++i) assert(syscall(SYS_getppid) >= 0);
    for (int i = 0; i < 100000; ++i) assert(!cgt(CLOCK_MONOTONIC, &t));
    const clockid_t clocks[] = {CLOCK_REALTIME, CLOCK_MONOTONIC, CLOCK_MONOTONIC_RAW,
        CLOCK_REALTIME_COARSE, CLOCK_MONOTONIC_COARSE, CLOCK_BOOTTIME};
    for (int i = 0; i < 1000; ++i) {
        for (unsigned j = 0; j < sizeof clocks / sizeof clocks[0]; ++j) {
            assert(!cgt(clocks[j], &t));
            assert(!res(clocks[j], &t) && t.tv_sec == 0 && t.tv_nsec == 1);
        }
        assert(!clock_gettime(CLOCK_MONOTONIC, &t));
        assert(!gtod(&tv, NULL));
        assert(tm(NULL) >= 0);
        assert(!res(CLOCK_MONOTONIC, &t) && t.tv_sec == 0 && t.tv_nsec == 1);
        if (fast_getcpu) {
            assert(!cpu(&c, &node, NULL) && node == 0);
            assert(sched_getcpu() >= 0);
        }
    }
    puts(expect_syscalls ? "vdso: counted syscalls expected" : "vdso: counted");
    wait_line();
    cpu_set_t available;
    assert(!sched_getaffinity(0, sizeof available, &available));
    struct timespec last[6] = {{0}};
    for (int k = 0; k < CPU_SETSIZE; ++k) {
        if (!CPU_ISSET(k, &available)) continue;
        cpu_set_t one;
        CPU_ZERO(&one); CPU_SET(k, &one);
        assert(!sched_setaffinity(0, sizeof one, &one));
        do { assert(!syscall(SYS_getcpu, &c, &node, NULL)); sched_yield(); } while (c != (unsigned)k);
        assert(!cpu(&c, &node, NULL) && c == (unsigned)k && node == 0);
        assert(!cpu(&c, NULL, NULL) && c == (unsigned)k);
        assert(!cpu(NULL, &node, NULL) && node == 0);
        assert(!cpu(NULL, NULL, NULL));
        for (unsigned clock_index = 0; clock_index < sizeof clocks / sizeof clocks[0]; ++clock_index) {
            clockid_t clock = clocks[clock_index];
            assert(!res(clock, &t) && t.tv_sec == 0 && t.tv_nsec == 1);
            assert(!res(clock, NULL));
            struct timespec now;
            for (int i = 0; i < 1000; ++i) {
                assert(!cgt(clock, &now) && before(last[clock_index], now)); last[clock_index] = now;
                assert(!syscall(SYS_clock_gettime, clock, &now) && before(last[clock_index], now)); last[clock_index] = now;
            }
        }
    }
    struct timespec a, b;
    assert(!cgt(CLOCK_REALTIME, &a));
    time_t stored = -1, seconds = tm(&stored);
    assert(stored == seconds);
    /* Cross a microsecond boundary so truncation cannot precede raw a. */
    do { assert(!cgt(CLOCK_REALTIME, &b)); }
    while (b.tv_sec == a.tv_sec && b.tv_nsec / 1000 == a.tv_nsec / 1000);
    assert(!gtod(&tv, NULL));
    assert(!syscall(SYS_clock_gettime, CLOCK_REALTIME, &b));
    assert(a.tv_sec <= seconds && seconds <= b.tv_sec);
    assert(0 <= tv.tv_usec && tv.tv_usec < 1000000);
    struct timespec tv_ns = {tv.tv_sec, tv.tv_usec * 1000};
    assert(before(a, tv_ns) && before(tv_ns, b));
    assert(!gtod(NULL, NULL));
    assert(!res(CLOCK_REALTIME, NULL));
    assert(!cgt(CLOCK_PROCESS_CPUTIME_ID, &t));
    assert(cgt(CLOCK_TAI, &t) == -EINVAL);
    assert(cgt(-42, &t) == -EINVAL);
    assert(res(CLOCK_TAI, &t) == -EINVAL);
    int timezone[2] = {123, 456};
    assert(!gtod(NULL, timezone) && timezone[0] == 0 && timezone[1] == 0);
    FILE *f = fopen("/proc/self/maps", "r"); assert(f);
    int code = 0, data = 0; char line[512];
    while (fgets(line, sizeof line, f)) {
        if (strstr(line, "[vdso]")) { assert(strstr(line, "r-xp")); code = 1; }
        if (strstr(line, "[vvar]")) { assert(strstr(line, "r--p")); data = 1; }
    }
    fclose(f); assert(code && data);
    puts("vdso: all checks passed");
    return 0;
}
