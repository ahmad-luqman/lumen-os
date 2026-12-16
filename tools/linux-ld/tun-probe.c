// Static guest-side TAP exerciser. ARP requests drive the real Ethernet worker.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/capability.h>
#include <net/if.h>
#include <poll.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/ioctl.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <unistd.h>

#define CHECK(x) do { if (!(x)) { fprintf(stderr,"FAIL line %d %s errno=%d\n",__LINE__,#x,errno); _exit(2); } } while (0)
#define FAILS(x,e) do { errno=0; CHECK((x)==-1 && errno==(e)); } while (0)
#define PATH "/dev/net/tun"
#define PROBE "/usr/local/bin/tun-probe"
#define SETIFF _IOW('T',202,int)
#define GETIFF _IOR('T',210,int)
#define OFFLOAD _IOW('T',208,int)
static const unsigned char host[] = {10,0,2,20};
static const unsigned char peer[] = {10,0,2,100};
static const unsigned char mac[] = {2,3,4,5,6,7};

static int attach(int fd) {
    struct ifreq req = {.ifr_flags=0x1002};
    return ioctl(fd,SETIFF,&req);
}

static int start(void) {
    int fd=open(PATH,O_RDWR|O_NONBLOCK);
    CHECK(fd>=0 && !attach(fd));
    struct ifreq req={0};
    CHECK(!ioctl(fd,GETIFF,&req) && !strcmp(req.ifr_name,"eth0") && req.ifr_flags==0x1002);
    CHECK(!ioctl(fd,OFFLOAD,0));
    req.ifr_hwaddr.sa_family=1;
    memcpy(req.ifr_hwaddr.sa_data,mac,6);
    CHECK(!ioctl(fd,SIOCSIFHWADDR,&req));
    memset(&req,0,sizeof(req));
    CHECK(!ioctl(fd,SIOCGIFHWADDR,&req) && !memcmp(req.ifr_hwaddr.sa_data,mac,6));
    return fd;
}

static void request(int fd) {
    unsigned char b[42]={255,255,255,255,255,255,2,0,0,0,0,2,8,6,0,1,8,0,6,4,0,1};
    memcpy(b+22,b+6,6);
    memcpy(b+28,peer,4);
    memcpy(b+38,host,4);
    struct iovec vec[]={{b,9},{b+9,sizeof(b)-9}};
    CHECK(writev(fd,vec,2)==42);
    struct pollfd p={fd,POLLIN,0};
    CHECK(poll(&p,1,-1)==1 && p.revents==POLLIN);
}

static void response(int fd) {
    unsigned char b[1514]={0};
    struct iovec vec[]={{b,11},{b+11,sizeof(b)-11}};
    CHECK(readv(fd,vec,2)==42 && b[12]==8 && b[13]==6 && b[21]==2);
    CHECK(!memcmp(b+6,mac,6) && !memcmp(b+22,mac,6));
    CHECK(!memcmp(b+28,host,4) && !memcmp(b+38,peer,4));
    FAILS(read(fd,b,sizeof(b)),EAGAIN);
}

static void status(int up) {
    int s=socket(AF_INET,SOCK_DGRAM,0);
    CHECK(s>=0);
    struct ifreq req={.ifr_name="eth0"};
    if (up<0) {
        FAILS(ioctl(s,SIOCGIFINDEX,&req),ENODEV);
    } else {
        CHECK(!ioctl(s,SIOCGIFINDEX,&req) && req.ifr_ifindex==2);
        CHECK(!ioctl(s,SIOCGIFFLAGS,&req) && req.ifr_flags==(up ? 0x1043 : 0x1003));
        CHECK(!ioctl(s,SIOCGIFMTU,&req) && req.ifr_mtu==1500);
        CHECK(!ioctl(s,SIOCGIFHWADDR,&req) && !memcmp(req.ifr_hwaddr.sa_data,mac,6));
        req.ifr_addr.sa_family=AF_INET;
        if (up) {
            CHECK(!ioctl(s,SIOCGIFADDR,&req) && !memcmp(&req.ifr_addr.sa_data[2],host,4));
            CHECK(!ioctl(s,SIOCGIFNETMASK,&req) && !memcmp(&req.ifr_addr.sa_data[2],"\xff\xff\xff\0",4));
        } else {
            FAILS(ioctl(s,SIOCGIFADDR,&req),EADDRNOTAVAIL);
            FAILS(ioctl(s,SIOCGIFNETMASK,&req),EADDRNOTAVAIL);
        }
    }
    CHECK(!close(s));
}

static unsigned long snapshot(int active, unsigned frames) {
    int fd=open("/proc/lumen/net",O_RDONLY);
    char buf[1024]={0}, expected[64];
    CHECK(fd>=0 && read(fd,buf,sizeof(buf)-1)>0 && !close(fd));
    fputs(buf,stdout);
    unsigned long gen,addr;
    int attached;
    CHECK(sscanf(buf,"tap attached=%d generation=%lu address_generation=%lu",&attached,&gen,&addr)==3);
    CHECK(attached==active && (frames ? gen>0 && addr>0 : !gen && !addr));
    CHECK(strstr(buf,active ? "link=up mac=02:03:04:05:06:07" : "link=down"));
    CHECK(strstr(buf,active ? "mode=static address=10.0.2.20/24 router 10.0.2.2 dns 10.0.2.3 lease=none"
                            : "mode=static address=none router none dns none lease=none"));
    snprintf(expected,sizeof(expected)," rx=%u tx=%u rx_depth=0 tx_depth=0 ",frames,frames);
    CHECK(strstr(buf,expected));
    return gen;
}

static void restart(void) {
    status(-1);
    snapshot(0,0);
    unsigned long gen=0;
    for (unsigned i=1;i<=2;i++) {
        int fd=start();
        status(1);
        request(fd);
        response(fd);
        unsigned long next=snapshot(1,i);
        CHECK(next>gen);
        CHECK(!close(fd));
        status(0);
        gen=snapshot(0,i);
        CHECK(gen>next);
    }
}

static void immutable(int fd) {
    struct stat a,b;
    CHECK(!stat(PATH,&a) && S_ISCHR(a.st_mode) && (a.st_mode&0777)==0600 && !a.st_uid && !a.st_gid);
    FAILS(chmod(PATH,0666),EROFS);
    FAILS(fchmod(fd,0666),EROFS);
    FAILS(chown(PATH,1000,1000),EROFS);
    FAILS(fchown(fd,1000,1000),EROFS);
    FAILS(utimensat(AT_FDCWD,PATH,NULL,0),EROFS);
    FAILS(futimens(fd,NULL),EROFS);
    CHECK(!fstat(fd,&b) && a.st_mode==b.st_mode && a.st_uid==b.st_uid && a.st_gid==b.st_gid);
    CHECK(!memcmp(&a.st_ctim,&b.st_ctim,sizeof(a.st_ctim)) && !memcmp(&a.st_mtim,&b.st_mtim,sizeof(a.st_mtim)));
}

static void rights(int fd) {
    int pair[2];
    CHECK(!socketpair(AF_UNIX,SOCK_STREAM,0,pair));
    struct iovec vec={(void*)"x",1};
    union {struct cmsghdr align; char buf[CMSG_SPACE(sizeof(int))];} c={0};
    struct msghdr m={.msg_iov=&vec,.msg_iovlen=1,.msg_control=c.buf,.msg_controllen=sizeof(c)};
    struct cmsghdr *h=CMSG_FIRSTHDR(&m);
    h->cmsg_level=SOL_SOCKET; h->cmsg_type=SCM_RIGHTS; h->cmsg_len=CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(h),&fd,sizeof(fd));
    FAILS(sendmsg(pair[0],&m,0),EPERM);
    CHECK(!close(pair[0]) && !close(pair[1]));
}

static void reap(int pid) {
    int status;
    CHECK(waitpid(pid,&status,0)==pid && WIFEXITED(status) && WEXITSTATUS(status)==0);
}

static void deny(int how) {
    struct __user_cap_header_struct h={_LINUX_CAPABILITY_VERSION_3,0};
    struct __user_cap_data_struct d[2]={0}, before[2];
    CHECK(!syscall(SYS_capget,&h,d));
    if (how==0) {
        d[0].effective &= ~(1u<<CAP_NET_ADMIN);
        CHECK(!syscall(SYS_capset,&h,d));
    } else if (how==1) {
        memcpy(before,d,sizeof(d));
        CHECK(!unshare(CLONE_NEWNET) && !geteuid());
        CHECK(!syscall(SYS_capget,&h,d) && !memcmp(d,before,sizeof(d)));
    } else if (how==2) {
        CHECK(!unshare(CLONE_NEWUSER));
    } else {
        if (how==3) CHECK(!prctl(PR_SET_KEEPCAPS,1,0,0,0));
        CHECK(!syscall(SYS_setuid,1000));
        if (how==3) {
            CHECK(!syscall(SYS_capget,&h,d));
            d[0].effective |= (1u<<CAP_NET_ADMIN)|(1u<<CAP_DAC_OVERRIDE);
            CHECK(!syscall(SYS_capset,&h,d));
        }
    }
    FAILS(open(PATH,O_RDWR),how==4 ? EACCES : EPERM);
}

static void inherited(int fd,int ep,int edge,int flags,int notify) {
    struct pollfd p={fd,POLLIN|POLLOUT,0};
    CHECK(poll(&p,1,0)==1 && p.revents==POLLERR);
    int other=epoll_create1(0);
    CHECK(other>=0);
    struct epoll_event e={.events=EPOLLOUT,.data.u64=99};
    FAILS(epoll_ctl(other,EPOLL_CTL_ADD,fd,&e),EPERM);
    FAILS(epoll_ctl(ep,EPOLL_CTL_MOD,fd,&e),EPERM);
    CHECK(!close(other));
    if (notify>=0) {
        CHECK(!epoll_wait(ep,&e,1,0));
        CHECK(write(notify,"x",1)==1 && !close(notify));
    }
    CHECK(epoll_wait(ep,&e,1,-1)==1 && e.events==EPOLLIN && e.data.u64==42);
    CHECK(epoll_wait(ep,&e,1,0)==!edge);
    CHECK(poll(&p,1,0)==1 && p.revents==POLLERR);
    struct timespec zero={0};
    CHECK(ppoll(&p,1,&zero,NULL)==1 && p.revents==POLLERR);
    char b[64]={0};
    struct iovec vec={b,sizeof(b)};
    FAILS(read(fd,b,sizeof(b)),EPERM);
    FAILS(write(fd,b,sizeof(b)),EPERM);
    FAILS(readv(fd,&vec,1),EPERM);
    FAILS(writev(fd,&vec,1),EPERM);
    FAILS(ioctl(fd,GETIFF,b),EPERM);
    for (int enabled=0;enabled<=1;enabled++) {
        FAILS(ioctl(fd,FIONBIO,&enabled),EPERM);
        FAILS(fcntl(fd,F_SETFL,enabled ? flags|O_NONBLOCK : flags&~O_NONBLOCK),EPERM);
    }
}

static void access_tests(void) {
    int other=open(PATH,O_RDWR);
    CHECK(other>=0);
    rights(other);
    int fd=start();
    request(fd);
    response(fd);
    immutable(fd);
    rights(fd);
    int flags=fcntl(fd,F_GETFL);
    CHECK(flags&O_NONBLOCK);
    for (int how=0;how<5;how++) {
        for (int edge=0;edge<=1;edge++) {
            for (int ready=0;ready<=1;ready++) {
                int ep=epoll_create1(0);
                struct epoll_event e={.events=EPOLLIN|(edge ? EPOLLET : 0),.data.u64=42};
                CHECK(ep>=0 && !epoll_ctl(ep,EPOLL_CTL_ADD,fd,&e));
                int sync[2]={-1,-1};
                if (ready) request(fd);
                else if (how<2) CHECK(!pipe(sync));
                int pid=fork();
                CHECK(pid>=0);
                if (!pid) {
                    if (sync[0]>=0) CHECK(!close(sync[0]));
                    deny(how);
                    if (how<2) inherited(fd,ep,edge,flags,sync[1]);
                    _exit(0);
                }
                if (sync[0]>=0) {
                    char c;
                    CHECK(!close(sync[1]) && read(sync[0],&c,1)==1 && !close(sync[0]));
                    request(fd);
                }
                reap(pid);
                CHECK(fcntl(fd,F_GETFL)==flags);
                // Shared ET delivery consumes the edge. The frame stays queued.
                int pending=how<2 ? !edge : ready;
                CHECK(epoll_wait(ep,&e,1,0)==pending);
                if (pending) CHECK(e.events==EPOLLIN && e.data.u64==42);
                if (ready || how<2) response(fd);
                CHECK(!epoll_wait(ep,&e,1,0));
                if (how<2) {
                    request(fd);
                    CHECK(epoll_wait(ep,&e,1,0)==1 && e.events==EPOLLIN && e.data.u64==42);
                    response(fd);
                }
                CHECK(!close(ep));
            }
        }
    }
    CHECK(dup2(fd,40)==40 && !fcntl(40,F_SETFD,0) && !ioctl(40,FIONCLEX));
    FAILS(attach(40),EEXIST);
    FAILS(attach(other),EBUSY);
    int pid=fork();
    CHECK(pid>=0);
    if (!pid) { execl(PROBE,"tun-probe","exec",NULL); CHECK(0); }
    reap(pid);
    CHECK(!close(fd));
    FAILS(attach(other),EBUSY);
    CHECK(!close(40) && !attach(other) && !close(other));
}

static int check_listing(DIR *dir) {
    for (;;) {
        errno=0;
        struct dirent *d=readdir(dir);
        if (!d) return errno;
        CHECK(strcmp(d->d_name,"net"));
    }
}

int main(int argc,char **argv) {
    CHECK(argc==2);
    if (!strcmp(argv[1],"exec")) { FAILS(fcntl(40,F_GETFD),EBADF); return 0; }
    if (!strcmp(argv[1],"sandbox")) {
        DIR *dir=opendir("/dev");
        CHECK(dir);
        CHECK(!check_listing(dir));
        CHECK(!closedir(dir));
        // A failed first read must not pass as an empty directory.
        dir=opendir("/dev");
        CHECK(dir);
        int devnull=open("/dev/null",O_RDONLY);
        CHECK(devnull>=0 && dup2(devnull,dirfd(dir))==dirfd(dir));
        CHECK(check_listing(dir)==ENOTDIR);
        CHECK(!closedir(dir) && !close(devnull));
        FAILS(open(PATH,O_RDWR),ENOENT);
    } else if (!strcmp(argv[1],"access")) access_tests();
    else if (!strcmp(argv[1],"restart")) restart();
    else {
        int fd=open(PATH,O_RDWR);
        CHECK(fd>=0);
        FAILS(attach(fd),!strcmp(argv[1],"off") ? ENETDOWN : EBUSY);
        CHECK(!close(fd));
    }
    printf("PASS %s\n",argv[1]);
    return 0;
}
