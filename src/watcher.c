#include "fg.h"
#include <sys/inotify.h>
#include <dirent.h>
#include <poll.h>
#include <sys/prctl.h>

// 디렉터리에 등록하면 임시 파일 rename으로 inode가 바뀌어도 감시한다.
static int decoy_wd;
static const char *decoy_name;
static int subscribe(int fd,int dir,const char *remaining) {
    const char *slash=remaining?strchr(remaining,'/'):NULL;
    int parent=remaining && !slash;
    char proc[64];
    snprintf(proc,sizeof proc,"/proc/self/fd/%d",dir);
    int wd=inotify_add_watch(fd,proc,(parent?IN_ACCESS:0)|IN_ONLYDIR|IN_CREATE|IN_DELETE|IN_MOVED_FROM|
        IN_MOVED_TO|IN_CLOSE_WRITE|IN_ATTRIB|IN_DELETE_SELF|IN_MOVE_SELF|IN_MODIFY);
    if(wd<0) { close(dir); return -1; }
    if(parent) { decoy_wd=wd; decoy_name=remaining; }
    DIR *d=fdopendir(dir);
    if(!d) { close(dir); return -1; }
    int rc=0;
    for(;;) {
        errno=0;
        struct dirent *e=readdir(d);
        if(!e) { if(errno) rc=-1; break; }
        if(!strcmp(e->d_name,".")||!strcmp(e->d_name,"..")) continue;
        if(e->d_type!=DT_DIR && e->d_type!=DT_UNKNOWN) continue;
        int child=openat(dir,e->d_name,O_RDONLY|O_DIRECTORY|O_NOFOLLOW);
        if(child<0 && (errno==ENOENT||errno==ENOTDIR||errno==ELOOP)) continue;
        const char *next=NULL;
        if(slash && (size_t)(slash-remaining)==strlen(e->d_name) &&
           !strncmp(e->d_name,remaining,slash-remaining)) next=slash+1;
        if(child<0 || subscribe(fd,child,next)) { rc=-1; break; }
    }
    closedir(d);
    return rc;
}

static int tree(void) {
    decoy_wd=-1;
    int fd=inotify_init1(IN_CLOEXEC|IN_NONBLOCK);
    int dir=open(db.root,O_DIRECTORY|O_RDONLY|O_NOFOLLOW);
    if(fd<0 || dir<0 || subscribe(fd,dir,decoy)) die("inotify subscribe");
    return fd;
}

void watcher(int fd) {
    // 부모가 비정상 종료해도 감시 자식이 남지 않게 한다.
    if(prctl(PR_SET_PDEATHSIG,SIGTERM)||getppid()==1) return;
    int in=tree();
    char buf[65536] __attribute__((aligned(8)));
    unsigned char pending=1;
    while(!stopping) {
        // pipe 포화 시 비트를 유지하고 inotify 큐도 계속 비운다.
        struct pollfd p[]={{in,POLLIN,0},{fd,pending?POLLOUT:0,0}};
        if(poll(p,2,1000)<0) {
            if(errno==EINTR) continue;
            die("poll watcher");
        }
        if(p[1].revents&(POLLERR|POLLHUP)) break;
        if(p[1].revents&POLLOUT) {
            if(write(fd,&pending,1)==1) pending=0;
            else if(errno!=EINTR && errno!=EAGAIN) break;
        }
        if(!(p[0].revents&POLLIN)) continue;
        ssize_t n=read(in,buf,sizeof buf);
        if(n<0 && (errno==EINTR||errno==EAGAIN)) continue;
        if(n<=0) die("inotify read");
        int rebuild=0;
        for(ssize_t i=0;i<n;) {
            struct inotify_event *e=(void*)(buf+i);
            i+=sizeof *e+e->len;
            if(e->mask&IN_ACCESS) {
                if(e->wd==decoy_wd && e->len && !strcmp(e->name,decoy_name)) pending|=4;
                continue;
            }
            if(e->mask&IN_Q_OVERFLOW) { pending|=2; rebuild=1; }
            if(e->mask&(IN_ISDIR|IN_MOVE_SELF|IN_DELETE_SELF|IN_IGNORED)) rebuild=1;
            pending|=1;
        }
        // 이탈한 하위 트리의 감시도 해제하고 전체 검사로 등록 사이 공백을 보완한다.
        if(rebuild) {
            int next=tree();
            close(in);
            in=next;
        }
    }
    close(in);
}
