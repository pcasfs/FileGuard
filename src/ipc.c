#include "fg.h"
#include <poll.h>
#include <sys/wait.h>
// 서버만 요청 FIFO를 읽는다. O_RDWR로 클라이언트가 없을 때 EOF 반복을 막는다.
static int listen_local(void) {
    unlink(CONTROL);
    if(mkfifo(CONTROL,0600)) die("control FIFO");
    int fd=open(CONTROL,O_RDWR|O_NONBLOCK|O_NOFOLLOW);
    if(fd<0) die("control FIFO");
    return fd;
}

static int exact(int fd,void *buf,size_t len,int writing) {
    char *p=buf;
    while(len && !stopping) {
        struct pollfd f={fd,writing?POLLOUT:POLLIN,0};
        int ready=poll(&f,1,writing?2000:15000);
        if(ready<0 && errno==EINTR) continue;
        if(!ready) errno=ETIMEDOUT;
        if(ready<=0) return -1;
        ssize_t n=writing?write(fd,p,len):read(fd,p,len);
        if(n<0 && (errno==EINTR||errno==EAGAIN)) continue;
        if(n<=0) return -1;
        p+=n;
        len-=n;
    }
    return len?-1:0;
}

static void serve(int listener) {
    Request r;
    ssize_t n=read(listener,&r,sizeof r);
    if(n!=sizeof r) { fprintf(stderr,"Invalid IPC request\n"); return; }
    r.op[sizeof r.op-1]=r.id[sizeof r.id-1]=r.reason[sizeof r.reason-1]=0;
    char path[64];
    snprintf(path,sizeof path,".fileguard/reply-%d",r.pid);
    int fd=open(path,O_WRONLY|O_NONBLOCK|O_NOFOLLOW);
    if(fd<0) { perror("reply"); return; }
    struct stat st;
    if(fstat(fd,&st)||!S_ISFIFO(st.st_mode)) { close(fd); return; }
    unlink(path);
    char *msg=NULL;
    size_t len=0;
    FILE *out=open_memstream(&msg,&len);
    if(!out) die("response");
    int status=command(&r,out);
    if(fclose(out)) die("response");
    if(exact(fd,&status,sizeof status,1)||exact(fd,&len,sizeof len,1)||
       exact(fd,msg,len,1)) perror("client disconnected");
    free(msg);
    close(fd);
}

static char reply[64];
static void remove_reply(void) { unlink(reply); }

int client(Request *r) {
    // 단일 write가 PIPE_BUF 이하이므로 여러 관리자의 요청이 섞이지 않는다.
    _Static_assert(sizeof(Request)<=PIPE_BUF,"request too large");
    int control=open(CONTROL,O_WRONLY|O_NONBLOCK|O_NOFOLLOW);
    if(control<0) die("IPC unavailable");
    snprintf(reply,sizeof reply,".fileguard/reply-%d",getpid());
    if(mkfifo(reply,0600)) die("reply FIFO");
    atexit(remove_reply);
    int fd=open(reply,O_RDWR|O_NONBLOCK|O_NOFOLLOW),rc;
    size_t len;
    if(fd<0 || exact(control,r,sizeof *r,1)||exact(fd,&rc,sizeof rc,0)||
       exact(fd,&len,sizeof len,0)) die("IPC unavailable");
    close(control);
    char buf[4096];
    while(len) {
        size_t n=len>sizeof buf?sizeof buf:len;
        if(exact(fd,buf,n,0)||fwrite(buf,1,n,stdout)!=n) die("response truncated");
        len-=n;
    }
    close(fd);
    return rc;
}

static void stop(int sig) { (void)sig; stopping=1; }
static pid_t child;
static void cleanup(void) {
    if(child>0) {
        kill(child,SIGTERM);
        while(waitpid(child,NULL,0)<0 && errno==EINTR) {}
        unlink(CONTROL);
    }
}
static long long monotonic_ms(void) {
    struct timespec t;
    if(clock_gettime(CLOCK_MONOTONIC,&t)) die("clock_gettime");
    return (long long)t.tv_sec*1000+t.tv_nsec/1000000;
}

int watch_loop(int lock) {
    struct sigaction sa={.sa_handler=stop};
    sigemptyset(&sa.sa_mask);
    sigaction(SIGINT,&sa,NULL);
    sigaction(SIGTERM,&sa,NULL);
    int p[2];
    if(pipe2(p,O_NONBLOCK|O_CLOEXEC)) die("pipe");
    child=fork();
    if(child<0) die("fork");
    if(!child) {
        close(lock);
        close(p[0]);
        watcher(p[1]);
        close(p[1]);
        _exit(0);
    }
    close(p[1]);
    atexit(cleanup);
    int listener=-1,rc=0;
    long long retry_at=0;
    size_t scans=0,initial=db.count;
    while(!stopping) {
        struct pollfd f[]={{p[0],POLLIN,0},{listener,POLLIN,0}};
        // 관리 요청이 계속 들어와도 예약한 재검사 시각을 뒤로 미루지 않는다.
        long long timeout=retry_at?retry_at-monotonic_ms():1000;
        int n=poll(f,2,timeout>0?(int)timeout:0);
        if(n<0 && errno==EINTR) continue;
        if(n<0) die("poll analyzer");
        if(f[0].revents&(POLLHUP|POLLERR)) {
            if(!stopping) { problem("Watcher exited",0); rc=1; }
            break;
        }
        int due=retry_at && monotonic_ms()>=retry_at;
        if(due || (f[0].revents&POLLIN)) {
            unsigned char buf[4096],flags=0;
            if(f[0].revents&POLLIN) {
                ssize_t k=read(p[0],buf,sizeof buf);
                if(k<0 && (errno==EINTR||errno==EAGAIN)) continue;
                if(k<=0) { rc=1; break; }
                for(ssize_t i=0;i<k;i++) flags|=buf[i];
            }
            if(flags&2) problem("IN_Q_OVERFLOW: full rescan",0);
            if(flags&4) decoy_read();
            if(due || (flags&3)) {
                int failed=check(stdout);
                int error=errno;
                scans++;
                // 새 알림별로 짧은 재시도까지 실패하면 지연 검사 한 번만 예약한다.
                // 이미 실행 중이면 실패 후에도 다음 파일 알림을 계속 수신한다.
                retry_at=0;
                if(failed && (flags&3) && transient_scan_error(error) && !stopping)
                    retry_at=monotonic_ms()+500;
                if(listener<0 && !stopping) {
                    if(!failed) {
                        listener=listen_local();
                        printf("FileGuard WATCHING %s\n",db.root);
                    } else if(!retry_at) { rc=1; break; }
                }
            }
        }
        if(f[1].revents&POLLIN) serve(listener);
    }
    if(listener>=0) close(listener);
    close(p[0]);
    cleanup();
    child=0;
    printf("FileGuard STOP scans=%zu events=%zu\n",scans,db.count-initial);
    return rc;
}
