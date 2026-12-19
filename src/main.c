#include "fg.h"
#include <sys/file.h>
volatile sig_atomic_t stopping;
int live, verbose;

static int usage(FILE *out) {
    fprintf(out,"Usage: fileguard [--verbose] init|check|watch DIR | status | review | show EVT-NNNN\n       fileguard approve|reject EVT-NNNN --reason TEXT | report --output FILE | help\n       --verbose  Show temporary files, all settings, and detailed scan results.\n");
    return out==stdout?0:2;
}
int main(int argc,char **argv) {
    setvbuf(stdout,NULL,_IOLBF,0);
    signal(SIGPIPE,SIG_IGN);
    // 명령 앞뒤 모두 허용하되 사유 및 출력 경로의 문자열은 그대로 둔다.
    for(int i=1;i<argc;i++) {
        if(!strcmp(argv[i],"--reason") || !strcmp(argv[i],"--output")) { i++; continue; }
        if(strcmp(argv[i],"--verbose")) continue;
        verbose=1;
        memmove(argv+i,argv+i+1,(argc-i)*sizeof *argv);
        argc--;
        break;
    }
    if(argc<2) return usage(stderr);
    char *op=argv[1];
    if(!strcmp(op,"help") && argc==2) return usage(stdout);
    int init=!strcmp(op,"init"), watch=!strcmp(op,"watch"), checking=!strcmp(op,"check");
    Request r={.pid=getpid(),.verbose=verbose};
    int admin=request(argc,argv,&r);
    if(!admin && (!(init||watch||checking)||argc!=3)) return usage(stderr);
    umask(077);
    settings();
    char root[PATH_MAX],dir[PATH_MAX];
    struct stat st;
    if(!admin && (!realpath(argv[2],root)||stat(root,&st)||!S_ISDIR(st.st_mode))) {
        fprintf(stderr,"Invalid directory\n"); return 1;
    }
    if(mkdir(".fileguard",0700) && errno!=EEXIST) die("mkdir");
    if(lstat(".fileguard",&st)||!S_ISDIR(st.st_mode)||st.st_uid!=getuid()||
       (st.st_mode&077)||!realpath(".fileguard",dir)) {
        fprintf(stderr,"Unsafe state directory\n"); return 1;
    }
    int lock=open(".fileguard/lock",O_CREAT|O_RDWR|O_NOFOLLOW,0600);
    if(lock<0) die("lock");
    int busy=flock(lock,LOCK_EX|LOCK_NB);
    if(busy && (errno!=EWOULDBLOCK||!admin)) die("FileGuard is busy");
    if(admin) {
        if(!busy) load();
        // 보고서는 관리 CLI가 새 파일에만 출력한다. 서버는 임의의 경로에 쓰지 않는다.
        int report=!strcmp(op,"report");
        if(report) {
            int fd=open(argv[3],O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW,0600);
            if(fd<0 || dup2(fd,STDOUT_FILENO)<0) die("report output");
            close(fd);
        }
        int rc=busy?client(&r):command(&r,stdout);
        if(fflush(stdout)||ferror(stdout)||(report && fsync(STDOUT_FILENO))) die("output");
        return rc;
    }
    size_t len=strlen(root);
    if(len==1 || (!strncmp(root,dir,len) && (!dir[len]||dir[len]=='/')) ||
       (!strncmp(dir,root,strlen(dir)) && (!root[strlen(dir)]||root[strlen(dir)]=='/'))) {
        fprintf(stderr,"The state directory and watch root must be separate.\n"); return 1;
    }
    if(init) {
        if(!lstat(STATE,&st) || errno!=ENOENT) { fprintf(stderr,"Already initialized\n"); return 1; }
        strcpy(db.root,root);
        if(scan(&db.base)) return 1;
        db.seen=db.base;
        save();
        printf("FileGuard initialized files=%zu\n",db.base.n);
        return 0;
    }
    load();
    if(strcmp(root,db.root)) { fprintf(stderr,"The watch root does not match the baseline.\n"); return 1; }
    if(watch) { live=1; return watch_loop(lock); }
    return check(stdout);
}
