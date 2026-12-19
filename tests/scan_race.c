// 테스트 전용 실행 파일에만 --wrap=read로 연결한다. 실제 read 직후, 검증 전에
// 테스트 폴더에 있는 지정 파일을 변경해 스케줄링과 무관하게 경합을 재현한다.
#include "fg.h"

ssize_t __real_read(int fd,void *buf,size_t len);

ssize_t __wrap_read(int fd,void *buf,size_t len) {
    static int hits;
    ssize_t n=__real_read(fd,buf,len);
    const char *mode=getenv("FG_TEST_RACE");
    const char *target="box/sedCx24Nn";
    struct stat opened,current;
    if(n<=0 || !mode || fstat(fd,&opened) || lstat(target,&current) ||
       opened.st_dev!=current.st_dev || opened.st_ino!=current.st_ino ||
       lseek(fd,0,SEEK_CUR)!=n) return n;
    hits++;
    if(!strcmp(mode,"delayed") && hits<=5) {
        // 추가 inotify 알림 없이 지연 검사만으로 복구되는지 확인한다.
        errno=EAGAIN;
        return -1;
    }
    if(!strcmp(mode,"replace")) {
        if(hits==1 && rename("replacement",target)) die("replace");
    } else if(!strcmp(mode,"move")) {
        if(rename(target,"box/moved")) die("move");
    } else if(!strcmp(mode,"remove")) {
        if(unlink(target)) die("remove");
    } else if(!strcmp(mode,"busy")) {
        int writer=open(target,O_WRONLY|O_APPEND|O_NOFOLLOW);
        if(writer<0 || write(writer,"x",1)!=1 || close(writer)) die("append");
        if(hits>5) { fprintf(stderr,"retry limit exceeded\n"); exit(1); }
    }
    return n;
}
