#include "fg.h"

// 파일 I/O 없이 이전 값이 있는 경우의 파서와 정책 판정만 반복한다.
static long long ns(void) {
    struct timespec t;
    if(clock_gettime(CLOCK_MONOTONIC,&t)) die("clock");
    return t.tv_sec*1000000000LL+t.tv_nsec;
}
int main(void) {
    settings();
    char sample[]="PermitRootLogin yes\nPasswordAuthentication yes\n"
                  "PermitEmptyPasswords no\nPubkeyAuthentication yes\n";
    Event e={.old={.ssh=1,.value={1,1,1,2}}};
    long long start=ns();
    for(int i=0;i<100000;i++) {
        char buf[sizeof sample];
        memcpy(buf,sample,sizeof buf);
        e.now=(Version){0};
        parse_ssh(&e.now,buf,sizeof buf-1);
        analyze(&e);
    }
    if(strcmp(e.risk,"CRITICAL")) return 1;
    printf("SSH parse + policy (100000): %.1f ns/op\n",(ns()-start)/100000.);
}
