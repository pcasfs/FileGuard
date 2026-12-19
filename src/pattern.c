#include "fg.h"


static Event *alert(const char *rule) {
    Event *e=record("(multiple)","CORRELATION",(Version){0},(Version){0});
    strcpy(e->kind,"CORRELATION");
    strcpy(e->risk,"HIGH");
    strcpy(e->rule,rule);
    return e;
}

// 이전 스캔의 실제 SSH 변경 뒤 이번 스캔에서 미끼가 삭제되어야 순서가 확실하다.
// 같은 배치의 경로 정렬 순서를 변경 시간 순서로 해석하지 않는다.
void correlate(size_t start) {
    size_t end=db.count,deleted=0,ssh=0,n=0;
    time_t now=db.events[end-1].detected;
    const char *paths[1000];
    int recent_burst=0;
    for(size_t i=end;i>0;i--) {
        Event *e=&db.events[i-1];
        if(now-e->detected>window_seconds) break;
        if(e->detected>now) continue;
        if(!strcmp(e->kind,"CORRELATION")) {
            if(!strcmp(e->rule,"PAT-BURST")) recent_burst=1;
            continue;
        }
        if(!strcmp(e->kind,"DECOY READ")) continue;
        if(i>start && !strcmp(e->kind,"DECOY DELETED")) deleted=i;
        if(i<=start && !ssh && e->old.ssh && e->now.ssh &&
           !e->old.invalid && !e->now.invalid &&
           memcmp(e->old.value,e->now.value,sizeof e->old.value)) ssh=i;
        if(n<(size_t)distinct_files) {
            size_t k=0;
            while(k<n && strcmp(paths[k],e->path)) k++;
            if(k==n) paths[n++]=e->path;
        }
    }
    // record가 배열을 재할당할 수 있으므로 포인터 수집이 끝난 뒤에만 추가한다.
    if(n>=(size_t)distinct_files && !recent_burst) {
        Event *e=alert("PAT-BURST");
        snprintf(e->why,sizeof e->why,"At least %zu distinct paths changed within %d seconds",
                 n,window_seconds);
    }
    if(ssh && deleted) {
        Event *e=alert("PAT-SSH-DECOY");
        snprintf(e->why,sizeof e->why,
            "SSH change EVT-%04zu followed by decoy deletion EVT-%04zu within %d seconds",
            ssh,deleted,window_seconds);
    }
}
