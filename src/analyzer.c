#include "fg.h"

Version lookup(List *l,const char *path) {
    size_t lo=0,hi=l->n;
    while(lo<hi) {
        size_t mid=(lo+hi)/2;
        int c=strcmp(l->a[mid].path,path);
        if(!c) return l->a[mid].v;
        if(c<0) lo=mid+1;
        else hi=mid;
    }
    return (Version){0};
}

Event *record(const char *path,const char *kind,Version old,Version now) {
    if(db.count>=1000000) { errno=EFBIG; die("history limit"); }
    db.events=resize(db.events,++db.count,sizeof(Event));
    Event *e=&db.events[db.count-1];
    *e=(Event){.old=old,.now=now,.baseline=lookup(&db.base,path),.detected=time(NULL)};
    strcpy(e->path,path);
    strcpy(e->kind,kind);
    strcpy(e->status,"PENDING");
    if(!strcmp(path,decoy)) {
        strcpy(e->kind,!strcmp(kind,"READ")?"DECOY READ":!now.mode?"DECOY DELETED":"DECOY MODIFIED");
        strcpy(e->risk,"HIGH");
        strcpy(e->rule,"DECOY-01");
        strcpy(e->why,"Protected decoy activity; investigate before drawing conclusions");
    } else analyze(e);
    return e;
}

static int contains_inode(List *l,ino_t ino) {
    for(size_t i=0;i<l->n;i++) if(l->a[i].v.ino==ino) return 1;
    return 0;
}
static const char *kind(Version a,Version b,List *current) {
    if(!a.mode && contains_inode(&db.seen,b.ino)) return "MOVE_TO";
    if(!b.mode && contains_inode(current,a.ino)) return "MOVE_FROM";
    if(!a.mode) return "CREATE";
    if(!b.mode) return "DELETE";
    if(a.ino!=b.ino) return "REPLACE";
    if(a.mode!=b.mode && !memcmp(a.hash,b.hash,32)) return "CHMOD";
    return "MODIFY";
}

int check(FILE *out) {
    List l={0};
    if(scan(&l)) return 1;
    size_t i=0,j=0,n=0,start=db.count;
    // 상시 감시에서는 직전 관측값과 비교하고 미승인 차이 수는 기준에서 센다.
    while(i<db.seen.n || j<l.n) {
        File *a=i<db.seen.n?&db.seen.a[i]:NULL;
        File *b=j<l.n?&l.a[j]:NULL;
        int cmp=!a?1:!b?-1:strcmp(a->path,b->path);
        const char *path=cmp<0?a->path:b->path;
        Version old=cmp>0?(Version){0}:a->v, now=cmp<0?(Version){0}:b->v;
        if(!same(&old,&now)) {
            for(size_t k=0;k<db.count;k++) {
                Event *e=&db.events[k];
                if(!strcmp(e->kind,"CORRELATION") || !strcmp(e->kind,"DECOY READ")) continue;
                if(!strcmp(e->path,path) && !strcmp(e->status,"PENDING"))
                    strcpy(e->status,"STALE");
            }
            record(path,kind(old,now,&l),old,now);
        }
        i+=cmp<=0;
        j+=cmp>=0;
    }
    for(i=0;i<db.base.n;i++) {
        Version now=lookup(&l,db.base.a[i].path);
        n+=!same(&now,&db.base.a[i].v);
    }
    for(i=0;i<l.n;i++) n+=!lookup(&db.base,l.a[i].path).mode;
    free(db.seen.a);
    db.seen=l;
    if(start!=db.count) {
        correlate(start);
        save();
    }
    // 저장과 패턴 분석이 끝난 뒤 화면에서만 임시 파일을 숨긴다.
    for(i=start;i<db.count;i++) {
        if(!verbose && temporary_event(&db.events[i])) continue;
        display(out,&db.events[i],i+1,verbose?DETAIL:SUMMARY);
    }
    if(!live || verbose) fprintf(out,"files=%zu changes=%zu\n",l.n,n);
    return 0;
}

void decoy_read(void) {
    Version v=lookup(&db.seen,decoy);
    Event *e=record(decoy,"READ",v,v);
    save();
    display(stdout,e,db.count,verbose?DETAIL:SUMMARY);
}
