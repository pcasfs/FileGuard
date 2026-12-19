#include "fg.h"
#include <ctype.h>

static size_t number(const char *id) {
    if(strncmp(id,"EVT-",4)||!isdigit((unsigned char)id[4])) return 0;
    char *end;
    errno=0;
    size_t n=strtoul(id+4,&end,10);
    return errno||*end?0:n;
}

int request(int argc,char **argv,Request *r) {
    const char *op=argv[1];
    if(!strcmp(op,"report") && argc==4 && !strcmp(argv[2],"--output") && argv[3][0]) {
        strcpy(r->op,op);
        return 1;
    }
    int simple=!strcmp(op,"review")||!strcmp(op,"status");
    int decide=!strcmp(op,"approve")||!strcmp(op,"reject");
    if((simple && argc==2)) {
        strcpy(r->op,op);
        return 1;
    }
    if(!((decide && argc==5 && !strcmp(argv[3],"--reason")) ||
         (!strcmp(op,"show") && argc==3))) return 0;
    if(strlen(argv[2])>=sizeof r->id || !number(argv[2])) return 0;
    if(decide) {
        int nonblank=0;
        if(strlen(argv[4])>=sizeof r->reason) return 0;
        for(unsigned char *p=(void*)argv[4];*p;p++) {
            if(iscntrl(*p)) return 0;
            nonblank|=!isspace(*p);
        }
        if(!nonblank) return 0;
        strcpy(r->reason,argv[4]);
    }
    strcpy(r->op,op);
    strcpy(r->id,argv[2]);
    return 1;
}

// 승인된 경로 하나만 정렬 순서를 유지하며 교체하거나 삽입/삭제한다.
static void update_base(const Event *e) {
    List next={0};
    int added=0;
    for(size_t i=0;i<db.base.n;i++) {
        File *f=&db.base.a[i];
        int cmp=strcmp(f->path,e->path);
        if(!added && cmp>=0 && e->now.mode) {
            append(&next,e->path,e->now);
            added=1;
        }
        if(cmp) append(&next,f->path,f->v);
    }
    if(!added && e->now.mode) append(&next,e->path,e->now);
    free(db.base.a);
    db.base=next;
}

static int approve(Event *e,FILE *out) {
    // 상관 경고와 읽기 확인은 파일 승인과 분리한다.
    if(!strcmp(e->kind,"CORRELATION") || !strcmp(e->kind,"DECOY READ")) {
        strcpy(e->status,"APPROVED");
        return 0;
    }
    Version current={0};
    if(snapshot(e->path,&current)) {
        struct stat root;
        if(errno!=ENOENT || lstat(db.root,&root) || !S_ISDIR(root.st_mode)) {
            fprintf(out,"Unable to verify the file. Rescan before retrying.\n");
            return 1;
        }
        current=(Version){0};
    }
    if(!same(&current,&e->now)) {
        strcpy(e->status,"STALE");
        save();
        fprintf(out,"STALE: The file has changed. Review the latest version.\n");
        return 1;
    }
    update_base(e);
    strcpy(e->status,"APPROVED");
    return 0;
}

static void policy_status(FILE *out,List *list,const char *label) {
    for(size_t i=0;i<list->n;i++) {
        File *f=&list->a[i];
        if(!f->v.ssh) continue;
        Event policy={.now=f->v};
        analyze(&policy);
        fprintf(out,"%s %s [%s] %s\n",label,f->path,policy.risk,policy.rule);
    }
}
int command(Request *r,FILE *out) {
    if(!strcmp(r->op,"status")) {
        fprintf(out,"FileGuard %s %s files=%zu events=%zu\n",
            live?"WATCHING":"OFFLINE",db.root,db.base.n,db.count);
        policy_status(out,&db.base,"Baseline");
        policy_status(out,&db.seen,"Observed");
        return 0;
    }
    if(!strcmp(r->op,"review") || !strcmp(r->op,"report")) {
        if(!strcmp(r->op,"report")) {
            fprintf(out,"# FileGuard audit report\n\n    Root: %s\n    Events: %zu\n",db.root,db.count);
            policy_status(out,&db.base,"    Baseline");
            policy_status(out,&db.seen,"    Observed");
            fprintf(out,"\n## Event history\n\n```text\n");
        }
        int detail=r->verbose || !strcmp(r->op,"report");
        for(size_t i=0;i<db.count;i++) {
            if(!detail && temporary_event(&db.events[i])) continue;
            display(out,&db.events[i],i+1,detail?DETAIL:LIST);
        }
        if(!strcmp(r->op,"report")) fprintf(out,"```\n");
        return 0;
    }
    size_t id=number(r->id);
    if(!id||id>db.count) { fprintf(out,"Unknown event ID\n"); return 2; }
    Event *e=&db.events[id-1];
    if(!strcmp(r->op,"show")) {
        display(out,e,id,r->verbose?DETAIL:SUMMARY);
        if(!e->decided || !r->verbose) {
            fingerprint(out,"Previous observation",&e->old);
            fingerprint(out,"Reviewed",&e->now);
        }
        return 0;
    }
    if(strcmp(e->status,"PENDING")) {
        fprintf(out,"Cannot update this event. Current status: %s\n",e->status); return 1;
    }
    if(!r->reason[0]) return 2;
    if(!strcmp(r->op,"approve")) {
        if(approve(e,out)) return 1;
    } else if(!strcmp(r->op,"reject")) strcpy(e->status,"REJECTED");
    else return 2;
    e->decided=time(NULL);
    e->uid=getuid();
    strcpy(e->reason,r->reason);
    save();
    display(out,e,id,r->verbose?DETAIL:SUMMARY);
    return 0;
}
