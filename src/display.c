#include "fg.h"
#include <fnmatch.h>

void fingerprint(FILE *out,const char *label,const Version *v) {
    fprintf(out,"  %s: ",label);
    if(!v->mode) { fprintf(out,"absent\n"); return; }
    fprintf(out,"%04o %ld bytes mtime=%ld.%09ld sha256=",v->mode&07777,
        (long)v->size,v->mt.tv_sec,v->mt.tv_nsec);
    for(int i=0;i<32;i++) fprintf(out,"%02x",v->hash[i]);
    fputc('\n',out);
}

// 파일명은 추정에만 쓴다. 기준에 등록된 파일과 모든 보안 경고는 항상 표시한다.
int temporary_event(const Event *e) {
    if(e->baseline.mode || strcmp(e->risk,"INFO") || strcmp(e->rule,"FIM-01")) return 0;
    const char *name=strrchr(e->path,'/');
    name=name?name+1:e->path;
    const char *patterns[]={"sed??????","*.tmp","*.tmp.??????",".*.swp",".*.swo","*~"};
    for(size_t i=0;i<sizeof patterns/sizeof *patterns;i++)
        if(!fnmatch(patterns[i],name,0)) return 1;
    return 0;
}

static const char *operation(const char *kind) {
    static const struct { const char *code,*name; } names[]={
        {"CREATE","File created"},{"DELETE","File deleted"},{"REPLACE","File replaced"},
        {"MODIFY","File modified"},{"CHMOD","Permissions changed"},{"MOVE_FROM","File moved from this path"},
        {"MOVE_TO","File moved to this path"},{"DECOY READ","Decoy file read"},
        {"DECOY MODIFIED","Decoy file modified"},{"DECOY DELETED","Decoy file deleted"},
        {"CORRELATION","Related changes detected"}
    };
    for(size_t i=0;i<sizeof names/sizeof *names;i++)
        if(!strcmp(kind,names[i].code)) return names[i].name;
    return kind;
}

static int violation(const Event *e) {
    return !strcmp(e->risk,"MEDIUM") || !strcmp(e->risk,"HIGH") || !strcmp(e->risk,"CRITICAL");
}

static const char *headline(const Event *e) {
    if(!e->old.ssh && !e->now.ssh) return operation(e->kind);
    if(!strcmp(e->risk,"UNKNOWN")) return "SSH policy assessment inconclusive";
    switch(ssh_change(e)) {
        case SAME: return violation(e)?"Existing SSH policy violation persists":"SSH policy unchanged";
        case WEAKENED: return "SSH configuration change increased risk";
        case IMPROVED: return violation(e)?"SSH security improved · Risk remains":"SSH security improved";
        case MIXED: return "SSH security improved in some areas · Risk increased in others";
        default: return "SSH policy assessed · Previous settings unavailable";
    }
}

static void explain(FILE *out,const Event *e) {
    if(!strcmp(e->risk,"UNKNOWN")) {
        fprintf(out,"  Reason: %s\n  Action: Review the configuration file and its change history.\n",
            e->now.mode?"Missing values, duplicate directives, or unsupported syntax.":"The SSH configuration file is missing.");
    } else if(e->now.ssh) {
        const int *x=e->now.value;
        fprintf(out,"  Current policy: root login %s, password authentication %s%s%s\n",
            x[0]==2?"allowed":"disabled",x[1]==2?"allowed":"disabled",
            x[2]==2?", empty passwords allowed":"",x[3]==1?", public key authentication disabled":"");
        fprintf(out,"  Action: %s\n",violation(e)?
            "Review the affected SSH settings against your access policy.":"Verify that the file change was authorized.");
    } else if(!strncmp(e->kind,"DECOY ",6)) {
        fprintf(out,"  Reason: Activity detected on a protected decoy file.\n"
                    "  Action: Investigate the users and processes involved.\n");
    } else if(!strcmp(e->kind,"CORRELATION")) {
        fprintf(out,"  Reason: %s\n  Action: Review related events in the same time window.\n",
            !strcmp(e->rule,"PAT-BURST")?"Multiple paths changed in rapid succession.":
            "A decoy file was deleted shortly after an SSH configuration change.");
    } else {
        fprintf(out,"  Action: Verify that the change was authorized.\n");
    }
}

void display(FILE *out,const Event *e,size_t id,enum View view) {
    char date[64];
    struct tm tm;
    localtime_r(&e->detected,&tm);
    strftime(date,sizeof date,view==SUMMARY?"%F %T":"%FT%T%z",&tm);
    int color=out==stdout && isatty(1) && !getenv("NO_COLOR");
    if(color) {
        int k=0;
        while(k<5 && strcmp(levels[k],e->risk)) k++;
        fprintf(out,"\033[%dm",(int[]){36,32,33,31,91,35}[k]);
    }
    const char *reset=color?"\033[0m":"";
    if(view==SUMMARY) {
        fprintf(out,"\n[%s] %s%s\n",e->risk,headline(e),reset);
        fprintf(out,"  Target: %s",e->path);
        if(e->old.ssh || e->now.ssh) fprintf(out,"  ·  Change: %s",operation(e->kind));
        fputc('\n',out);
    } else {
        fprintf(out,"EVT-%04zu %s [%s] %s %s %s%s",id,date,e->risk,e->kind,e->path,e->status,reset);
        if(view==LIST) {
            fprintf(out,"  ·  %s\n",headline(e));
            return;
        }
        fprintf(out,"\n  %s\n",headline(e));
    }
    if(e->old.ssh || e->now.ssh) {
        enum Change change=ssh_change(e);
        if(change==SAME) fprintf(out,"  Settings unchanged · No new risk\n");
        if(change==UNCOMPARABLE) fprintf(out,"  Settings comparison unavailable\n");
        for(int i=0;i<4;i++) {
            if(view!=DETAIL && (change==UNCOMPARABLE || e->old.value[i]==e->now.value[i])) continue;
            fprintf(out,"  %s: %s -> %s\n",keys[i],values[e->old.value[i]],values[e->now.value[i]]);
        }
    }
    explain(out,e);
    if(view==DETAIL) fprintf(out,"  %s: %s\n",e->rule,e->why);
    else {
        // SSH-SAME은 위의 설정 변화 설명과 중복되므로 상세 기록에만 남긴다.
        const char *suffix=strstr(e->rule,"+SSH-SAME");
        int length=suffix ? (int)(suffix-e->rule) : (int)strlen(e->rule);
        fprintf(out,"  EVT-%04zu · %s · %s · %.*s\n",id,date,e->status,length,e->rule);
    }
    if(e->decided) {
        if(view==DETAIL) {
            fingerprint(out,"Baseline before decision",&e->baseline);
            fingerprint(out,"Reviewed",&e->now);
            fprintf(out,"  Decision: %s uid=%u time=%ld reason=%s\n",
                    e->status,e->uid,(long)e->decided,e->reason);
        } else fprintf(out,"  Decision reason: %s (UID %u)\n",e->reason,e->uid);
    }
}
