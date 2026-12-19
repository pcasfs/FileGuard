#include "fg.h"
#include <ctype.h>
const char *keys[]={"PermitRootLogin","PasswordAuthentication",
                           "PermitEmptyPasswords","PubkeyAuthentication"};
const char *values[]={"?","no","yes"};
const char *levels[]={"INFO","LOW","MEDIUM","HIGH","CRITICAL","UNKNOWN"};
typedef struct { char id[24]; int level; } Rule;
static Rule rules[2][2];
int window_seconds,distinct_files;
char decoy[PATHLEN];

static FILE *config(const char *name) {
    char path[PATH_MAX];
    ssize_t n=readlink("/proc/self/exe",path,sizeof path-1);
    if(n<0 || n>=PATH_MAX-1) die("executable path");
    path[n]=0;
    char *p=strrchr(path,'/')+1;
    size_t len=sizeof path-(p-path);
    if(snprintf(p,len,"config/%s",name)>=(int)len) die("config path");
    FILE *f=fopen(path,"r");
    if(!f) die(path);
    return f;
}

static int boolean(const char *s) {
    return !strcasecmp(s,"yes")?2:!strcasecmp(s,"no")?1:0;
}

void settings(void) {
    FILE *f=config("fileguard.conf");
    if(fscanf(f,"decoy %511s",decoy)!=1 || *decoy=='/' || strstr(decoy,"..")) goto bad;
    if(!strncmp(decoy,"./",2) || strstr(decoy,"/./") || strstr(decoy,"//") ||
       decoy[strlen(decoy)-1]=='/' || !strcmp(decoy,".")) goto bad;
    if(fscanf(f," window_seconds %d distinct_files %d",&window_seconds,&distinct_files)!=2 ||
       window_seconds<1 || window_seconds>86400 || distinct_files<2 || distinct_files>1000)
        goto bad;
    fclose(f);
    f=config("policies.conf");
    char line[256],id[24],root[8],pwd[8],risk[16],extra;
    int count=0;
    while(fgets(line,sizeof line,f)) {
        if(*line=='#'||*line=='\n') continue;
        if(sscanf(line,"%23s %7s %7s %15s %c",id,root,pwd,risk,&extra)!=4) goto bad;
        int a=boolean(root)-1,b=boolean(pwd)-1,k=0;
        while(k<5 && strcmp(levels[k],risk)) k++;
        if(a<0||b<0||k==5||rules[a][b].id[0]) goto bad;
        strcpy(rules[a][b].id,id);
        rules[a][b].level=k;
        count++;
    }
    if(count!=4||ferror(f)) goto bad;
    fclose(f);
    return;
bad:
    fprintf(stderr,"Invalid FileGuard configuration\n");
    exit(1);
}

// 설정 원문을 저장하지 않는다. 단순한 전역 yes/no 이외에는 추측하지 않는다.
void parse_ssh(Version *v,char *text,size_t len) {
    v->ssh=1;
    if(memchr(text,0,len)) v->invalid=1;
    text[len]=0;
    char *line;
    while((line=strsep(&text,"\n"))) {
        line[strcspn(line,"#")]=0;
        while(isspace((unsigned char)*line)) line++;
        if(!*line) continue;
        int has_equal=line[strcspn(line," \t=\r")]=='=';
        char *key=strsep(&line," \t=\r");
        if(!strcasecmp(key,"Include")||!strcasecmp(key,"Match")) v->invalid=1;
        for(int i=0;i<4;i++) if(!strcasecmp(key,keys[i])) {
            char val[16],extra;
            if(line) {
                while(isspace((unsigned char)*line)) line++;
                if(!has_equal && *line=='=') line++;
            }
            if(v->value[i] || !line || sscanf(line,"%15s %c",val,&extra)!=1 ||
               !(v->value[i]=boolean(val))) v->invalid=1;
        }
    }
    for(int i=0;i<4;i++) if(!v->value[i]) v->invalid=1;
}

static void result(Event *e,int level,const char *rule,const char *why) {
    strcpy(e->risk,levels[level]);
    strcpy(e->rule,rule);
    strcpy(e->why,why);
}
// 등급이 그대로여도 일부 항목의 위험이 커지거나 줄어들 수 있다.
enum Change ssh_change(const Event *e) {
    const Version *a=&e->old,*b=&e->now;
    if(!a->ssh || a->invalid || !b->ssh || b->invalid) return UNCOMPARABLE;
    int up=0,down=0;
    for(int i=0;i<4;i++) {
        int delta=(b->value[i]-a->value[i])*(i==3?-1:1);
        up|=delta>0;
        down|=delta<0;
    }
    return up && down ? MIXED : up ? WEAKENED : down ? IMPROVED : SAME;
}

void analyze(Event *e) {
    Version *a=&e->old,*b=&e->now;
    if(!a->ssh && !b->ssh) {
        result(e,0,"FIM-01","File integrity or metadata changed");
        return;
    }
    if(!b->ssh||b->invalid) {
        result(e,5,"SSH-UNKNOWN","REVIEW_REQUIRED: missing, ambiguous or unsupported SSH configuration");
        return;
    }
    int *x=b->value;
    Rule r=rules[x[0]-1][x[1]-1];
    int level=r.level;
    char ids[96],why[384];
    strcpy(ids,r.id);
    snprintf(why,sizeof why,"root login=%s, password authentication=%s",values[x[0]],values[x[1]]);
    if(x[2]==2) {
        strcat(ids,"+SSH-EMPTY");
        strcat(why,", empty passwords allowed");
        if(level<3) level=3;
    }
    if(x[3]==1) {
        strcat(ids,"+SSH-KEY");
        strcat(why,", public key authentication disabled");
        if(level<2) level=2;
    }
    enum Change change=ssh_change(e);
    if(change==SAME) strcat(ids,"+SSH-SAME");
    const char *notes[]={"previous configuration unavailable","no policy change",
                         "WEAKENED","IMPROVED","MIXED"};
    strcat(why,", ");
    strcat(why,notes[change]);
    result(e,level,ids,why);
}
