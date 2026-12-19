#include "fg.h"
#include <openssl/evp.h>
State db;
void die(const char *msg) { perror(msg); exit(1); }
void *resize(void *p,size_t n,size_t size) {
    void *q=reallocarray(p,n,size);
    if(!q && n) die("memory");
    return q;
}

typedef struct {
    char magic[16], root[PATH_MAX];
    size_t base,seen,count;
} Header;

static void corrupt(void) {
    fprintf(stderr,"Invalid or corrupted state\n");
    exit(1);
}

// stdio가 부분 입출력을 처리한다. 길이 불일치와 손상은 즉시 중단한다.
static void transfer(FILE *fp,int writing) {
    Header h={"FileGuard2","",db.base.n,db.seen.n,db.count};
    strcpy(h.root,db.root);
    if(!writing) {
        struct stat st;
        if(fread(&h,sizeof h,1,fp)!=1 || fstat(fileno(fp),&st) ||
           memcmp(h.magic,"FileGuard2",11) || !memchr(h.root,0,sizeof h.root) ||
           h.base>1000000 || h.seen>1000000 || h.count>1000000 ||
           sizeof h+(h.base+h.seen)*sizeof(File)+h.count*sizeof(Event)+32!=(size_t)st.st_size)
            corrupt();
        rewind(fp);
        strcpy(db.root,h.root);
        db.base.n=db.base.cap=h.base;
        db.seen.n=db.seen.cap=h.seen;
        db.count=h.count;
        db.base.a=resize(NULL,h.base,sizeof(File));
        db.seen.a=resize(NULL,h.seen,sizeof(File));
        db.events=resize(NULL,h.count,sizeof(Event));
    }
    void *parts[]={&h,db.base.a,db.seen.a,db.events};
    size_t lens[]={sizeof h,h.base*sizeof(File),h.seen*sizeof(File),h.count*sizeof(Event)};
    EVP_MD_CTX *ctx=EVP_MD_CTX_new();
    unsigned char sum[32],expected[32];
    if(!ctx || !EVP_DigestInit_ex(ctx,EVP_sha256(),NULL)) die("digest");
    for(int i=0;i<4;i++) if(lens[i]) {
        if(writing) {
            if(fwrite(parts[i],1,lens[i],fp)!=lens[i]) die("write state");
        } else if(fread(parts[i],1,lens[i],fp)!=lens[i]) corrupt();
        if(!EVP_DigestUpdate(ctx,parts[i],lens[i])) die("digest");
    }
    if(!EVP_DigestFinal_ex(ctx,sum,NULL)) die("digest");
    EVP_MD_CTX_free(ctx);
    if(writing) {
        if(fwrite(sum,1,32,fp)!=32) die("checksum");
    } else if(fread(expected,1,32,fp)!=32 || memcmp(sum,expected,32)) corrupt();
}
void load(void) {
    int fd=open(STATE,O_RDONLY|O_NONBLOCK|O_NOFOLLOW);
    if(fd<0) die("state (run init first)");
    struct stat st;
    if(fstat(fd,&st)||!S_ISREG(st.st_mode)||st.st_uid!=getuid()||(st.st_mode&077))
        corrupt();
    FILE *fp=fdopen(fd,"rb");
    if(!fp) die("state (run init first)");
    transfer(fp,0);
    fclose(fp);
}
void save(void) {
    // 같은 디렉터리에서 fsync 후 rename하여 기준과 이력을 함께 교체한다.
    char tmp[]=STATE".XXXXXX";
    int fd=mkstemp(tmp);
    if(fd<0) die("temporary state");
    FILE *fp=fdopen(fd,"wb");
    if(!fp) die("state");
    transfer(fp,1);
    if(fflush(fp)||fsync(fd)||fclose(fp)||rename(tmp,STATE)) die("commit");
    fd=open(".fileguard",O_DIRECTORY|O_RDONLY);
    if(fd<0 || fsync(fd)) die("sync directory");
    close(fd);
}

void problem(const char *msg,int code) {
    int fd=open(".fileguard/errors.log",O_WRONLY|O_APPEND|O_NOFOLLOW|O_CREAT,0600);
    const char *why=code?strerror(code):"";
    fprintf(stderr,"%s %s\n",msg,why);
    if(fd<0 || dprintf(fd,"%ld %s %s\n",(long)time(NULL),msg,why)<0)
        perror("error log");
    if(fd>=0) close(fd);
    errno=code;
}
