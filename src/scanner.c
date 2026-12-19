#include "fg.h"
#include <dirent.h>
#include <openssl/evp.h>
#include <linux/openat2.h>
#include <sys/syscall.h>

void append(List *l, const char *path, Version v) {
    if(l->n>=1000000) { errno=EFBIG; die("file limit"); }
    if (l->n == l->cap) {
        l->cap = l->cap ? l->cap*2 : 64;
        l->a = resize(l->a, l->cap, sizeof(File));
    }
    File *f = &l->a[l->n++];
    strcpy(f->path, path);
    f->v = v;
}

int same(const Version *a, const Version *b) {
    // 구조체 패딩은 비교하지 않는다. 설정값은 동일 해시에서 다시 유도할 수 있다.
    return a->size==b->size && a->ino==b->ino && a->mode==b->mode &&
        a->mt.tv_sec==b->mt.tv_sec && a->mt.tv_nsec==b->mt.tv_nsec &&
        a->ct.tv_sec==b->ct.tv_sec && a->ct.tv_nsec==b->ct.tv_nsec &&
        !memcmp(a->hash,b->hash,sizeof a->hash);
}

// 중간 디렉터리까지 링크 추적을 막아 감시 범위를 벗어나지 않는다.
static int beneath(const char *path, int flags) {
    int root = open(db.root, O_PATH|O_DIRECTORY|O_NOFOLLOW);
    if (root < 0) return -1;
    struct open_how how = {.flags=flags|O_CLOEXEC,
        .resolve=RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS};
    int fd = syscall(SYS_openat2,root,path,&how,sizeof how);
    int e = errno;
    close(root);
    errno = e;
    return fd;
}

static void metadata(Version *v, struct stat s) {
    v->size=s.st_size;
    v->mode=s.st_mode;
    v->ino=s.st_ino;
    v->mt=s.st_mtim;
    v->ct=s.st_ctim;
}

// 열린 fd가 유효해도 rename 뒤 같은 경로가 다른 inode를 가리킬 수 있다.
// O_PATH로 다시 열어 이름과 버전을 함께 검증한다. atime은 읽기만 해도 변한다.
static int verify_path(const char *path,const struct stat *before) {
    int fd=beneath(path,O_PATH);
    if(fd<0) return -1;
    struct stat after;
    int rc=fstat(fd,&after);
    int saved=errno;
    close(fd);
    if(rc) { errno=saved; return -1; }
    if(before->st_dev!=after.st_dev || before->st_ino!=after.st_ino ||
       before->st_mode!=after.st_mode || before->st_size!=after.st_size ||
       before->st_mtim.tv_sec!=after.st_mtim.tv_sec ||
       before->st_mtim.tv_nsec!=after.st_mtim.tv_nsec ||
       before->st_ctim.tv_sec!=after.st_ctim.tv_sec ||
       before->st_ctim.tv_nsec!=after.st_ctim.tv_nsec) {
        errno=EAGAIN;
        return -1;
    }
    return 0;
}

static int read_once(const char *path,Version *v) {
    memset(v,0,sizeof *v);
    int fd = beneath(path,O_RDONLY|O_NONBLOCK);
    if (fd<0) return -1;
    int rc=-1,saved;
    struct stat s;
    EVP_MD_CTX *md=EVP_MD_CTX_new();
    if (fstat(fd,&s)) goto done;
    if (!S_ISREG(s.st_mode)) { errno=EAGAIN; goto done; }
    metadata(v,s);
    if(!strcmp(path,decoy)) {
        if(decoy_hash(fd,v->size,v->hash)) goto done;
        goto verify;
    }
    if (!md || !EVP_DigestInit_ex(md,EVP_sha256(),NULL)) goto crypto;
    const char *name=strrchr(path,'/');
    int ssh=!strcmp(name?name+1:path,"sshd_config");
    off_t remaining=s.st_size;
    size_t used=0;
    char text[65537],buf[16384];
    for (;;) {
        if(stopping) { errno=EINTR; goto done; }
        ssize_t n=read(fd,buf,sizeof buf);
        if (n<0 && errno==EINTR && !stopping) continue;
        if (n<0) goto done;
        // 계속 커지는 파일을 EOF까지 따라가거나 잘린 파일을 정상 해시로 확정하지 않는다.
        if(n>remaining || (!n && remaining)) { errno=EAGAIN; goto done; }
        if(!n) break;
        remaining-=n;
        if(ssh && used+(size_t)n<sizeof text) {
            memcpy(text+used,buf,n);
            used+=n;
        } else if(ssh) v->invalid=1;
        if (!EVP_DigestUpdate(md,buf,n)) goto crypto;
    }
    if(ssh) parse_ssh(v,text,used);
    if (!EVP_DigestFinal_ex(md,v->hash,NULL)) goto crypto;
verify:
    rc=verify_path(path,&s);
    goto done;
crypto:
    errno=EIO;
done:
    saved=errno;
    EVP_MD_CTX_free(md);
    close(fd);
    errno=saved;
    return rc;
}

// 첫 시도 외에 2, 4, 8, 16 ms만 기다린다. 권한/입출력 오류는 즉시 반환한다.
int transient_scan_error(int error) {
    return error==EAGAIN || error==ENOENT || error==ESTALE || error==ENOTDIR;
}

static int retry_scan(int error,int attempt,const char *path) {
    if(stopping || attempt>=4 || !transient_scan_error(error)) return 0;
    if(verbose) fprintf(stderr,"Scan retry %d/4 · %s · %s\n",attempt+1,path,strerror(error));
    struct timespec delay={.tv_nsec=2000000L<<attempt};
    while(!stopping && nanosleep(&delay,&delay)<0) {
        if(errno!=EINTR) return 0;
    }
    return !stopping;
}

// 단건 승인도 다시 연 파일로 검증한다. 읽던 중 사라진 파일은 삭제 확정 근거가 아니다.
int snapshot(const char *path,Version *v) {
    for(int attempt=0;;attempt++) {
        if(!read_once(path,v)) return 0;
        int error=errno;
        if(error==ENOENT && v->mode) error=EAGAIN;
        if(!retry_scan(error,attempt,path)) {
            errno=stopping?EINTR:error;
            return -1;
        }
    }
}

// 공유 경로 버퍼는 성공하면 부모 경로로 복원하고 실패하면 문제 경로를 유지한다.
static int walk(List *l,char path[PATHLEN]) {
    size_t len=strlen(path);
    int fd=beneath(len?path:".",O_RDONLY|O_DIRECTORY);
    if(fd<0) return -1;
    DIR *d=fdopendir(fd);
    if(!d) { int saved=errno; close(fd); errno=saved; return -1; }
    struct stat before;
    int rc=-1,saved;
    if(fstat(fd,&before)) goto finish;
    for (;;) {
        if(stopping) { errno=EINTR; break; }
        errno=0;
        struct dirent *ent=readdir(d);
        if(!ent) {
            // 순회 중 항목이 바뀌면 readdir 자체가 성공해도 목록이 불완전할 수 있다.
            if(!errno) rc=verify_path(len?path:".",&before);
            break;
        }
        const char *name=ent->d_name;
        if(!strcmp(name,".") || !strcmp(name,"..")) continue;
        for(const unsigned char *p=(const unsigned char *)name;*p;p++) {
            if(*p<32||*p==127) { errno=EINVAL; goto finish; }
        }
        if(snprintf(path+len,PATHLEN-len,"%s%s",len?"/":"",name)>=(int)(PATHLEN-len)) {
            errno=ENAMETOOLONG; break;
        }
        struct stat st;
        if(fstatat(fd,name,&st,AT_SYMLINK_NOFOLLOW)) break;
        if(S_ISDIR(st.st_mode)) {
            if(walk(l,path)) break;
        } else if(S_ISREG(st.st_mode)) {
            Version v;
            if(read_once(path,&v)) break;
            append(l,path,v);
        } else fprintf(stderr,"Skipping non-regular file: %s\n",path);
        path[len]=0;
    }
finish:
    saved=errno;
    if(closedir(d) && !rc) return -1;
    errno=saved;
    return rc;
}

static int order(const void *a,const void *b) {
    return strcmp(((const File*)a)->path,((const File*)b)->path);
}
int scan(List *l) {
    for(int attempt=0;;attempt++) {
        // 재시도마다 처음부터 수집한다. 실패한 후보는 비교·승인·저장 경로로 넘기지 않는다.
        List candidate={0};
        char path[PATHLEN]="";
        if(!walk(&candidate,path)) {
            if(candidate.n) qsort(candidate.a,candidate.n,sizeof(File),order);
            *l=candidate;
            return 0;
        }
        int error=errno;
        free(candidate.a);
        const char *where=*path?path:".";
        if(retry_scan(error,attempt,where)) continue;
        if(!stopping) {
            char message[PATHLEN+64];
            snprintf(message,sizeof message,"scan incomplete (%s, attempt %d)",where,attempt+1);
            problem(message,error);
        }
        errno=stopping?EINTR:error;
        return -1;
    }
}
