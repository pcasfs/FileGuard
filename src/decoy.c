#include "fg.h"
#include <sys/mman.h>
#include <setjmp.h>
#include <openssl/evp.h>

static sigjmp_buf on_truncate;
static void truncated(int sig) {
    (void)sig;
    siglongjmp(on_truncate,1);
}

// Linux mmap 접근은 IN_ACCESS를 만들지 않는다. IN_ACCESS 필터를 잠시
// 끄지 않으므로 검사 중 외부 read도 감시된다. 동시 truncate의 SIGBUS는 재검사한다.
int decoy_hash(int fd,off_t size,unsigned char *hash) {
    if(!size) return EVP_Digest("",0,hash,NULL,EVP_sha256(),NULL)?0:-1;
    void *addr=mmap(NULL,size,PROT_READ,MAP_PRIVATE,fd,0);
    if(addr==MAP_FAILED) return -1;
    struct sigaction sa={.sa_handler=truncated},old;
    sigemptyset(&sa.sa_mask);
    volatile int rc=-1;
    EVP_MD_CTX *md=EVP_MD_CTX_new();
    if(md && EVP_DigestInit_ex(md,EVP_sha256(),NULL) && !sigaction(SIGBUS,&sa,&old)) {
        if(!sigsetjmp(on_truncate,1) &&
           EVP_DigestUpdate(md,addr,size) && EVP_DigestFinal_ex(md,hash,NULL)) rc=0;
        sigaction(SIGBUS,&old,NULL);
    }
    EVP_MD_CTX_free(md);
    munmap(addr,size);
    if(rc) errno=EAGAIN;
    return rc;
}
