#include "fg.h"

int __real_rename(const char *old_path,const char *new_path);

int __wrap_rename(const char *old_path,const char *new_path) {
    // 테스트 실행 파일은 임시 상태의 fsync·close 직후에만 중단한다.
    if(!strcmp(new_path,STATE) && raise(SIGSTOP)!=0) return -1;
    return __real_rename(old_path,new_path);
}
