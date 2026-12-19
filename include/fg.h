#pragma once
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <sys/stat.h>
#include <time.h>
#include <limits.h>
#include <fcntl.h>
#include <signal.h>

#define PATHLEN 512
#define STATE ".fileguard/state"
typedef struct {
    off_t size;
    struct timespec mt, ct;
    ino_t ino;
    mode_t mode;
    unsigned char hash[32];
    int ssh, invalid, value[4];
} Version; // mode == 0 이면 존재하지 않음
typedef struct { char path[PATHLEN]; Version v; } File;
typedef struct { File *a; size_t n, cap; } List;
typedef struct {
    char path[PATHLEN], kind[32], risk[16], rule[96], why[384];
    Version old, now, baseline;
    time_t detected, decided;
    char status[16], reason[192];
    uid_t uid;
} Event;
typedef struct {
    char root[PATH_MAX];
    List base, seen;
    Event *events;
    size_t count;
} State;
extern State db;
extern volatile sig_atomic_t stopping;
void die(const char *msg);
void *resize(void *p, size_t n, size_t size);
int snapshot(const char *path, Version *v);
int scan(List *l);
int transient_scan_error(int error);
void append(List *l, const char *path, Version v);
int same(const Version *a, const Version *b);
void save(void);
void load(void);
int check(FILE *out);

#define CONTROL ".fileguard/control"
typedef struct { pid_t pid; int verbose; char op[16], id[32], reason[192]; } Request;
extern int live, verbose;
int request(int argc,char **argv,Request *r);
int command(Request *r,FILE *out);
int watch_loop(int lock);
int client(Request *r);
void watcher(int fd);
extern char decoy[PATHLEN];
void settings(void);
void parse_ssh(Version *v,char *text,size_t len);
void analyze(Event *e);
enum Change { UNCOMPARABLE, SAME, WEAKENED, IMPROVED, MIXED };
enum Change ssh_change(const Event *e);
enum View { SUMMARY, LIST, DETAIL };
int temporary_event(const Event *e);
void display(FILE *out,const Event *e,size_t id,enum View view);
Version lookup(List *l,const char *path);
Event *record(const char *path,const char *kind,Version old,Version now);
int decoy_hash(int fd,off_t size,unsigned char *hash);
void decoy_read(void);
void problem(const char *msg,int code);
void fingerprint(FILE *out,const char *label,const Version *v);
extern int window_seconds,distinct_files;
void correlate(size_t start);
extern const char *keys[], *values[], *levels[];
