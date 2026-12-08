/* SPDX-License-Identifier: GPL-2.0-only */
/* Anonymous map and load-only verifier tests. No program is attached or run.
 * Run on a sacrificial/development test kernel only after full ABI review.
 */
#define _GNU_SOURCE
#include <linux/bpf.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <sys/syscall.h>
#include <sys/resource.h>
#include <sys/mman.h>
#include <stdlib.h>

#define INS(C,D,S,O,I) ((struct bpf_insn){.code=(C),.dst_reg=(D),.src_reg=(S),.off=(O),.imm=(I)})
#define MOV(D,S) INS(BPF_ALU64|BPF_MOV|BPF_X,D,S,0,0)
#define IMM(D,I) INS(BPF_ALU64|BPF_MOV|BPF_K,D,0,0,I)
#define CALL(I) INS(BPF_JMP|BPF_CALL,0,0,0,I)
#define JEQ(D,O,I) INS(BPF_JMP|BPF_JEQ|BPF_K,D,0,O,I)
#define ST(D,O) INS(BPF_ST|BPF_MEM|BPF_DW,D,0,O,0)
#define STX(D,S,O) INS(BPF_STX|BPF_MEM|BPF_DW,D,S,O,0)
#define EXIT INS(BPF_JMP|BPF_EXIT,0,0,0,0)
#define RESERVE(fd) INS(BPF_LD|BPF_DW|BPF_IMM,1,BPF_PSEUDO_MAP_FD,0,fd), INS(0,0,0,0,0), IMM(2,8), IMM(3,0), CALL(131)
#define N(a) (sizeof(a)/sizeof((a)[0]))
static int bpf_call(enum bpf_cmd cmd, union bpf_attr *a) { return (int)syscall(__NR_bpf,cmd,a,sizeof(*a)); }
static int test(const char *name, struct bpf_insn *p, unsigned n, int should_pass) {
    static char log[65536];
    union bpf_attr a={0};
    memset(log,0,sizeof(log));
    a.prog_type=BPF_PROG_TYPE_SOCKET_FILTER; a.insn_cnt=n;
    a.insns=(uint64_t)(uintptr_t)p; a.license=(uint64_t)(uintptr_t)"GPL";
    a.log_buf=(uint64_t)(uintptr_t)log; a.log_size=sizeof(log); a.log_level=1;
    int fd=bpf_call(BPF_PROG_LOAD,&a), e=errno;
    if(fd>=0) close(fd);
    /* Permission errors and empty logs aren't evidence of a rejected program. */
    int ok=should_pass ? fd>=0 : fd<0 && (e==EACCES || e==EINVAL) && log[0];
    printf("%s %s (fd=%d errno=%d)\n",ok?"PASS":"FAIL",name,fd,fd<0?e:0);
    if(!ok) fprintf(stderr,"%s\n",log);
    return ok?0:1;
}
int main(void) {
    union bpf_attr a={0};
    a.map_type=(enum bpf_map_type)27; a.max_entries=4096;
    struct rlimit lim={8*1024*1024,8*1024*1024};
    if(setrlimit(RLIMIT_MEMLOCK,&lim)<0) { perror("setrlimit"); return 2; }
    int fd=bpf_call(BPF_MAP_CREATE,&a);
    if(fd<0) {perror("ringbuf map");return 2;}
    void *c=mmap(NULL,4096,PROT_READ|PROT_WRITE,MAP_SHARED,fd,0);
    void *p=mmap(NULL,12288,PROT_READ,MAP_SHARED,fd,4096);
    if(c==MAP_FAILED || p==MAP_FAILED) {perror("mmap");close(fd);return 2;}
    /* Do not write positions or read live data. */
    munmap(c,4096);munmap(p,12288);
    struct bpf_insn ok_submit[]={RESERVE(fd),JEQ(0,4,0),ST(0,0),MOV(1,0),IMM(2,0),CALL(132),IMM(0,0),EXIT};
    struct bpf_insn ok_discard[]={RESERVE(fd),JEQ(0,3,0),MOV(1,0),IMM(2,0),CALL(133),IMM(0,0),EXIT};
    struct bpf_insn ok_alias[]={RESERVE(fd),MOV(6,0),JEQ(0,5,0),IMM(0,0),ST(6,0),MOV(1,6),IMM(2,0),CALL(132),IMM(0,0),EXIT};
    struct bpf_insn leak[]={RESERVE(fd),JEQ(0,1,0),IMM(0,0),IMM(0,0),EXIT};
    struct bpf_insn nullable[]={RESERVE(fd),ST(0,0),MOV(1,0),IMM(2,0),CALL(132),IMM(0,0),EXIT};
    struct bpf_insn oob[]={RESERVE(fd),JEQ(0,4,0),ST(0,8),MOV(1,0),IMM(2,0),CALL(132),IMM(0,0),EXIT};
    struct bpf_insn spill[]={RESERVE(fd),JEQ(0,4,0),STX(10,0,-8),MOV(1,0),IMM(2,0),CALL(132),IMM(0,0),EXIT};
    struct bpf_insn double_release[]={RESERVE(fd),JEQ(0,7,0),MOV(6,0),MOV(1,6),IMM(2,0),CALL(132),MOV(1,6),IMM(2,0),CALL(133),IMM(0,0),EXIT};
    struct bpf_insn bad_flags[]={RESERVE(fd),JEQ(0,3,0),MOV(1,0),IMM(2,4),CALL(132),IMM(0,0),EXIT};
    struct bpf_insn live_exit[]={RESERVE(fd),MOV(6,0),JEQ(0,1,0),IMM(0,0),IMM(0,0),EXIT};
    int fail=0;
#define T(a,yes) fail+=test(#a,a,N(a),yes)
    T(ok_submit,1);T(ok_discard,1);T(ok_alias,1);T(leak,0);T(nullable,0);T(oob,0);T(spill,0);T(double_release,0);T(bad_flags,0);T(live_exit,0);
    close(fd);
    return fail?1:0;
}
