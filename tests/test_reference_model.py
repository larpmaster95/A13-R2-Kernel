#!/usr/bin/env python3
"""Compile exact private guard/refinement/check_call functions with host stubs.
Not a Linux verifier integration or runtime test."""
import argparse, pathlib, re, subprocess, tempfile
p=argparse.ArgumentParser();p.add_argument('kernel',type=pathlib.Path);a=p.parse_args()
s=(a.kernel/'kernel/bpf/verifier.c').read_text()
def function(name):
 m=re.search(r'^static [^\n]*\b'+re.escape(name)+r'\(',s,re.M); assert m,name
 i=s.index('{',m.start()); depth=1;j=i+1
 while depth:
  depth+=(s[j]=='{')-(s[j]=='}');j+=1
 return s[m.start():j]
fixture=r'''
#include <linux/bpf.h>
#include <stdbool.h>
#include <stdint.h>
#include <assert.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>
typedef uint8_t u8; typedef uint64_t u64;
#ifndef MAX_BPF_REG
#define MAX_BPF_REG 11
#endif
#define CAP_SYS_ADMIN 21
#define A13_RING_OR_NULL 9
#define A13_RING_PTR 10
#define BPF_FUNC_ringbuf_reserve 131
#define BPF_FUNC_ringbuf_submit 132
#define BPF_FUNC_ringbuf_discard 133
#define BPF_FUNC_ktime_get_boot_ns 125
#define BPF_MAP_TYPE_RINGBUF 27
#define BPF_RB_NO_WAKEUP 1ULL
#define BPF_RB_FORCE_WAKEUP 2ULL
struct tnum { u64 value, mask; };
enum { NOT_INIT, SCALAR_VALUE, PTR_TO_CTX, CONST_PTR_TO_MAP, PTR_TO_MAP_VALUE, PTR_TO_MAP_VALUE_OR_NULL, PTR_TO_STACK, PTR_TO_PACKET, PTR_TO_PACKET_END };
struct bpf_map { int map_type; };
struct bpf_reg_state {int type,off; union { unsigned long raw; struct bpf_map *map_ptr; }; struct tnum var_off;};
struct bpf_verifier_state {struct bpf_reg_state regs[MAX_BPF_REG];};
struct bpf_verifier_env {struct bpf_verifier_state *cur_state;};
struct bpf_func_proto {int unused;};
static const struct bpf_func_proto bpf_ringbuf_reserve_proto={1},bpf_ringbuf_submit_proto={2},bpf_ringbuf_discard_proto={3};
#define CALLER_SAVED_REGS 6
static const int caller_saved[]={0,1,2,3,4,5};
enum { SRC_OP, DST_OP, DST_OP_NO_MARK };
static bool capable(int cap){return cap==CAP_SYS_ADMIN;}
static struct bpf_reg_state *cur_regs(struct bpf_verifier_env *e){return e->cur_state->regs;}
static int check_reg_arg(struct bpf_verifier_env *e,int n,int t){return (n>=MAX_BPF_REG || (t==SRC_OP && cur_regs(e)[n].type==NOT_INIT))?-EACCES:0;}
static bool tnum_is_const(struct tnum t){return t.mask==0;}
static bool tnum_equals_const(struct tnum t,u64 v){return t.mask==0&&t.value==v;}
static void __mark_reg_known_zero(struct bpf_reg_state *r){r->var_off=(struct tnum){0,0};}
static void mark_reg_known_zero(struct bpf_reg_state *r,int i){__mark_reg_known_zero(r+i);}
static void mark_reg_not_init(struct bpf_reg_state *r,int i){memset(r+i,0,sizeof(*r));}
'''
main=r'''
#define I(C,D,S,O,M) ((struct bpf_insn){.code=C,.dst_reg=D,.src_reg=S,.off=O,.imm=M})
int main(void){
 struct bpf_map map={27};struct bpf_verifier_state st={0};struct bpf_verifier_env env={&st};struct bpf_reg_state *r=st.regs;struct bpf_insn i;
 r[1]=(struct bpf_reg_state){.type=CONST_PTR_TO_MAP,.map_ptr=&map};r[2]=(struct bpf_reg_state){.type=SCALAR_VALUE,.var_off={8,0}};r[3]=(struct bpf_reg_state){.type=SCALAR_VALUE};
 assert(a13_ring_check_call(&env,131,&bpf_ringbuf_reserve_proto)==0);assert(r[0].type==A13_RING_OR_NULL&&r[0].raw==8);
 i=I(BPF_ST|BPF_MEM|BPF_DW,0,0,0,0);assert(a13_ring_guard(&env,&i)<0);
 struct bpf_verifier_state null=st;a13_ring_refine(&null,true);assert(!a13_ring_aliases(null.regs));assert(null.regs[0].type==SCALAR_VALUE);
 a13_ring_refine(&st,false);assert(r[0].type==A13_RING_PTR);
 i=I(BPF_JMP|BPF_EXIT,0,0,0,0);assert(a13_ring_guard(&env,&i)<0);
 i=I(BPF_ALU64|BPF_MOV|BPF_K,0,0,0,0);assert(a13_ring_guard(&env,&i)<0);
 i=I(BPF_STX|BPF_MEM|BPF_DW,10,0,-8,0);assert(a13_ring_guard(&env,&i)<0);
 i=I(BPF_ALU64|BPF_ADD|BPF_K,0,0,0,1);assert(a13_ring_guard(&env,&i)<0);
 i=I(BPF_ALU64|BPF_MOV|BPF_X,6,0,0,0);assert(a13_ring_guard(&env,&i)==0);r[6]=r[0];
 i=I(BPF_ALU64|BPF_MOV|BPF_K,0,0,0,0);assert(a13_ring_guard(&env,&i)==0);
 r[1]=r[6];r[2]=(struct bpf_reg_state){.type=SCALAR_VALUE,.var_off={4,0}};
 assert(a13_ring_check_call(&env,132,&bpf_ringbuf_submit_proto)<0);
 r[2].var_off.value=0;assert(a13_ring_check_call(&env,132,&bpf_ringbuf_submit_proto)==0);
 assert(a13_ring_aliases(r)==0&&r[6].type==NOT_INIT);assert(a13_ring_check_call(&env,133,&bpf_ringbuf_discard_proto)<0);
 puts("Host stub checks passed: reserve, nullable access rejection, NULL refinement, exit, alias loss, spill, arithmetic, alias copy, invalid flags, release, double release.");return 0;}
'''
with tempfile.TemporaryDirectory() as d:
 src=pathlib.Path(d)/'test.c';exe=pathlib.Path(d)/'test';src.write_text(fixture+'\n'.join(function(x) for x in ('a13_ring_reg','a13_ring_aliases','a13_ring_check_call','a13_ring_refine','a13_ring_guard'))+main)
 subprocess.run(['cc','-Wall','-Wextra','-Werror','-o',str(exe),str(src)],check=True);subprocess.run([str(exe)],check=True)
