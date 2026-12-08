#!/usr/bin/env python3
"""Host test of the new ABI and real syscall handler with controlled stubs.
Not a kernel build or a runtime BPF verifier test.
"""
import pathlib,sys,re,tempfile,subprocess
k=pathlib.Path(sys.argv[1]);s=(k/'kernel/bpf/syscall.c').read_text();h=(k/'include/uapi/linux/bpf.h').read_text()
m=re.search(r'struct a13_bpf_query_attr \{.*?\};',h,re.S);assert m
f=re.search(r'static int a13_bpf_prog_query\(.*?^\}',s,re.S|re.M);assert f
fixture=r'''
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdbool.h>
#include <errno.h>
#include <assert.h>
#define __user
#define __u32 uint32_t
#define __aligned_u64 uint64_t __attribute__((aligned(8)))
#define u32 uint32_t
#define BPF_F_QUERY_EFFECTIVE 1U
#define BPF_CGROUP_SOCK_OPS 3
#define CAP_NET_ADMIN 12
#define BUILD_BUG_ON(x) _Static_assert(!(x), "wire ABI")
#define min(a,b) ((a)<(b)?(a):(b))
#define IS_ERR(p) ((p)==NULL)
#define PTR_ERR(p) (-EBADF)
#define kfree(p) free(p)
#define put_user(val,ptr) (*(ptr)=(val),0)
#define u64_to_user_ptr(x) ((void *)(uintptr_t)(x))
union bpf_attr { uint64_t align; unsigned char bytes[80]; };
struct cgroup {int dummy;}; static struct cgroup cg;
static bool cap=true;
static bool capable(int x){return cap && x==CAP_NET_ADMIN;}
static void *memchr_inv(const void *b,int ch,size_t n){const unsigned char *p=b;while(n--){if(*p!=ch)return (void*)p;p++;}return NULL;}
static struct cgroup *cgroup_get_from_fd(u32 fd){return fd==5?&cg:NULL;}
static void cgroup_put(struct cgroup *c){assert(c==&cg);}
static int copy_to_user(void *d,const void *s,size_t n){memcpy(d,s,n);return 0;}
'''
stub=r'''
static int a13_cgroup_query_snapshot(struct cgroup *c,const struct a13_bpf_query_attr *q,u32 *flags,u32 *count,u32 **ids){assert(c==&cg);*flags=2;*count=2;*ids=NULL;if(q->prog_ids&&q->prog_cnt){*ids=calloc(min(q->prog_cnt,2),sizeof(u32));assert(*ids);(*ids)[0]=10;if(q->prog_cnt>1)(*ids)[1]=20;}return 0;}
'''
main=r'''
int main(void){union bpf_attr a={0},out={0};struct a13_bpf_query_attr q={0},r;uint32_t ids[2]={0};q.target_fd=5;q.attach_type=1;
memcpy(&a,&q,sizeof(q));assert(a13_bpf_prog_query(&a,&out)==0);memcpy(&r,&out,sizeof(r));assert(r.prog_cnt==2&&r.attach_flags==2);
q.prog_ids=(uintptr_t)ids;q.prog_cnt=1;memcpy(&a,&q,sizeof(q));assert(a13_bpf_prog_query(&a,&out)==-ENOSPC&&ids[0]==10&&ids[1]==0);
q.prog_cnt=2;memcpy(&a,&q,sizeof(q));assert(a13_bpf_prog_query(&a,&out)==0&&ids[1]==20);
q.attach_type=8;memcpy(&a,&q,sizeof(q));assert(a13_bpf_prog_query(&a,&out)==-EINVAL);
q.attach_type=1;q.query_flags=2;memcpy(&a,&q,sizeof(q));assert(a13_bpf_prog_query(&a,&out)==-EINVAL);
q.query_flags=0;q.target_fd=6;memcpy(&a,&q,sizeof(q));assert(a13_bpf_prog_query(&a,&out)==-EBADF);
q.target_fd=5;memcpy(&a,&q,sizeof(q));a.bytes[29]=1;assert(a13_bpf_prog_query(&a,&out)==-EINVAL);a.bytes[29]=0;
cap=false;assert(a13_bpf_prog_query(&a,&out)==-EPERM);puts("8 query handler host checks passed");return 0;}
'''
with tempfile.TemporaryDirectory() as d:
    p=pathlib.Path(d)/'query.c';e=pathlib.Path(d)/'query';p.write_text(fixture+m.group()+stub+f.group()+main);subprocess.run(['cc','-Wall','-Wextra','-Werror','-o',str(e),str(p)],check=True);subprocess.run([str(e)],check=True)
