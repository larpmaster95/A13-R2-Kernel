/* SPDX-License-Identifier: MIT
 * ARM64 Linux diagnostic. No attachment, pinning, networking or persistent changes.
 * Test objects are anonymous and closed immediately. UAPI constants from linux/bpf.h.
 */
typedef unsigned int u32; typedef unsigned long u64; typedef long s64;
static long call(long n,long a,long b,long c){
 register long x8 __asm__("x8")=n; register long x0 __asm__("x0")=a;
 register long x1 __asm__("x1")=b; register long x2 __asm__("x2")=c;
 __asm__ volatile("svc #0":"+r"(x0):"r"(x8),"r"(x1),"r"(x2):"memory","cc"); return x0;
}
static void out(const char *s){unsigned long n=0;while(s[n])n++;call(64,1,(long)s,n);}
static void number(unsigned long n){char b[24];unsigned i=sizeof(b);b[--i]=0;do{b[--i]='0'+n%10;n/=10;}while(n);out(b+i);}
static void zero(void *p,unsigned n){volatile unsigned char *b=p;while(n--)*b++=0;}
static char logbuf[4096];
static void result(const char *name,long fd,int log){out(name);out(": ");if(fd>=0){call(57,fd,0,0);out("OK\n");return;}out("ERRNO=");number(-fd);out("\n");if(log && logbuf[0]){logbuf[sizeof(logbuf)-1]=0;out(logbuf);out("\n");}}
struct map_attr{u32 type,key,value,max,flags;};
static void map(const char *name,u32 type,u32 key,u32 value,u32 max,u32 flags){struct map_attr a={type,key,value,max,flags};result(name,call(280,0,(long)&a,sizeof(a)),0);}
struct insn{unsigned char code,regs;short off;int imm;};
struct prog_attr{u32 type,count;u64 insns,license;u32 log_level,log_size;u64 log_buf;u32 kern_version,prog_flags;};
static const char license[]="GPL";
static void prog(const char *name,u32 type,const struct insn *ins,u32 count){struct prog_attr a;zero(&a,sizeof(a));zero(logbuf,sizeof(logbuf));a.type=type;a.count=count;a.insns=(u64)ins;a.license=(u64)license;a.log_level=1;a.log_size=sizeof(logbuf);a.log_buf=(u64)logbuf;result(name,call(280,5,(long)&a,sizeof(a)),1);}
void _start(void){
 static const struct insn simple[]={{0xb7,0,0,1},{0x95,0,0,0}};
 static const struct insn boot[]={{0x85,0,0,125},{0xb7,0,0,1},{0x95,0,0,0}};
 static const struct insn jmp32[]={{0xb7,0,0,1},{0x16,0,1,0},{0xb7,0,0,1},{0x95,0,0,0}};
 out("A13 eBPF capability probe v1 (anonymous objects only)\n");
 map("hash",1,4,8,1,0);map("array",2,4,8,1,0);map("percpu_array",6,4,8,1,0);map("lru_hash",9,4,8,1,0);
 map("ringbuf",27,0,0,4096,0);map("mmapable_array",2,4,8,1,1024);
 prog("socket_filter",1,simple,2);prog("sched_cls",3,simple,2);prog("cgroup_skb",8,simple,2);
 prog("ktime_get_boot_ns/socket_filter",1,boot,3);prog("jmp32/socket_filter",1,jmp32,4);
 out("Done. EPERM/EACCES may indicate permissions, not absent support. No programs attached.\n");call(93,0,0,0);for(;;){}
}
