/* SPDX-License-Identifier: Apache-2.0 */
/* Experimental Android 15 compatibility probe. No program is attached or run. */
#pragma once
#include <linux/bpf.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/utsname.h>
#include <unistd.h>
#include <cstdint>
#include <cstring>

namespace a13_v07 {
inline bpf_insn insn(uint8_t code, uint8_t dst=0, uint8_t src=0,
                     int16_t off=0, int32_t imm=0) {
    bpf_insn i{}; i.code=code; i.dst_reg=dst; i.src_reg=src;
    i.off=off; i.imm=imm; return i;
}
inline bool load_reserve_submit(int mapfd) {
    const bpf_insn code[] = {
        insn(BPF_LD|BPF_DW|BPF_IMM,1,BPF_PSEUDO_MAP_FD,0,mapfd), insn(0),
        insn(BPF_ALU64|BPF_MOV|BPF_K,2,0,0,8),
        insn(BPF_ALU64|BPF_MOV|BPF_K,3,0,0,0),
        insn(BPF_JMP|BPF_CALL,0,0,0,BPF_FUNC_ringbuf_reserve),
        insn(BPF_JMP|BPF_JEQ|BPF_K,0,0,4,0),
        insn(BPF_ST|BPF_MEM|BPF_DW,0,0,0,0),
        insn(BPF_ALU64|BPF_MOV|BPF_X,1,0),
        insn(BPF_ALU64|BPF_MOV|BPF_K,2,0,0,0),
        insn(BPF_JMP|BPF_CALL,0,0,0,BPF_FUNC_ringbuf_submit),
        insn(BPF_ALU64|BPF_MOV|BPF_K,0,0,0,0),
        insn(BPF_JMP|BPF_EXIT),
    };
    static const char license[]="GPL";
    union bpf_attr attr{};
    attr.prog_type=BPF_PROG_TYPE_SOCKET_FILTER;
    attr.insn_cnt=sizeof(code)/sizeof(code[0]);
    attr.insns=reinterpret_cast<uintptr_t>(code);
    attr.license=reinterpret_cast<uintptr_t>(license);
    const int fd=static_cast<int>(syscall(__NR_bpf,BPF_PROG_LOAD,&attr,sizeof(attr)));
    if(fd<0) return false;
    close(fd);
    return true;
}
inline bool compatible() {
#if !defined(__aarch64__)
    return false;
#else
    struct utsname name{};
    if(uname(&name)!=0 || std::strcmp(name.release,"4.14.186-28583815")!=0) return false;
    const long page=sysconf(_SC_PAGESIZE);
    if(page!=4096) return false;
    union bpf_attr attr{};
    attr.map_type=BPF_MAP_TYPE_RINGBUF;
    attr.max_entries=static_cast<uint32_t>(page);
    const int fd=static_cast<int>(syscall(__NR_bpf,BPF_MAP_CREATE,&attr,sizeof(attr)));
    if(fd<0) return false;
    void* consumer=mmap(nullptr,page,PROT_READ|PROT_WRITE,MAP_SHARED,fd,0);
    void* producer=mmap(nullptr,3*page,PROT_READ,MAP_SHARED,fd,page);
    const bool passed=consumer!=MAP_FAILED && producer!=MAP_FAILED && load_reserve_submit(fd);
    if(consumer!=MAP_FAILED) munmap(consumer,page);
    if(producer!=MAP_FAILED) munmap(producer,3*page);
    close(fd);
    return passed;
#endif
}
}
