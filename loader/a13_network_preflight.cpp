// SPDX-License-Identifier: Apache-2.0
// Standalone compile/run test for the proposed Android 15 loader integration.
// Never attach programs or change properties/sysctls/SELinux.
#include <linux/bpf.h>
#include <sys/syscall.h>
#include <sys/utsname.h>
#include <unistd.h>
#include <fcntl.h>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <cstdint>
#include <cstddef>
#include <initializer_list>
#include <sys/resource.h>
struct alignas(8) Query { uint32_t fd, type, flags, attach_flags; uint64_t ids; uint32_t count; };
static_assert(offsetof(Query,count)==24 && sizeof(Query)==32,"BPF query wire ABI");
static int query(int fd, unsigned type) {
    Query q{}; q.fd=fd; q.type=type;
    if(syscall(__NR_bpf,16,&q,sizeof(q))<0) {
        std::fprintf(stderr,"cgroup attach type %u query failed: %s\n",type,std::strerror(errno));return 1;
    }
    std::printf("cgroup query type %u: %u attached programs\n",type,q.count);return 0;
}
static int ring() {
    union bpf_attr a{};a.map_type=27; a.max_entries=static_cast<uint32_t>(sysconf(_SC_PAGESIZE));
    int fd=static_cast<int>(syscall(__NR_bpf,BPF_MAP_CREATE,&a,sizeof(a)));
    if(fd<0){std::fprintf(stderr,"Ring map allocation failed: %s\n",std::strerror(errno));return 1;}
    close(fd);return 0;
}
int main() {
    utsname u{}; if(uname(&u))return 2;
    std::printf("Kernel: %s; query and anonymous ring allocation only\n",u.release);
    int cg=open("/sys/fs/cgroup",O_RDONLY|O_DIRECTORY|O_CLOEXEC); if(cg<0){std::perror("cgroup");return 2;}
    int bad=0;
    // Legacy ingress/egress/create plus IPv4/IPv6 bind, connect and UDP message hooks.
    for(unsigned t: {0u,1u,2u,8u,9u,10u,11u,14u,15u,19u,20u}) bad|=query(cg,t);
    close(cg);bad|=ring();
    std::puts(bad ? "BLOCKED: networking prerequisites missing or denied" : "Query/allocation checks passed; actual load/attach/traffic and verifier tests still required");
    return bad?2:0;
}
