// Syscalls.bpf.c: runs inside kernel
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>

unsigned long long syscall_count[512];

char LICENSE[] SEC("license") = "GPL";

// For incrementing num of sys calls in a stack
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 4096);
    __uint(key_size, sizeof(u64)); // holds PID and Stack ID
    __uint(value_size, sizeof(u64));   
} stack_count SEC(".maps");

// Getting a call stack
struct {
    __uint(type, BPF_MAP_TYPE_STACK_TRACE);
    __uint(max_entries, 4096);           // Max entries was hit
    __uint(key_size, sizeof(u32));
    __uint(value_size, 4 * sizeof(u64)); // 4 return addresses (should be enough I think to see where it comes from)
} stacks SEC(".maps");
// from sched_share.bpf.c example
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 4096);          // Max entries was hit
    __type(key, u32);                   // pid of the task
    __type(value, u64);                 // num of calls
} pid_count SEC(".maps");

SEC("tp/raw_syscalls/sys_enter")
int handle_enter(struct trace_event_raw_sys_enter *ctx){

    // Getting the currentt system call id to incrmenet
    long int syscall_id = ctx->id;

    // ebpf protection
    if(syscall_id < 0 || syscall_id >= 512){
        return 0;
    }
    syscall_count[syscall_id]++;


    // Getting processor id
    u64 *s, fresh = 0;   
    u32 pid = bpf_get_current_pid_tgid() >> 32;
    s = bpf_map_lookup_elem(&pid_count, &pid); // getting value for PID key

    if(!s){                     // first run of process
        bpf_map_update_elem(&pid_count, &pid, &fresh, BPF_NOEXIST);
        s = bpf_map_lookup_elem(&pid_count, &pid);
        
    } 
    if(s) {                 // Null if map is full
        *s = *s + 1; // Updating current value for key
    }

    long stack_id = bpf_get_stackid(ctx, &stacks, BPF_F_USER_STACK);
    if(stack_id < 0){
        return 0; // Protection for ebpf
    }
    unsigned long key = ((unsigned long) pid << 32) | (uint32_t) stack_id;
    unsigned long *call_num = bpf_map_lookup_elem(&stack_count, &key);
    if(!call_num){ // First call from a stack
        bpf_map_update_elem(&stack_count, &key, &fresh, BPF_NOEXIST);
        call_num = bpf_map_lookup_elem(&stack_count, &key);
    }
    if(call_num){ // null if map is full
        *call_num = *call_num + 1;
    }
    return 0;
}