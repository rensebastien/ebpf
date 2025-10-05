/* The use of a BPF map allows the program to maintain a count of how many times each process has called do_unlinkat which can help detect malicious users trying to delete a  huge number of files */

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

char LICENSE[] SEC("license") = "Dual BSD/GPL";

// Define a map to count syscalls
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1024); // Adjust size as needed
    __type(key, pid_t); // Key type: PID
    __type(value, u64); // Value type: count
} syscall_count_map SEC(".maps");



SEC("kprobe/do_unlinkat")
int BPF_KPROBE(do_unlinkat, int dfd, struct filename *name) {
    pid_t pid = bpf_get_current_pid_tgid() >> 32;
    u64 *count, zero = 0;
    count = bpf_map_lookup_elem(&syscall_count_map, &pid);
    
    if (count) {
        __sync_fetch_and_add(count, 1); // Increment existing count
        bpf_printk("ENTRY: pid = %d, filename = %s, count = %llu\n", pid, name, *count);
    
    } else {
    
        bpf_map_update_elem(&syscall_count_map, &pid, &zero, BPF_ANY); // Initialize count
        __sync_fetch_and_add(&zero, 1); // Set to 1
        bpf_printk("ENTRY: pid = %d, filename = %s, count = %llu\n", pid, name, *count);

 
    }
    
    return 0;

}

SEC("kretprobe/do_unlinkat")
int BPF_KRETPROBE(do_unlinkat_exit, long ret) {
    pid_t pid = bpf_get_current_pid_tgid() >> 32;
    if (ret < 0) {
        bpf_printk("EXIT: pid = %d, ERROR = %ld\n", pid, ret);
    } else {
        bpf_printk("EXIT: pid = %d, ret = %ld\n", pid, ret);
    }
    return 0;
}


