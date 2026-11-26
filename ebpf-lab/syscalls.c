// syscalls.c: user space loader
#include <stdio.h>
#include <unistd.h>
#include <bpf/libbpf.h>
#include <bpf/bpf.h>
#include "syscalls.skel.h"
#include <string.h>

int main(int argc, char **argv)
{
    int time = 30; // time in sec
    if(argc == 2){
        time = atoi(argv[1]);
    }

    int fd; // PID count map fd
    int stack_fd; // stack id -> address map fd
    int count_fd; // pid, sid ->num calls map
    struct syscalls_bpf *skel;
    // stack count map
    unsigned long stack_key;
    unsigned long next_key;
    unsigned long stack_addr[4];
    unsigned long *next_stack = NULL;
    unsigned long stack_count;
    // pid count map
    unsigned int pid;
    unsigned int next_pid;
    unsigned int *next = NULL;
    unsigned long count;

    
    skel = syscalls_bpf__open_and_load(); 
    if (!skel) {
        fprintf(stderr, "load failed dawg\n");
        return 1;
    }

    if (syscalls_bpf__attach(skel)) {          // hook it to the tracepoint
        fprintf(stderr, "attach failed\n");
        syscalls_bpf__destroy(skel);
        return 1;
    }
    FILE *out = fopen("stack_output.txt","w");
    printf("Starting syscall trace \n");
    for(int i = 0; i < time; i++){
        sleep(1); // Doing 1 second deltas TODO: Make this param as well
        for (int j = 0;  j < 512; j ++){ // TODO: Make this not magic number
            if(skel->bss->syscall_count[j] != 0){
                fprintf(out,"%d %llu\n", j, skel->bss->syscall_count[j]);
                skel->bss->syscall_count[j] = 0;
            }
            
        }
    }

    // Per syscall array
    fprintf(out, "syscall counts\n");
   

    // Per process map
    fprintf(out,"\n\nProcess check\n");
    fd = bpf_map__fd(skel->maps.pid_count); // Next is really old pid but eh
    while(bpf_map_get_next_key(fd, next, &pid) == 0){
        // Gittin data do decode stacks
        char path [64];
        char line [512];

        bpf_map_lookup_elem(fd, &pid, &count);
        fprintf(out,"pid %u %lu\n",pid, count);

        snprintf(path, sizeof(path), "/proc/%u/maps", pid); // setting up a string to copy into path
        FILE *maps_file = fopen(path,"r");
        // Didnt brick something when opening up file for stack map on pid
        if(maps_file){
            while(fgets(line, sizeof(line),maps_file) != NULL){
                fprintf(out,"maps %u %s", pid, line);
            }
            fclose(maps_file);
        }
        
        next_pid = pid;
        next = &next_pid;
    }


    // Per Stack map
    stack_fd = bpf_map__fd(skel->maps.stacks);
    count_fd = bpf_map__fd(skel->maps.stack_count);

    while(bpf_map_get_next_key(count_fd, next_stack, &stack_key) == 0){
        bpf_map_lookup_elem(count_fd, &stack_key, &stack_count);
        unsigned int stack_pid = stack_key >> 32;
        unsigned int stack_id = stack_key & 0xFFFFFFFF;
        fprintf(out, "stack %u %u %lu", stack_pid, stack_id, stack_count);
        if (bpf_map_lookup_elem(stack_fd, &stack_id, stack_addr) == 0){
            for (int i = 0; i < 4 && stack_addr[i] != 0; i++){
                fprintf(out, " %lx", stack_addr[i]);
            }
            
        }
        fprintf(out,"\n");
        next_key = stack_key;
        next_stack = &next_key;
    }
    fclose(out);
    syscalls_bpf__destroy(skel);
    return 0;
}