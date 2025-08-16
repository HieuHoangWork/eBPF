#pragma once

/* BPF side: đã có __u* từ vmlinux.h. User-space: lấy từ <linux/types.h>. */
#if defined(__VMLINUX_H__) || defined(__BPF_TRACING__) || defined(__KERNEL__)
  /* nothing */
#else
  #include <linux/types.h>
#endif

enum event_type {
    EVT_OPENAT    = 1,
    EVT_OPENAT2   = 2,
    EVT_WRITE     = 3,
    EVT_UNLINKAT  = 4,
    EVT_RENAMEAT2 = 5,
};

#define MAX_PATH 256

struct file_event {
    __u64 ts_ns;
    __u32 pid;
    __u32 tid;
    __u32 uid;
    __u8  type;
    __s32 fd;
    __s64 count;
    __u32 flags;
    char  comm[16];
    char  path[MAX_PATH];
    char  new_path[MAX_PATH];
};
