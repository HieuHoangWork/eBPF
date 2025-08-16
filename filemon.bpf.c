// eBPF: hook syscalls, đẩy event qua ring buffer; kèm shared-mem stats (mmap)
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include "shared.h"

char LICENSE[] SEC("license") = "Dual BSD/GPL";

// Ring buffer map
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 256 * 1024);
} rb SEC(".maps");

// Stats mmap-able (shared memory)
struct stats {
    __u64 total_events;
    __u64 ringbuf_dropped;
};
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct stats);
    __uint(map_flags, BPF_F_MMAPABLE);
} stats_map SEC(".maps");

static __always_inline void fill_ids(struct file_event *e)
{
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u64 uid_gid  = bpf_get_current_uid_gid();
    e->pid = pid_tgid >> 32;
    e->tid = (__u32)pid_tgid;
    e->uid = (__u32)uid_gid;
    bpf_get_current_comm(&e->comm, sizeof(e->comm));
    e->ts_ns = bpf_ktime_get_ns();
}

static __always_inline void bump_total(void)
{
    __u32 k = 0;
    struct stats *s = bpf_map_lookup_elem(&stats_map, &k);
    if (s) __sync_fetch_and_add(&s->total_events, 1);
}

static __always_inline void bump_drop(void)
{
    __u32 k = 0;
    struct stats *s = bpf_map_lookup_elem(&stats_map, &k);
    if (s) __sync_fetch_and_add(&s->ringbuf_dropped, 1);
}

/* openat */
SEC("tracepoint/syscalls/sys_enter_openat")
int tp_openat(struct trace_event_raw_sys_enter *ctx)
{
    bump_total();
    struct file_event *e = bpf_ringbuf_reserve(&rb, sizeof(*e), 0);
    if (!e) { bump_drop(); return 0; }

    __builtin_memset(e, 0, sizeof(*e));
    fill_ids(e);
    e->type  = EVT_OPENAT; e->fd = -1; e->count = -1;

    const char *filename = (const char *)ctx->args[1];
    bpf_probe_read_user_str(e->path, sizeof(e->path), filename);
    e->flags = (__u32)ctx->args[2];

    bpf_ringbuf_submit(e, 0);
    return 0;
}

/* openat2 */
SEC("tracepoint/syscalls/sys_enter_openat2")
int tp_openat2(struct trace_event_raw_sys_enter *ctx)
{
    bump_total();
    struct file_event *e = bpf_ringbuf_reserve(&rb, sizeof(*e), 0);
    if (!e) { bump_drop(); return 0; }

    __builtin_memset(e, 0, sizeof(*e));
    fill_ids(e);
    e->type  = EVT_OPENAT2; e->fd = -1; e->count = -1;

    const char *filename = (const char *)ctx->args[1];
    bpf_probe_read_user_str(e->path, sizeof(e->path), filename);
    e->flags = 0; // đơn giản hoá

    bpf_ringbuf_submit(e, 0);
    return 0;
}

/* write */
SEC("tracepoint/syscalls/sys_enter_write")
int tp_write(struct trace_event_raw_sys_enter *ctx)
{
    bump_total();
    struct file_event *e = bpf_ringbuf_reserve(&rb, sizeof(*e), 0);
    if (!e) { bump_drop(); return 0; }

    __builtin_memset(e, 0, sizeof(*e));
    fill_ids(e);
    e->type  = EVT_WRITE;
    e->fd    = (__s32)ctx->args[0];
    e->count = (__s64)ctx->args[2];
    e->flags = 0;

    bpf_ringbuf_submit(e, 0);
    return 0;
}

/* unlinkat */
SEC("tracepoint/syscalls/sys_enter_unlinkat")
int tp_unlinkat(struct trace_event_raw_sys_enter *ctx)
{
    bump_total();
    struct file_event *e = bpf_ringbuf_reserve(&rb, sizeof(*e), 0);
    if (!e) { bump_drop(); return 0; }

    __builtin_memset(e, 0, sizeof(*e));
    fill_ids(e);
    e->type  = EVT_UNLINKAT; e->fd = -1; e->count = -1;

    const char *pathname = (const char *)ctx->args[1];
    bpf_probe_read_user_str(e->path, sizeof(e->path), pathname);
    e->flags = (__u32)ctx->args[2];

    bpf_ringbuf_submit(e, 0);
    return 0;
}

/* renameat2 */
SEC("tracepoint/syscalls/sys_enter_renameat2")
int tp_renameat2(struct trace_event_raw_sys_enter *ctx)
{
    bump_total();
    struct file_event *e = bpf_ringbuf_reserve(&rb, sizeof(*e), 0);
    if (!e) { bump_drop(); return 0; }

    __builtin_memset(e, 0, sizeof(*e));
    fill_ids(e);
    e->type  = EVT_RENAMEAT2; e->fd = -1; e->count = -1;

    const char *oldpath = (const char *)ctx->args[1];
    const char *newpath = (const char *)ctx->args[3];
    bpf_probe_read_user_str(e->path, sizeof(e->path), oldpath);
    bpf_probe_read_user_str(e->new_path, sizeof(e->new_path), newpath);
    e->flags = (__u32)ctx->args[4];

    bpf_ringbuf_submit(e, 0);
    return 0;
}
