#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <signal.h>
#include <unistd.h>
#include <errno.h>
#include <string.h>
#include <sys/utsname.h>
#include <sys/mman.h>
#include <bpf/libbpf.h>
#include "shared.h"
#include "filemon.skel.h"

struct stats { unsigned long long total_events, ringbuf_dropped; };

static volatile sig_atomic_t stop;
static void on_sig(int signo){ (void)signo; stop=1; }

static void json_escape_print(FILE *f, const char *s){
    if (!s) { fputs("\"\"", f); return; }
    fputc('"', f);
    for (const unsigned char *p=(const unsigned char*)s; *p; ++p) {
        unsigned char c = *p;
        if (c=='\\' || c=='"'){ fputc('\\', f); fputc(c, f); }
        else if (c >= 0x20) fputc(c, f);
        else fprintf(f, "\\u%04x", c);
    }
    fputc('"', f);
}

struct writer_ctx { FILE *fp; int pretty; };

static int handle_event(void *ctx, void *data, size_t data_sz){
    (void)data_sz;
    struct writer_ctx *w = (struct writer_ctx*)ctx;
    const struct file_event *e = (const struct file_event*)data;

    const char *type="UNKNOWN";
    switch (e->type) {
        case 1: type="openat"; break;
        case 2: type="openat2"; break;
        case 3: type="write"; break;
        case 4: type="unlinkat"; break;
        case 5: type="renameat2"; break;
    }

    FILE *fp = w->fp ? w->fp : stdout;
    if (w->pretty) fputs("{\n", fp); else fputc('{', fp);

    if (w->pretty) fprintf(fp,"  \"ts_ns\": %llu,\n",(unsigned long long)e->ts_ns);
    else fprintf(fp,"\"ts_ns\":%llu,",(unsigned long long)e->ts_ns);

    if (w->pretty) fprintf(fp,"  \"pid\": %u, \"tid\": %u, \"uid\": %u,\n",e->pid,e->tid,e->uid);
    else fprintf(fp,"\"pid\":%u,\"tid\":%u,\"uid\":%u,",e->pid,e->tid,e->uid);

    if (w->pretty){ fputs("  \"type\": ", fp); json_escape_print(fp,type); fputs(",\n", fp); }
    else { fputs("\"type\":", fp); json_escape_print(fp,type); fputc(',', fp); }

    if (w->pretty){ fputs("  \"comm\": ", fp); json_escape_print(fp,e->comm); fputs(",\n", fp); }
    else { fputs("\"comm\":", fp); json_escape_print(fp,e->comm); fputc(',', fp); }

    if (w->pretty) fprintf(fp,"  \"fd\": %d, \"count\": %lld, \"flags\": %u,\n",
                           e->fd,(long long)e->count,e->flags);
    else fprintf(fp,"\"fd\":%d,\"count\":%lld,\"flags\":%u,",
                 e->fd,(long long)e->count,e->flags);

    if (w->pretty){ fputs("  \"path\": ", fp); json_escape_print(fp,e->path); fputs(",\n", fp); }
    else { fputs("\"path\":", fp); json_escape_print(fp,e->path); fputc(',', fp); }

    if (w->pretty){ fputs("  \"new_path\": ", fp); json_escape_print(fp,e->new_path); fputc('\n', fp); }
    else { fputs("\"new_path\":", fp); json_escape_print(fp,e->new_path); }

    if (w->pretty) fputs("}\n", fp); else fputs("}\n", fp);
    fflush(fp);
    return 0;
}

static const char* pick_btf_path(void){
    static const char sysfs[]="/sys/kernel/btf/vmlinux";
    if (access(sysfs,R_OK)==0) return sysfs;
    static char mod[512];
    struct utsname u;
    if (uname(&u)==0){
        snprintf(mod,sizeof(mod),"/usr/lib/modules/%s/vmlinux-%s",u.release,u.release);
        if (access(mod,R_OK)==0) return mod;
    }
    return NULL;
}

static int libbpf_print_fn(enum libbpf_print_level level,const char *fmt,va_list args){
    if (level==LIBBPF_DEBUG) return 0; // bớt ồn
    return vfprintf(stderr, fmt, args);
}

static void usage(const char *p){
    fprintf(stderr,"Usage: %s [-o output.jsonl] [--pretty]\n",p);
}

int main(int argc, char **argv){
    const char *out=NULL; int pretty=0;
    for (int i=1;i<argc;i++){
        if (!strcmp(argv[i],"-o") && i+1<argc) out=argv[++i];
        else if (!strcmp(argv[i],"--pretty")) pretty=1;
        else { usage(argv[0]); return 1; }
    }

    libbpf_set_print(libbpf_print_fn);
    signal(SIGINT,on_sig); signal(SIGTERM,on_sig);

    struct writer_ctx w={0};
    if (out){ w.fp=fopen(out,"a"); if(!w.fp){ perror("fopen"); return 1; } }
    w.pretty=pretty;

    struct bpf_object_open_opts opts = {
        .sz = sizeof(opts),
        .btf_custom_path = pick_btf_path(),
    };

    struct filemon_bpf *skel = filemon_bpf__open_opts(&opts);
    if (!skel){ fprintf(stderr,"open BPF skeleton failed (btf=%s)\n",
        opts.btf_custom_path?opts.btf_custom_path:"NULL"); return 1; }
    if (filemon_bpf__load(skel)){
        fprintf(stderr,"load BPF skeleton failed (btf=%s)\n",
        opts.btf_custom_path?opts.btf_custom_path:"NULL");
        filemon_bpf__destroy(skel); return 1;
    }
    if (filemon_bpf__attach(skel)){
        fprintf(stderr,"attach BPF programs failed\n");
        filemon_bpf__destroy(skel); return 1;
    }

    // mmap shared-mem stats_map (đọc realtime nếu cần)
    struct stats *st = NULL;
    int mfd = bpf_map__fd(skel->maps.stats_map);
    if (mfd >= 0){
        st = mmap(NULL, sizeof(*st), PROT_READ, MAP_SHARED, mfd, 0);
        if (st == MAP_FAILED) st = NULL;
    }

    struct ring_buffer *rb = ring_buffer__new(bpf_map__fd(skel->maps.rb),
                                              handle_event, &w, NULL);
    if (!rb){
        fprintf(stderr,"ring_buffer__new failed\n");
        filemon_bpf__destroy(skel); return 1;
    }

    fprintf(stderr,"filemon running... Ctrl-C to stop. Writing to %s (btf=%s)\n",
            out?out:"stdout", opts.btf_custom_path?opts.btf_custom_path:"auto");

    while (!stop){
        int ret = ring_buffer__poll(rb, 200);
        if (ret < 0 && ret != -EINTR){
            fprintf(stderr,"ring_buffer__poll: %d\n", ret);
            break;
        }
        // ví dụ: có thể đọc st->total_events ở đây nếu muốn hiển thị
    }

    if (st && st != MAP_FAILED){
        fprintf(stderr,"stats: total_events=%llu, ringbuf_dropped=%llu\n",
            (unsigned long long)st->total_events,
            (unsigned long long)st->ringbuf_dropped);
        munmap(st, sizeof(*st));
    }

    ring_buffer__free(rb);
    filemon_bpf__destroy(skel);
    if (w.fp) fclose(w.fp);
    return 0;
}
