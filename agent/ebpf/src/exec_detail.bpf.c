/*
 * exec_detail.bpf.c - argv and cgroup of an exec, captured AT the exec (design: docs/runbooks/ebpf-argv-capture-design.md).
 *
 * STATUS: written and compiled with clang -target bpf only. It has NOT been loaded, run through the kernel verifier or tested on any kernel,
 * and nothing in userland reads its ring buffer yet. It is a separate object on purpose: ghost_agent.bpf.o, `struct ghost_event` and the
 * existing EXEC events are not touched, so if this program fails to load, Linux telemetry is unaffected. It is not part of `make all`.
 *
 * One event per execve: pid, uid, cgroup id and the first arguments (NUL separated, at most 16 arguments and 512 bytes; `truncated` says it was cut).
 * argv can hold secrets: the userland reader MUST redact (values after --password, -p, token=, secret=, key=) before anything leaves the host.
 */
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

char LICENSE[] SEC("license") = "GPL";

#define MAX_ARGS    16
#define ARGV_BYTES  512

struct exec_detail_event {
    __u64 ts_ns;
    __u32 pid;          /* thread id as the kernel sees it (task pid) */
    __u32 tgid;         /* process id */
    __u32 uid;
    __u32 argc;         /* arguments copied (not the real argc when truncated) */
    __u64 cgroup_id;
    __u32 argv_len;     /* bytes used in argv[] */
    __u8  truncated;
    __u8  pad[3];
    char  argv[ARGV_BYTES];
};

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 2 * 1024 * 1024);
} exec_detail_rb SEC(".maps");

/* layout of the tracepoint record for sys_enter_execve: 8 bytes common header, syscall number, then the arguments */
struct exec_enter_ctx {
    __u64 common;
    __s32 syscall_nr;
    __u32 pad;
    const char *filename;
    const char *const *argv;
    const char *const *envp;
};

static __always_inline int capture(const char *const *argv)
{
    struct exec_detail_event *e = bpf_ringbuf_reserve(&exec_detail_rb, sizeof(*e), 0);
    if (!e)
        return 0;                       /* ring full: drop this event, never block the exec */
    __u64 id = bpf_get_current_pid_tgid();
    e->ts_ns = bpf_ktime_get_ns();
    e->pid = (__u32)id;
    e->tgid = id >> 32;
    e->uid = (__u32)bpf_get_current_uid_gid();
    e->cgroup_id = bpf_get_current_cgroup_id();
    e->argc = 0;
    e->truncated = 0;
    e->pad[0] = e->pad[1] = e->pad[2] = 0;
    __u32 off = 0;

#pragma unroll
    for (int i = 0; i < MAX_ARGS; i++) {
        const char *p = 0;
        if (bpf_probe_read_user(&p, sizeof(p), &argv[i]) < 0 || !p)
            break;
        if (off >= ARGV_BYTES - 1) {
            e->truncated = 1;
            break;
        }
        long n = bpf_probe_read_user_str(&e->argv[off & (ARGV_BYTES - 1)], ARGV_BYTES - (off & (ARGV_BYTES - 1)), p);
        if (n <= 0)
            break;
        off += (__u32)n;                /* n counts the terminating NUL, which is the separator */
        e->argc++;
        if (off >= ARGV_BYTES) {
            e->truncated = 1;
            break;
        }
        if (i == MAX_ARGS - 1)
            e->truncated = 1;           /* there may be more arguments than we copy */
    }
    if (off > ARGV_BYTES)
        off = ARGV_BYTES;
    e->argv_len = off;
    bpf_ringbuf_submit(e, 0);
    return 0;
}

SEC("tp/syscalls/sys_enter_execve")
int exec_detail_execve(struct exec_enter_ctx *ctx)
{
    return capture(ctx->argv);
}

SEC("tp/syscalls/sys_enter_execveat")
int exec_detail_execveat(struct exec_enter_ctx *ctx)
{
    /* execveat(dirfd, pathname, argv, envp, flags): the record has one more argument before argv, so read its slots by position */
    const char *const *argv = *(const char *const **)((char *)ctx + 32);
    return capture(argv);
}
