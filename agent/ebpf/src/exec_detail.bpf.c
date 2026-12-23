/*
 * exec_detail.bpf.c - argv and cgroup of an exec, captured AT the exec (design: docs/runbooks/ebpf-argv-capture-design.md).
 *
 * STATUS: first version was REJECTED by the kernel verifier on the VM (23 Dec 2026, moving write offset); rewritten with fixed slots, compiled, NOT yet re-verified on the VM. Not tested on any kernel,
 * and nothing in userland reads its ring buffer yet. It is a separate object on purpose: ghost_agent.bpf.o, `struct ghost_event` and the
 * existing EXEC events are not touched, so if this program fails to load, Linux telemetry is unaffected. It is not part of `make all`.
 *
 * One event per execve: pid, uid, cgroup id and the first arguments (8 fixed slots of 64 bytes, each NUL terminated; `truncated` says an argument or more arguments were cut).
 * argv can hold secrets: the userland reader MUST redact (values after --password, -p, token=, secret=, key=) before anything leaves the host.
 */
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

char LICENSE[] SEC("license") = "GPL";

#define MAX_ARGS    8
#define ARG_SLOT    64
#define ARGV_BYTES  (MAX_ARGS * ARG_SLOT)

struct exec_detail_event {
    __u64 ts_ns;
    __u32 pid;          /* thread id as the kernel sees it (task pid) */
    __u32 tgid;         /* process id */
    __u32 uid;
    __u32 argc;         /* arguments copied (not the real argc when truncated) */
    __u64 cgroup_id;
    __u32 argv_len;     /* size of argv[] (always ARGV_BYTES: fixed slots of ARG_SLOT bytes) */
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
    e->argv_len = ARGV_BYTES;           /* fixed slots: argument i is at argv[i * ARG_SLOT], NUL terminated */

    /* Fixed slot per argument at a CONSTANT offset with a CONSTANT size: the verifier can prove every write is inside the record
     * (a moving offset was rejected by the kernel verifier on the VM, 23 Dec 2026). Slots past argc are not cleared: use argc. */
#pragma unroll
    for (int i = 0; i < MAX_ARGS; i++) {
        const char *p = 0;
        if (bpf_probe_read_user(&p, sizeof(p), &argv[i]) < 0 || !p)
            return bpf_ringbuf_submit(e, 0), 0;
        long n = bpf_probe_read_user_str(&e->argv[i * ARG_SLOT], ARG_SLOT, p);
        if (n <= 0)
            return bpf_ringbuf_submit(e, 0), 0;
        e->argc++;
        if (n >= ARG_SLOT)
            e->truncated = 1;           /* this argument filled its slot: it may be longer */
    }
    {   /* a ninth argument exists: not copied */
        const char *p = 0;
        if (bpf_probe_read_user(&p, sizeof(p), &argv[MAX_ARGS]) == 0 && p)
            e->truncated = 1;
    }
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
