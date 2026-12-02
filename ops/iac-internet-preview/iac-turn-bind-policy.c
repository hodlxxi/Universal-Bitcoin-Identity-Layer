/* Load the fixed TURN bind policy from the trusted systemd pre-start process. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/bpf.h>
#include <linux/magic.h>
#include <netinet/in.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/statfs.h>
#include <sys/syscall.h>
#include <unistd.h>

#define UNIT_CGROUP "/system.slice/iac-turn-beta.service"
#define CGROUP_PATH "/sys/fs/cgroup" UNIT_CGROUP
#define ARRAY_SIZE(a) (sizeof(a) / sizeof((a)[0]))
#define PTR(value) ((__u64)(uintptr_t)(value))

#define LOAD(context, field) { \
    .code = BPF_LDX | BPF_MEM | BPF_W, .dst_reg = BPF_REG_2, .src_reg = BPF_REG_1, \
    .off = offsetof(struct context, field) \
}
#define JUMP(cmp, value, from, to) { \
    .code = BPF_JMP | cmp | BPF_K, .dst_reg = BPF_REG_2, .imm = (value), .off = (to) - (from) - 1 \
}
#define RETURN(value) \
    { .code = BPF_ALU64 | BPF_MOV | BPF_K, .dst_reg = BPF_REG_0, .imm = (value) }, \
    { .code = BPF_JMP | BPF_EXIT }

/* The INET create hook also covers protocols whose bind implementations
 * do not pass through the generic INET bind hook. Local Unix IPC is unchanged. */
static const struct bpf_insn socket_create[] = {
    LOAD(bpf_sock, family),
    JUMP(BPF_JNE, AF_INET, 1, 8),
    LOAD(bpf_sock, type),
    JUMP(BPF_JNE, SOCK_DGRAM, 3, 8),
    LOAD(bpf_sock, protocol),
    JUMP(BPF_JNE, IPPROTO_UDP, 5, 8),
    RETURN(1), /* 6 */
    RETURN(0), /* 8 */
};

static const struct bpf_insn bind_ipv4[] = {
    LOAD(bpf_sock_addr, protocol),
    JUMP(BPF_JNE, IPPROTO_UDP, 1, 11),
    LOAD(bpf_sock_addr, type),
    JUMP(BPF_JNE, SOCK_DGRAM, 3, 11),
    LOAD(bpf_sock_addr, user_port),
    { .code = BPF_ALU | BPF_END | BPF_FROM_BE, .dst_reg = BPF_REG_2, .imm = 16 },
    JUMP(BPF_JEQ, 13478, 6, 9),
    JUMP(BPF_JLT, 20000, 7, 11),
    JUMP(BPF_JGT, 20015, 8, 11),
    RETURN(1), /* 9 */
    RETURN(0), /* 11 */
};

static const struct bpf_insn bind_ipv6[] = { RETURN(0) };

struct policy {
    const char *name;
    enum bpf_prog_type type;
    enum bpf_attach_type hook;
    const struct bpf_insn *instructions;
    size_t count;
    int fd;
    __u32 id;
    bool installed;
};

static void fail(const char *operation)
{
    fprintf(stderr, "IAC TURN socket policy: %s\n", operation);
    exit(EXIT_FAILURE);
}

static int bpf(enum bpf_cmd command, union bpf_attr *attr, const char *operation)
{
    int result = (int)syscall(SYS_bpf, command, attr, sizeof(*attr));
    if (result < 0) {
        perror(operation);
        exit(EXIT_FAILURE);
    }
    return result;
}

static void require_start_cgroup(void)
{
    FILE *file = fopen("/proc/self/cgroup", "re");
    char membership[128];
    if (!file || !fgets(membership, sizeof(membership), file) ||
        strcmp(membership, "0::" UNIT_CGROUP "\n") != 0 || fgetc(file) != EOF || ferror(file))
        fail("installer is outside the exact systemd service cgroup");
    fclose(file);
}

static __u32 attached(int cgroup, enum bpf_attach_type hook, bool effective)
{
    __u32 ids[2] = {0};
    union bpf_attr attr = { .query = {
        .target_fd = (__u32)cgroup,
        .attach_type = hook,
        .query_flags = effective ? BPF_F_QUERY_EFFECTIVE : 0,
        .prog_ids = PTR(ids),
        .prog_cnt = ARRAY_SIZE(ids),
    } };
    bpf(BPF_PROG_QUERY, &attr, "query IAC cgroup BPF attachments");
    if (attr.query.prog_cnt > 1 || (!effective && attr.query.attach_flags != 0))
        fail("unexpected programs or attachment mode on the dedicated cgroup");
    return ids[0];
}

static struct bpf_prog_info program_info(int fd)
{
    struct bpf_prog_info info = {0};
    union bpf_attr attr = { .info = {
        .bpf_fd = (__u32)fd, .info_len = sizeof(info), .info = PTR(&info),
    } };
    bpf(BPF_OBJ_GET_INFO_BY_FD, &attr, "read IAC BPF program identity");
    if (!info.id)
        fail("missing kernel program ID");
    return info;
}

static void prepare_policy(int cgroup, struct policy *policy, bool check_only)
{
    __u32 local = attached(cgroup, policy->hook, false);
    if (attached(cgroup, policy->hook, true) != local)
        fail("unexpected inherited socket policy");
    if (!local && check_only)
        fail("required kernel attachment is missing");

    union bpf_attr load = {
        .prog_type = policy->type,
        .expected_attach_type = policy->hook,
        .insn_cnt = (__u32)policy->count,
        .insns = PTR(policy->instructions),
        .license = PTR("GPL"),
    };
    snprintf(load.prog_name, sizeof(load.prog_name), "%s", policy->name);
    policy->fd = bpf(BPF_PROG_LOAD, &load, "load fixed IAC socket policy");
    struct bpf_prog_info expected = program_info(policy->fd);
    policy->id = expected.id;
    if (local) {
        union bpf_attr lookup = { .prog_id = local };
        int existing_fd = bpf(BPF_PROG_GET_FD_BY_ID, &lookup, "open existing IAC BPF program");
        struct bpf_prog_info existing = program_info(existing_fd);
        close(existing_fd);
        if (existing.type != expected.type ||
            memcmp(existing.name, expected.name, sizeof(existing.name)) != 0 ||
            memcmp(existing.tag, expected.tag, sizeof(existing.tag)) != 0)
            fail("refusing to replace a different socket policy");
        policy->id = local;
        policy->installed = true;
    }
}

int main(int argc, char **argv)
{
    bool check_only = argc == 2 && strcmp(argv[1], "--check") == 0;
    if (geteuid() != 0 || (argc != 1 && !check_only))
        fail("root required and only --check is supported");
    if (!check_only)
        require_start_cgroup();

    int cgroup = open(CGROUP_PATH, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    struct statfs fs;
    if (cgroup < 0 || fstatfs(cgroup, &fs) < 0 || fs.f_type != CGROUP2_SUPER_MAGIC)
        fail("exact cgroup v2 service directory is unavailable");

    struct policy policies[] = {
        { .name = "iac_turn_create", .type = BPF_PROG_TYPE_CGROUP_SOCK, .hook = BPF_CGROUP_INET_SOCK_CREATE,
          .instructions = socket_create, .count = ARRAY_SIZE(socket_create) },
        { .name = "iac_turn_bind4", .type = BPF_PROG_TYPE_CGROUP_SOCK_ADDR, .hook = BPF_CGROUP_INET4_BIND,
          .instructions = bind_ipv4, .count = ARRAY_SIZE(bind_ipv4) },
        { .name = "iac_turn_bind6", .type = BPF_PROG_TYPE_CGROUP_SOCK_ADDR, .hook = BPF_CGROUP_INET6_BIND,
          .instructions = bind_ipv6, .count = ARRAY_SIZE(bind_ipv6) },
    };
    for (size_t i = 0; i < ARRAY_SIZE(policies); i++)
        prepare_policy(cgroup, &policies[i], check_only);
    for (size_t i = 0; i < ARRAY_SIZE(policies); i++) {
        struct policy *policy = &policies[i];
        if (!policy->installed) {
            union bpf_attr attach = {
                .target_fd = (__u32)cgroup, .attach_bpf_fd = (__u32)policy->fd, .attach_type = policy->hook,
            };
            bpf(BPF_PROG_ATTACH, &attach, "attach fixed IAC socket policy");
        }
        close(policy->fd);
    }
    /* The cgroup owns references after the installer exits. There are no pins. */
    for (size_t i = 0; i < ARRAY_SIZE(policies); i++) {
        struct policy *policy = &policies[i];
        if (attached(cgroup, policy->hook, false) != policy->id ||
            attached(cgroup, policy->hook, true) != policy->id)
            fail("local and effective kernel program IDs do not match");
    }
    printf("IAC TURN cgroup attachments verified: sock_create=%u bind4=%u bind6=%u\n",
           policies[0].id, policies[1].id, policies[2].id);
    close(cgroup);
    return EXIT_SUCCESS;
}
