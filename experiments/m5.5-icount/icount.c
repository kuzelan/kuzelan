#include <qemu-plugin.h>
#include <glib.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

QEMU_PLUGIN_EXPORT int qemu_plugin_version = QEMU_PLUGIN_VERSION;
static struct qemu_plugin_scoreboard *scores;
struct counters {
    uint64_t instructions;
    uint64_t a_back_branches;
};
static qemu_plugin_u64 count;
static qemu_plugin_u64 a_back_branches;
static uint64_t a_back_branch_pc;
static const uint8_t a_back_branch_bytes[] = {0xff, 0xff, 0xff, 0x17};
static FILE *log_file;
static uint64_t issue_pc;
static uint64_t return_pc;
static uint64_t done_pc;
static uint64_t yield_pc;
static uint64_t after_yield_pc;
static struct qemu_plugin_register *xregs[9];
static struct qemu_plugin_register *frequency_reg;

static void vcpu_init(unsigned int vcpu, void *userdata) {
    (void)vcpu;
    (void)userdata;
    GArray *regs = qemu_plugin_get_registers();
    if (!regs) return;
    for (guint i = 0; i < regs->len; i++) {
        qemu_plugin_reg_descriptor reg = g_array_index(regs, qemu_plugin_reg_descriptor, i);
        for (unsigned int j = 0; j < 9; j++) {
            char name[4];
            snprintf(name, sizeof(name), "x%u", j);
            if (strcmp(reg.name, name) == 0) xregs[j] = reg.handle;
        }
        if (g_ascii_strcasecmp(reg.name, "CNTFRQ_EL0") == 0)
            frequency_reg = reg.handle;
    }
    fflush(log_file);
    g_array_free(regs, TRUE);
}

static void log_event(unsigned int vcpu, uint64_t pc, bool b_return_marker) {
    uint64_t values[9] = {0};
    uint64_t frequency = 0;
    for (unsigned int i = 0; i < 9; i++) {
        GByteArray *buf = g_byte_array_new();
        if (!xregs[i] || !qemu_plugin_read_register(xregs[i], buf) || buf->len != 8) {
            g_byte_array_free(buf, TRUE);
            return;
        }
        memcpy(&values[i], buf->data, 8);
        g_byte_array_free(buf, TRUE);
    }
    if (frequency_reg) {
        GByteArray *buf = g_byte_array_new();
        if (qemu_plugin_read_register(frequency_reg, buf) && buf->len == 8)
            memcpy(&frequency, buf->data, 8);
        g_byte_array_free(buf, TRUE);
    }
    fprintf(log_file, "event,%u,%llx,%llu,%llx,%llx,%llx,%llx,%llx,%llx,%llx,%llu,%d\n", vcpu,
            (unsigned long long)pc,
            (unsigned long long)qemu_plugin_u64_get(count, vcpu),
            (unsigned long long)values[0], (unsigned long long)values[1],
            (unsigned long long)values[2], (unsigned long long)values[3],
            (unsigned long long)values[7], (unsigned long long)values[8],
            (unsigned long long)frequency,
            (unsigned long long)qemu_plugin_u64_get(a_back_branches, vcpu),
            b_return_marker);
    fflush(log_file);
}

static void event(unsigned int vcpu, void *userdata) {
    log_event(vcpu, (uintptr_t)userdata, false);
}

static void b_return_event(unsigned int vcpu, void *userdata) {
    (void)userdata;
    log_event(vcpu, return_pc, true);
}

static bool has_bytes(const struct qemu_plugin_insn *insn, const uint8_t expected[4]) {
    uint8_t bytes[4];
    return qemu_plugin_insn_size(insn) == sizeof(bytes) &&
           qemu_plugin_insn_data(insn, bytes, sizeof(bytes)) == sizeof(bytes) &&
           memcmp(bytes, expected, sizeof(bytes)) == 0;
}

static void idle(unsigned int vcpu, void *userdata) {
    (void)userdata;
    fprintf(log_file, "idle,%u,%llu\n", vcpu,
            (unsigned long long)qemu_plugin_u64_get(count, vcpu));
    fflush(log_file);
}

static void translate(struct qemu_plugin_tb *tb, void *userdata) {
    (void)userdata;
    size_t n = qemu_plugin_tb_n_insns(tb);
    for (size_t i = 0; i < n; i++) {
        struct qemu_plugin_insn *insn = qemu_plugin_tb_get_insn(tb, i);
        uint64_t pc = qemu_plugin_insn_vaddr(insn);
        qemu_plugin_register_vcpu_insn_exec_inline_per_vcpu(
            insn, QEMU_PLUGIN_INLINE_ADD_U64, count, 1);
        if (pc == a_back_branch_pc && has_bytes(insn, a_back_branch_bytes)) {
            qemu_plugin_register_vcpu_insn_exec_inline_per_vcpu(
                insn, QEMU_PLUGIN_INLINE_ADD_U64, a_back_branches, 1);
        }
        const uint8_t return_marker[] = {0xc8, 0x0c, 0x80, 0xd2};
        if (pc == return_pc && has_bytes(insn, return_marker)) {
            qemu_plugin_register_vcpu_insn_exec_cb(
                insn, b_return_event, QEMU_PLUGIN_CB_R_REGS, NULL);
        } else if (pc == issue_pc || pc == return_pc || pc == done_pc ||
                   pc == yield_pc || pc == after_yield_pc) {
            qemu_plugin_register_vcpu_insn_exec_cb(
                insn, event, QEMU_PLUGIN_CB_R_REGS, (void *)(uintptr_t)pc);
        }
    }
}

QEMU_PLUGIN_EXPORT int qemu_plugin_install(qemu_plugin_id_t id,
                                            const qemu_info_t *info,
                                            int argc, char **argv) {
    (void)info;
    const char *out = NULL;
    for (int i = 0; i < argc; i++) {
        if (strncmp(argv[i], "out=", 4) == 0) out = argv[i] + 4;
        else if (strncmp(argv[i], "a_back_branch=", 14) == 0)
            a_back_branch_pc = strtoull(argv[i] + 14, NULL, 16);
        else if (strncmp(argv[i], "issue=", 6) == 0)
            issue_pc = strtoull(argv[i] + 6, NULL, 16);
        else if (strncmp(argv[i], "return=", 7) == 0)
            return_pc = strtoull(argv[i] + 7, NULL, 16);
        else if (strncmp(argv[i], "done=", 5) == 0)
            done_pc = strtoull(argv[i] + 5, NULL, 16);
        else if (strncmp(argv[i], "yield=", 6) == 0)
            yield_pc = strtoull(argv[i] + 6, NULL, 16);
        else if (strncmp(argv[i], "after_yield=", 12) == 0)
            after_yield_pc = strtoull(argv[i] + 12, NULL, 16);
        else return -1;
    }
    if (!out || !a_back_branch_pc || !issue_pc || !return_pc || !done_pc || !yield_pc ||
        !after_yield_pc || issue_pc == return_pc || return_pc == done_pc ||
        done_pc == yield_pc || yield_pc == after_yield_pc) return -1;
    log_file = fopen(out, "w");
    if (!log_file) return -1;
    scores = qemu_plugin_scoreboard_new(sizeof(struct counters));
    count = qemu_plugin_scoreboard_u64_in_struct(scores, struct counters, instructions);
    a_back_branches = qemu_plugin_scoreboard_u64_in_struct(scores, struct counters,
                                                          a_back_branches);
    qemu_plugin_register_vcpu_tb_trans_cb(id, translate, NULL);
    qemu_plugin_register_vcpu_init_cb(id, vcpu_init, NULL);
    qemu_plugin_register_vcpu_idle_cb(id, idle, NULL);
    return 0;
}
