// SPDX-FileCopyrightText: 2026 Kuzelan contributors
// SPDX-License-Identifier: BSD-2-Clause

#include <glib.h>
#include <qemu-plugin.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

QEMU_PLUGIN_EXPORT int qemu_plugin_version = QEMU_PLUGIN_VERSION;

static FILE *log_file;
static uint64_t issue_pc;
static uint64_t decision_pc;
static uint64_t return_pc;
static uint64_t flush_pc;
static struct qemu_plugin_register *xregs[8];

static void vcpu_init(unsigned int vcpu, void *userdata) {
    (void)vcpu;
    (void)userdata;
    GArray *regs = qemu_plugin_get_registers();
    if (!regs) return;
    for (guint i = 0; i < regs->len; i++) {
        qemu_plugin_reg_descriptor reg = g_array_index(regs, qemu_plugin_reg_descriptor, i);
        for (unsigned int j = 0; j < 8; j++) {
            char name[4];
            snprintf(name, sizeof(name), "x%u", j);
            if (strcmp(reg.name, name) == 0) xregs[j] = reg.handle;
        }
    }
    g_array_free(regs, TRUE);
}

static void event(unsigned int vcpu, void *userdata) {
    uint64_t values[8] = {0};
    for (unsigned int i = 0; i < 8; i++) {
        GByteArray *buf = g_byte_array_new();
        if (!xregs[i] || !qemu_plugin_read_register(xregs[i], buf) || buf->len != 8) {
            g_byte_array_free(buf, TRUE);
            return;
        }
        memcpy(&values[i], buf->data, 8);
        g_byte_array_free(buf, TRUE);
    }
    fprintf(log_file, "event,%u,%llx,%llx,%llx,%llx,%llx,%llx\n", vcpu,
            (unsigned long long)(uintptr_t)userdata,
            (unsigned long long)values[0], (unsigned long long)values[1],
            (unsigned long long)values[2], (unsigned long long)values[3],
            (unsigned long long)values[7]);
    fflush(log_file);
}

static void translate(struct qemu_plugin_tb *tb, void *userdata) {
    (void)userdata;
    size_t n = qemu_plugin_tb_n_insns(tb);
    for (size_t i = 0; i < n; i++) {
        struct qemu_plugin_insn *insn = qemu_plugin_tb_get_insn(tb, i);
        uint64_t pc = qemu_plugin_insn_vaddr(insn);
        if (pc == issue_pc || pc == decision_pc || pc == return_pc ||
            pc == flush_pc) {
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
        else if (strncmp(argv[i], "issue=", 6) == 0)
            issue_pc = strtoull(argv[i] + 6, NULL, 16);
        else if (strncmp(argv[i], "decision=", 9) == 0)
            decision_pc = strtoull(argv[i] + 9, NULL, 16);
        else if (strncmp(argv[i], "return=", 7) == 0)
            return_pc = strtoull(argv[i] + 7, NULL, 16);
        else if (strncmp(argv[i], "flush=", 6) == 0)
            flush_pc = strtoull(argv[i] + 6, NULL, 16);
        else return -1;
    }
    if (!out || !issue_pc || !decision_pc || !return_pc || !flush_pc ||
        issue_pc == decision_pc || issue_pc == return_pc ||
        decision_pc == return_pc) return -1;
    log_file = fopen(out, "w");
    if (!log_file) return -1;
    qemu_plugin_register_vcpu_tb_trans_cb(id, translate, NULL);
    qemu_plugin_register_vcpu_init_cb(id, vcpu_init, NULL);
    return 0;
}
