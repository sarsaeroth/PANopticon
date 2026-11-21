/*
 * sysmon: log the system calls of chosen Windows processes (QEMU TCG plugin).
 *
 *   SYSMON_PROC="vgc.exe,RiotClientServices.exe" SYSMON_LOG=file \
 *     qemu-system-x86_64 ... -plugin file=tools/sysmon/sysmon.so
 *
 * SYSMON_PROC is a comma list of image names, matched case-insensitively
 * against the end of the process's image path; "*" logs every process.
 *
 * Every user-mode `syscall` (0f 05) is instrumented when translated. When
 * one runs, the TEB (gs_base in user mode) gives the PID (TEB+0x40) and TID
 * (TEB+0x48), and the PEB (TEB+0x60) gives the image path:
 * PEB->ProcessParameters (+0x20) -> ImagePathName (+0x60, UNICODE_STRING).
 * For a matching process it logs
 *
 *   P pid image-path                       (first time a pid is seen)
 *   C pid tid nr a1 a2 a3 a4 a5 a6 a7 a8   (a1 in r10, a2-a4 in rdx r8 r9,
 *                                           a5.. at user rsp+0x28)
 *     aN OA "name"        the argument is an OBJECT_ATTRIBUTES (Length 0x30)
 *     aN US "text"        the argument is a UNICODE_STRING
 *   R pid tid nr status                    (rax at the instruction after it)
 *
 * Syscall numbers are build-specific; name them offline from the guest's
 * ntdll.dll and win32u.dll (tools/sysmon/sysnames.py). Offsets are those of
 * x64 Windows 10/11 user-mode structures (TEB, PEB, RTL_USER_PROCESS_PARAMETERS),
 * which have not moved since Windows 8.
 */
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <glib.h>
#include <qemu-plugin.h>

QEMU_PLUGIN_EXPORT int qemu_plugin_version = QEMU_PLUGIN_VERSION;

#define USER_TOP 0x0000800000000000ULL
#define NARGS 8
#define MAX_VCPUS 64

static FILE *g_out;
static GMutex g_lock;
static char **g_procs;              /* lower-case image names; NULL entry ends */
static int g_all;                   /* SYSMON_PROC="*" */
static GHashTable *g_pid_match;     /* pid -> 1 (match) or 2 (no match) */
static GHashTable *g_pid_peb;       /* pid -> PEB address when the decision was made */
static GHashTable *g_sites;         /* addresses of syscall instructions */

static struct qemu_plugin_register *g_rax;
static struct qemu_plugin_register *g_rdx;
static struct qemu_plugin_register *g_r8;
static struct qemu_plugin_register *g_r9;
static struct qemu_plugin_register *g_r10;
static struct qemu_plugin_register *g_rsp;
static struct qemu_plugin_register *g_gs_base;

/* The syscall in flight on each vCPU, for its return record. */
static uint64_t g_pending_pid[MAX_VCPUS];
static uint64_t g_pending_tid[MAX_VCPUS];
static uint64_t g_pending_nr[MAX_VCPUS];
static int g_pending[MAX_VCPUS];

static uint64_t read_reg(struct qemu_plugin_register *r)
{
    g_autoptr(GByteArray) buf = g_byte_array_new();
    uint64_t v = 0;
    qemu_plugin_read_register(r, buf);
    memcpy(&v, buf->data, buf->len < 8 ? buf->len : 8);
    return v;
}

static int read_u64(uint64_t va, uint64_t *out)
{
    g_autoptr(GByteArray) b = g_byte_array_new();
    if (!qemu_plugin_read_memory_vaddr(va, b, 8) || b->len < 8) {
        return 0;
    }
    memcpy(out, b->data, 8);
    return 1;
}

/* Read a UNICODE_STRING at va into out as ASCII ('?' for non-ASCII). */
static int read_ustring(uint64_t va, char *out, size_t outsz)
{
    g_autoptr(GByteArray) us = g_byte_array_new();
    if (!qemu_plugin_read_memory_vaddr(va, us, 16) || us->len < 16) {
        return 0;
    }
    uint16_t len = 0;
    uint16_t max = 0;
    uint64_t buf = 0;
    memcpy(&len, us->data, 2);
    memcpy(&max, us->data + 2, 2);
    memcpy(&buf, us->data + 8, 8);
    if (len == 0 || (len & 1) || len > max || max > 0x2000 || buf == 0) {
        return 0;
    }
    g_autoptr(GByteArray) txt = g_byte_array_new();
    if (!qemu_plugin_read_memory_vaddr(buf, txt, len) || txt->len < len) {
        return 0;
    }
    size_t n = 0;
    for (guint i = 0; i + 1 < txt->len && n + 1 < outsz; i += 2) {
        uint16_t c = txt->data[i] | (txt->data[i + 1] << 8);
        if (c >= 0x20 && c < 0x7f) {
            out[n] = (char)c;
        } else {
            out[n] = '?';
        }
        n = n + 1;
    }
    out[n] = 0;
    return 1;
}

static int image_matches(const char *path)
{
    if (g_all) {
        return 1;
    }
    size_t plen = strlen(path);
    for (int i = 0; g_procs[i] != NULL; i++) {
        size_t nlen = strlen(g_procs[i]);
        if (plen >= nlen && strcasecmp(path + plen - nlen, g_procs[i]) == 0) {
            if (plen == nlen || path[plen - nlen - 1] == '\\') {
                return 1;
            }
        }
    }
    return 0;
}

static void on_syscall(unsigned int vcpu, void *udata)
{
    uint64_t teb = read_reg(g_gs_base);
    uint64_t pid = 0;
    uint64_t tid = 0;
    if (teb == 0 || teb >= USER_TOP || !read_u64(teb + 0x40, &pid) || !read_u64(teb + 0x48, &tid)) {
        return;
    }

    /* Windows reuses PIDs, so a decision holds only while the PEB address
     * (randomized per process) is the same as when it was made. */
    uint64_t peb = 0;
    if (!read_u64(teb + 0x60, &peb)) {
        return;
    }
    g_mutex_lock(&g_lock);
    gpointer known = g_hash_table_lookup(g_pid_match, GSIZE_TO_POINTER(pid));
    if (known != NULL) {
        uint64_t seen_peb = (uint64_t)GPOINTER_TO_SIZE(g_hash_table_lookup(g_pid_peb, GSIZE_TO_POINTER(pid)));
        if (seen_peb != peb) {
            known = NULL;
        }
    }
    g_mutex_unlock(&g_lock);
    if (known == NULL) {
        char path[520] = "";
        uint64_t params = 0;
        if (read_u64(peb + 0x20, &params)) {
            read_ustring(params + 0x60, path, sizeof path);
        }
        if (path[0] == 0) {
            return;                 /* not readable yet; try at the next syscall */
        }
        int match = image_matches(path);
        g_mutex_lock(&g_lock);
        g_hash_table_insert(g_pid_peb, GSIZE_TO_POINTER(pid), GSIZE_TO_POINTER(peb));
        if (match) {
            g_hash_table_insert(g_pid_match, GSIZE_TO_POINTER(pid), GINT_TO_POINTER(1));
            fprintf(g_out, "P %" PRIu64 " %s\n", pid, path);
        } else {
            g_hash_table_insert(g_pid_match, GSIZE_TO_POINTER(pid), GINT_TO_POINTER(2));
        }
        g_mutex_unlock(&g_lock);
        known = GINT_TO_POINTER(match ? 1 : 2);
    }
    if (GPOINTER_TO_INT(known) != 1) {
        return;
    }

    uint64_t nr = read_reg(g_rax) & 0xffffffff;
    uint64_t a[NARGS];
    a[0] = read_reg(g_r10);
    a[1] = read_reg(g_rdx);
    a[2] = read_reg(g_r8);
    a[3] = read_reg(g_r9);
    uint64_t rsp = read_reg(g_rsp);
    for (int i = 4; i < NARGS; i++) {
        a[i] = 0;
        read_u64(rsp + 0x28 + 8 * (i - 4), &a[i]);
    }

    GString *line = g_string_new(NULL);
    g_string_append_printf(line, "C %" PRIu64 " %" PRIu64 " %" PRIx64, pid, tid, nr);
    for (int i = 0; i < NARGS; i++) {
        g_string_append_printf(line, " %" PRIx64, a[i]);
    }
    g_string_append_c(line, '\n');
    for (int i = 0; i < NARGS; i++) {
        if (a[i] < 0x10000 || a[i] >= USER_TOP) {
            continue;
        }
        char text[1040];
        uint32_t len = 0;
        g_autoptr(GByteArray) b = g_byte_array_new();
        if (!qemu_plugin_read_memory_vaddr(a[i], b, 0x18) || b->len < 0x18) {
            continue;
        }
        memcpy(&len, b->data, 4);
        if (len == 0x30) {
            uint64_t name = 0;
            memcpy(&name, b->data + 0x10, 8);
            if (name != 0 && read_ustring(name, text, sizeof text)) {
                g_string_append_printf(line, "  a%d OA \"%s\"\n", i + 1, text);
            }
            continue;
        }
        if (read_ustring(a[i], text, sizeof text)) {
            g_string_append_printf(line, "  a%d US \"%s\"\n", i + 1, text);
        }
    }

    g_mutex_lock(&g_lock);
    fputs(line->str, g_out);
    g_mutex_unlock(&g_lock);
    g_string_free(line, TRUE);

    if (vcpu < MAX_VCPUS) {
        g_pending_pid[vcpu] = pid;
        g_pending_tid[vcpu] = tid;
        g_pending_nr[vcpu] = nr;
        g_pending[vcpu] = 1;
    }
}

static void on_return(unsigned int vcpu, void *udata)
{
    if (vcpu >= MAX_VCPUS || !g_pending[vcpu]) {
        return;
    }
    g_pending[vcpu] = 0;
    uint64_t status = read_reg(g_rax) & 0xffffffff;
    g_mutex_lock(&g_lock);
    fprintf(g_out, "R %" PRIu64 " %" PRIu64 " %" PRIx64 " %08" PRIx64 "\n",
            g_pending_pid[vcpu], g_pending_tid[vcpu], g_pending_nr[vcpu], status);
    g_mutex_unlock(&g_lock);
}

static void vcpu_tb_trans(qemu_plugin_id_t id, struct qemu_plugin_tb *tb)
{
    size_t n = qemu_plugin_tb_n_insns(tb);
    for (size_t i = 0; i < n; i++) {
        struct qemu_plugin_insn *insn = qemu_plugin_tb_get_insn(tb, i);
        uint64_t va = qemu_plugin_insn_vaddr(insn);
        if (va >= USER_TOP) {
            continue;
        }
        g_mutex_lock(&g_lock);
        int after_site = g_hash_table_contains(g_sites, GSIZE_TO_POINTER(va - 2));
        g_mutex_unlock(&g_lock);
        if (after_site) {
            qemu_plugin_register_vcpu_insn_exec_cb(insn, on_return, QEMU_PLUGIN_CB_R_REGS, NULL);
        }
        uint8_t ib[2];
        if (qemu_plugin_insn_size(insn) != 2 || qemu_plugin_insn_data(insn, ib, 2) != 2) {
            continue;
        }
        if (ib[0] != 0x0f || ib[1] != 0x05) {
            continue;
        }
        g_mutex_lock(&g_lock);
        g_hash_table_add(g_sites, GSIZE_TO_POINTER(va));
        g_mutex_unlock(&g_lock);
        qemu_plugin_register_vcpu_insn_exec_cb(insn, on_syscall, QEMU_PLUGIN_CB_R_REGS, NULL);
    }
}

static struct qemu_plugin_register *find_reg(GArray *regs, const char *name)
{
    for (guint i = 0; i < regs->len; i++) {
        qemu_plugin_reg_descriptor *d = &g_array_index(regs, qemu_plugin_reg_descriptor, i);
        if (strcmp(d->name, name) == 0) {
            return d->handle;
        }
    }
    fprintf(stderr, "sysmon: no register named %s\n", name);
    exit(1);
}

static void vcpu_init(qemu_plugin_id_t id, unsigned int vcpu_index)
{
    g_autoptr(GArray) regs = qemu_plugin_get_registers();
    g_rax = find_reg(regs, "rax");
    g_rdx = find_reg(regs, "rdx");
    g_r8 = find_reg(regs, "r8");
    g_r9 = find_reg(regs, "r9");
    g_r10 = find_reg(regs, "r10");
    g_rsp = find_reg(regs, "rsp");
    g_gs_base = find_reg(regs, "gs_base");
}

static void plugin_exit(qemu_plugin_id_t id, void *p)
{
    fflush(g_out);
}

QEMU_PLUGIN_EXPORT int qemu_plugin_install(qemu_plugin_id_t id, const qemu_info_t *info,
                                           int argc, char **argv)
{
    const char *procs = getenv("SYSMON_PROC");
    if (procs == NULL || procs[0] == 0) {
        fprintf(stderr, "sysmon: set SYSMON_PROC (comma list of image names, or *)\n");
        return 1;
    }
    if (strcmp(procs, "*") == 0) {
        g_all = 1;
    }
    g_procs = g_strsplit(procs, ",", -1);
    const char *path = getenv("SYSMON_LOG");
    if (path == NULL) {
        path = "sysmon.log";
    }
    g_out = fopen(path, "w");
    if (g_out == NULL) {
        fprintf(stderr, "sysmon: cannot write %s\n", path);
        return 1;
    }
    setvbuf(g_out, NULL, _IOLBF, 0);
    g_pid_match = g_hash_table_new(g_direct_hash, g_direct_equal);
    g_pid_peb = g_hash_table_new(g_direct_hash, g_direct_equal);
    g_sites = g_hash_table_new(g_direct_hash, g_direct_equal);
    qemu_plugin_register_vcpu_init_cb(id, vcpu_init);
    qemu_plugin_register_vcpu_tb_trans_cb(id, vcpu_tb_trans);
    qemu_plugin_register_atexit_cb(id, plugin_exit, NULL);
    fprintf(stderr, "sysmon: logging syscalls of %s to %s\n", procs, path);
    return 0;
}
