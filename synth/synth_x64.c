#define _GNU_SOURCE
#include "lattice_graph.h"
#include "lattice_sys.h"

#include <inttypes.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <time.h>

/*
 * Direct x86-64 Physical Data Structure Synthesizer
 *
 * Synthesizes native x86-64 `lookup` and `upsert` machine code directly from
 * logical Index + Physical Strategy graph nodes:
 *   - linear_scan      : O(N) flat SoA scan
 *   - sorted_array     : O(log N) native x86-64 binary search
 *   - robin_hood_hash  : O(1) open-addressed power-of-2 Fibonacci hash table
 *
 * Zero stack frames, zero callee-saved spills, zero libc dependencies.
 */

static bool g_synth_ret_thunk = false;

void lg_synth_set_return_thunk(bool enable) {
    g_synth_ret_thunk = enable;
}

typedef struct {
    uint8_t buf[8192];
    size_t len;
    size_t ret_relocs[64];
    int ret_reloc_count;
} SBuf;

static void sb_b(SBuf *s, uint8_t b);
static void sb_u32(SBuf *s, uint32_t v);

static void sb_ret(SBuf *s) {
    if (g_synth_ret_thunk) {
        sb_b(s, 0xE9); /* jmp __x86_return_thunk (SRSO Safe RET) */
        if (s->ret_reloc_count < 64) s->ret_relocs[s->ret_reloc_count++] = s->len;
        sb_u32(s, 0);
    } else {
        sb_b(s, 0xC3);
    }
}

static void sb_copy_ret_relocs(const SBuf *s, LgSynthIndex *out) {
    out->ret_reloc_count = s->ret_reloc_count;
    for (int i = 0; i < s->ret_reloc_count && i < 64; i++) {
        out->ret_relocs[i] = s->ret_relocs[i];
    }
}

static void sb_b(SBuf *s, uint8_t b) {
    if (s->len < sizeof(s->buf)) s->buf[s->len++] = b;
}

static void sb_u32(SBuf *s, uint32_t v) {
    sb_b(s, (uint8_t)(v & 0xFF));
    sb_b(s, (uint8_t)((v >> 8) & 0xFF));
    sb_b(s, (uint8_t)((v >> 16) & 0xFF));
    sb_b(s, (uint8_t)((v >> 24) & 0xFF));
}

static void sb_u64(SBuf *s, uint64_t v) {
    sb_u32(s, (uint32_t)(v & 0xFFFFFFFFu));
    sb_u32(s, (uint32_t)(v >> 32));
}

static void sb_patch32(SBuf *s, size_t off, int32_t rel) {
    s->buf[off + 0] = (uint8_t)(rel & 0xFF);
    s->buf[off + 1] = (uint8_t)((rel >> 8) & 0xFF);
    s->buf[off + 2] = (uint8_t)((rel >> 16) & 0xFF);
    s->buf[off + 3] = (uint8_t)((rel >> 24) & 0xFF);
}

static size_t sb_jcc(SBuf *s, uint8_t cc) {
    sb_b(s, 0x0F); sb_b(s, cc);
    size_t off = s->len;
    sb_u32(s, 0);
    return off;
}

static size_t sb_jmp_fwd(SBuf *s) {
    sb_b(s, 0xE9);
    size_t off = s->len;
    sb_u32(s, 0);
    return off;
}

static void sb_jmp_back(SBuf *s, size_t target) {
    sb_b(s, 0xE9);
    sb_u32(s, (uint32_t)(int32_t)((int64_t)target - (int64_t)(s->len + 4)));
}

static void sb_bind(SBuf *s, size_t patch_off) {
    sb_patch32(s, patch_off, (int32_t)((int64_t)s->len - (int64_t)(patch_off + 4)));
}

/* ============================================================================
 * Strategy 1: linear_scan (O(N) flat SoA arrays)
 * ============================================================================ */
static void emit_linear_lookup_col(SBuf *s, uint8_t val_off) {
    /* mov r8, [rdi+0]; mov r9, [rdi+val_off]; test r9, r9; jz miss; mov r10, [rdi+16]; xor ecx, ecx */
    sb_b(s, 0x4C); sb_b(s, 0x8B); sb_b(s, 0x07);
    sb_b(s, 0x4C); sb_b(s, 0x8B); sb_b(s, 0x4F); sb_b(s, val_off);
    size_t j_null = 0;
    if (val_off != 0x08) {
        sb_b(s, 0x4D); sb_b(s, 0x85); sb_b(s, 0xC9);
        j_null = sb_jcc(s, 0x84);
    }
    sb_b(s, 0x4C); sb_b(s, 0x8B); sb_b(s, 0x57); sb_b(s, 0x10);
    sb_b(s, 0x31); sb_b(s, 0xC9);

    size_t loop = s->len;
    /* cmp rcx, r10; jge miss */
    sb_b(s, 0x4C); sb_b(s, 0x39); sb_b(s, 0xD1);
    size_t j_miss = sb_jcc(s, 0x8D);
    /* cmp [r8 + rcx*8], rsi; je hit */
    sb_b(s, 0x49); sb_b(s, 0x39); sb_b(s, 0x34); sb_b(s, 0xC8);
    size_t j_hit = sb_jcc(s, 0x84);
    /* inc rcx; jmp loop */
    sb_b(s, 0x48); sb_b(s, 0xFF); sb_b(s, 0xC1);
    sb_jmp_back(s, loop);

    sb_bind(s, j_hit);
    /* mov rax, [r9 + rcx*8]; ret */
    sb_b(s, 0x49); sb_b(s, 0x8B); sb_b(s, 0x04); sb_b(s, 0xC9);
    sb_ret(s);

    if (val_off != 0x08) sb_bind(s, j_null);
    sb_bind(s, j_miss);
    /* mov rax, -1; ret */
    sb_b(s, 0x48); sb_b(s, 0xC7); sb_b(s, 0xC0); sb_u32(s, 0xFFFFFFFFu);
    sb_ret(s);
}
static void emit_linear_lookup(SBuf *s) { emit_linear_lookup_col(s, 0x08); }

/* Helper: if [rdi+48] (st->aux) != NULL, store `val_reg` (rsi/rcx/r11) at aux[idx_reg*8] */
/* emit_store_aux_r10: stores aux_val (in r11) at [st->aux + idx_in_r10*8] if st->aux != NULL */
static void emit_store_aux(SBuf *s, int idx_reg, int aux_val_reg) {
    /* mov rax, [rdi + 48]; test rax, rax; jz skip; mov [rax + idx*8], aux_val */
    sb_b(s, 0x48); sb_b(s, 0x8B); sb_b(s, 0x47); sb_b(s, 0x30); /* mov rax, [rdi+48] */
    sb_b(s, 0x48); sb_b(s, 0x85); sb_b(s, 0xC0);               /* test rax, rax */
    size_t j_skip = sb_jcc(s, 0x84);
    uint8_t rex = (uint8_t)(0x48 | ((aux_val_reg >> 3) << 2) | ((idx_reg >> 3) << 1));
    sb_b(s, rex);
    sb_b(s, 0x89);
    sb_b(s, (uint8_t)(0x04 | ((aux_val_reg & 7) << 3)));
    sb_b(s, (uint8_t)(0xC0 | ((idx_reg & 7) << 3) | 0)); /* [rax + idx*8] */
    sb_bind(s, j_skip);
}

/* If st->vers ([rdi+80]) != NULL: bump st->tx_seq ([rdi+88]) and store at st->vers[idx_reg*8].
 * Clobbers rax and r11 only. */
static void emit_store_ver(SBuf *s, int idx_reg) {
    /* mov rax, [rdi + 80]; test rax, rax; jz skip */
    sb_b(s, 0x48); sb_b(s, 0x8B); sb_b(s, 0x47); sb_b(s, 0x50);
    sb_b(s, 0x48); sb_b(s, 0x85); sb_b(s, 0xC0);
    size_t j_skip = sb_jcc(s, 0x84);
    /* mov r11, [rdi + 88]; inc r11; mov [rdi + 88], r11 */
    sb_b(s, 0x4C); sb_b(s, 0x8B); sb_b(s, 0x5F); sb_b(s, 0x58);
    sb_b(s, 0x49); sb_b(s, 0xFF); sb_b(s, 0xC3);
    sb_b(s, 0x4C); sb_b(s, 0x89); sb_b(s, 0x5F); sb_b(s, 0x58);
    /* mov [rax + idx_reg*8], r11 */
    uint8_t rex = (uint8_t)(0x4C | ((idx_reg >> 3) << 1));
    sb_b(s, rex);
    sb_b(s, 0x89);
    sb_b(s, 0x1C);
    sb_b(s, (uint8_t)(0xC0 | ((idx_reg & 7) << 3) | 0));
    sb_bind(s, j_skip);
}

/* Inverted jcc opcode for LgCmpOp: jumps when comparison FAILS */
static uint8_t cmp_fail_jcc(LgCmpOp op) {
    switch (op) {
        case LG_CMP_GE: return 0x8C; /* jl */
        case LG_CMP_LE: return 0x8F; /* jg */
        case LG_CMP_GT: return 0x8E; /* jle */
        case LG_CMP_LT: return 0x8D; /* jge */
        case LG_CMP_EQ: return 0x85; /* jne */
        case LG_CMP_NE: return 0x84; /* je */
    }
    return 0x8C;
}

/* Lower `(inv (check col op imm))` into a fast register-only prologue returning -2 on failure.
 * Assumes System V upsert args: rdi=st, rsi=key, rdx=val, rcx=aux. */
static void emit_guard_checks(SBuf *s, const LgGuardSpec *guards) {
    if (!guards || guards->check_count <= 0) return;
    size_t fails[LG_MAX_CHECKS];
    int nf = 0;
    for (int i = 0; i < guards->check_count && i < LG_MAX_CHECKS; i++) {
        const LgCheck *ch = &guards->checks[i];
        int reg = (ch->col == LG_COL_KEY) ? 6 /* rsi */ :
                  (ch->col == LG_COL_AUX) ? 1 /* rcx */ : 2 /* rdx (val) */;
        /* cmp reg, imm32 (sign-extended) */
        sb_b(s, 0x48); sb_b(s, 0x81); sb_b(s, (uint8_t)(0xF8 | reg));
        sb_u32(s, (uint32_t)ch->imm);
        fails[nf++] = sb_jcc(s, cmp_fail_jcc(ch->op));
    }
    size_t j_ok = sb_jmp_fwd(s);
    for (int i = 0; i < nf; i++) sb_bind(s, fails[i]);
    /* mov rax, -2; ret */
    sb_b(s, 0x48); sb_b(s, 0xC7); sb_b(s, 0xC0); sb_u32(s, 0xFFFFFFFEu);
    sb_ret(s);
    sb_bind(s, j_ok);
}

static void emit_linear_upsert(SBuf *s) {
    /* rdi=st, rsi=key, rdx=val, rcx=aux_val (optional, used if st->aux != NULL) */
    sb_b(s, 0x49); sb_b(s, 0x89); sb_b(s, 0xCB);             /* mov r11, rcx (save aux_val) */
    sb_b(s, 0x4C); sb_b(s, 0x8B); sb_b(s, 0x07);             /* r8 = keys */
    sb_b(s, 0x4C); sb_b(s, 0x8B); sb_b(s, 0x4F); sb_b(s, 0x08); /* r9 = vals */
    sb_b(s, 0x4C); sb_b(s, 0x8B); sb_b(s, 0x57); sb_b(s, 0x10); /* r10 = len */
    sb_b(s, 0x31); sb_b(s, 0xC9);                           /* rcx = 0 */

    size_t loop = s->len;
    sb_b(s, 0x4C); sb_b(s, 0x39); sb_b(s, 0xD1);            /* cmp rcx, r10 */
    size_t j_ins = sb_jcc(s, 0x8D);
    sb_b(s, 0x49); sb_b(s, 0x39); sb_b(s, 0x34); sb_b(s, 0xC8); /* cmp [r8+rcx*8], rsi */
    size_t j_upd = sb_jcc(s, 0x84);
    sb_b(s, 0x48); sb_b(s, 0xFF); sb_b(s, 0xC1);            /* inc rcx */
    sb_jmp_back(s, loop);

    sb_bind(s, j_upd);
    sb_b(s, 0x49); sb_b(s, 0x89); sb_b(s, 0x14); sb_b(s, 0xC9); /* mov [r9+rcx*8], rdx */
    emit_store_aux(s, 1 /* rcx */, 11 /* r11 */);
    emit_store_ver(s, 1 /* rcx */);
    sb_b(s, 0x31); sb_b(s, 0xC0);                           /* return 0 */
    sb_ret(s);

    sb_bind(s, j_ins);
    sb_b(s, 0x4C); sb_b(s, 0x3B); sb_b(s, 0x57); sb_b(s, 0x18);
    size_t j_full = sb_jcc(s, 0x8D);
    sb_b(s, 0x4B); sb_b(s, 0x89); sb_b(s, 0x34); sb_b(s, 0xD0);
    sb_b(s, 0x4B); sb_b(s, 0x89); sb_b(s, 0x14); sb_b(s, 0xD1);
    emit_store_aux(s, 10 /* r10 */, 11 /* r11 */);
    emit_store_ver(s, 10 /* r10 */);
    sb_b(s, 0x48); sb_b(s, 0xFF); sb_b(s, 0x47); sb_b(s, 0x10);
    sb_b(s, 0xB8); sb_u32(s, 1);
    sb_ret(s);

    sb_bind(s, j_full);
    sb_b(s, 0x48); sb_b(s, 0xC7); sb_b(s, 0xC0); sb_u32(s, 0xFFFFFFFFu);
    sb_ret(s);
}

static void emit_linear_delete(SBuf *s) {
    /* rdi=st, rsi=key -> 1 if deleted, 0 if not found */
    sb_b(s, 0x4C); sb_b(s, 0x8B); sb_b(s, 0x07);             /* r8 = keys */
    sb_b(s, 0x4C); sb_b(s, 0x8B); sb_b(s, 0x4F); sb_b(s, 0x08); /* r9 = vals */
    sb_b(s, 0x4C); sb_b(s, 0x8B); sb_b(s, 0x57); sb_b(s, 0x10); /* r10 = len */
    sb_b(s, 0x31); sb_b(s, 0xC9);                           /* rcx = 0 */

    size_t loop = s->len;
    sb_b(s, 0x4C); sb_b(s, 0x39); sb_b(s, 0xD1);
    size_t j_miss = sb_jcc(s, 0x8D);
    sb_b(s, 0x49); sb_b(s, 0x39); sb_b(s, 0x34); sb_b(s, 0xC8);
    size_t j_hit = sb_jcc(s, 0x84);
    sb_b(s, 0x48); sb_b(s, 0xFF); sb_b(s, 0xC1);
    sb_jmp_back(s, loop);

    sb_bind(s, j_hit);
    /* swap with last (r10 - 1) and dec len */
    sb_b(s, 0x49); sb_b(s, 0xFF); sb_b(s, 0xCA);             /* dec r10 */
    sb_b(s, 0x4C); sb_b(s, 0x89); sb_b(s, 0x57); sb_b(s, 0x10); /* st->len = r10 */
    sb_b(s, 0x4B); sb_b(s, 0x8B); sb_b(s, 0x04); sb_b(s, 0xD0); /* rax = keys[r10] */
    sb_b(s, 0x49); sb_b(s, 0x89); sb_b(s, 0x04); sb_b(s, 0xC8); /* keys[rcx] = rax */
    sb_b(s, 0x4B); sb_b(s, 0x8B); sb_b(s, 0x04); sb_b(s, 0xD1); /* rax = vals[r10] */
    sb_b(s, 0x49); sb_b(s, 0x89); sb_b(s, 0x04); sb_b(s, 0xC9); /* vals[rcx] = rax */
    /* if st->aux != NULL: aux[rcx] = aux[r10] */
    sb_b(s, 0x4C); sb_b(s, 0x8B); sb_b(s, 0x5F); sb_b(s, 0x30); /* r11 = st->aux */
    sb_b(s, 0x4D); sb_b(s, 0x85); sb_b(s, 0xDB);
    size_t j_noaux = sb_jcc(s, 0x84);
    sb_b(s, 0x4B); sb_b(s, 0x8B); sb_b(s, 0x04); sb_b(s, 0xD3); /* rax = r11[r10] */
    sb_b(s, 0x49); sb_b(s, 0x89); sb_b(s, 0x04); sb_b(s, 0xCB); /* r11[rcx] = rax */
    sb_bind(s, j_noaux);
    sb_b(s, 0xB8); sb_u32(s, 1);
    sb_ret(s);

    sb_bind(s, j_miss);
    sb_b(s, 0x31); sb_b(s, 0xC0);
    sb_ret(s);
}

/* ============================================================================
 * Strategy 2: sorted_array (O(log N) native x86-64 binary search)
 * ============================================================================ */
static void emit_sorted_lookup_col(SBuf *s, uint8_t val_off) {
    sb_b(s, 0x4C); sb_b(s, 0x8B); sb_b(s, 0x07);             /* r8 = keys */
    sb_b(s, 0x4C); sb_b(s, 0x8B); sb_b(s, 0x4F); sb_b(s, val_off); /* r9 = vals/aux */
    size_t j_null = 0;
    if (val_off != 0x08) {
        sb_b(s, 0x4D); sb_b(s, 0x85); sb_b(s, 0xC9);
        j_null = sb_jcc(s, 0x84);
    }
    sb_b(s, 0x45); sb_b(s, 0x31); sb_b(s, 0xD2);             /* xor r10d, r10d (lo=0) */
    sb_b(s, 0x4C); sb_b(s, 0x8B); sb_b(s, 0x5F); sb_b(s, 0x10); /* r11 = len (hi) */

    size_t loop = s->len;
    sb_b(s, 0x4D); sb_b(s, 0x39); sb_b(s, 0xDA);             /* cmp r10, r11 */
    size_t j_miss = sb_jcc(s, 0x8D);
    /* lea rax, [r10 + r11]; shr rax, 1 */
    sb_b(s, 0x4B); sb_b(s, 0x8D); sb_b(s, 0x04); sb_b(s, 0x1A);
    sb_b(s, 0x48); sb_b(s, 0xD1); sb_b(s, 0xE8);
    /* mov rcx, [r8 + rax*8]; cmp rcx, rsi */
    sb_b(s, 0x49); sb_b(s, 0x8B); sb_b(s, 0x0C); sb_b(s, 0xC0);
    sb_b(s, 0x48); sb_b(s, 0x39); sb_b(s, 0xF1);
    size_t j_hit = sb_jcc(s, 0x84);
    size_t j_right = sb_jcc(s, 0x8C);
    /* hi = mid */
    sb_b(s, 0x49); sb_b(s, 0x89); sb_b(s, 0xC3);
    sb_jmp_back(s, loop);

    sb_bind(s, j_right);
    /* lo = mid + 1 */
    sb_b(s, 0x4C); sb_b(s, 0x8D); sb_b(s, 0x50); sb_b(s, 0x01);
    sb_jmp_back(s, loop);

    sb_bind(s, j_hit);
    /* mov rax, [r9 + rax*8]; ret */
    sb_b(s, 0x49); sb_b(s, 0x8B); sb_b(s, 0x04); sb_b(s, 0xC1);
    sb_ret(s);

    if (val_off != 0x08) sb_bind(s, j_null);
    sb_bind(s, j_miss);
    sb_b(s, 0x48); sb_b(s, 0xC7); sb_b(s, 0xC0); sb_u32(s, 0xFFFFFFFFu);
    sb_ret(s);
}
static void emit_sorted_lookup(SBuf *s) { emit_sorted_lookup_col(s, 0x08); }

static void emit_sorted_upsert(SBuf *s) {
    /* rdi=st, rsi=key, rdx=val, rcx=aux_val (saved on stack via push rcx) */
    sb_b(s, 0x51);                                           /* push rcx (save aux_val) */
    sb_b(s, 0x4C); sb_b(s, 0x8B); sb_b(s, 0x07);             /* r8 = keys */
    sb_b(s, 0x4C); sb_b(s, 0x8B); sb_b(s, 0x4F); sb_b(s, 0x08); /* r9 = vals */
    sb_b(s, 0x45); sb_b(s, 0x31); sb_b(s, 0xD2);             /* r10 = lo = 0 */
    sb_b(s, 0x4C); sb_b(s, 0x8B); sb_b(s, 0x5F); sb_b(s, 0x10); /* r11 = hi = len */

    size_t bsearch = s->len;
    sb_b(s, 0x4D); sb_b(s, 0x39); sb_b(s, 0xDA);
    size_t j_done = sb_jcc(s, 0x8D);
    sb_b(s, 0x4B); sb_b(s, 0x8D); sb_b(s, 0x04); sb_b(s, 0x1A);
    sb_b(s, 0x48); sb_b(s, 0xD1); sb_b(s, 0xE8);
    sb_b(s, 0x49); sb_b(s, 0x39); sb_b(s, 0x34); sb_b(s, 0xC0);
    size_t j_lt = sb_jcc(s, 0x8C);
    sb_b(s, 0x49); sb_b(s, 0x89); sb_b(s, 0xC3);
    sb_jmp_back(s, bsearch);
    sb_bind(s, j_lt);
    sb_b(s, 0x4C); sb_b(s, 0x8D); sb_b(s, 0x50); sb_b(s, 0x01);
    sb_jmp_back(s, bsearch);

    sb_bind(s, j_done);
    sb_b(s, 0x4C); sb_b(s, 0x8B); sb_b(s, 0x5F); sb_b(s, 0x10); /* r11 = len */
    sb_b(s, 0x4D); sb_b(s, 0x39); sb_b(s, 0xDA);
    size_t j_ins = sb_jcc(s, 0x8D);
    sb_b(s, 0x4B); sb_b(s, 0x39); sb_b(s, 0x34); sb_b(s, 0xD0);
    size_t j_ins2 = sb_jcc(s, 0x85);
    /* update */
    sb_b(s, 0x4B); sb_b(s, 0x89); sb_b(s, 0x14); sb_b(s, 0xD1);
    sb_b(s, 0x41); sb_b(s, 0x5B);                           /* pop r11 (aux_val) */
    emit_store_aux(s, 10 /* r10 */, 11 /* r11 */);
    emit_store_ver(s, 10 /* r10 */);
    sb_b(s, 0x31); sb_b(s, 0xC0);
    sb_ret(s);

    sb_bind(s, j_ins);
    sb_bind(s, j_ins2);
    sb_b(s, 0x4C); sb_b(s, 0x3B); sb_b(s, 0x5F); sb_b(s, 0x18);
    size_t j_full = sb_jcc(s, 0x8D);

    /* Shift keys & vals right */
    sb_b(s, 0x4C); sb_b(s, 0x89); sb_b(s, 0xD9);             /* mov rcx, r11 */
    size_t shift_lp = s->len;
    sb_b(s, 0x4C); sb_b(s, 0x39); sb_b(s, 0xD1);
    size_t j_shift_done = sb_jcc(s, 0x8E);
    sb_b(s, 0x49); sb_b(s, 0x8B); sb_b(s, 0x44); sb_b(s, 0xC8); sb_b(s, 0xF8);
    sb_b(s, 0x49); sb_b(s, 0x89); sb_b(s, 0x04); sb_b(s, 0xC8);
    sb_b(s, 0x49); sb_b(s, 0x8B); sb_b(s, 0x44); sb_b(s, 0xC9); sb_b(s, 0xF8);
    sb_b(s, 0x49); sb_b(s, 0x89); sb_b(s, 0x04); sb_b(s, 0xC9);
    sb_b(s, 0x48); sb_b(s, 0xFF); sb_b(s, 0xC9);
    sb_jmp_back(s, shift_lp);

    sb_bind(s, j_shift_done);
    /* If st->aux != NULL, shift aux right too */
    sb_b(s, 0x48); sb_b(s, 0x8B); sb_b(s, 0x47); sb_b(s, 0x30); /* rax = st->aux */
    sb_b(s, 0x48); sb_b(s, 0x85); sb_b(s, 0xC0);
    size_t j_no_aux_sh = sb_jcc(s, 0x84);
    sb_b(s, 0x4C); sb_b(s, 0x89); sb_b(s, 0xD9);             /* rcx = len (r11) */
    size_t ash_lp = s->len;
    sb_b(s, 0x4C); sb_b(s, 0x39); sb_b(s, 0xD1);
    size_t j_ash_done = sb_jcc(s, 0x8E);
    /* mov r11, [rax + rcx*8 - 8]; mov [rax + rcx*8], r11 */
    sb_b(s, 0x4C); sb_b(s, 0x8B); sb_b(s, 0x5C); sb_b(s, 0xC8); sb_b(s, 0xF8);
    sb_b(s, 0x4C); sb_b(s, 0x89); sb_b(s, 0x1C); sb_b(s, 0xC8);
    sb_b(s, 0x48); sb_b(s, 0xFF); sb_b(s, 0xC9);
    sb_jmp_back(s, ash_lp);
    sb_bind(s, j_ash_done);
    sb_bind(s, j_no_aux_sh);

    /* If st->vers != NULL, shift vers right too */
    sb_b(s, 0x48); sb_b(s, 0x8B); sb_b(s, 0x47); sb_b(s, 0x50); /* rax = st->vers */
    sb_b(s, 0x48); sb_b(s, 0x85); sb_b(s, 0xC0);
    size_t j_no_ver_sh = sb_jcc(s, 0x84);
    sb_b(s, 0x4C); sb_b(s, 0x8B); sb_b(s, 0x5F); sb_b(s, 0x10); /* r11 = len */
    sb_b(s, 0x4C); sb_b(s, 0x89); sb_b(s, 0xD9);                /* rcx = len */
    size_t vsh_lp = s->len;
    sb_b(s, 0x4C); sb_b(s, 0x39); sb_b(s, 0xD1);
    size_t j_vsh_done = sb_jcc(s, 0x8E);
    sb_b(s, 0x4C); sb_b(s, 0x8B); sb_b(s, 0x5C); sb_b(s, 0xC8); sb_b(s, 0xF8);
    sb_b(s, 0x4C); sb_b(s, 0x89); sb_b(s, 0x1C); sb_b(s, 0xC8);
    sb_b(s, 0x48); sb_b(s, 0xFF); sb_b(s, 0xC9);
    sb_jmp_back(s, vsh_lp);
    sb_bind(s, j_vsh_done);
    sb_bind(s, j_no_ver_sh);

    sb_b(s, 0x4B); sb_b(s, 0x89); sb_b(s, 0x34); sb_b(s, 0xD0);
    sb_b(s, 0x4B); sb_b(s, 0x89); sb_b(s, 0x14); sb_b(s, 0xD1);
    sb_b(s, 0x41); sb_b(s, 0x5B);                           /* pop r11 (aux_val) */
    emit_store_aux(s, 10 /* r10 */, 11 /* r11 */);
    emit_store_ver(s, 10 /* r10 */);
    sb_b(s, 0x48); sb_b(s, 0xFF); sb_b(s, 0x47); sb_b(s, 0x10);
    sb_b(s, 0xB8); sb_u32(s, 1);
    sb_ret(s);

    sb_bind(s, j_full);
    sb_b(s, 0x59);                                           /* pop rcx */
    sb_b(s, 0x48); sb_b(s, 0xC7); sb_b(s, 0xC0); sb_u32(s, 0xFFFFFFFFu);
    sb_ret(s);
}

static void emit_sorted_delete(SBuf *s) {
    /* rdi=st, rsi=key -> 1 if deleted, 0 if not found */
    sb_b(s, 0x4C); sb_b(s, 0x8B); sb_b(s, 0x07);             /* r8 = keys */
    sb_b(s, 0x4C); sb_b(s, 0x8B); sb_b(s, 0x4F); sb_b(s, 0x08); /* r9 = vals */
    sb_b(s, 0x45); sb_b(s, 0x31); sb_b(s, 0xD2);             /* r10 = lo = 0 */
    sb_b(s, 0x4C); sb_b(s, 0x8B); sb_b(s, 0x5F); sb_b(s, 0x10); /* r11 = hi = len */

    size_t bs = s->len;
    sb_b(s, 0x4D); sb_b(s, 0x39); sb_b(s, 0xDA);
    size_t j_done = sb_jcc(s, 0x8D);
    sb_b(s, 0x4B); sb_b(s, 0x8D); sb_b(s, 0x04); sb_b(s, 0x1A);
    sb_b(s, 0x48); sb_b(s, 0xD1); sb_b(s, 0xE8);
    sb_b(s, 0x49); sb_b(s, 0x39); sb_b(s, 0x34); sb_b(s, 0xC0);
    size_t j_lt = sb_jcc(s, 0x8C);
    sb_b(s, 0x49); sb_b(s, 0x89); sb_b(s, 0xC3);
    sb_jmp_back(s, bs);
    sb_bind(s, j_lt);
    sb_b(s, 0x4C); sb_b(s, 0x8D); sb_b(s, 0x50); sb_b(s, 0x01);
    sb_jmp_back(s, bs);

    sb_bind(s, j_done);
    sb_b(s, 0x4C); sb_b(s, 0x8B); sb_b(s, 0x5F); sb_b(s, 0x10); /* r11 = len */
    sb_b(s, 0x4D); sb_b(s, 0x39); sb_b(s, 0xDA);
    size_t j_miss1 = sb_jcc(s, 0x8D);
    sb_b(s, 0x4B); sb_b(s, 0x39); sb_b(s, 0x34); sb_b(s, 0xD0);
    size_t j_miss2 = sb_jcc(s, 0x85);

    /* Shift left from r10 .. len-2 */
    sb_b(s, 0x49); sb_b(s, 0xFF); sb_b(s, 0xCB);             /* dec r11 (new len) */
    sb_b(s, 0x4C); sb_b(s, 0x89); sb_b(s, 0x5F); sb_b(s, 0x10); /* st->len = r11 */
    sb_b(s, 0x4C); sb_b(s, 0x89); sb_b(s, 0xD1);             /* rcx = r10 */
    size_t shl = s->len;
    sb_b(s, 0x4C); sb_b(s, 0x39); sb_b(s, 0xD9);             /* cmp rcx, r11 */
    size_t j_shl_done = sb_jcc(s, 0x8D);
    sb_b(s, 0x49); sb_b(s, 0x8B); sb_b(s, 0x44); sb_b(s, 0xC8); sb_b(s, 0x08);
    sb_b(s, 0x49); sb_b(s, 0x89); sb_b(s, 0x04); sb_b(s, 0xC8);
    sb_b(s, 0x49); sb_b(s, 0x8B); sb_b(s, 0x44); sb_b(s, 0xC9); sb_b(s, 0x08);
    sb_b(s, 0x49); sb_b(s, 0x89); sb_b(s, 0x04); sb_b(s, 0xC9);
    sb_b(s, 0x48); sb_b(s, 0xFF); sb_b(s, 0xC1);
    sb_jmp_back(s, shl);

    sb_bind(s, j_shl_done);
    /* Shift aux left if st->aux != NULL */
    sb_b(s, 0x48); sb_b(s, 0x8B); sb_b(s, 0x47); sb_b(s, 0x30);
    sb_b(s, 0x48); sb_b(s, 0x85); sb_b(s, 0xC0);
    size_t j_noa = sb_jcc(s, 0x84);
    sb_b(s, 0x4C); sb_b(s, 0x89); sb_b(s, 0xD1);
    size_t ashl = s->len;
    sb_b(s, 0x4C); sb_b(s, 0x39); sb_b(s, 0xD9);
    size_t j_ashl_done = sb_jcc(s, 0x8D);
    sb_b(s, 0x48); sb_b(s, 0x8B); sb_b(s, 0x54); sb_b(s, 0xC8); sb_b(s, 0x08);
    sb_b(s, 0x48); sb_b(s, 0x89); sb_b(s, 0x14); sb_b(s, 0xC8);
    sb_b(s, 0x48); sb_b(s, 0xFF); sb_b(s, 0xC1);
    sb_jmp_back(s, ashl);
    sb_bind(s, j_ashl_done);
    sb_bind(s, j_noa);

    sb_b(s, 0xB8); sb_u32(s, 1);
    sb_ret(s);

    sb_bind(s, j_miss1);
    sb_bind(s, j_miss2);
    sb_b(s, 0x31); sb_b(s, 0xC0);
    sb_ret(s);
}

/*
 * Ordered range_scan(rdi=st, rsi=lo, rdx=hi, rcx=out_keys, r8=out_vals, r9=limit) -> count
 * Binary searches lower_bound(lo), then streams consecutive sorted rows <= hi up to limit!
 */
static void emit_sorted_range_scan(SBuf *s) {
    sb_b(s, 0x53); sb_b(s, 0x41); sb_b(s, 0x54); sb_b(s, 0x41); sb_b(s, 0x55); /* push rbx, r12, r13 */
    sb_b(s, 0x4C); sb_b(s, 0x8B); sb_b(s, 0x27);             /* r12 = st->keys */
    sb_b(s, 0x4C); sb_b(s, 0x8B); sb_b(s, 0x6F); sb_b(s, 0x08); /* r13 = st->vals */
    sb_b(s, 0x45); sb_b(s, 0x31); sb_b(s, 0xD2);             /* r10 = lo_idx = 0 */
    sb_b(s, 0x4C); sb_b(s, 0x8B); sb_b(s, 0x5F); sb_b(s, 0x10); /* r11 = hi_idx = len */

    size_t bs = s->len;
    sb_b(s, 0x4D); sb_b(s, 0x39); sb_b(s, 0xDA);
    size_t j_bs_done = sb_jcc(s, 0x8D);
    sb_b(s, 0x4B); sb_b(s, 0x8D); sb_b(s, 0x04); sb_b(s, 0x1A);
    sb_b(s, 0x48); sb_b(s, 0xD1); sb_b(s, 0xE8);
    sb_b(s, 0x49); sb_b(s, 0x39); sb_b(s, 0x34); sb_b(s, 0xC4); /* cmp [r12+rax*8], rsi */
    size_t j_lt = sb_jcc(s, 0x8C);
    sb_b(s, 0x49); sb_b(s, 0x89); sb_b(s, 0xC3);
    sb_jmp_back(s, bs);
    sb_bind(s, j_lt);
    sb_b(s, 0x4C); sb_b(s, 0x8D); sb_b(s, 0x50); sb_b(s, 0x01);
    sb_jmp_back(s, bs);

    sb_bind(s, j_bs_done);
    sb_b(s, 0x4C); sb_b(s, 0x8B); sb_b(s, 0x5F); sb_b(s, 0x10); /* r11 = len */
    sb_b(s, 0x31); sb_b(s, 0xC0);                           /* rax = written = 0 */

    size_t scan = s->len;
    sb_b(s, 0x4D); sb_b(s, 0x39); sb_b(s, 0xDA);             /* cmp r10, r11 (len) */
    size_t j_end1 = sb_jcc(s, 0x8D);
    sb_b(s, 0x4C); sb_b(s, 0x39); sb_b(s, 0xC8);             /* cmp rax, r9 (limit) */
    size_t j_end2 = sb_jcc(s, 0x8D);
    sb_b(s, 0x4B); sb_b(s, 0x8B); sb_b(s, 0x1C); sb_b(s, 0xD4); /* rbx = keys[r10] */
    sb_b(s, 0x48); sb_b(s, 0x39); sb_b(s, 0xD3);             /* cmp rbx, rdx (hi) */
    size_t j_end3 = sb_jcc(s, 0x8F);                         /* jg done */
    /* out_keys[rax] = rbx; out_vals[rax] = vals[r10]; inc rax; inc r10 */
    sb_b(s, 0x48); sb_b(s, 0x89); sb_b(s, 0x1C); sb_b(s, 0xC1);
    sb_b(s, 0x4B); sb_b(s, 0x8B); sb_b(s, 0x5C); sb_b(s, 0xD5); sb_b(s, 0x00);
    sb_b(s, 0x49); sb_b(s, 0x89); sb_b(s, 0x1C); sb_b(s, 0xC0);
    sb_b(s, 0x48); sb_b(s, 0xFF); sb_b(s, 0xC0);
    sb_b(s, 0x49); sb_b(s, 0xFF); sb_b(s, 0xC2);
    sb_jmp_back(s, scan);

    sb_bind(s, j_end1); sb_bind(s, j_end2); sb_bind(s, j_end3);
    sb_b(s, 0x41); sb_b(s, 0x5D); sb_b(s, 0x41); sb_b(s, 0x5C); sb_b(s, 0x5B);
    sb_ret(s);
}

/* ============================================================================
 * Strategy 3: robin_hood_hash (O(1) open-addressed Fibonacci hash table)
 * Stored keys are (key + 1) so 0 unambiguously marks an empty slot.
 * ============================================================================ */
static void emit_hash_lookup_col(SBuf *s, uint8_t val_off) {
    sb_b(s, 0x4C); sb_b(s, 0x8B); sb_b(s, 0x07);             /* r8 = keys */
    sb_b(s, 0x4C); sb_b(s, 0x8B); sb_b(s, 0x4F); sb_b(s, val_off); /* r9 = vals/aux */
    size_t j_null = 0;
    if (val_off != 0x08) {
        sb_b(s, 0x4D); sb_b(s, 0x85); sb_b(s, 0xC9);
        j_null = sb_jcc(s, 0x84);
    }
    sb_b(s, 0x4C); sb_b(s, 0x8B); sb_b(s, 0x57); sb_b(s, 0x20); /* r10 = mask */
    sb_b(s, 0x4C); sb_b(s, 0x8D); sb_b(s, 0x5E); sb_b(s, 0x01); /* r11 = key + 1 */
    /* mov rax, 0x9E3779B97F4A7C15; imul rax, r11; shr rax, 32; and rax, r10 */
    sb_b(s, 0x48); sb_b(s, 0xB8); sb_u64(s, 0x9E3779B97F4A7C15ULL);
    sb_b(s, 0x49); sb_b(s, 0x0F); sb_b(s, 0xAF); sb_b(s, 0xC3);
    sb_b(s, 0x48); sb_b(s, 0xC1); sb_b(s, 0xE8); sb_b(s, 32);
    sb_b(s, 0x4C); sb_b(s, 0x21); sb_b(s, 0xD0);

    size_t probe = s->len;
    /* mov rcx, [r8 + rax*8]; test rcx, rcx; jz miss; cmp rcx, r11; je hit */
    sb_b(s, 0x49); sb_b(s, 0x8B); sb_b(s, 0x0C); sb_b(s, 0xC0);
    sb_b(s, 0x48); sb_b(s, 0x85); sb_b(s, 0xC9);
    size_t j_miss = sb_jcc(s, 0x84);
    sb_b(s, 0x4C); sb_b(s, 0x39); sb_b(s, 0xD9);
    size_t j_hit = sb_jcc(s, 0x84);
    /* inc rax; and rax, r10; jmp probe */
    sb_b(s, 0x48); sb_b(s, 0xFF); sb_b(s, 0xC0);
    sb_b(s, 0x4C); sb_b(s, 0x21); sb_b(s, 0xD0);
    sb_jmp_back(s, probe);

    sb_bind(s, j_hit);
    sb_b(s, 0x49); sb_b(s, 0x8B); sb_b(s, 0x04); sb_b(s, 0xC1);
    sb_ret(s);

    if (val_off != 0x08) sb_bind(s, j_null);
    sb_bind(s, j_miss);
    sb_b(s, 0x48); sb_b(s, 0xC7); sb_b(s, 0xC0); sb_u32(s, 0xFFFFFFFFu);
    sb_ret(s);
}
static void emit_hash_lookup(SBuf *s) { emit_hash_lookup_col(s, 0x08); }

static void emit_hash_upsert(SBuf *s) {
    /* rdi=st, rsi=key, rdx=val, rcx=aux_val (saved on stack) */
    sb_b(s, 0x51);                                           /* push rcx (save aux_val) */
    sb_b(s, 0x4C); sb_b(s, 0x8B); sb_b(s, 0x07);             /* r8 = keys */
    sb_b(s, 0x4C); sb_b(s, 0x8B); sb_b(s, 0x4F); sb_b(s, 0x08); /* r9 = vals */
    sb_b(s, 0x4C); sb_b(s, 0x8B); sb_b(s, 0x57); sb_b(s, 0x20); /* r10 = mask */
    sb_b(s, 0x4C); sb_b(s, 0x8D); sb_b(s, 0x5E); sb_b(s, 0x01); /* r11 = key + 1 */
    sb_b(s, 0x48); sb_b(s, 0xB8); sb_u64(s, 0x9E3779B97F4A7C15ULL);
    sb_b(s, 0x49); sb_b(s, 0x0F); sb_b(s, 0xAF); sb_b(s, 0xC3);
    sb_b(s, 0x48); sb_b(s, 0xC1); sb_b(s, 0xE8); sb_b(s, 32);
    sb_b(s, 0x4C); sb_b(s, 0x21); sb_b(s, 0xD0);

    size_t probe = s->len;
    sb_b(s, 0x49); sb_b(s, 0x8B); sb_b(s, 0x0C); sb_b(s, 0xC0); /* rcx = keys[slot] */
    sb_b(s, 0x48); sb_b(s, 0x85); sb_b(s, 0xC9);             /* test rcx, rcx (empty=0) */
    size_t j_empty = sb_jcc(s, 0x84);
    sb_b(s, 0x48); sb_b(s, 0x83); sb_b(s, 0xF9); sb_b(s, 0xFF); /* cmp rcx, -1 (tombstone) */
    size_t j_tomb = sb_jcc(s, 0x84);
    sb_b(s, 0x4C); sb_b(s, 0x39); sb_b(s, 0xD9);             /* cmp rcx, r11 */
    size_t j_upd = sb_jcc(s, 0x84);
    sb_b(s, 0x48); sb_b(s, 0xFF); sb_b(s, 0xC0);
    sb_b(s, 0x4C); sb_b(s, 0x21); sb_b(s, 0xD0);
    sb_jmp_back(s, probe);

    sb_bind(s, j_empty);
    sb_bind(s, j_tomb);
    sb_b(s, 0x4D); sb_b(s, 0x89); sb_b(s, 0x1C); sb_b(s, 0xC0); /* keys[slot] = r11 */
    sb_b(s, 0x49); sb_b(s, 0x89); sb_b(s, 0x14); sb_b(s, 0xC1); /* vals[slot] = rdx */
    sb_b(s, 0x49); sb_b(s, 0x89); sb_b(s, 0xC2);             /* mov r10, rax (slot) */
    sb_b(s, 0x41); sb_b(s, 0x5B);                           /* pop r11 (aux_val) */
    emit_store_aux(s, 10, 11);
    emit_store_ver(s, 10);
    sb_b(s, 0x48); sb_b(s, 0xFF); sb_b(s, 0x47); sb_b(s, 0x10);
    sb_b(s, 0xB8); sb_u32(s, 1);
    sb_ret(s);

    sb_bind(s, j_upd);
    sb_b(s, 0x49); sb_b(s, 0x89); sb_b(s, 0x14); sb_b(s, 0xC1);
    sb_b(s, 0x49); sb_b(s, 0x89); sb_b(s, 0xC2);             /* mov r10, rax (slot) */
    sb_b(s, 0x41); sb_b(s, 0x5B);                           /* pop r11 (aux_val) */
    emit_store_aux(s, 10, 11);
    emit_store_ver(s, 10);
    sb_b(s, 0x31); sb_b(s, 0xC0);
    sb_ret(s);
    (void)sb_jmp_fwd;
}

static void emit_hash_delete(SBuf *s) {
    /* rdi=st, rsi=key -> 1 if deleted (writes tombstone -1), 0 if not found */
    sb_b(s, 0x4C); sb_b(s, 0x8B); sb_b(s, 0x07);             /* r8 = keys */
    sb_b(s, 0x4C); sb_b(s, 0x8B); sb_b(s, 0x57); sb_b(s, 0x20); /* r10 = mask */
    sb_b(s, 0x4C); sb_b(s, 0x8D); sb_b(s, 0x5E); sb_b(s, 0x01); /* r11 = key + 1 */
    sb_b(s, 0x48); sb_b(s, 0xB8); sb_u64(s, 0x9E3779B97F4A7C15ULL);
    sb_b(s, 0x49); sb_b(s, 0x0F); sb_b(s, 0xAF); sb_b(s, 0xC3);
    sb_b(s, 0x48); sb_b(s, 0xC1); sb_b(s, 0xE8); sb_b(s, 32);
    sb_b(s, 0x4C); sb_b(s, 0x21); sb_b(s, 0xD0);

    size_t probe = s->len;
    sb_b(s, 0x49); sb_b(s, 0x8B); sb_b(s, 0x0C); sb_b(s, 0xC0);
    sb_b(s, 0x48); sb_b(s, 0x85); sb_b(s, 0xC9);
    size_t j_miss = sb_jcc(s, 0x84);
    sb_b(s, 0x4C); sb_b(s, 0x39); sb_b(s, 0xD9);
    size_t j_hit = sb_jcc(s, 0x84);
    sb_b(s, 0x48); sb_b(s, 0xFF); sb_b(s, 0xC0);
    sb_b(s, 0x4C); sb_b(s, 0x21); sb_b(s, 0xD0);
    sb_jmp_back(s, probe);

    sb_bind(s, j_hit);
    /* keys[slot] = -1 (tombstone); dec st->len; return 1 */
    sb_b(s, 0x49); sb_b(s, 0xC7); sb_b(s, 0x04); sb_b(s, 0xC0); sb_u32(s, 0xFFFFFFFFu);
    sb_b(s, 0x48); sb_b(s, 0xFF); sb_b(s, 0x4F); sb_b(s, 0x10);
    sb_b(s, 0xB8); sb_u32(s, 1);
    sb_ret(s);

    sb_bind(s, j_miss);
    sb_b(s, 0x31); sb_b(s, 0xC0);
    sb_ret(s);
}

/* Unordered range scan for linear_scan / hash (scans slots in [lo, hi] up to limit) */
static void emit_linear_range_scan(SBuf *s, bool is_hash) {
    sb_b(s, 0x53); sb_b(s, 0x41); sb_b(s, 0x54); sb_b(s, 0x41); sb_b(s, 0x55);
    sb_b(s, 0x4C); sb_b(s, 0x8B); sb_b(s, 0x27);             /* r12 = keys */
    sb_b(s, 0x4C); sb_b(s, 0x8B); sb_b(s, 0x6F); sb_b(s, 0x08); /* r13 = vals */
    sb_b(s, 0x45); sb_b(s, 0x31); sb_b(s, 0xD2);             /* r10 = 0 */
    sb_b(s, 0x4C); sb_b(s, 0x8B); sb_b(s, 0x5F); sb_b(s, is_hash ? 0x18 : 0x10); /* r11 = cap or len */
    sb_b(s, 0x31); sb_b(s, 0xC0);                           /* rax = written = 0 */

    size_t lp = s->len;
    sb_b(s, 0x4D); sb_b(s, 0x39); sb_b(s, 0xDA);
    size_t j_e1 = sb_jcc(s, 0x8D);
    sb_b(s, 0x4C); sb_b(s, 0x39); sb_b(s, 0xC8);
    size_t j_e2 = sb_jcc(s, 0x8D);
    sb_b(s, 0x4B); sb_b(s, 0x8B); sb_b(s, 0x1C); sb_b(s, 0xD4); /* rbx = keys[r10] */
    size_t j_skip_empty = 0, j_skip_tomb = 0;
    if (is_hash) {
        sb_b(s, 0x48); sb_b(s, 0x85); sb_b(s, 0xDB);
        j_skip_empty = sb_jcc(s, 0x84);
        sb_b(s, 0x48); sb_b(s, 0x83); sb_b(s, 0xFB); sb_b(s, 0xFF);
        j_skip_tomb = sb_jcc(s, 0x84);
        sb_b(s, 0x48); sb_b(s, 0xFF); sb_b(s, 0xCB);         /* dec rbx (decode key+1) */
    }
    sb_b(s, 0x48); sb_b(s, 0x39); sb_b(s, 0xF3);             /* cmp rbx, rsi (lo) */
    size_t j_s1 = sb_jcc(s, 0x8C);
    sb_b(s, 0x48); sb_b(s, 0x39); sb_b(s, 0xD3);             /* cmp rbx, rdx (hi) */
    size_t j_s2 = sb_jcc(s, 0x8F);
    sb_b(s, 0x48); sb_b(s, 0x89); sb_b(s, 0x1C); sb_b(s, 0xC1);
    sb_b(s, 0x4B); sb_b(s, 0x8B); sb_b(s, 0x5C); sb_b(s, 0xD5); sb_b(s, 0x00);
    sb_b(s, 0x49); sb_b(s, 0x89); sb_b(s, 0x1C); sb_b(s, 0xC0);
    sb_b(s, 0x48); sb_b(s, 0xFF); sb_b(s, 0xC0);

    if (is_hash) { sb_bind(s, j_skip_empty); sb_bind(s, j_skip_tomb); }
    sb_bind(s, j_s1); sb_bind(s, j_s2);
    sb_b(s, 0x49); sb_b(s, 0xFF); sb_b(s, 0xC2);
    sb_jmp_back(s, lp);

    sb_bind(s, j_e1); sb_bind(s, j_e2);
    sb_b(s, 0x41); sb_b(s, 0x5D); sb_b(s, 0x41); sb_b(s, 0x5C); sb_b(s, 0x5B);
    sb_ret(s);
}

/* ============================================================================
 * Strategy 4: btree_branchless (zero-misprediction cmov binary search)
 * Classic in-memory B-Tree / branchless search:
 *   base = 0; n = len;
 *   while (n > 1) { half = n >> 1; base = (keys[base + half] <= key) ? base + half : base; n -= half; }
 *   return (n > 0 && keys[base] == key) ? vals[base] : -1;
 * ============================================================================ */
static void emit_btree_branchless_lookup_col(SBuf *s, uint8_t val_off) {
    sb_b(s, 0x4C); sb_b(s, 0x8B); sb_b(s, 0x07);             /* r8 = keys */
    sb_b(s, 0x4C); sb_b(s, 0x8B); sb_b(s, 0x4F); sb_b(s, val_off); /* r9 = vals/aux */
    size_t j_null = 0;
    if (val_off != 0x08) {
        sb_b(s, 0x4D); sb_b(s, 0x85); sb_b(s, 0xC9);
        j_null = sb_jcc(s, 0x84);
    }
    sb_b(s, 0x45); sb_b(s, 0x31); sb_b(s, 0xD2);             /* r10 = base = 0 */
    sb_b(s, 0x4C); sb_b(s, 0x8B); sb_b(s, 0x5F); sb_b(s, 0x10); /* r11 = n = len */
    /* test r11, r11; jle miss */
    sb_b(s, 0x4D); sb_b(s, 0x85); sb_b(s, 0xDB);
    size_t j_empty = sb_jcc(s, 0x8E);

    size_t loop = s->len;
    /* cmp r11, 1; jle done */
    sb_b(s, 0x49); sb_b(s, 0x83); sb_b(s, 0xFB); sb_b(s, 0x01);
    size_t j_done = sb_jcc(s, 0x8E);
    /* mov rcx, r11; shr rcx, 1  (rcx = half) */
    sb_b(s, 0x4C); sb_b(s, 0x89); sb_b(s, 0xD9);
    sb_b(s, 0x48); sb_b(s, 0xD1); sb_b(s, 0xE9);
    /* lea rax, [r10 + rcx]  (mid = base + half) */
    sb_b(s, 0x49); sb_b(s, 0x8D); sb_b(s, 0x04); sb_b(s, 0x0A);
    /* cmp [r8 + rax*8], rsi; cmovle r10, rax */
    sb_b(s, 0x49); sb_b(s, 0x39); sb_b(s, 0x34); sb_b(s, 0xC0);
    sb_b(s, 0x4C); sb_b(s, 0x0F); sb_b(s, 0x4E); sb_b(s, 0xD0);
    /* sub r11, rcx; jmp loop */
    sb_b(s, 0x49); sb_b(s, 0x29); sb_b(s, 0xCB);
    sb_jmp_back(s, loop);

    sb_bind(s, j_done);
    /* cmp [r8 + r10*8], rsi; jne miss; mov rax, [r9 + r10*8]; ret */
    sb_b(s, 0x4B); sb_b(s, 0x39); sb_b(s, 0x34); sb_b(s, 0xD0);
    size_t j_miss = sb_jcc(s, 0x85);
    sb_b(s, 0x4B); sb_b(s, 0x8B); sb_b(s, 0x04); sb_b(s, 0xD1);
    sb_ret(s);

    if (val_off != 0x08) sb_bind(s, j_null);
    sb_bind(s, j_empty);
    sb_bind(s, j_miss);
    sb_b(s, 0x48); sb_b(s, 0xC7); sb_b(s, 0xC0); sb_u32(s, 0xFFFFFFFFu);
    sb_ret(s);
}
static void emit_btree_branchless_lookup(SBuf *s) { emit_btree_branchless_lookup_col(s, 0x08); }

/* ============================================================================
 * MVCC Snapshot Lookup: lookup_at(rdi=st, rsi=key, rdx=read_ts) -> val or -1
 * Returns -1 if key not found OR (st->vers != NULL && st->vers[slot] > read_ts).
 * ============================================================================ */
static void emit_check_ver_and_ret(SBuf *s, int slot_reg) {
    /* r9 = vals, rdx = read_ts, slot in slot_reg (rcx=1, rax=0, r10=10) */
    /* mov r11, [rdi + 80]; test r11, r11; jz ok; cmp [r11 + slot*8], rdx; jg miss */
    sb_b(s, 0x4C); sb_b(s, 0x8B); sb_b(s, 0x5F); sb_b(s, 0x50); /* r11 = st->vers */
    sb_b(s, 0x4D); sb_b(s, 0x85); sb_b(s, 0xDB);
    size_t j_ok = sb_jcc(s, 0x84);
    uint8_t rex_c = (uint8_t)(0x49 | ((slot_reg >> 3) << 1)); /* REX.W | REX.B(r11) | REX.X(slot) */
    sb_b(s, rex_c); sb_b(s, 0x39); sb_b(s, 0x14);
    sb_b(s, (uint8_t)(0xC0 | ((slot_reg & 7) << 3) | 3)); /* cmp [r11 + slot*8], rdx */
    size_t j_too_new = sb_jcc(s, 0x8F); /* jg miss */
    sb_bind(s, j_ok);
    /* mov rax, [r9 + slot*8]; ret */
    uint8_t rex_l = (uint8_t)(0x49 | ((slot_reg >> 3) << 1));
    sb_b(s, rex_l); sb_b(s, 0x8B); sb_b(s, 0x04);
    sb_b(s, (uint8_t)(0xC0 | ((slot_reg & 7) << 3) | 1)); /* [r9 + slot*8] */
    sb_ret(s);
    sb_bind(s, j_too_new);
    sb_b(s, 0x48); sb_b(s, 0xC7); sb_b(s, 0xC0); sb_u32(s, 0xFFFFFFFFu);
    sb_ret(s);
}

static void emit_lookup_at(SBuf *s, LgPhysStrategy strategy) {
    if (strategy == LG_PHYS_LINEAR_SCAN) {
        sb_b(s, 0x4C); sb_b(s, 0x8B); sb_b(s, 0x07);
        sb_b(s, 0x4C); sb_b(s, 0x8B); sb_b(s, 0x4F); sb_b(s, 0x08);
        sb_b(s, 0x4C); sb_b(s, 0x8B); sb_b(s, 0x57); sb_b(s, 0x10);
        sb_b(s, 0x31); sb_b(s, 0xC9);
        size_t lp = s->len;
        sb_b(s, 0x4C); sb_b(s, 0x39); sb_b(s, 0xD1);
        size_t j_miss = sb_jcc(s, 0x8D);
        sb_b(s, 0x49); sb_b(s, 0x39); sb_b(s, 0x34); sb_b(s, 0xC8);
        size_t j_hit = sb_jcc(s, 0x84);
        sb_b(s, 0x48); sb_b(s, 0xFF); sb_b(s, 0xC1);
        sb_jmp_back(s, lp);
        sb_bind(s, j_hit);
        emit_check_ver_and_ret(s, 1 /* rcx */);
        sb_bind(s, j_miss);
        sb_b(s, 0x48); sb_b(s, 0xC7); sb_b(s, 0xC0); sb_u32(s, 0xFFFFFFFFu);
        sb_ret(s);
    } else if (strategy == LG_PHYS_SORTED_ARRAY || strategy == LG_PHYS_BTREE_BRANCHLESS) {
        sb_b(s, 0x4C); sb_b(s, 0x8B); sb_b(s, 0x07);
        sb_b(s, 0x4C); sb_b(s, 0x8B); sb_b(s, 0x4F); sb_b(s, 0x08);
        sb_b(s, 0x45); sb_b(s, 0x31); sb_b(s, 0xD2);
        sb_b(s, 0x4C); sb_b(s, 0x8B); sb_b(s, 0x5F); sb_b(s, 0x10);
        sb_b(s, 0x4D); sb_b(s, 0x85); sb_b(s, 0xDB);
        size_t j_empty = sb_jcc(s, 0x8E);
        size_t lp = s->len;
        sb_b(s, 0x49); sb_b(s, 0x83); sb_b(s, 0xFB); sb_b(s, 0x01);
        size_t j_done = sb_jcc(s, 0x8E);
        sb_b(s, 0x4C); sb_b(s, 0x89); sb_b(s, 0xD9);
        sb_b(s, 0x48); sb_b(s, 0xD1); sb_b(s, 0xE9);
        sb_b(s, 0x49); sb_b(s, 0x8D); sb_b(s, 0x04); sb_b(s, 0x0A);
        sb_b(s, 0x49); sb_b(s, 0x39); sb_b(s, 0x34); sb_b(s, 0xC0);
        sb_b(s, 0x4C); sb_b(s, 0x0F); sb_b(s, 0x4E); sb_b(s, 0xD0);
        sb_b(s, 0x49); sb_b(s, 0x29); sb_b(s, 0xCB);
        sb_jmp_back(s, lp);
        sb_bind(s, j_done);
        sb_b(s, 0x4B); sb_b(s, 0x39); sb_b(s, 0x34); sb_b(s, 0xD0);
        size_t j_miss = sb_jcc(s, 0x85);
        emit_check_ver_and_ret(s, 10 /* r10 */);
        sb_bind(s, j_empty);
        sb_bind(s, j_miss);
        sb_b(s, 0x48); sb_b(s, 0xC7); sb_b(s, 0xC0); sb_u32(s, 0xFFFFFFFFu);
        sb_ret(s);
    } else {
        sb_b(s, 0x4C); sb_b(s, 0x8B); sb_b(s, 0x07);
        sb_b(s, 0x4C); sb_b(s, 0x8B); sb_b(s, 0x4F); sb_b(s, 0x08);
        sb_b(s, 0x4C); sb_b(s, 0x8B); sb_b(s, 0x57); sb_b(s, 0x20);
        sb_b(s, 0x4C); sb_b(s, 0x8D); sb_b(s, 0x5E); sb_b(s, 0x01);
        sb_b(s, 0x48); sb_b(s, 0xB8); sb_u64(s, 0x9E3779B97F4A7C15ULL);
        sb_b(s, 0x49); sb_b(s, 0x0F); sb_b(s, 0xAF); sb_b(s, 0xC3);
        sb_b(s, 0x48); sb_b(s, 0xC1); sb_b(s, 0xE8); sb_b(s, 32);
        sb_b(s, 0x4C); sb_b(s, 0x21); sb_b(s, 0xD0);
        size_t pr = s->len;
        sb_b(s, 0x49); sb_b(s, 0x8B); sb_b(s, 0x0C); sb_b(s, 0xC0);
        sb_b(s, 0x48); sb_b(s, 0x85); sb_b(s, 0xC9);
        size_t j_miss = sb_jcc(s, 0x84);
        sb_b(s, 0x4C); sb_b(s, 0x39); sb_b(s, 0xD9);
        size_t j_hit = sb_jcc(s, 0x84);
        sb_b(s, 0x48); sb_b(s, 0xFF); sb_b(s, 0xC0);
        sb_b(s, 0x4C); sb_b(s, 0x21); sb_b(s, 0xD0);
        sb_jmp_back(s, pr);
        sb_bind(s, j_hit);
        emit_check_ver_and_ret(s, 0 /* rax */);
        sb_bind(s, j_miss);
        sb_b(s, 0x48); sb_b(s, 0xC7); sb_b(s, 0xC0); sb_u32(s, 0xFFFFFFFFu);
        sb_ret(s);
    }
}

/* ============================================================================
 * Variable-Length `bytes` / `str` Arena Helpers:
 *   upsert_blob(rdi=st, rsi=key, rdx=data_ptr, rcx=data_len, r8=aux_val) -> i64
 *   lookup_blob(rdi=st, rsi=key, rdx=out_len_ptr) -> uint8_t* (0 on miss)
 * Packed 64-bit handle in vals[slot]: (offset << 24) | (len & 0xFFFFFF)
 * ============================================================================ */
static void emit_upsert_blob(SBuf *s, size_t upsert_entry_off) {
    /* Save callee-saved rbx, r12, r13, r14, r15 (5 pushes = 16B aligned) */
    sb_b(s, 0x53);
    sb_b(s, 0x41); sb_b(s, 0x54); sb_b(s, 0x41); sb_b(s, 0x55);
    sb_b(s, 0x41); sb_b(s, 0x56); sb_b(s, 0x41); sb_b(s, 0x57);

    sb_b(s, 0x49); sb_b(s, 0x89); sb_b(s, 0xFC); /* r12 = st */
    sb_b(s, 0x49); sb_b(s, 0x89); sb_b(s, 0xF5); /* r13 = key */
    sb_b(s, 0x49); sb_b(s, 0x89); sb_b(s, 0xCE); /* r14 = data_len */
    sb_b(s, 0x4D); sb_b(s, 0x89); sb_b(s, 0xC7); /* r15 = aux_val */

    /* Check st->arena ([r12+56]) != NULL and arena_len + data_len <= arena_cap */
    sb_b(s, 0x49); sb_b(s, 0x8B); sb_b(s, 0x44); sb_b(s, 0x24); sb_b(s, 0x38); /* rax = st->arena */
    sb_b(s, 0x48); sb_b(s, 0x85); sb_b(s, 0xC0);
    size_t j_noarena = sb_jcc(s, 0x84);
    sb_b(s, 0x49); sb_b(s, 0x8B); sb_b(s, 0x5C); sb_b(s, 0x24); sb_b(s, 0x40); /* rbx = arena_len */
    sb_b(s, 0x4A); sb_b(s, 0x8D); sb_b(s, 0x0C); sb_b(s, 0x33); /* rcx = rbx + r14 */
    sb_b(s, 0x49); sb_b(s, 0x3B); sb_b(s, 0x4C); sb_b(s, 0x24); sb_b(s, 0x48); /* cmp rcx, arena_cap */
    size_t j_full = sb_jcc(s, 0x8F); /* jg full */

    /* rep movsb: rdi = rax + rbx (dst), rsi = rdx (src), rcx = r14 (len) */
    sb_b(s, 0x48); sb_b(s, 0x8D); sb_b(s, 0x3C); sb_b(s, 0x18); /* lea rdi, [rax + rbx] */
    sb_b(s, 0x48); sb_b(s, 0x89); sb_b(s, 0xD6);                /* mov rsi, rdx */
    sb_b(s, 0x4C); sb_b(s, 0x89); sb_b(s, 0xF1);                /* mov rcx, r14 */
    sb_b(s, 0xF3); sb_b(s, 0xA4);                               /* rep movsb */

    /* Update st->arena_len = rbx + r14 */
    sb_b(s, 0x4A); sb_b(s, 0x8D); sb_b(s, 0x04); sb_b(s, 0x33); /* rax = rbx + r14 */
    sb_b(s, 0x49); sb_b(s, 0x89); sb_b(s, 0x44); sb_b(s, 0x24); sb_b(s, 0x40);

    /* Pack handle in rdx = (rbx << 24) | (r14 & 0xFFFFFF) */
    sb_b(s, 0x48); sb_b(s, 0x89); sb_b(s, 0xDA);                /* mov rdx, rbx */
    sb_b(s, 0x48); sb_b(s, 0xC1); sb_b(s, 0xE2); sb_b(s, 24);   /* shl rdx, 24 */
    sb_b(s, 0x4C); sb_b(s, 0x89); sb_b(s, 0xF0);                /* mov rax, r14 */
    sb_b(s, 0x25); sb_u32(s, 0x00FFFFFFu);                      /* and eax, 0xFFFFFF */
    sb_b(s, 0x48); sb_b(s, 0x09); sb_b(s, 0xC2);                /* or rdx, rax */

    /* Call upsert(r12, r13, rdx, r15) */
    sb_b(s, 0x4C); sb_b(s, 0x89); sb_b(s, 0xE7);                /* mov rdi, r12 */
    sb_b(s, 0x4C); sb_b(s, 0x89); sb_b(s, 0xEE);                /* mov rsi, r13 */
    sb_b(s, 0x4C); sb_b(s, 0x89); sb_b(s, 0xF9);                /* mov rcx, r15 */
    sb_b(s, 0xE8);
    sb_u32(s, (uint32_t)(int32_t)((int64_t)upsert_entry_off - (int64_t)(s->len + 4)));

    sb_b(s, 0x41); sb_b(s, 0x5F); sb_b(s, 0x41); sb_b(s, 0x5E);
    sb_b(s, 0x41); sb_b(s, 0x5D); sb_b(s, 0x41); sb_b(s, 0x5C);
    sb_b(s, 0x5B);
    sb_ret(s);

    sb_bind(s, j_noarena);
    sb_bind(s, j_full);
    sb_b(s, 0x48); sb_b(s, 0xC7); sb_b(s, 0xC0); sb_u32(s, 0xFFFFFFFCu); /* -4 */
    sb_b(s, 0x41); sb_b(s, 0x5F); sb_b(s, 0x41); sb_b(s, 0x5E);
    sb_b(s, 0x41); sb_b(s, 0x5D); sb_b(s, 0x41); sb_b(s, 0x5C);
    sb_b(s, 0x5B);
    sb_ret(s);
}

static void emit_lookup_blob(SBuf *s, size_t lookup_entry_off) {
    /* rdi=st, rsi=key, rdx=out_len_ptr -> uint8_t* (0 on miss) */
    sb_b(s, 0x53);                               /* push rbx (save st) */
    sb_b(s, 0x41); sb_b(s, 0x54);                /* push r12 (save out_len_ptr) */
    sb_b(s, 0x41); sb_b(s, 0x55);                /* push r13 (align 16B) */
    sb_b(s, 0x48); sb_b(s, 0x89); sb_b(s, 0xFB); /* rbx = st */
    sb_b(s, 0x49); sb_b(s, 0x89); sb_b(s, 0xD4); /* r12 = out_len_ptr */

    sb_b(s, 0xE8);
    sb_u32(s, (uint32_t)(int32_t)((int64_t)lookup_entry_off - (int64_t)(s->len + 4)));
    sb_b(s, 0x48); sb_b(s, 0x83); sb_b(s, 0xF8); sb_b(s, 0xFF); /* cmp rax, -1 */
    size_t j_miss = sb_jcc(s, 0x84);

    /* rcx = len = rax & 0xFFFFFF; rax = off = rax >> 24 */
    sb_b(s, 0x48); sb_b(s, 0x89); sb_b(s, 0xC1);
    sb_b(s, 0x81); sb_b(s, 0xE1); sb_u32(s, 0x00FFFFFFu);
    sb_b(s, 0x48); sb_b(s, 0xC1); sb_b(s, 0xE8); sb_b(s, 24);
    sb_b(s, 0x4D); sb_b(s, 0x85); sb_b(s, 0xE4); /* test r12, r12 */
    size_t j_nolen = sb_jcc(s, 0x84);
    sb_b(s, 0x49); sb_b(s, 0x89); sb_b(s, 0x0C); sb_b(s, 0x24); /* [r12] = rcx */
    sb_bind(s, j_nolen);
    sb_b(s, 0x48); sb_b(s, 0x03); sb_b(s, 0x43); sb_b(s, 0x38); /* add rax, [rbx+56] (arena) */
    sb_b(s, 0x41); sb_b(s, 0x5D); sb_b(s, 0x41); sb_b(s, 0x5C); sb_b(s, 0x5B);
    sb_ret(s);

    sb_bind(s, j_miss);
    sb_b(s, 0x31); sb_b(s, 0xC0);
    sb_b(s, 0x41); sb_b(s, 0x5D); sb_b(s, 0x41); sb_b(s, 0x5C); sb_b(s, 0x5B);
    sb_ret(s);
}

/* ============================================================================
 * CRC32C WAL Framing & Crash Recovery (32-byte records):
 *   [0..3]   uint32_t magic_op (0x57414C01=UPSERT, 0x57414C02=DELETE)
 *   [4..7]   uint32_t crc32c   (hardware SSE4.2 crc32 over magic_op, key, val, aux)
 *   [8..15]  int64_t  key
 *   [16..23] int64_t  val
 *   [24..31] int64_t  aux
 * ============================================================================ */
#define LG_WAL_MAGIC_UPSERT 0x57414C01u
#define LG_WAL_MAGIC_DELETE 0x57414C02u

/* Compute CRC32C in eax from: magic_op in ecx, key in r13, val in r14, aux in r15. */
static void emit_crc32_r13_r14_r15(SBuf *s) {
    sb_b(s, 0xB8); sb_u32(s, 0xFFFFFFFFu);                     /* mov eax, -1 */
    sb_b(s, 0xF2); sb_b(s, 0x0F); sb_b(s, 0x38); sb_b(s, 0xF1); sb_b(s, 0xC1); /* crc32 eax, ecx */
    sb_b(s, 0xF2); sb_b(s, 0x49); sb_b(s, 0x0F); sb_b(s, 0x38); sb_b(s, 0xF1); sb_b(s, 0xC5); /* crc32 rax, r13 */
    sb_b(s, 0xF2); sb_b(s, 0x49); sb_b(s, 0x0F); sb_b(s, 0x38); sb_b(s, 0xF1); sb_b(s, 0xC6); /* crc32 rax, r14 */
    sb_b(s, 0xF2); sb_b(s, 0x49); sb_b(s, 0x0F); sb_b(s, 0x38); sb_b(s, 0xF1); sb_b(s, 0xC7); /* crc32 rax, r15 */
}

/* Append 32B WAL record to st (r12) with magic_op (imm32), key (r13), val (r14), aux (r15). */
static void emit_wal_append_r12(SBuf *s, uint32_t magic_op) {
    /* r8 = st->wal_buf ([r12+96]); test r8, r8; jz skip */
    sb_b(s, 0x4D); sb_b(s, 0x8B); sb_b(s, 0x44); sb_b(s, 0x24); sb_b(s, 0x60);
    sb_b(s, 0x4D); sb_b(s, 0x85); sb_b(s, 0xC0);
    size_t j_no = sb_jcc(s, 0x84);
    /* r9 = st->wal_len ([r12+104]); lea r10, [r9+32]; cmp r10, st->wal_cap ([r12+112]); jg skip */
    sb_b(s, 0x4D); sb_b(s, 0x8B); sb_b(s, 0x4C); sb_b(s, 0x24); sb_b(s, 0x68);
    sb_b(s, 0x4D); sb_b(s, 0x8D); sb_b(s, 0x51); sb_b(s, 0x20);
    sb_b(s, 0x4D); sb_b(s, 0x3B); sb_b(s, 0x54); sb_b(s, 0x24); sb_b(s, 0x70);
    size_t j_full = sb_jcc(s, 0x8F);

    /* r8 = r8 + r9 (record ptr) */
    sb_b(s, 0x4D); sb_b(s, 0x01); sb_b(s, 0xC8);
    /* mov ecx, magic_op; compute crc32 -> eax */
    sb_b(s, 0xB9); sb_u32(s, magic_op);
    emit_crc32_r13_r14_r15(s);
    /* store [r8+0]=ecx, [r8+4]=eax, [r8+8]=r13, [r8+16]=r14, [r8+24]=r15 */
    sb_b(s, 0x41); sb_b(s, 0x89); sb_b(s, 0x08);
    sb_b(s, 0x41); sb_b(s, 0x89); sb_b(s, 0x40); sb_b(s, 0x04);
    sb_b(s, 0x4D); sb_b(s, 0x89); sb_b(s, 0x68); sb_b(s, 0x08);
    sb_b(s, 0x4D); sb_b(s, 0x89); sb_b(s, 0x70); sb_b(s, 0x10);
    sb_b(s, 0x4D); sb_b(s, 0x89); sb_b(s, 0x78); sb_b(s, 0x18);
    /* st->wal_len = r10 */
    sb_b(s, 0x4D); sb_b(s, 0x89); sb_b(s, 0x54); sb_b(s, 0x24); sb_b(s, 0x68);

    sb_bind(s, j_no);
    sb_bind(s, j_full);
}

static void emit_wal_recover(SBuf *s, size_t inner_upsert_off, size_t inner_delete_off) {
    /* recover(rdi=st, rsi=wal_buf, rdx=wal_len) -> replayed_count */
    sb_b(s, 0x53);
    sb_b(s, 0x41); sb_b(s, 0x54); sb_b(s, 0x41); sb_b(s, 0x55);
    sb_b(s, 0x41); sb_b(s, 0x56); sb_b(s, 0x41); sb_b(s, 0x57);
    /* Save old st->wal_buf and zero it during replay (push 2 regs = 16B aligned) */
    sb_b(s, 0x49); sb_b(s, 0x89); sb_b(s, 0xFC); /* r12 = st */
    sb_b(s, 0x48); sb_b(s, 0x8B); sb_b(s, 0x47); sb_b(s, 0x60); /* rax = st->wal_buf */
    sb_b(s, 0x50);                               /* push old wal_buf */
    sb_b(s, 0x56);                               /* push wal_buf arg ([rsp+0]) */
    sb_b(s, 0x52);                               /* push wal_len arg */
    sb_b(s, 0x48); sb_b(s, 0x83); sb_b(s, 0xEC); sb_b(s, 0x08); /* sub rsp, 8 -> 16B align */
    sb_b(s, 0x49); sb_b(s, 0xC7); sb_b(s, 0x44); sb_b(s, 0x24); sb_b(s, 0x60); sb_u32(s, 0);

    sb_b(s, 0x31); sb_b(s, 0xDB); /* rbx = replayed = 0 */
    /* Stack layout: [rsp+0]=cur_off (starts 0), [rsp+8]=wal_len, [rsp+16]=wal_buf, [rsp+24]=old_st_wal */
    sb_b(s, 0x48); sb_b(s, 0xC7); sb_b(s, 0x04); sb_b(s, 0x24); sb_u32(s, 0);

    size_t lp = s->len;
    sb_b(s, 0x48); sb_b(s, 0x8B); sb_b(s, 0x04); sb_b(s, 0x24); /* rax = off */
    sb_b(s, 0x48); sb_b(s, 0x8D); sb_b(s, 0x50); sb_b(s, 0x20); /* rdx = off + 32 */
    sb_b(s, 0x48); sb_b(s, 0x3B); sb_b(s, 0x54); sb_b(s, 0x24); sb_b(s, 0x08); /* cmp off+32, wal_len */
    size_t j_done = sb_jcc(s, 0x8F);

    /* r8 = wal_buf + off */
    sb_b(s, 0x4C); sb_b(s, 0x8B); sb_b(s, 0x44); sb_b(s, 0x24); sb_b(s, 0x10);
    sb_b(s, 0x49); sb_b(s, 0x01); sb_b(s, 0xC0);
    /* Load magic_op (ecx), stored_crc (r9d), key (r13), val (r14), aux (r15) */
    sb_b(s, 0x41); sb_b(s, 0x8B); sb_b(s, 0x08);                /* mov ecx, [r8+0] */
    sb_b(s, 0x45); sb_b(s, 0x8B); sb_b(s, 0x48); sb_b(s, 0x04); /* mov r9d, [r8+4] */
    sb_b(s, 0x4D); sb_b(s, 0x8B); sb_b(s, 0x68); sb_b(s, 0x08); /* mov r13, [r8+8] */
    sb_b(s, 0x4D); sb_b(s, 0x8B); sb_b(s, 0x70); sb_b(s, 0x10); /* mov r14, [r8+16] */
    sb_b(s, 0x4D); sb_b(s, 0x8B); sb_b(s, 0x78); sb_b(s, 0x18); /* mov r15, [r8+24] */

    emit_crc32_r13_r14_r15(s);
    sb_b(s, 0x44); sb_b(s, 0x39); sb_b(s, 0xC8); /* cmp eax, r9d */
    size_t j_badcrc = sb_jcc(s, 0x85);

    /* Dispatch on ecx (magic_op) */
    sb_b(s, 0x81); sb_b(s, 0xF9); sb_u32(s, LG_WAL_MAGIC_UPSERT);
    size_t j_not_ups = sb_jcc(s, 0x85);
    sb_b(s, 0x4C); sb_b(s, 0x89); sb_b(s, 0xE7); /* rdi = r12 (st) */
    sb_b(s, 0x4C); sb_b(s, 0x89); sb_b(s, 0xEE); /* rsi = r13 (key) */
    sb_b(s, 0x4C); sb_b(s, 0x89); sb_b(s, 0xF2); /* rdx = r14 (val) */
    sb_b(s, 0x4C); sb_b(s, 0x89); sb_b(s, 0xF9); /* rcx = r15 (aux) */
    sb_b(s, 0xE8);
    sb_u32(s, (uint32_t)(int32_t)((int64_t)inner_upsert_off - (int64_t)(s->len + 4)));
    size_t j_next1 = sb_jmp_fwd(s);

    sb_bind(s, j_not_ups);
    sb_b(s, 0x81); sb_b(s, 0xF9); sb_u32(s, LG_WAL_MAGIC_DELETE);
    size_t j_badop = sb_jcc(s, 0x85);
    sb_b(s, 0x4C); sb_b(s, 0x89); sb_b(s, 0xE7); /* rdi = r12 */
    sb_b(s, 0x4C); sb_b(s, 0x89); sb_b(s, 0xEE); /* rsi = r13 */
    sb_b(s, 0xE8);
    sb_u32(s, (uint32_t)(int32_t)((int64_t)inner_delete_off - (int64_t)(s->len + 4)));

    sb_bind(s, j_next1);
    sb_b(s, 0x48); sb_b(s, 0xFF); sb_b(s, 0xC3); /* inc rbx */
    sb_b(s, 0x48); sb_b(s, 0x83); sb_b(s, 0x04); sb_b(s, 0x24); sb_b(s, 0x20); /* add qword [rsp], 32 */
    sb_jmp_back(s, lp);

    sb_bind(s, j_done);
    sb_bind(s, j_badcrc);
    sb_bind(s, j_badop);
    /* Restore old st->wal_buf and return rbx */
    sb_b(s, 0x48); sb_b(s, 0x8B); sb_b(s, 0x44); sb_b(s, 0x24); sb_b(s, 0x18);
    sb_b(s, 0x49); sb_b(s, 0x89); sb_b(s, 0x44); sb_b(s, 0x24); sb_b(s, 0x60);
    sb_b(s, 0x48); sb_b(s, 0x83); sb_b(s, 0xC4); sb_b(s, 0x20); /* add rsp, 32 */
    sb_b(s, 0x48); sb_b(s, 0x89); sb_b(s, 0xD8); /* mov rax, rbx */
    sb_b(s, 0x41); sb_b(s, 0x5F); sb_b(s, 0x41); sb_b(s, 0x5E);
    sb_b(s, 0x41); sb_b(s, 0x5D); sb_b(s, 0x41); sb_b(s, 0x5C);
    sb_b(s, 0x5B);
    sb_ret(s);
}

/*
 * High-Throughput Big-Endian Wire Batch Upsert:
 *   upsert_batch_be(rdi=st, rsi=wire_rows_ptr, rdx=count) -> rows_upserted
 * Each wire row is 24 bytes: [0..7]=key_be, [8..15]=val_be, [16..23]=aux_be.
 * Decodes via hardware `bswap` (1 cycle/word) and calls strategy upsert (+ guards + CRC32C WAL)!
 */
static void emit_upsert_batch_be(SBuf *s, size_t upsert_entry_off) {
    /* Save callee-saved rbx, r12, r13, r14, r15 (5 pushes = 16B aligned) */
    sb_b(s, 0x53);
    sb_b(s, 0x41); sb_b(s, 0x54); sb_b(s, 0x41); sb_b(s, 0x55);
    sb_b(s, 0x41); sb_b(s, 0x56); sb_b(s, 0x41); sb_b(s, 0x57);

    sb_b(s, 0x49); sb_b(s, 0x89); sb_b(s, 0xFC); /* r12 = st */
    sb_b(s, 0x49); sb_b(s, 0x89); sb_b(s, 0xF5); /* r13 = wire_rows_ptr */
    sb_b(s, 0x49); sb_b(s, 0x89); sb_b(s, 0xD6); /* r14 = count */
    sb_b(s, 0x45); sb_b(s, 0x31); sb_b(s, 0xFF); /* r15 = idx = 0 */
    sb_b(s, 0x31); sb_b(s, 0xDB);                /* rbx = ok_count = 0 */

    size_t lp = s->len;
    sb_b(s, 0x4D); sb_b(s, 0x39); sb_b(s, 0xF7); /* cmp r15, r14 */
    size_t j_done = sb_jcc(s, 0x8D);

    /* Load 3 big-endian 64-bit words and bswap in-register */
    sb_b(s, 0x4C); sb_b(s, 0x89); sb_b(s, 0xE7);                /* rdi = r12 (st) */
    sb_b(s, 0x49); sb_b(s, 0x8B); sb_b(s, 0x75); sb_b(s, 0x00); /* rsi = [r13+0] (key_be) */
    sb_b(s, 0x48); sb_b(s, 0x0F); sb_b(s, 0xCE);                /* bswap rsi */
    sb_b(s, 0x49); sb_b(s, 0x8B); sb_b(s, 0x55); sb_b(s, 0x08); /* rdx = [r13+8] (val_be) */
    sb_b(s, 0x48); sb_b(s, 0x0F); sb_b(s, 0xCA);                /* bswap rdx */
    sb_b(s, 0x49); sb_b(s, 0x8B); sb_b(s, 0x4D); sb_b(s, 0x10); /* rcx = [r13+16] (aux_be) */
    sb_b(s, 0x48); sb_b(s, 0x0F); sb_b(s, 0xC9);                /* bswap rcx */

    sb_b(s, 0xE8);
    sb_u32(s, (uint32_t)(int32_t)((int64_t)upsert_entry_off - (int64_t)(s->len + 4)));
    sb_b(s, 0x48); sb_b(s, 0x85); sb_b(s, 0xC0);                /* test rax, rax */
    size_t j_err = sb_jcc(s, 0x88);                             /* js skip_inc */
    sb_b(s, 0x48); sb_b(s, 0xFF); sb_b(s, 0xC3);                /* inc rbx */
    sb_bind(s, j_err);

    sb_b(s, 0x49); sb_b(s, 0x83); sb_b(s, 0xC5); sb_b(s, 24);   /* add r13, 24 */
    sb_b(s, 0x49); sb_b(s, 0xFF); sb_b(s, 0xC7);                /* inc r15 */
    sb_jmp_back(s, lp);

    sb_bind(s, j_done);
    sb_b(s, 0x48); sb_b(s, 0x89); sb_b(s, 0xD8); /* mov rax, rbx */
    sb_b(s, 0x41); sb_b(s, 0x5F); sb_b(s, 0x41); sb_b(s, 0x5E);
    sb_b(s, 0x41); sb_b(s, 0x5D); sb_b(s, 0x41); sb_b(s, 0x5C);
    sb_b(s, 0x5B);
    sb_ret(s);
}

static double now_us(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1e6 + (double)ts.tv_nsec * 1e-3;
}

static void emit_spin_lock(SBuf *s, int base_reg) {
    /* .spin: xor eax, eax; mov r11d, 1; lock cmpxchg [base+40], r11; je .acq; pause; jmp .spin */
    size_t spin = s->len;
    sb_b(s, 0x31); sb_b(s, 0xC0);
    sb_b(s, 0x41); sb_b(s, 0xBB); sb_u32(s, 1);
    uint8_t rex = (uint8_t)(0x4C | ((base_reg >> 3) & 1)); /* REX.W | REX.R(r11) | REX.B(base) */
    sb_b(s, 0xF0); sb_b(s, rex); sb_b(s, 0x0F); sb_b(s, 0xB1);
    if ((base_reg & 7) == 4) { /* rsp/r12 needs SIB */
        sb_b(s, 0x5C); sb_b(s, 0x24); sb_b(s, 0x28);
    } else {
        sb_b(s, (uint8_t)(0x58 | (base_reg & 7))); sb_b(s, 0x28);
    }
    size_t j_acq = sb_jcc(s, 0x84);
    sb_b(s, 0xF3); sb_b(s, 0x90);
    sb_jmp_back(s, spin);
    sb_bind(s, j_acq);
}

static void emit_spin_unlock(SBuf *s, int base_reg) {
    /* mov qword [base+40], 0 */
    uint8_t rex = (uint8_t)(0x48 | ((base_reg >> 3) & 1));
    sb_b(s, rex); sb_b(s, 0xC7);
    if ((base_reg & 7) == 4) {
        sb_b(s, 0x44); sb_b(s, 0x24); sb_b(s, 0x28);
    } else {
        sb_b(s, (uint8_t)(0x40 | (base_reg & 7))); sb_b(s, 0x28);
    }
    sb_u32(s, 0);
}

static void emit_strategy_lookup(SBuf *s, LgPhysStrategy st) {
    if (st == LG_PHYS_LINEAR_SCAN) emit_linear_lookup(s);
    else if (st == LG_PHYS_SORTED_ARRAY) emit_sorted_lookup(s);
    else if (st == LG_PHYS_BTREE_BRANCHLESS) emit_btree_branchless_lookup(s);
    else emit_hash_lookup(s);
}

static void emit_strategy_lookup_aux(SBuf *s, LgPhysStrategy st) {
    if (st == LG_PHYS_LINEAR_SCAN) emit_linear_lookup_col(s, 0x30);
    else if (st == LG_PHYS_SORTED_ARRAY) emit_sorted_lookup_col(s, 0x30);
    else if (st == LG_PHYS_BTREE_BRANCHLESS) emit_btree_branchless_lookup_col(s, 0x30);
    else emit_hash_lookup_col(s, 0x30);
}

static void emit_strategy_upsert(SBuf *s, LgPhysStrategy st) {
    if (st == LG_PHYS_LINEAR_SCAN) emit_linear_upsert(s);
    else if (st == LG_PHYS_SORTED_ARRAY || st == LG_PHYS_BTREE_BRANCHLESS) emit_sorted_upsert(s);
    else emit_hash_upsert(s);
}

static void emit_strategy_delete(SBuf *s, LgPhysStrategy st) {
    if (st == LG_PHYS_LINEAR_SCAN) emit_linear_delete(s);
    else if (st == LG_PHYS_SORTED_ARRAY || st == LG_PHYS_BTREE_BRANCHLESS) emit_sorted_delete(s);
    else emit_hash_delete(s);
}

bool lg_synth_index_full_x64(LgPhysStrategy strategy, const LgGuardSpec *guards,
                             bool wal_enabled, LgSynthIndex *out) {
    double t0 = now_us();
    memset(out, 0, sizeof(*out));
    SBuf sb;
    memset(&sb, 0, sizeof(sb));

    out->lookup_off = 0;
    emit_strategy_lookup(&sb, strategy);
    out->lookup_size = sb.len - out->lookup_off;

    while (sb.len & 15) sb_b(&sb, 0x90);
    out->lookup_aux_off = sb.len;
    emit_strategy_lookup_aux(&sb, strategy);
    out->lookup_aux_size = sb.len - out->lookup_aux_off;

    while (sb.len & 15) sb_b(&sb, 0x90);
    out->upsert_off = sb.len;
    size_t inner_upsert_off = sb.len;
    emit_guard_checks(&sb, guards);
    if (!wal_enabled) {
        emit_strategy_upsert(&sb, strategy);
        out->upsert_size = sb.len - out->upsert_off;
    } else {
        /* WAL wrapper: save args, call inner_upsert, if rax >= 0 append 32B CRC32C record */
        sb_b(&sb, 0x53);
        sb_b(&sb, 0x41); sb_b(&sb, 0x54); sb_b(&sb, 0x41); sb_b(&sb, 0x55);
        sb_b(&sb, 0x41); sb_b(&sb, 0x56); sb_b(&sb, 0x41); sb_b(&sb, 0x57);
        sb_b(&sb, 0x49); sb_b(&sb, 0x89); sb_b(&sb, 0xFC); /* r12 = st */
        sb_b(&sb, 0x49); sb_b(&sb, 0x89); sb_b(&sb, 0xF5); /* r13 = key */
        sb_b(&sb, 0x49); sb_b(&sb, 0x89); sb_b(&sb, 0xD6); /* r14 = val */
        sb_b(&sb, 0x49); sb_b(&sb, 0x89); sb_b(&sb, 0xCF); /* r15 = aux */
        sb_b(&sb, 0xE8);
        size_t call_u = sb.len; sb_u32(&sb, 0);
        sb_b(&sb, 0x48); sb_b(&sb, 0x89); sb_b(&sb, 0xC3); /* rbx = ret */
        sb_b(&sb, 0x48); sb_b(&sb, 0x85); sb_b(&sb, 0xDB); /* test rbx, rbx */
        size_t j_fail = sb_jcc(&sb, 0x88);                 /* js skip_wal */
        emit_wal_append_r12(&sb, LG_WAL_MAGIC_UPSERT);
        sb_bind(&sb, j_fail);
        sb_b(&sb, 0x48); sb_b(&sb, 0x89); sb_b(&sb, 0xD8); /* mov rax, rbx */
        sb_b(&sb, 0x41); sb_b(&sb, 0x5F); sb_b(&sb, 0x41); sb_b(&sb, 0x5E);
        sb_b(&sb, 0x41); sb_b(&sb, 0x5D); sb_b(&sb, 0x41); sb_b(&sb, 0x5C);
        sb_b(&sb, 0x5B);
        sb_ret(&sb);
        while (sb.len & 15) sb_b(&sb, 0x90);
        inner_upsert_off = sb.len;
        sb_bind(&sb, call_u);
        emit_strategy_upsert(&sb, strategy);
        out->upsert_size = sb.len - out->upsert_off;
    }

    while (sb.len & 15) sb_b(&sb, 0x90);
    out->delete_off = sb.len;
    size_t inner_delete_off = sb.len;
    if (!wal_enabled) {
        emit_strategy_delete(&sb, strategy);
        out->delete_size = sb.len - out->delete_off;
    } else {
        sb_b(&sb, 0x53);
        sb_b(&sb, 0x41); sb_b(&sb, 0x54); sb_b(&sb, 0x41); sb_b(&sb, 0x55);
        sb_b(&sb, 0x41); sb_b(&sb, 0x56); sb_b(&sb, 0x41); sb_b(&sb, 0x57);
        sb_b(&sb, 0x49); sb_b(&sb, 0x89); sb_b(&sb, 0xFC); /* r12 = st */
        sb_b(&sb, 0x49); sb_b(&sb, 0x89); sb_b(&sb, 0xF5); /* r13 = key */
        sb_b(&sb, 0x45); sb_b(&sb, 0x31); sb_b(&sb, 0xF6); /* r14 = 0 */
        sb_b(&sb, 0x45); sb_b(&sb, 0x31); sb_b(&sb, 0xFF); /* r15 = 0 */
        sb_b(&sb, 0xE8);
        size_t call_d = sb.len; sb_u32(&sb, 0);
        sb_b(&sb, 0x48); sb_b(&sb, 0x89); sb_b(&sb, 0xC3);
        sb_b(&sb, 0x48); sb_b(&sb, 0x83); sb_b(&sb, 0xFB); sb_b(&sb, 0x01);
        size_t j_nodel = sb_jcc(&sb, 0x85);
        emit_wal_append_r12(&sb, LG_WAL_MAGIC_DELETE);
        sb_bind(&sb, j_nodel);
        sb_b(&sb, 0x48); sb_b(&sb, 0x89); sb_b(&sb, 0xD8);
        sb_b(&sb, 0x41); sb_b(&sb, 0x5F); sb_b(&sb, 0x41); sb_b(&sb, 0x5E);
        sb_b(&sb, 0x41); sb_b(&sb, 0x5D); sb_b(&sb, 0x41); sb_b(&sb, 0x5C);
        sb_b(&sb, 0x5B);
        sb_ret(&sb);
        while (sb.len & 15) sb_b(&sb, 0x90);
        inner_delete_off = sb.len;
        sb_bind(&sb, call_d);
        emit_strategy_delete(&sb, strategy);
        out->delete_size = sb.len - out->delete_off;
    }

    while (sb.len & 15) sb_b(&sb, 0x90);
    out->range_off = sb.len;
    if (strategy == LG_PHYS_SORTED_ARRAY || strategy == LG_PHYS_BTREE_BRANCHLESS) emit_sorted_range_scan(&sb);
    else emit_linear_range_scan(&sb, strategy == LG_PHYS_ROBIN_HOOD_HASH);
    out->range_size = sb.len - out->range_off;

    while (sb.len & 15) sb_b(&sb, 0x90);
    out->upsert_blob_off = sb.len;
    emit_upsert_blob(&sb, out->upsert_off);
    out->upsert_blob_size = sb.len - out->upsert_blob_off;

    while (sb.len & 15) sb_b(&sb, 0x90);
    out->lookup_blob_off = sb.len;
    emit_lookup_blob(&sb, out->lookup_off);
    out->lookup_blob_size = sb.len - out->lookup_blob_off;

    while (sb.len & 15) sb_b(&sb, 0x90);
    out->lookup_at_off = sb.len;
    emit_lookup_at(&sb, strategy);
    out->lookup_at_size = sb.len - out->lookup_at_off;

    while (sb.len & 15) sb_b(&sb, 0x90);
    out->recover_off = sb.len;
    emit_wal_recover(&sb, inner_upsert_off, inner_delete_off);
    out->recover_size = sb.len - out->recover_off;

    while (sb.len & 15) sb_b(&sb, 0x90);
    out->batch_be_off = sb.len;
    emit_upsert_batch_be(&sb, out->upsert_off);
    out->batch_be_size = sb.len - out->batch_be_off;

    size_t msz = (sb.len + 4095) & ~(size_t)4095;
    if (msz == 0) msz = 4096;
    void *mem = mmap(NULL, msz, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (mem == MAP_FAILED) return false;
    memcpy(mem, sb.buf, sb.len);
    if (mprotect(mem, msz, PROT_READ | PROT_EXEC) != 0) {
        munmap(mem, msz);
        return false;
    }

    out->code = (uint8_t *)mem;
    out->code_size = sb.len;
    out->mmap_size = msz;
    sb_copy_ret_relocs(&sb, out);
    out->lookup_fn      = (LgLookupFn)((uint8_t *)mem + out->lookup_off);
    out->lookup_aux_fn  = (LgLookupFn)((uint8_t *)mem + out->lookup_aux_off);
    out->upsert_fn      = (LgUpsertFn)((uint8_t *)mem + out->upsert_off);
    out->delete_fn      = (LgDeleteFn)((uint8_t *)mem + out->delete_off);
    out->range_fn       = (LgRangeScanFn)((uint8_t *)mem + out->range_off);
    out->upsert_blob_fn = (LgUpsertBlobFn)((uint8_t *)mem + out->upsert_blob_off);
    out->lookup_blob_fn = (LgLookupBlobFn)((uint8_t *)mem + out->lookup_blob_off);
    out->lookup_at_fn   = (LgLookupAtFn)((uint8_t *)mem + out->lookup_at_off);
    out->recover_fn     = (LgRecoverFn)((uint8_t *)mem + out->recover_off);
    out->compile_us = now_us() - t0;
    return true;
}

bool lg_synth_index_x64(LgPhysStrategy strategy, LgSynthIndex *out) {
    return lg_synth_index_full_x64(strategy, NULL, false, out);
}

/*
 * Synthesize Single- or Multi-Relation Atomic/Guarded/FK/Snapshot Transition:
 *   Single target: TxName(rdi=st, rsi=key, rdx=val, rcx=aux [, r8=fk_st]) -> 0/1 or -1/-2/-3
 *   Dual target:   TxName(rdi=st1, rsi=key1, rdx=val1, rcx=st2, r8=key2, r9=val2) -> 0/1 or <0
 *                  Acquires locks in canonical address order (deadlock-free!).
 */
bool lg_synth_tx_x64(LgPhysStrategy strat1, LgPhysStrategy strat2,
                     bool has_target2, LgPhysStrategy fk_strat, bool has_fk,
                     const LgGuardSpec *guards, bool snapshot, bool wal_enabled,
                     LgSynthIndex *out) {
    (void)snapshot; /* MVCC version stamping is active automatically whenever st->vers != NULL */
    double t0 = now_us();
    memset(out, 0, sizeof(*out));
    SBuf sb;
    memset(&sb, 0, sizeof(sb));

    if (!has_target2) {
        /* Guard checks before locking or mutating! Returns -2 on check failure. */
        emit_guard_checks(&sb, guards);

        if (has_fk) {
            /* Probe fk_st (r8) for aux (rcx) before acquiring write lock! Returns -3 on FK miss. */
            sb_b(&sb, 0x53);
            sb_b(&sb, 0x41); sb_b(&sb, 0x54); sb_b(&sb, 0x41); sb_b(&sb, 0x55);
            sb_b(&sb, 0x41); sb_b(&sb, 0x56); sb_b(&sb, 0x41); sb_b(&sb, 0x57);
            sb_b(&sb, 0x49); sb_b(&sb, 0x89); sb_b(&sb, 0xFC); /* r12 = st */
            sb_b(&sb, 0x49); sb_b(&sb, 0x89); sb_b(&sb, 0xF5); /* r13 = key */
            sb_b(&sb, 0x49); sb_b(&sb, 0x89); sb_b(&sb, 0xD6); /* r14 = val */
            sb_b(&sb, 0x49); sb_b(&sb, 0x89); sb_b(&sb, 0xCF); /* r15 = aux */
            sb_b(&sb, 0x4C); sb_b(&sb, 0x89); sb_b(&sb, 0xC7); /* rdi = fk_st (r8) */
            sb_b(&sb, 0x4C); sb_b(&sb, 0x89); sb_b(&sb, 0xFE); /* rsi = aux (r15) */
            sb_b(&sb, 0xE8);
            size_t call_fk = sb.len; sb_u32(&sb, 0);
            sb_b(&sb, 0x48); sb_b(&sb, 0x83); sb_b(&sb, 0xF8); sb_b(&sb, 0xFF);
            size_t j_fk_miss = sb_jcc(&sb, 0x84);

            emit_spin_lock(&sb, 12 /* r12 */);
            sb_b(&sb, 0x4C); sb_b(&sb, 0x89); sb_b(&sb, 0xE7);
            sb_b(&sb, 0x4C); sb_b(&sb, 0x89); sb_b(&sb, 0xEE);
            sb_b(&sb, 0x4C); sb_b(&sb, 0x89); sb_b(&sb, 0xF2);
            sb_b(&sb, 0x4C); sb_b(&sb, 0x89); sb_b(&sb, 0xF9);
            sb_b(&sb, 0xE8);
            size_t call_u = sb.len; sb_u32(&sb, 0);
            sb_b(&sb, 0x48); sb_b(&sb, 0x89); sb_b(&sb, 0xC3);
            if (wal_enabled) {
                sb_b(&sb, 0x48); sb_b(&sb, 0x85); sb_b(&sb, 0xDB);
                size_t j_nw = sb_jcc(&sb, 0x88);
                emit_wal_append_r12(&sb, LG_WAL_MAGIC_UPSERT);
                sb_bind(&sb, j_nw);
            }
            emit_spin_unlock(&sb, 12);
            sb_b(&sb, 0x48); sb_b(&sb, 0x89); sb_b(&sb, 0xD8);
            sb_b(&sb, 0x41); sb_b(&sb, 0x5F); sb_b(&sb, 0x41); sb_b(&sb, 0x5E);
            sb_b(&sb, 0x41); sb_b(&sb, 0x5D); sb_b(&sb, 0x41); sb_b(&sb, 0x5C);
            sb_b(&sb, 0x5B);
            sb_ret(&sb);

            sb_bind(&sb, j_fk_miss);
            sb_b(&sb, 0x48); sb_b(&sb, 0xC7); sb_b(&sb, 0xC0); sb_u32(&sb, 0xFFFFFFFDu); /* -3 */
            sb_b(&sb, 0x41); sb_b(&sb, 0x5F); sb_b(&sb, 0x41); sb_b(&sb, 0x5E);
            sb_b(&sb, 0x41); sb_b(&sb, 0x5D); sb_b(&sb, 0x41); sb_b(&sb, 0x5C);
            sb_b(&sb, 0x5B);
            sb_ret(&sb);

            while (sb.len & 15) sb_b(&sb, 0x90);
            sb_bind(&sb, call_fk);
            emit_strategy_lookup(&sb, fk_strat);

            while (sb.len & 15) sb_b(&sb, 0x90);
            sb_bind(&sb, call_u);
            emit_strategy_upsert(&sb, strat1);
        } else {
            /* Fast single-index atomic TX */
            emit_spin_lock(&sb, 7 /* rdi */);
            sb_b(&sb, 0x57); /* push rdi */
            sb_b(&sb, 0xE8);
            size_t call_u = sb.len; sb_u32(&sb, 0);
            sb_b(&sb, 0x5F); /* pop rdi */
            emit_spin_unlock(&sb, 7);
            sb_ret(&sb);

            while (sb.len & 15) sb_b(&sb, 0x90);
            sb_bind(&sb, call_u);
            emit_strategy_upsert(&sb, strat1);
        }
    } else {
        /* Multi-relation 2-index deadlock-free atomic TX:
         *   rdi=st1, rsi=key1, rdx=val1, rcx=st2, r8=key2, r9=val2 */
        sb_b(&sb, 0x53);
        sb_b(&sb, 0x41); sb_b(&sb, 0x54); sb_b(&sb, 0x41); sb_b(&sb, 0x55);
        sb_b(&sb, 0x41); sb_b(&sb, 0x56); sb_b(&sb, 0x41); sb_b(&sb, 0x57);
        sb_b(&sb, 0x41); sb_b(&sb, 0x50); /* push r8  ([rsp+8] = key2) */
        sb_b(&sb, 0x41); sb_b(&sb, 0x51); /* push r9  ([rsp+0] = val2) -- 7 pushes = 16B aligned */
        sb_b(&sb, 0x49); sb_b(&sb, 0x89); sb_b(&sb, 0xFC); /* r12 = st1 */
        sb_b(&sb, 0x49); sb_b(&sb, 0x89); sb_b(&sb, 0xF5); /* r13 = key1 */
        sb_b(&sb, 0x49); sb_b(&sb, 0x89); sb_b(&sb, 0xD6); /* r14 = val1 */
        sb_b(&sb, 0x49); sb_b(&sb, 0x89); sb_b(&sb, 0xCF); /* r15 = st2 */

        /* Canonical lock acquisition: compare st1 vs st2 */
        sb_b(&sb, 0x4D); sb_b(&sb, 0x39); sb_b(&sb, 0xFC); /* cmp r12, r15 */
        size_t j_same = sb_jcc(&sb, 0x84);
        size_t j_gt   = sb_jcc(&sb, 0x87);                 /* ja (unsigned >) */
        /* st1 < st2: lock st1 then st2 */
        emit_spin_lock(&sb, 12);
        emit_spin_lock(&sb, 15);
        size_t j_locked1 = sb_jmp_fwd(&sb);
        /* st1 > st2: lock st2 then st1 */
        sb_bind(&sb, j_gt);
        emit_spin_lock(&sb, 15);
        emit_spin_lock(&sb, 12);
        size_t j_locked2 = sb_jmp_fwd(&sb);
        /* st1 == st2: lock once */
        sb_bind(&sb, j_same);
        emit_spin_lock(&sb, 12);

        sb_bind(&sb, j_locked1);
        sb_bind(&sb, j_locked2);

        /* Upsert 1: (r12, r13, r14, 0) */
        sb_b(&sb, 0x4C); sb_b(&sb, 0x89); sb_b(&sb, 0xE7);
        sb_b(&sb, 0x4C); sb_b(&sb, 0x89); sb_b(&sb, 0xEE);
        sb_b(&sb, 0x4C); sb_b(&sb, 0x89); sb_b(&sb, 0xF2);
        sb_b(&sb, 0x31); sb_b(&sb, 0xC9);
        sb_b(&sb, 0xE8);
        size_t call_u1 = sb.len; sb_u32(&sb, 0);
        sb_b(&sb, 0x48); sb_b(&sb, 0x89); sb_b(&sb, 0xC3); /* rbx = ret1 */
        sb_b(&sb, 0x48); sb_b(&sb, 0x85); sb_b(&sb, 0xDB);
        size_t j_u1_fail = sb_jcc(&sb, 0x88);

        /* Upsert 2: (r15, [rsp+8], [rsp+0], 0) */
        sb_b(&sb, 0x4C); sb_b(&sb, 0x89); sb_b(&sb, 0xFF);
        sb_b(&sb, 0x48); sb_b(&sb, 0x8B); sb_b(&sb, 0x74); sb_b(&sb, 0x24); sb_b(&sb, 0x08);
        sb_b(&sb, 0x48); sb_b(&sb, 0x8B); sb_b(&sb, 0x14); sb_b(&sb, 0x24);
        sb_b(&sb, 0x31); sb_b(&sb, 0xC9);
        sb_b(&sb, 0xE8);
        size_t call_u2 = sb.len; sb_u32(&sb, 0);
        sb_b(&sb, 0x48); sb_b(&sb, 0x89); sb_b(&sb, 0xC3);

        sb_bind(&sb, j_u1_fail);
        emit_spin_unlock(&sb, 12);
        sb_b(&sb, 0x4D); sb_b(&sb, 0x39); sb_b(&sb, 0xFC);
        size_t j_skip_u2 = sb_jcc(&sb, 0x84);
        emit_spin_unlock(&sb, 15);
        sb_bind(&sb, j_skip_u2);

        sb_b(&sb, 0x48); sb_b(&sb, 0x89); sb_b(&sb, 0xD8);
        sb_b(&sb, 0x48); sb_b(&sb, 0x83); sb_b(&sb, 0xC4); sb_b(&sb, 0x10); /* pop r9, r8 */
        sb_b(&sb, 0x41); sb_b(&sb, 0x5F); sb_b(&sb, 0x41); sb_b(&sb, 0x5E);
        sb_b(&sb, 0x41); sb_b(&sb, 0x5D); sb_b(&sb, 0x41); sb_b(&sb, 0x5C);
        sb_b(&sb, 0x5B);
        sb_ret(&sb);

        while (sb.len & 15) sb_b(&sb, 0x90);
        sb_bind(&sb, call_u1);
        emit_strategy_upsert(&sb, strat1);

        while (sb.len & 15) sb_b(&sb, 0x90);
        sb_bind(&sb, call_u2);
        emit_strategy_upsert(&sb, strat2);
    }

    size_t msz = (sb.len + 4095) & ~(size_t)4095;
    if (msz == 0) msz = 4096;
    void *mem = mmap(NULL, msz, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (mem == MAP_FAILED) return false;
    memcpy(mem, sb.buf, sb.len);
    mprotect(mem, msz, PROT_READ | PROT_EXEC);

    out->code = (uint8_t *)mem;
    out->code_size = sb.len;
    out->mmap_size = msz;
    sb_copy_ret_relocs(&sb, out);
    out->upsert_fn = (LgUpsertFn)mem;
    out->compile_us = now_us() - t0;
    return true;
}

bool lg_synth_atomic_upsert_x64(LgPhysStrategy strategy, LgSynthIndex *out) {
    return lg_synth_tx_x64(strategy, strategy, false, strategy, false, NULL, false, false, out);
}

/*
 * Synthesize Predicated View / Group-By / Incremental Delta Hook:
 *   1. Aggregate view:  ViewName(rdi=st) -> i64 (sum/count/min/max with optional where & limit)
 *   2. Filter view:     ViewName(rdi=st, rsi=out_keys, rdx=out_vals, rcx=limit) -> count
 *   3. Group-By view:   ViewName(rdi=src_st, rsi=dst_hash_st) -> rows_aggregated
 *      + delta hook:    ViewName_delta(rdi=dst_hash_st, rsi=group_key, rdx=delta_val) -> new_agg
 */
static void emit_hash_delta(SBuf *s) {
    /* rdi=dst_hash_st, rsi=group_key, rdx=delta_val -> new_agg in rax */
    sb_b(s, 0x4C); sb_b(s, 0x8B); sb_b(s, 0x07);             /* r8 = keys */
    sb_b(s, 0x4C); sb_b(s, 0x8B); sb_b(s, 0x4F); sb_b(s, 0x08); /* r9 = vals */
    sb_b(s, 0x4C); sb_b(s, 0x8B); sb_b(s, 0x57); sb_b(s, 0x20); /* r10 = mask */
    sb_b(s, 0x4C); sb_b(s, 0x8D); sb_b(s, 0x5E); sb_b(s, 0x01); /* r11 = group_key + 1 */
    sb_b(s, 0x48); sb_b(s, 0xB8); sb_u64(s, 0x9E3779B97F4A7C15ULL);
    sb_b(s, 0x49); sb_b(s, 0x0F); sb_b(s, 0xAF); sb_b(s, 0xC3);
    sb_b(s, 0x48); sb_b(s, 0xC1); sb_b(s, 0xE8); sb_b(s, 32);
    sb_b(s, 0x4C); sb_b(s, 0x21); sb_b(s, 0xD0);

    size_t pr = s->len;
    sb_b(s, 0x49); sb_b(s, 0x8B); sb_b(s, 0x0C); sb_b(s, 0xC0);
    sb_b(s, 0x48); sb_b(s, 0x85); sb_b(s, 0xC9);
    size_t j_ins1 = sb_jcc(s, 0x84);
    sb_b(s, 0x48); sb_b(s, 0x83); sb_b(s, 0xF9); sb_b(s, 0xFF);
    size_t j_ins2 = sb_jcc(s, 0x84);
    sb_b(s, 0x4C); sb_b(s, 0x39); sb_b(s, 0xD9);
    size_t j_hit = sb_jcc(s, 0x84);
    sb_b(s, 0x48); sb_b(s, 0xFF); sb_b(s, 0xC0);
    sb_b(s, 0x4C); sb_b(s, 0x21); sb_b(s, 0xD0);
    sb_jmp_back(s, pr);

    sb_bind(s, j_ins1);
    sb_bind(s, j_ins2);
    sb_b(s, 0x4D); sb_b(s, 0x89); sb_b(s, 0x1C); sb_b(s, 0xC0); /* keys[slot] = r11 */
    sb_b(s, 0x49); sb_b(s, 0x89); sb_b(s, 0x14); sb_b(s, 0xC1); /* vals[slot] = rdx */
    sb_b(s, 0x48); sb_b(s, 0xFF); sb_b(s, 0x47); sb_b(s, 0x10); /* inc len */
    sb_b(s, 0x48); sb_b(s, 0x89); sb_b(s, 0xD0);                /* return rdx */
    sb_ret(s);

    sb_bind(s, j_hit);
    /* vals[slot] += rdx; return vals[slot] */
    sb_b(s, 0x49); sb_b(s, 0x01); sb_b(s, 0x14); sb_b(s, 0xC1); /* add [r9+rax*8], rdx */
    sb_b(s, 0x49); sb_b(s, 0x8B); sb_b(s, 0x04); sb_b(s, 0xC1); /* mov rax, [r9+rax*8] */
    sb_ret(s);
}

bool lg_synth_view_x64(const LgNode *view, LgPhysStrategy src_strategy, LgSynthIndex *out) {
    double t0 = now_us();
    memset(out, 0, sizeof(*out));
    SBuf sb;
    memset(&sb, 0, sizeof(sb));
    bool is_hash = (src_strategy == LG_PHYS_ROBIN_HOOD_HASH);

    /* Save callee-saved rbx, r12, r13, r14, r15 */
    sb_b(&sb, 0x53);
    sb_b(&sb, 0x41); sb_b(&sb, 0x54); sb_b(&sb, 0x41); sb_b(&sb, 0x55);
    sb_b(&sb, 0x41); sb_b(&sb, 0x56); sb_b(&sb, 0x41); sb_b(&sb, 0x57);

    /* r12 = src_st, r13 = n (cap if hash else len), rbx = i = 0 */
    sb_b(&sb, 0x49); sb_b(&sb, 0x89); sb_b(&sb, 0xFC);
    sb_b(&sb, 0x4C); sb_b(&sb, 0x8B); sb_b(&sb, 0x6F); sb_b(&sb, is_hash ? 0x18 : 0x10);
    sb_b(&sb, 0x31); sb_b(&sb, 0xDB);

    if (view->view_group_aux) {
        /* r14 = dst_hash_st (rsi), r15 = count = 0 */
        sb_b(&sb, 0x49); sb_b(&sb, 0x89); sb_b(&sb, 0xF6);
        sb_b(&sb, 0x45); sb_b(&sb, 0x31); sb_b(&sb, 0xFF);
        size_t lp = sb.len;
        sb_b(&sb, 0x4C); sb_b(&sb, 0x39); sb_b(&sb, 0xEB); /* cmp rbx, r13 */
        size_t j_done = sb_jcc(&sb, 0x8D);
        /* load key -> rax */
        sb_b(&sb, 0x49); sb_b(&sb, 0x8B); sb_b(&sb, 0x04); sb_b(&sb, 0x24);
        sb_b(&sb, 0x48); sb_b(&sb, 0x8B); sb_b(&sb, 0x04); sb_b(&sb, 0xD8);
        size_t j_se = 0, j_st = 0;
        if (is_hash) {
            sb_b(&sb, 0x48); sb_b(&sb, 0x85); sb_b(&sb, 0xC0);
            j_se = sb_jcc(&sb, 0x84);
            sb_b(&sb, 0x48); sb_b(&sb, 0x83); sb_b(&sb, 0xF8); sb_b(&sb, 0xFF);
            j_st = sb_jcc(&sb, 0x84);
            sb_b(&sb, 0x48); sb_b(&sb, 0xFF); sb_b(&sb, 0xC8);
        }
        /* load val -> rdx, aux -> rsi */
        sb_b(&sb, 0x49); sb_b(&sb, 0x8B); sb_b(&sb, 0x54); sb_b(&sb, 0x24); sb_b(&sb, 0x08);
        sb_b(&sb, 0x48); sb_b(&sb, 0x8B); sb_b(&sb, 0x14); sb_b(&sb, 0xDA);
        sb_b(&sb, 0x49); sb_b(&sb, 0x8B); sb_b(&sb, 0x74); sb_b(&sb, 0x24); sb_b(&sb, 0x30);
        sb_b(&sb, 0x48); sb_b(&sb, 0x85); sb_b(&sb, 0xF6);
        size_t j_noaux = sb_jcc(&sb, 0x84);
        sb_b(&sb, 0x48); sb_b(&sb, 0x8B); sb_b(&sb, 0x34); sb_b(&sb, 0xDE);
        sb_bind(&sb, j_noaux);

        size_t j_wf = 0;
        if (view->has_where) {
            int wreg = (view->where_col == LG_COL_KEY) ? 0 /* rax */ :
                       (view->where_col == LG_COL_AUX) ? 6 /* rsi */ : 2 /* rdx */;
            sb_b(&sb, 0x48); sb_b(&sb, 0x81); sb_b(&sb, (uint8_t)(0xF8 | wreg));
            sb_u32(&sb, (uint32_t)view->where_imm);
            j_wf = sb_jcc(&sb, cmp_fail_jcc(view->where_op));
        }
        /* call delta(r14, rsi, agg==COUNT ? 1 : rdx) */
        sb_b(&sb, 0x4C); sb_b(&sb, 0x89); sb_b(&sb, 0xF7); /* rdi = dst_hash_st */
        if (view->view_agg == LG_AGG_COUNT) {
            sb_b(&sb, 0xBA); sb_u32(&sb, 1);
        }
        sb_b(&sb, 0xE8);
        size_t call_delta = sb.len; sb_u32(&sb, 0);
        sb_b(&sb, 0x49); sb_b(&sb, 0xFF); sb_b(&sb, 0xC7); /* inc r15 */

        if (is_hash) { sb_bind(&sb, j_se); sb_bind(&sb, j_st); }
        if (view->has_where) sb_bind(&sb, j_wf);
        sb_b(&sb, 0x48); sb_b(&sb, 0xFF); sb_b(&sb, 0xC3);
        sb_jmp_back(&sb, lp);

        sb_bind(&sb, j_done);
        sb_b(&sb, 0x4C); sb_b(&sb, 0x89); sb_b(&sb, 0xF8);
        sb_b(&sb, 0x41); sb_b(&sb, 0x5F); sb_b(&sb, 0x41); sb_b(&sb, 0x5E);
        sb_b(&sb, 0x41); sb_b(&sb, 0x5D); sb_b(&sb, 0x41); sb_b(&sb, 0x5C);
        sb_b(&sb, 0x5B);
        sb_ret(&sb);

        while (sb.len & 15) sb_b(&sb, 0x90);
        out->delta_off = sb.len;
        sb_bind(&sb, call_delta);
        emit_hash_delta(&sb);
        out->delta_size = sb.len - out->delta_off;
    } else if (view->view_agg != LG_AGG_NONE) {
        /* Predicated aggregate view: ViewName(rdi=st) -> i64 */
        if (view->view_agg == LG_AGG_MIN) {
            sb_b(&sb, 0x49); sb_b(&sb, 0xBF); sb_u64(&sb, 0x7FFFFFFFFFFFFFFFULL);
        } else if (view->view_agg == LG_AGG_MAX) {
            sb_b(&sb, 0x49); sb_b(&sb, 0xBF); sb_u64(&sb, 0x8000000000000000ULL);
        } else {
            sb_b(&sb, 0x45); sb_b(&sb, 0x31); sb_b(&sb, 0xFF); /* r15 = 0 */
        }
        sb_b(&sb, 0x45); sb_b(&sb, 0x31); sb_b(&sb, 0xF6); /* r14 = matched = 0 */

        size_t lp = sb.len;
        sb_b(&sb, 0x4C); sb_b(&sb, 0x39); sb_b(&sb, 0xEB);
        size_t j_done = sb_jcc(&sb, 0x8D);
        size_t j_lim = 0;
        if (view->view_limit > 0) {
            sb_b(&sb, 0x49); sb_b(&sb, 0x81); sb_b(&sb, 0xFE); sb_u32(&sb, (uint32_t)view->view_limit);
            j_lim = sb_jcc(&sb, 0x8D);
        }
        /* key -> rax, val -> rdx, aux -> rcx */
        sb_b(&sb, 0x49); sb_b(&sb, 0x8B); sb_b(&sb, 0x04); sb_b(&sb, 0x24);
        sb_b(&sb, 0x48); sb_b(&sb, 0x8B); sb_b(&sb, 0x04); sb_b(&sb, 0xD8);
        size_t j_se = 0, j_st = 0;
        if (is_hash) {
            sb_b(&sb, 0x48); sb_b(&sb, 0x85); sb_b(&sb, 0xC0);
            j_se = sb_jcc(&sb, 0x84);
            sb_b(&sb, 0x48); sb_b(&sb, 0x83); sb_b(&sb, 0xF8); sb_b(&sb, 0xFF);
            j_st = sb_jcc(&sb, 0x84);
            sb_b(&sb, 0x48); sb_b(&sb, 0xFF); sb_b(&sb, 0xC8);
        }
        sb_b(&sb, 0x49); sb_b(&sb, 0x8B); sb_b(&sb, 0x54); sb_b(&sb, 0x24); sb_b(&sb, 0x08);
        sb_b(&sb, 0x48); sb_b(&sb, 0x8B); sb_b(&sb, 0x14); sb_b(&sb, 0xDA);
        size_t j_wf = 0;
        if (view->has_where) {
            if (view->where_col == LG_COL_AUX) {
                sb_b(&sb, 0x49); sb_b(&sb, 0x8B); sb_b(&sb, 0x4C); sb_b(&sb, 0x24); sb_b(&sb, 0x30);
                sb_b(&sb, 0x48); sb_b(&sb, 0x8B); sb_b(&sb, 0x0C); sb_b(&sb, 0xD9);
            }
            int wreg = (view->where_col == LG_COL_KEY) ? 0 /* rax */ :
                       (view->where_col == LG_COL_AUX) ? 1 /* rcx */ : 2 /* rdx */;
            sb_b(&sb, 0x48); sb_b(&sb, 0x81); sb_b(&sb, (uint8_t)(0xF8 | wreg));
            sb_u32(&sb, (uint32_t)view->where_imm);
            j_wf = sb_jcc(&sb, cmp_fail_jcc(view->where_op));
        }
        if (view->view_agg == LG_AGG_SUM) {
            sb_b(&sb, 0x49); sb_b(&sb, 0x01); sb_b(&sb, 0xD7); /* add r15, rdx */
        } else if (view->view_agg == LG_AGG_COUNT) {
            sb_b(&sb, 0x49); sb_b(&sb, 0xFF); sb_b(&sb, 0xC7); /* inc r15 */
        } else if (view->view_agg == LG_AGG_MIN) {
            sb_b(&sb, 0x4C); sb_b(&sb, 0x39); sb_b(&sb, 0xFA); /* cmp rdx, r15 */
            sb_b(&sb, 0x4C); sb_b(&sb, 0x0F); sb_b(&sb, 0x4C); sb_b(&sb, 0xFA); /* cmovl r15, rdx */
        } else {
            sb_b(&sb, 0x4C); sb_b(&sb, 0x39); sb_b(&sb, 0xFA); /* cmp rdx, r15 */
            sb_b(&sb, 0x4C); sb_b(&sb, 0x0F); sb_b(&sb, 0x4F); sb_b(&sb, 0xFA); /* cmovg r15, rdx */
        }
        sb_b(&sb, 0x49); sb_b(&sb, 0xFF); sb_b(&sb, 0xC6); /* inc r14 */

        if (is_hash) { sb_bind(&sb, j_se); sb_bind(&sb, j_st); }
        if (view->has_where) sb_bind(&sb, j_wf);
        sb_b(&sb, 0x48); sb_b(&sb, 0xFF); sb_b(&sb, 0xC3);
        sb_jmp_back(&sb, lp);

        sb_bind(&sb, j_done);
        if (view->view_limit > 0) sb_bind(&sb, j_lim);
        sb_b(&sb, 0x4C); sb_b(&sb, 0x89); sb_b(&sb, 0xF8);
        sb_b(&sb, 0x41); sb_b(&sb, 0x5F); sb_b(&sb, 0x41); sb_b(&sb, 0x5E);
        sb_b(&sb, 0x41); sb_b(&sb, 0x5D); sb_b(&sb, 0x41); sb_b(&sb, 0x5C);
        sb_b(&sb, 0x5B);
        sb_ret(&sb);
    } else {
        /* Predicated filter + limit view: ViewName(rdi=st, rsi=out_keys, rdx=out_vals, rcx=limit) -> count */
        sb_b(&sb, 0x49); sb_b(&sb, 0x89); sb_b(&sb, 0xF6); /* r14 = out_keys */
        sb_b(&sb, 0x49); sb_b(&sb, 0x89); sb_b(&sb, 0xD7); /* r15 = out_vals */
        sb_b(&sb, 0x49); sb_b(&sb, 0x89); sb_b(&sb, 0xC9); /* r9  = limit */
        if (view->view_limit > 0) {
            sb_b(&sb, 0x41); sb_b(&sb, 0xBA); sb_u32(&sb, (uint32_t)view->view_limit); /* r10d = view_limit */
            sb_b(&sb, 0x4D); sb_b(&sb, 0x39); sb_b(&sb, 0xD1); /* cmp r9, r10 */
            sb_b(&sb, 0x4D); sb_b(&sb, 0x0F); sb_b(&sb, 0x4F); sb_b(&sb, 0xCA); /* cmovg r9, r10 */
        }
        sb_b(&sb, 0x45); sb_b(&sb, 0x31); sb_b(&sb, 0xC0); /* r8 = written = 0 */

        size_t lp = sb.len;
        sb_b(&sb, 0x4C); sb_b(&sb, 0x39); sb_b(&sb, 0xEB);
        size_t j_done1 = sb_jcc(&sb, 0x8D);
        sb_b(&sb, 0x4D); sb_b(&sb, 0x39); sb_b(&sb, 0xC8); /* cmp r8, r9 */
        size_t j_done2 = sb_jcc(&sb, 0x8D);
        sb_b(&sb, 0x49); sb_b(&sb, 0x8B); sb_b(&sb, 0x04); sb_b(&sb, 0x24);
        sb_b(&sb, 0x48); sb_b(&sb, 0x8B); sb_b(&sb, 0x04); sb_b(&sb, 0xD8); /* rax = key */
        size_t j_se = 0, j_st = 0;
        if (is_hash) {
            sb_b(&sb, 0x48); sb_b(&sb, 0x85); sb_b(&sb, 0xC0);
            j_se = sb_jcc(&sb, 0x84);
            sb_b(&sb, 0x48); sb_b(&sb, 0x83); sb_b(&sb, 0xF8); sb_b(&sb, 0xFF);
            j_st = sb_jcc(&sb, 0x84);
            sb_b(&sb, 0x48); sb_b(&sb, 0xFF); sb_b(&sb, 0xC8);
        }
        sb_b(&sb, 0x49); sb_b(&sb, 0x8B); sb_b(&sb, 0x54); sb_b(&sb, 0x24); sb_b(&sb, 0x08);
        sb_b(&sb, 0x48); sb_b(&sb, 0x8B); sb_b(&sb, 0x14); sb_b(&sb, 0xDA); /* rdx = val */
        size_t j_wf = 0;
        if (view->has_where) {
            if (view->where_col == LG_COL_AUX) {
                sb_b(&sb, 0x49); sb_b(&sb, 0x8B); sb_b(&sb, 0x4C); sb_b(&sb, 0x24); sb_b(&sb, 0x30);
                sb_b(&sb, 0x48); sb_b(&sb, 0x8B); sb_b(&sb, 0x0C); sb_b(&sb, 0xD9);
            }
            int wreg = (view->where_col == LG_COL_KEY) ? 0 : (view->where_col == LG_COL_AUX) ? 1 : 2;
            sb_b(&sb, 0x48); sb_b(&sb, 0x81); sb_b(&sb, (uint8_t)(0xF8 | wreg));
            sb_u32(&sb, (uint32_t)view->where_imm);
            j_wf = sb_jcc(&sb, cmp_fail_jcc(view->where_op));
        }
        /* out_keys[r8] = rax; out_vals[r8] = rdx; inc r8 */
        sb_b(&sb, 0x4B); sb_b(&sb, 0x89); sb_b(&sb, 0x04); sb_b(&sb, 0xC6);
        sb_b(&sb, 0x4B); sb_b(&sb, 0x89); sb_b(&sb, 0x14); sb_b(&sb, 0xC7);
        sb_b(&sb, 0x49); sb_b(&sb, 0xFF); sb_b(&sb, 0xC0);

        if (is_hash) { sb_bind(&sb, j_se); sb_bind(&sb, j_st); }
        if (view->has_where) sb_bind(&sb, j_wf);
        sb_b(&sb, 0x48); sb_b(&sb, 0xFF); sb_b(&sb, 0xC3);
        sb_jmp_back(&sb, lp);

        sb_bind(&sb, j_done1); sb_bind(&sb, j_done2);
        sb_b(&sb, 0x4C); sb_b(&sb, 0x89); sb_b(&sb, 0xC0); /* mov rax, r8 */
        sb_b(&sb, 0x41); sb_b(&sb, 0x5F); sb_b(&sb, 0x41); sb_b(&sb, 0x5E);
        sb_b(&sb, 0x41); sb_b(&sb, 0x5D); sb_b(&sb, 0x41); sb_b(&sb, 0x5C);
        sb_b(&sb, 0x5B);
        sb_ret(&sb);
    }

    size_t msz = (sb.len + 4095) & ~(size_t)4095;
    if (msz == 0) msz = 4096;
    void *mem = mmap(NULL, msz, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (mem == MAP_FAILED) return false;
    memcpy(mem, sb.buf, sb.len);
    mprotect(mem, msz, PROT_READ | PROT_EXEC);

    out->code = (uint8_t *)mem;
    out->code_size = sb.len;
    out->mmap_size = msz;
    sb_copy_ret_relocs(&sb, out);
    out->lookup_fn = (LgLookupFn)mem;
    out->compile_us = now_us() - t0;
    return true;
}

/*
 * Synthesize a Relational Equi-Join + Aggregation (`(join Name Left Right op)`):
 *   rdi = const LgIndexState *left   (iterates dense left.keys[0..len), left.vals[0..len))
 *   rsi = const LgIndexState *right  (probed via right's synthesized native lookup!)
 *   returns int64_t aggregate sum over all matching keys!
 *
 * Automatically becomes:
 *   - Nested-Loop Join O(N*M)      when right = linear_scan
 *   - B-Tree Index Join O(N log M) when right = btree_branchless
 *   - Hash Join O(N)               when right = robin_hood_hash
 */
bool lg_synth_join_pred_x64(LgPhysStrategy right_strategy, LgJoinOp op, bool on_aux,
                            bool has_where, LgColRef wcol, LgCmpOp wop, int32_t wimm,
                            LgSynthIndex *out) {
    double t0 = now_us();
    memset(out, 0, sizeof(*out));
    SBuf sb;
    memset(&sb, 0, sizeof(sb));

    /* Prologue: save rbx, r12, r13, r14, r15 (5 pushes = 16B aligned) */
    sb_b(&sb, 0x53);
    sb_b(&sb, 0x41); sb_b(&sb, 0x54); sb_b(&sb, 0x41); sb_b(&sb, 0x55);
    sb_b(&sb, 0x41); sb_b(&sb, 0x56); sb_b(&sb, 0x41); sb_b(&sb, 0x57);

    /* r12 = left, r13 = right, r14 = left->len, rbx = idx = 0, r15 = sum = 0 */
    sb_b(&sb, 0x49); sb_b(&sb, 0x89); sb_b(&sb, 0xFC);        /* mov r12, rdi */
    sb_b(&sb, 0x49); sb_b(&sb, 0x89); sb_b(&sb, 0xF5);        /* mov r13, rsi */
    sb_b(&sb, 0x4D); sb_b(&sb, 0x8B); sb_b(&sb, 0x74); sb_b(&sb, 0x24); sb_b(&sb, 0x10); /* mov r14, [r12+16] */
    sb_b(&sb, 0x31); sb_b(&sb, 0xDB);                         /* xor ebx, ebx */
    sb_b(&sb, 0x45); sb_b(&sb, 0x31); sb_b(&sb, 0xFF);        /* xor r15d, r15d */

    size_t loop = sb.len;
    sb_b(&sb, 0x4C); sb_b(&sb, 0x39); sb_b(&sb, 0xF3);        /* cmp rbx, r14 */
    size_t j_done = sb_jcc(&sb, 0x8D);

    /* Predicate Pushdown: evaluate `(where col op imm)` on left row BEFORE probing right! */
    size_t j_pred_skip = 0;
    if (has_where) {
        if (wcol == LG_COL_KEY) {
            sb_b(&sb, 0x49); sb_b(&sb, 0x8B); sb_b(&sb, 0x04); sb_b(&sb, 0x24); /* rax = left->keys */
        } else if (wcol == LG_COL_AUX) {
            sb_b(&sb, 0x49); sb_b(&sb, 0x8B); sb_b(&sb, 0x44); sb_b(&sb, 0x24); sb_b(&sb, 0x30); /* rax = left->aux */
        } else {
            sb_b(&sb, 0x49); sb_b(&sb, 0x8B); sb_b(&sb, 0x44); sb_b(&sb, 0x24); sb_b(&sb, 0x08); /* rax = left->vals */
        }
        sb_b(&sb, 0x48); sb_b(&sb, 0x8B); sb_b(&sb, 0x04); sb_b(&sb, 0xD8); /* rax = col[rbx] */
        sb_b(&sb, 0x48); sb_b(&sb, 0x3D); sb_u32(&sb, (uint32_t)wimm);      /* cmp rax, wimm */
        j_pred_skip = sb_jcc(&sb, cmp_fail_jcc(wop));
    }

    /* rdi = r13 (right); rax = on_aux ? left->aux ([r12+48]) : left->keys ([r12+0]); rsi = rax[rbx*8] */
    sb_b(&sb, 0x4C); sb_b(&sb, 0x89); sb_b(&sb, 0xEF);        /* mov rdi, r13 */
    if (on_aux) {
        sb_b(&sb, 0x49); sb_b(&sb, 0x8B); sb_b(&sb, 0x44); sb_b(&sb, 0x24); sb_b(&sb, 0x30);
    } else {
        sb_b(&sb, 0x49); sb_b(&sb, 0x8B); sb_b(&sb, 0x04); sb_b(&sb, 0x24);
    }
    sb_b(&sb, 0x48); sb_b(&sb, 0x8B); sb_b(&sb, 0x34); sb_b(&sb, 0xD8);
    sb_b(&sb, 0xE8);
    size_t call_probe = sb.len; sb_u32(&sb, 0);

    sb_b(&sb, 0x48); sb_b(&sb, 0x83); sb_b(&sb, 0xF8); sb_b(&sb, 0xFF);
    size_t j_miss = sb_jcc(&sb, 0x84);

    sb_b(&sb, 0x49); sb_b(&sb, 0x8B); sb_b(&sb, 0x54); sb_b(&sb, 0x24); sb_b(&sb, 0x08);
    sb_b(&sb, 0x48); sb_b(&sb, 0x8B); sb_b(&sb, 0x0C); sb_b(&sb, 0xDA);
    if (op == LG_JOIN_ADD_SUM) {
        sb_b(&sb, 0x48); sb_b(&sb, 0x01); sb_b(&sb, 0xC1);
    } else if (op == LG_JOIN_SUB_SUM) {
        sb_b(&sb, 0x48); sb_b(&sb, 0x29); sb_b(&sb, 0xC1);
    } else {
        sb_b(&sb, 0x48); sb_b(&sb, 0x0F); sb_b(&sb, 0xAF); sb_b(&sb, 0xC8);
    }
    sb_b(&sb, 0x49); sb_b(&sb, 0x01); sb_b(&sb, 0xCF);

    sb_bind(&sb, j_miss);
    if (has_where) sb_bind(&sb, j_pred_skip);
    sb_b(&sb, 0x48); sb_b(&sb, 0xFF); sb_b(&sb, 0xC3);
    sb_jmp_back(&sb, loop);

    sb_bind(&sb, j_done);
    sb_b(&sb, 0x4C); sb_b(&sb, 0x89); sb_b(&sb, 0xF8);
    sb_b(&sb, 0x41); sb_b(&sb, 0x5F); sb_b(&sb, 0x41); sb_b(&sb, 0x5E);
    sb_b(&sb, 0x41); sb_b(&sb, 0x5D); sb_b(&sb, 0x41); sb_b(&sb, 0x5C);
    sb_b(&sb, 0x5B);
    sb_ret(&sb);

    while (sb.len & 15) sb_b(&sb, 0x90);
    sb_bind(&sb, call_probe);
    emit_strategy_lookup(&sb, right_strategy);

    size_t msz = 4096;
    void *mem = mmap(NULL, msz, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (mem == MAP_FAILED) return false;
    memcpy(mem, sb.buf, sb.len);
    mprotect(mem, msz, PROT_READ | PROT_EXEC);

    out->code = (uint8_t *)mem;
    out->code_size = sb.len;
    out->mmap_size = msz;
    sb_copy_ret_relocs(&sb, out);
    out->lookup_fn = (LgLookupFn)mem;
    out->compile_us = now_us() - t0;
    return true;
}

bool lg_synth_join_x64(LgPhysStrategy right_strategy, LgJoinOp op, bool on_aux, LgSynthIndex *out) {
    return lg_synth_join_pred_x64(right_strategy, op, on_aux, false, LG_COL_VAL, LG_CMP_GE, 0, out);
}

/*
 * Auto-Wired Incremental Delta TX: `(tx Name TargetIdx (updates ViewName) (eff atomic))`
 * ABI: TxName(rdi=st, rsi=key, rdx=val, rcx=aux, r8=view_hash_st) -> upsert_ret
 * Atomically under st->lock:
 *   1. Probes old_val = lookup(st, key) (-1 if insert)
 *   2. Performs upsert(st, key, val, aux) (+ WAL append if enabled)
 *   3. Computes delta (count: old==-1 ? 1 : 0; sum: old==-1 ? val : val - old)
 *   4. Calls O(1) hash_delta(view_hash_st, aux, delta) inside the same lock!
 */
bool lg_synth_tx_delta_x64(LgPhysStrategy strat, const LgGuardSpec *guards,
                           LgAggOp view_agg, bool wal_enabled, LgSynthIndex *out) {
    double t0 = now_us();
    memset(out, 0, sizeof(*out));
    SBuf sb;
    memset(&sb, 0, sizeof(sb));

    emit_guard_checks(&sb, guards);

    /* Save rbx, r12..r15 + r8 (view_hash_st) + dummy (7 pushes = 16B aligned) */
    sb_b(&sb, 0x53);
    sb_b(&sb, 0x41); sb_b(&sb, 0x54); sb_b(&sb, 0x41); sb_b(&sb, 0x55);
    sb_b(&sb, 0x41); sb_b(&sb, 0x56); sb_b(&sb, 0x41); sb_b(&sb, 0x57);
    sb_b(&sb, 0x41); sb_b(&sb, 0x50); /* push r8 ([rsp+8] = view_hash_st) */
    sb_b(&sb, 0x50);                  /* push rax ([rsp+0] = saved upsert ret) */

    sb_b(&sb, 0x49); sb_b(&sb, 0x89); sb_b(&sb, 0xFC); /* r12 = st */
    sb_b(&sb, 0x49); sb_b(&sb, 0x89); sb_b(&sb, 0xF5); /* r13 = key */
    sb_b(&sb, 0x49); sb_b(&sb, 0x89); sb_b(&sb, 0xD6); /* r14 = val */
    sb_b(&sb, 0x49); sb_b(&sb, 0x89); sb_b(&sb, 0xCF); /* r15 = aux */

    emit_spin_lock(&sb, 12);

    /* 1. old_val = lookup(r12, r13) -> rbx */
    sb_b(&sb, 0x4C); sb_b(&sb, 0x89); sb_b(&sb, 0xE7);
    sb_b(&sb, 0x4C); sb_b(&sb, 0x89); sb_b(&sb, 0xEE);
    sb_b(&sb, 0xE8);
    size_t call_lk = sb.len; sb_u32(&sb, 0);
    sb_b(&sb, 0x48); sb_b(&sb, 0x89); sb_b(&sb, 0xC3); /* rbx = old_val */

    /* 2. ret = upsert(r12, r13, r14, r15) -> [rsp+0] */
    sb_b(&sb, 0x4C); sb_b(&sb, 0x89); sb_b(&sb, 0xE7);
    sb_b(&sb, 0x4C); sb_b(&sb, 0x89); sb_b(&sb, 0xEE);
    sb_b(&sb, 0x4C); sb_b(&sb, 0x89); sb_b(&sb, 0xF2);
    sb_b(&sb, 0x4C); sb_b(&sb, 0x89); sb_b(&sb, 0xF9);
    sb_b(&sb, 0xE8);
    size_t call_up = sb.len; sb_u32(&sb, 0);
    sb_b(&sb, 0x48); sb_b(&sb, 0x89); sb_b(&sb, 0x04); sb_b(&sb, 0x24); /* [rsp] = ret */
    sb_b(&sb, 0x48); sb_b(&sb, 0x85); sb_b(&sb, 0xC0);
    size_t j_fail = sb_jcc(&sb, 0x88); /* js skip_delta */

    if (wal_enabled) emit_wal_append_r12(&sb, LG_WAL_MAGIC_UPSERT);

    /* 3. Compute delta in rdx and call hash_delta(view_hash_st, aux, delta) */
    sb_b(&sb, 0x48); sb_b(&sb, 0x8B); sb_b(&sb, 0x7C); sb_b(&sb, 0x24); sb_b(&sb, 0x08); /* rdi = view_hash_st */
    sb_b(&sb, 0x48); sb_b(&sb, 0x85); sb_b(&sb, 0xFF);
    size_t j_noview = sb_jcc(&sb, 0x84);
    sb_b(&sb, 0x4C); sb_b(&sb, 0x89); sb_b(&sb, 0xFE); /* rsi = aux */
    sb_b(&sb, 0x48); sb_b(&sb, 0x83); sb_b(&sb, 0xFB); sb_b(&sb, 0xFF); /* cmp old_val, -1 */
    size_t j_is_ins = sb_jcc(&sb, 0x84);
    /* Existing key update: */
    if (view_agg == LG_AGG_COUNT) {
        sb_b(&sb, 0x31); sb_b(&sb, 0xD2); /* delta = 0 for count update */
    } else {
        sb_b(&sb, 0x4C); sb_b(&sb, 0x89); sb_b(&sb, 0xF2); /* rdx = new_val */
        sb_b(&sb, 0x48); sb_b(&sb, 0x29); sb_b(&sb, 0xDA); /* rdx = new_val - old_val */
    }
    size_t j_do_delta = sb_jmp_fwd(&sb);
    sb_bind(&sb, j_is_ins);
    if (view_agg == LG_AGG_COUNT) {
        sb_b(&sb, 0xBA); sb_u32(&sb, 1); /* delta = 1 */
    } else {
        sb_b(&sb, 0x4C); sb_b(&sb, 0x89); sb_b(&sb, 0xF2); /* rdx = new_val */
    }
    sb_bind(&sb, j_do_delta);
    sb_b(&sb, 0xE8);
    size_t call_dt = sb.len; sb_u32(&sb, 0);

    sb_bind(&sb, j_noview);
    sb_bind(&sb, j_fail);
    emit_spin_unlock(&sb, 12);

    sb_b(&sb, 0x58); /* pop rax (ret) */
    sb_b(&sb, 0x41); sb_b(&sb, 0x58); /* pop r8 */
    sb_b(&sb, 0x41); sb_b(&sb, 0x5F); sb_b(&sb, 0x41); sb_b(&sb, 0x5E);
    sb_b(&sb, 0x41); sb_b(&sb, 0x5D); sb_b(&sb, 0x41); sb_b(&sb, 0x5C);
    sb_b(&sb, 0x5B);
    sb_ret(&sb);

    while (sb.len & 15) sb_b(&sb, 0x90);
    sb_bind(&sb, call_lk);
    emit_strategy_lookup(&sb, strat);

    while (sb.len & 15) sb_b(&sb, 0x90);
    sb_bind(&sb, call_up);
    emit_strategy_upsert(&sb, strat);

    while (sb.len & 15) sb_b(&sb, 0x90);
    sb_bind(&sb, call_dt);
    emit_hash_delta(&sb);

    size_t msz = (sb.len + 4095) & ~(size_t)4095;
    if (msz == 0) msz = 4096;
    void *mem = mmap(NULL, msz, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (mem == MAP_FAILED) return false;
    memcpy(mem, sb.buf, sb.len);
    mprotect(mem, msz, PROT_READ | PROT_EXEC);

    out->code = (uint8_t *)mem;
    out->code_size = sb.len;
    out->mmap_size = msz;
    sb_copy_ret_relocs(&sb, out);
    out->upsert_fn = (LgUpsertFn)mem;
    out->compile_us = now_us() - t0;
    return true;
}

void lg_free_synth(LgSynthIndex *s) {
    if (s->code) {
        munmap(s->code, s->mmap_size);
        s->code = NULL;
    }
}

/* ============================================================================
 * `lattice graph` CLI Implementation
 * ============================================================================ */

static void state_init(LgIndexState *st, int64_t cap) {
    memset(st, 0, sizeof(*st));
    st->keys = (int64_t *)calloc((size_t)cap, sizeof(int64_t));
    st->vals = (int64_t *)calloc((size_t)cap, sizeof(int64_t));
    st->len = 0;
    st->capacity = cap;
    st->mask = cap - 1;
}

static void state_free(LgIndexState *st) {
    free(st->keys);
    free(st->vals);
}

static uint64_t xorshift64(uint64_t *s) {
    uint64_t x = *s;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    *s = x;
    return x;
}

static int cmd_graph_query(const LgGraph *g, const char *rel_filter,
                           const char *kind_filter, bool as_json) {
    int printed = 0;
    if (as_json) printf("{\"nodes\":[");
    else printf("; semantic graph %s (%d nodes)\n", g->path, g->node_count);

    for (int i = 0; i < g->node_count; i++) {
        const LgNode *n = &g->nodes[i];
        if (kind_filter && strcmp(lg_kind_name(n->kind), kind_filter) != 0) continue;
        if (rel_filter) {
            bool match = (n->kind == LG_NODE_RELATION && strcmp(n->name, rel_filter) == 0) ||
                         (n->kind == LG_NODE_INDEX && strcmp(n->relation, rel_filter) == 0);
            if (!match) continue;
        }
        if (as_json) {
            if (printed > 0) printf(",");
            printf("{\"kind\":\"%s\",\"name\":\"%s\",\"hash\":\"%016" PRIx64 "\"",
                   lg_kind_name(n->kind), n->name, n->hash);
            if (n->kind == LG_NODE_INDEX) {
                printf(",\"relation\":\"%s\",\"key\":\"%s\",\"val\":\"%s\"",
                       n->relation, n->key_field, n->val_field);
            } else if (n->kind == LG_NODE_PHYSICAL) {
                printf(",\"target\":\"%s\",\"strategy\":\"%s\",\"capacity\":%" PRId64,
                       n->target, lg_strategy_name(n->strategy), n->capacity);
            }
            printf("}");
        } else {
            lg_print_node_sexpr(stdout, n, true);
        }
        printed++;
    }
    if (as_json) printf("]}\n");
    return 0;
}

static int cmd_graph_diff_test(const LgGraph *g, const char *idx_name, bool as_json) {
    /* Compare all physical realizations targeting idx_name against linear_scan oracle */
    LgSynthIndex oracle_synth;
    if (!lg_synth_index_x64(LG_PHYS_LINEAR_SCAN, &oracle_synth)) return 1;

    const int N_KEYS = 2000;
    const int N_OPS = 8000;
    LgIndexState oracle_st;
    state_init(&oracle_st, 8192);

    uint64_t rng = 0xDEADBEEFCAFEULL;
    int64_t *keys = (int64_t *)malloc((size_t)N_OPS * sizeof(int64_t));
    int64_t *vals = (int64_t *)malloc((size_t)N_OPS * sizeof(int64_t));
    for (int i = 0; i < N_OPS; i++) {
        keys[i] = (int64_t)(xorshift64(&rng) % (uint64_t)(N_KEYS * 2)); /* includes key=0 & collisions */
        vals[i] = (int64_t)(xorshift64(&rng) & 0x7FFFFFFFu);
    }

    /* Populate oracle with first N_KEYS upserts (includes updates of existing keys) */
    for (int i = 0; i < N_KEYS; i++) {
        oracle_synth.upsert_fn(&oracle_st, keys[i], vals[i]);
    }

    bool all_ok = true;
    int tested = 0;
    if (as_json) printf("{\"index\":\"%s\",\"results\":[", idx_name);
    else printf("=== Physical Data Structure Equivalence Test: %s ===\n", idx_name);

    for (int i = 0; i < g->node_count; i++) {
        const LgNode *n = &g->nodes[i];
        if (n->kind != LG_NODE_PHYSICAL || strcmp(n->target, idx_name) != 0) continue;

        LgSynthIndex synth;
        if (!lg_synth_index_x64(n->strategy, &synth)) { all_ok = false; continue; }

        int64_t cap = n->capacity > 8192 ? n->capacity : 8192;
        LgIndexState st;
        state_init(&st, cap);

        bool ok = true;
        for (int k = 0; k < N_KEYS; k++) {
            synth.upsert_fn(&st, keys[k], vals[k]);
        }
        if (st.len != oracle_st.len) ok = false;

        for (int q = 0; q < N_OPS && ok; q++) {
            int64_t exp = oracle_synth.lookup_fn(&oracle_st, keys[q]);
            int64_t act = synth.lookup_fn(&st, keys[q]);
            if (exp != act) ok = false;
        }
        if (!ok) all_ok = false;

        if (as_json) {
            if (tested > 0) printf(",");
            printf("{\"physical\":\"%s\",\"strategy\":\"%s\",\"passed\":%s,\"compile_us\":%.1f,\"code_bytes\":%zu}",
                   n->name, lg_strategy_name(n->strategy), ok ? "true" : "false",
                   synth.compile_us, synth.code_size);
        } else {
            printf("  [%s] %-20s  strategy=%-16s  compile=%5.1f us  code=%3zu B  (%d upserts + %d lookups)\n",
                   ok ? "PASS" : "FAIL", n->name, lg_strategy_name(n->strategy),
                   synth.compile_us, synth.code_size, N_KEYS, N_OPS);
        }

        state_free(&st);
        lg_free_synth(&synth);
        tested++;
    }
    if (as_json) printf("],\"all_passed\":%s}\n", all_ok ? "true" : "false");

    free(keys); free(vals);
    state_free(&oracle_st);
    lg_free_synth(&oracle_synth);
    return all_ok ? 0 : 1;
}

static int cmd_graph_bench(const LgGraph *g, const char *idx_name,
                           int n_items, int n_lookups, bool as_json) {
    uint64_t rng = 0x123456789ABCDEFULL;
    int64_t *ins_keys = (int64_t *)malloc((size_t)n_items * sizeof(int64_t));
    int64_t *qry_keys = (int64_t *)malloc((size_t)n_lookups * sizeof(int64_t));
    for (int i = 0; i < n_items; i++) ins_keys[i] = (int64_t)(xorshift64(&rng) % (uint64_t)(n_items * 4));
    for (int i = 0; i < n_lookups; i++) {
        qry_keys[i] = (i & 1) ? ins_keys[i % n_items] : (int64_t)(xorshift64(&rng) % (uint64_t)(n_items * 4));
    }

    int ran = 0;
    double base_ns = 0.0;
    if (as_json) {
        printf("{\"index\":\"%s\",\"items\":%d,\"lookups\":%d,\"plans\":[", idx_name, n_items, n_lookups);
    } else {
        printf("=== Physical Data Structure Benchmark: %s (N=%d items, %d lookups) ===\n",
               idx_name, n_items, n_lookups);
        printf("  %-18s  %-16s  %9s  %5s  %9s  %10s  %8s\n",
               "Physical", "Strategy", "Compile", "Bytes", "ns/lookup", "Mops/sec", "Speedup");
    }

    for (int i = 0; i < g->node_count; i++) {
        const LgNode *n = &g->nodes[i];
        if (n->kind != LG_NODE_PHYSICAL || strcmp(n->target, idx_name) != 0) continue;

        LgSynthIndex synth;
        if (!lg_synth_index_x64(n->strategy, &synth)) continue;

        int64_t cap = n->capacity;
        while (cap < n_items * 2) cap *= 2;
        LgIndexState st;
        state_init(&st, cap);

        for (int k = 0; k < n_items; k++) synth.upsert_fn(&st, ins_keys[k], k + 100);

        volatile int64_t sink = 0;
        double t0 = now_us();
        int64_t acc = 0;
        for (int q = 0; q < n_lookups; q++) acc += synth.lookup_fn(&st, qry_keys[q]);
        double dt_us = now_us() - t0;
        sink = acc;
        (void)sink;

        double ns_op = (dt_us * 1e3) / (double)n_lookups;
        double mops = (double)n_lookups / dt_us;
        if (ran == 0) base_ns = ns_op;
        double speedup = (ns_op > 0.0) ? (base_ns / ns_op) : 1.0;

        if (as_json) {
            if (ran > 0) printf(",");
            printf("{\"physical\":\"%s\",\"strategy\":\"%s\",\"compile_us\":%.1f,\"code_bytes\":%zu,"
                   "\"ns_per_lookup\":%.2f,\"mops\":%.2f,\"speedup\":%.2f}",
                   n->name, lg_strategy_name(n->strategy), synth.compile_us, synth.code_size,
                   ns_op, mops, speedup);
        } else {
            printf("  %-18s  %-16s  %6.1f us  %5zu  %9.2f  %10.2f  %7.1fx\n",
                   n->name, lg_strategy_name(n->strategy), synth.compile_us, synth.code_size,
                   ns_op, mops, speedup);
        }

        state_free(&st);
        lg_free_synth(&synth);
        ran++;
    }
    if (as_json) printf("]}\n");

    free(ins_keys);
    free(qry_keys);
    return 0;
}

static int cmd_graph_emit_elf(const LgGraph *g, const char *phys_name, const char *out_path) {
    int idx = lg_find_node(g, phys_name);
    if (idx < 0 || g->nodes[idx].kind != LG_NODE_PHYSICAL) {
        fprintf(stderr, "error: unknown physical node '%s'\n", phys_name);
        return 1;
    }
    const LgNode *n = &g->nodes[idx];
    LgSynthIndex synth;
    if (!lg_synth_index_x64(n->strategy, &synth)) return 1;

    LatElfFunc fns[4];
    memset(fns, 0, sizeof(fns));
    snprintf(fns[0].name, sizeof(fns[0].name), "%s_lookup", n->name);
    fns[0].offset = synth.lookup_off;
    fns[0].size = synth.lookup_size;
    snprintf(fns[1].name, sizeof(fns[1].name), "%s_upsert", n->name);
    fns[1].offset = synth.upsert_off;
    fns[1].size = synth.upsert_size;
    snprintf(fns[2].name, sizeof(fns[2].name), "%s_delete", n->name);
    fns[2].offset = synth.delete_off;
    fns[2].size = synth.delete_size;
    snprintf(fns[3].name, sizeof(fns[3].name), "%s_range_scan", n->name);
    fns[3].offset = synth.range_off;
    fns[3].size = synth.range_size;

    LatElfObject obj;
    memset(&obj, 0, sizeof(obj));
    obj.text = synth.code;
    obj.text_size = synth.code_size;
    obj.funcs = fns;
    obj.func_count = 4;

    bool ok = lat_write_elf64_multi(out_path, &obj);
    if (ok) {
        printf("Synthesized ELF64 object %s (%s_{lookup,upsert,delete,range_scan}, %zu B .text, compiled in %.1f us)\n",
               out_path, n->name, synth.code_size, synth.compile_us);
    }
    lg_free_synth(&synth);
    return ok ? 0 : 1;
}

typedef struct {
    LgUpsertFn fn;
    LgIndexState *st;
    int start_key;
    int count;
} TxThreadArgs;

static void *tx_worker(void *p) {
    TxThreadArgs *a = (TxThreadArgs *)p;
    for (int i = 0; i < a->count; i++) {
        a->fn(a->st, (int64_t)(a->start_key + i), (int64_t)((a->start_key + i) * 10));
    }
    return NULL;
}

static int cmd_graph_bench_join(const LgGraph *g, const char *join_name, int n_items) {
    int jidx = lg_find_node(g, join_name);
    if (jidx < 0 || g->nodes[jidx].kind != LG_NODE_JOIN) {
        fprintf(stderr, "error: unknown join '%s'\n", join_name);
        return 1;
    }
    const LgNode *jn = &g->nodes[jidx];

    /* Build dense left index (sorted_array) */
    LgSynthIndex left_s;
    lg_synth_index_x64(LG_PHYS_SORTED_ARRAY, &left_s);
    LgIndexState left_st;
    state_init(&left_st, n_items * 2);
    uint64_t rng = 0x987654321ULL;
    for (int i = 0; i < n_items; i++) {
        int64_t k = (int64_t)(i * 2);
        left_s.upsert_fn(&left_st, k, 100 + (int64_t)(xorshift64(&rng) % 500));
    }

    printf("=== Synthesized Relational Join: %s (%s x %s, N=%d rows) ===\n",
           jn->name, jn->left_index, jn->right_index, n_items);
    printf("  %-18s  %-16s  %9s  %5s  %9s  %12s  %8s\n",
           "Right Physical", "Join Algorithm", "Compile", "Bytes", "Time(us)", "Result", "Speedup");

    int64_t ref_sum = 0;
    double base_us = 0.0;
    int ran = 0;
    bool all_match = true;

    for (int i = 0; i < g->node_count; i++) {
        const LgNode *pn = &g->nodes[i];
        if (pn->kind != LG_NODE_PHYSICAL || strcmp(pn->target, jn->right_index) != 0) continue;

        LgSynthIndex r_idx, join_s;
        lg_synth_index_x64(pn->strategy, &r_idx);
        lg_synth_join_x64(pn->strategy, jn->join_op, jn->join_on_aux, &join_s);

        int64_t cap = pn->capacity;
        while (cap < n_items * 2) cap *= 2;
        LgIndexState right_st;
        state_init(&right_st, cap);
        uint64_t rrng = 0x55555555ULL;
        for (int k = 0; k < n_items; k++) {
            /* 50% overlap with left keys */
            int64_t rk = (k & 1) ? (int64_t)(k * 2) : (int64_t)(k * 2 + 1);
            r_idx.upsert_fn(&right_st, rk, 10 + (int64_t)(xorshift64(&rrng) % 90));
        }

        LgJoinFn jfn = (LgJoinFn)(void *)join_s.code;
        int64_t res = jfn(&left_st, &right_st); /* warmup */
        double t0 = now_us();
        res = jfn(&left_st, &right_st);
        double dt = now_us() - t0;

        if (ran == 0) { ref_sum = res; base_us = dt; }
        else if (res != ref_sum) all_match = false;

        const char *alg = (pn->strategy == LG_PHYS_LINEAR_SCAN) ? "nested_loop" :
                          (pn->strategy == LG_PHYS_SORTED_ARRAY) ? "bsearch_join" :
                          (pn->strategy == LG_PHYS_BTREE_BRANCHLESS) ? "btree_join" : "hash_join";
        printf("  %-18s  %-16s  %6.1f us  %5zu  %9.1f  %12" PRId64 "  %7.1fx\n",
               pn->name, alg, join_s.compile_us, join_s.code_size, dt, res, base_us / (dt > 0.1 ? dt : 0.1));

        state_free(&right_st);
        lg_free_synth(&r_idx);
        lg_free_synth(&join_s);
        ran++;
    }

    state_free(&left_st);
    lg_free_synth(&left_s);
    printf("  Equivalence across all join plans: %s\n", all_match ? "PASS (exact match)" : "FAIL");
    return all_match ? 0 : 1;
}

static int cmd_graph_test_tx(const LgGraph *g, const char *tx_name) {
    int tidx = lg_find_node(g, tx_name);
    if (tidx < 0 || g->nodes[tidx].kind != LG_NODE_TX) {
        fprintf(stderr, "error: unknown tx '%s'\n", tx_name);
        return 1;
    }
    LgSynthIndex atomic_s, lookup_s;
    lg_synth_atomic_upsert_x64(LG_PHYS_ROBIN_HOOD_HASH, &atomic_s);
    lg_synth_index_x64(LG_PHYS_ROBIN_HOOD_HASH, &lookup_s);

    LgIndexState st;
    state_init(&st, 65536);
    st.lock = 0;

    /* Hammer synthesized atomic spinlock transition concurrently from 4 threads (16,000 inserts) */
    pthread_t tids[4];
    TxThreadArgs args[4];
    for (int t = 0; t < 4; t++) {
        args[t].fn = atomic_s.upsert_fn;
        args[t].st = &st;
        args[t].start_key = t * 4000;
        args[t].count = 4000;
        pthread_create(&tids[t], NULL, tx_worker, &args[t]);
    }
    for (int t = 0; t < 4; t++) pthread_join(tids[t], NULL);

    bool ok = (st.len == 16000 && st.lock == 0);
    for (int k = 0; k < 16000 && ok; k++) {
        if (lookup_s.lookup_fn(&st, k) != k * 10) ok = false;
    }
    printf("[Synthesized Atomic TX '%s' (4 threads x 4000 upserts)] %s! len=%" PRId64 " lock=%" PRId64 " compile=%.1f us\n",
           tx_name, ok ? "PASS" : "FAIL", st.len, st.lock, atomic_s.compile_us);

    state_free(&st);
    lg_free_synth(&atomic_s);
    lg_free_synth(&lookup_s);
    return ok ? 0 : 1;
}

int lg_cli_dispatch(int argc, char **argv) {
    if (argc < 4) {
        fprintf(stderr,
            "Usage: lattice graph <subcmd> <store.latb|store.lats> [args...]\n"
            "  init <store.latb|store.lats>\n"
            "  pack <in.lats> -o <out.latb>\n"
            "  dump <in.latb>\n"
            "  put <store> '<sexpr-or-json-node>'\n"
            "  query <store> [--relation R] [--kind K] [--json]\n"
            "  check <store> [--json]\n"
            "  diff-test <store> <index_name> [--json]\n"
            "  bench <store> <index_name> [--items N] [--ops M] [--json]\n"
            "  emit-elf <store> <physical_name> -o <out.o>\n");
        return 1;
    }

    const char *sub = argv[2];
    const char *path = argv[3];
    bool as_json = false;
    const char *rel_filter = NULL;
    const char *kind_filter = NULL;
    const char *out_path = NULL;
    int items = 4096;
    int ops = 200000;

    for (int i = 4; i < argc; i++) {
        if (strcmp(argv[i], "--json") == 0) as_json = true;
        else if (strcmp(argv[i], "--relation") == 0 && i + 1 < argc) rel_filter = argv[++i];
        else if (strcmp(argv[i], "--kind") == 0 && i + 1 < argc) kind_filter = argv[++i];
        else if (strcmp(argv[i], "-o") == 0 && i + 1 < argc) out_path = argv[++i];
        else if (strcmp(argv[i], "--items") == 0 && i + 1 < argc) items = atoi(argv[++i]);
        else if (strcmp(argv[i], "--ops") == 0 && i + 1 < argc) ops = atoi(argv[++i]);
    }

    LgGraph *g = (LgGraph *)calloc(1, sizeof(LgGraph));
    if (!g) return 1;

    if (strcmp(sub, "init") == 0) {
        bool ok = lg_save_graph(path, g);
        free(g);
        if (ok) printf("Initialized semantic graph %s\n", path);
        return ok ? 0 : 1;
    }

    if (!lg_load_graph(path, g)) {
        fprintf(stderr, "error: cannot load graph '%s'\n", path);
        free(g);
        return 1;
    }

    int rc = 0;
    if (strcmp(sub, "pack") == 0) {
        if (!out_path) { rc = 1; }
        else {
            double t0 = now_us();
            bool ok = lg_save_binary(out_path, g);
            double dt = now_us() - t0;
            if (ok) printf("(packed %s -> %s (nodes %d) (us %.1f))\n", path, out_path, g->node_count, dt);
            rc = ok ? 0 : 1;
        }
    } else if (strcmp(sub, "dump") == 0) {
        for (int i = 0; i < g->node_count; i++) lg_print_node_sexpr(stdout, &g->nodes[i], false);
    } else if (strcmp(sub, "put") == 0) {
        if (argc < 5) { rc = 1; }
        else {
            LgNode n;
            const char *txt = argv[4];
            while (*txt == ' ' || *txt == '\t') txt++;
            bool parsed = (*txt == '(') ? lg_parse_node_sexpr(txt, &n) : lg_parse_node_json(txt, &n);
            if (!parsed || !lg_put_node(g, &n) || !lg_save_graph(path, g)) {
                fprintf(stderr, "error: invalid node S-expr/JSON\n");
                rc = 1;
            } else {
                printf("(ok (put %s) (hash #%016" PRIx64 "))\n", n.name, n.hash);
            }
        }
    } else if (strcmp(sub, "query") == 0) {
        rc = cmd_graph_query(g, rel_filter, kind_filter, as_json);
    } else if (strcmp(sub, "check") == 0) {
        rc = lg_verify_graph(g, as_json) ? 0 : 1;
    } else if (strcmp(sub, "diff-test") == 0) {
        if (argc < 5) rc = 1;
        else rc = cmd_graph_diff_test(g, argv[4], as_json);
    } else if (strcmp(sub, "bench") == 0) {
        if (argc < 5) rc = 1;
        else rc = cmd_graph_bench(g, argv[4], items, ops, as_json);
    } else if (strcmp(sub, "bench-join") == 0) {
        if (argc < 5) rc = 1;
        else rc = cmd_graph_bench_join(g, argv[4], items);
    } else if (strcmp(sub, "test-tx") == 0) {
        if (argc < 5) rc = 1;
        else rc = cmd_graph_test_tx(g, argv[4]);
    } else if (strcmp(sub, "emit-elf") == 0) {
        if (argc < 5 || !out_path) rc = 1;
        else rc = cmd_graph_emit_elf(g, argv[4], out_path);
    } else {
        fprintf(stderr, "error: unknown graph subcommand '%s'\n", sub);
        rc = 1;
    }

    free(g);
    return rc;
}
