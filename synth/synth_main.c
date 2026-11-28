#include "lattice_graph.h"
#include "lattice_sys.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Standalone Strata DB Synthesizer CLI (owned by Strata, decoupled from Lattice core)
 * Supports:
 *   strata-synth emit-all <schema.lats> -o <out.o>   (emits all phys/tx/join/view symbols into 1 ELF64 .o)
 *   strata-synth <pack|check|query|diff-test|bench|emit-elf> ...
 */

static LgPhysStrategy find_strat(const LgGraph *g, const char *idx_name, bool *out_wal) {
    LgPhysStrategy strat = LG_PHYS_ROBIN_HOOD_HASH;
    if (out_wal) *out_wal = false;
    for (int j = 0; j < g->node_count; j++) {
        if (g->nodes[j].kind == LG_NODE_PHYSICAL && strcmp(g->nodes[j].target, idx_name) == 0) {
            strat = g->nodes[j].strategy;
            if (out_wal && g->nodes[j].wal_enabled) *out_wal = true;
        }
    }
    return strat;
}

static void collect_guards(const LgGraph *g, const char *idx_name, LgGuardSpec *out) {
    memset(out, 0, sizeof(*out));
    int iidx = lg_find_node(g, idx_name);
    if (iidx < 0 || g->nodes[iidx].kind != LG_NODE_INDEX) return;
    int ridx = lg_find_node(g, g->nodes[iidx].relation);
    if (ridx < 0 || g->nodes[ridx].kind != LG_NODE_RELATION) return;
    const LgNode *rel = &g->nodes[ridx];
    for (int k = 0; k < rel->check_count && out->check_count < LG_MAX_CHECKS; k++) {
        out->checks[out->check_count++] = rel->checks[k];
    }
}

static int emit_all_elf(const char *in_path, const char *out_path) {
    LgGraph *g = (LgGraph *)calloc(1, sizeof(LgGraph));
    if (!g || !lg_load_graph(in_path, g) || !lg_verify_graph(g, false)) {
        fprintf(stderr, "strata-synth: failed to load/verify '%s'\n", in_path);
        free(g);
        return 1;
    }

    size_t text_cap = 262144, text_len = 0;
    uint8_t *text = (uint8_t *)malloc(text_cap);
    LatElfFunc funcs[512];
    int fcnt = 0;

    #define APPEND_CODE(src_buf, src_sz) do { \
        while (text_len & 15) { if (text_len >= text_cap) { text_cap *= 2; text = realloc(text, text_cap); } text[text_len++] = 0x90; } \
        while (text_len + (src_sz) > text_cap) { text_cap *= 2; text = realloc(text, text_cap); } \
        memcpy(text + text_len, (src_buf), (src_sz)); \
    } while (0)

    #define ADD_SYM(sym_name, sym_off, sym_sz) do { \
        if (fcnt < 512) { \
            memset(&funcs[fcnt], 0, sizeof(LatElfFunc)); \
            snprintf(funcs[fcnt].name, sizeof(funcs[fcnt].name), "%s", (sym_name)); \
            funcs[fcnt].offset = (sym_off); funcs[fcnt].size = (sym_sz); funcs[fcnt].is_extern = false; \
            fcnt++; \
        } \
    } while (0)

    for (int i = 0; i < g->node_count; i++) {
        const LgNode *n = &g->nodes[i];
        LgSynthIndex s;
        if (n->kind == LG_NODE_PHYSICAL) {
            LgGuardSpec guards;
            collect_guards(g, n->target, &guards);
            if (!lg_synth_index_full_x64(n->strategy, &guards, n->wal_enabled, &s)) { free(text); free(g); return 1; }
            size_t base = (text_len + 15) & ~(size_t)15;
            APPEND_CODE(s.code, s.code_size);
            text_len = base + s.code_size;
            struct { const char *suf; size_t off; size_t sz; } syms[10] = {
                { "lookup",          s.lookup_off,      s.lookup_size },
                { "lookup_aux",      s.lookup_aux_off,  s.lookup_aux_size },
                { "upsert",          s.upsert_off,      s.upsert_size },
                { "delete",          s.delete_off,      s.delete_size },
                { "range_scan",      s.range_off,       s.range_size },
                { "upsert_blob",     s.upsert_blob_off, s.upsert_blob_size },
                { "lookup_blob",     s.lookup_blob_off, s.lookup_blob_size },
                { "lookup_at",       s.lookup_at_off,   s.lookup_at_size },
                { "recover",         s.recover_off,     s.recover_size },
                { "upsert_batch_be", s.batch_be_off,    s.batch_be_size },
            };
            for (int k = 0; k < 10; k++) {
                char sym[128];
                snprintf(sym, sizeof(sym), "%s_%s", n->name, syms[k].suf);
                ADD_SYM(sym, base + syms[k].off, syms[k].sz);
            }
            lg_free_synth(&s);
        } else if (n->kind == LG_NODE_TX) {
            bool wal1 = false;
            LgPhysStrategy st1 = find_strat(g, n->tx_target, &wal1);
            bool has2 = (n->tx_target2[0] != '\0');
            LgPhysStrategy st2 = has2 ? find_strat(g, n->tx_target2, NULL) : st1;
            bool has_fk = (n->tx_fk_target[0] != '\0');
            LgPhysStrategy fk_st = has_fk ? find_strat(g, n->tx_fk_target, NULL) : LG_PHYS_ROBIN_HOOD_HASH;
            LgGuardSpec guards;
            collect_guards(g, n->tx_target, &guards);
            bool ok_s;
            if (n->tx_updates_view[0] != '\0') {
                LgAggOp vagg = LG_AGG_SUM;
                int vidx = lg_find_node(g, n->tx_updates_view);
                if (vidx >= 0 && g->nodes[vidx].kind == LG_NODE_VIEW) vagg = g->nodes[vidx].view_agg;
                ok_s = lg_synth_tx_delta_x64(st1, &guards, vagg, wal1, &s);
            } else {
                ok_s = lg_synth_tx_x64(st1, st2, has2, fk_st, has_fk, &guards, n->tx_snapshot, wal1, &s);
            }
            if (!ok_s) { free(text); free(g); return 1; }
            size_t base = (text_len + 15) & ~(size_t)15;
            APPEND_CODE(s.code, s.code_size);
            text_len = base + s.code_size;
            ADD_SYM(n->name, base, s.code_size);
            lg_free_synth(&s);
        } else if (n->kind == LG_NODE_JOIN) {
            LgPhysStrategy rst = find_strat(g, n->right_index, NULL);
            if (!lg_synth_join_pred_x64(rst, n->join_op, n->join_on_aux,
                                        n->join_has_where, n->join_where_col, n->join_where_op,
                                        n->join_where_imm, &s)) { free(text); free(g); return 1; }
            size_t base = (text_len + 15) & ~(size_t)15;
            APPEND_CODE(s.code, s.code_size);
            text_len = base + s.code_size;
            ADD_SYM(n->name, base, s.code_size);
            lg_free_synth(&s);
        } else if (n->kind == LG_NODE_VIEW) {
            LgPhysStrategy sst = find_strat(g, n->view_source, NULL);
            if (!lg_synth_view_x64(n, sst, &s)) { free(text); free(g); return 1; }
            size_t base = (text_len + 15) & ~(size_t)15;
            APPEND_CODE(s.code, s.code_size);
            text_len = base + s.code_size;
            ADD_SYM(n->name, base, (s.delta_size > 0) ? s.delta_off : s.code_size);
            if (s.delta_size > 0) {
                char dsym[128];
                snprintf(dsym, sizeof(dsym), "%s_delta", n->name);
                ADD_SYM(dsym, base + s.delta_off, s.delta_size);
            }
            lg_free_synth(&s);
        }
    }

    LatElfObject obj;
    memset(&obj, 0, sizeof(obj));
    obj.text = text;
    obj.text_size = text_len;
    obj.funcs = funcs;
    obj.func_count = fcnt;
    bool ok = lat_write_elf64_multi(out_path, &obj);
    if (ok) printf("[strata-synth] Synthesized %s -> %s (%d symbols, %zu B .text)\n", in_path, out_path, fcnt, text_len);
    free(text);
    free(g);
    return ok ? 0 : 1;
}

int main(int argc, char **argv) {
    if (argc == 5 && strcmp(argv[1], "emit-all") == 0 && strcmp(argv[3], "-o") == 0) {
        return emit_all_elf(argv[2], argv[4]);
    }
    if (argc >= 2 && argv[1][0] != '-') {
        char *nargv[64];
        int nargc = 0;
        nargv[nargc++] = argv[0];
        nargv[nargc++] = "graph";
        for (int i = 1; i < argc && nargc < 63; i++) nargv[nargc++] = argv[i];
        nargv[nargc] = NULL;
        return lg_cli_dispatch(nargc, nargv);
    }
    fprintf(stderr, "usage: strata-synth emit-all <schema.lats> -o <out.o>\n");
    return 1;
}
