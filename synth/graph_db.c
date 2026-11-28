#include "lattice_graph.h"

#include <ctype.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/*
 * Content-Addressed Semantic Graph Store
 *
 * Dual representation:
 *   1. Binary flat `.latb` on-disk format ("LATB" magic + header + packed LgNode[])
 *      for microsecond zero-parse loading.
 *   2. Canonical S-expression (`.lats`, WAT-style) for compact, token-efficient
 *      LLM reading, querying, and patching (~45% fewer tokens than JSON).
 */

#define LATB_MAGIC   0x4254414Cu /* "LATB" little-endian */
#define LATB_VERSION 2u

typedef struct {
    uint32_t magic;
    uint32_t version;
    uint32_t node_count;
    uint32_t reserved;
} LatbHeader;

static uint64_t fnv_init(void) { return 14695981039346656037ULL; }

static uint64_t fnv_str(uint64_t h, const char *s) {
    while (*s) {
        h ^= (uint8_t)(*s++);
        h *= 1099511628211ULL;
    }
    h ^= 0xFFu;
    h *= 1099511628211ULL;
    return h;
}

static uint64_t fnv_i64(uint64_t h, int64_t v) {
    for (int i = 0; i < 8; i++) {
        h ^= (uint8_t)((uint64_t)v >> (i * 8));
        h *= 1099511628211ULL;
    }
    return h;
}

const char *lg_kind_name(LgNodeKind k) {
    if (k == LG_NODE_RELATION) return "relation";
    if (k == LG_NODE_INDEX) return "index";
    if (k == LG_NODE_JOIN) return "join";
    if (k == LG_NODE_TX) return "tx";
    if (k == LG_NODE_VIEW) return "view";
    return "physical";
}

static bool parse_cmp_op(const char *s, LgCmpOp *out) {
    if (strcmp(s, ">=") == 0) { *out = LG_CMP_GE; return true; }
    if (strcmp(s, "<=") == 0) { *out = LG_CMP_LE; return true; }
    if (strcmp(s, ">") == 0)  { *out = LG_CMP_GT; return true; }
    if (strcmp(s, "<") == 0)  { *out = LG_CMP_LT; return true; }
    if (strcmp(s, "==") == 0 || strcmp(s, "=") == 0) { *out = LG_CMP_EQ; return true; }
    if (strcmp(s, "!=") == 0) { *out = LG_CMP_NE; return true; }
    return false;
}

static const char *cmp_op_name(LgCmpOp op) {
    switch (op) {
        case LG_CMP_GE: return ">=";
        case LG_CMP_LE: return "<=";
        case LG_CMP_GT: return ">";
        case LG_CMP_LT: return "<";
        case LG_CMP_EQ: return "==";
        case LG_CMP_NE: return "!=";
    }
    return ">=";
}

static LgColRef parse_col_ref(const char *s) {
    if (strcmp(s, "key") == 0) return LG_COL_KEY;
    if (strcmp(s, "aux") == 0) return LG_COL_AUX;
    return LG_COL_VAL;
}

static const char *col_ref_name(LgColRef c) {
    if (c == LG_COL_KEY) return "key";
    if (c == LG_COL_AUX) return "aux";
    return "val";
}

static const char *agg_op_name(LgAggOp a) {
    if (a == LG_AGG_SUM) return "sum";
    if (a == LG_AGG_COUNT) return "count";
    if (a == LG_AGG_MIN) return "min";
    if (a == LG_AGG_MAX) return "max";
    return "none";
}

static void parse_invariant_item(LgNode *rel, const char *item) {
    /* Parse `(check col op imm)` or `(fk aux TargetIdx)` */
    if (item[0] != '(') return;
    const char *p = item + 1;
    char kw[32], a1[64], a2[64], a3[64];
    while (*p == ' ' || *p == '\t') p++;
    int n = 0;
    while (*p && *p != ' ' && *p != '\t' && *p != ')' && n < 31) kw[n++] = *p++;
    kw[n] = '\0';
    if (strcmp(kw, "check") == 0 && rel->check_count < LG_MAX_CHECKS) {
        if (sscanf(p, " %63s %63s %63[^ )]", a1, a2, a3) == 3) {
            LgCmpOp op;
            if (parse_cmp_op(a2, &op)) {
                LgCheck *ch = &rel->checks[rel->check_count++];
                ch->col = parse_col_ref(a1);
                ch->op = op;
                ch->imm = (int32_t)strtol(a3, NULL, 10);
            }
        }
    } else if (strcmp(kw, "fk") == 0) {
        if (sscanf(p, " %63s %63[^ )]", a1, a2) == 2) {
            snprintf(rel->fk_target, sizeof(rel->fk_target), "%.63s", a2);
        }
    }
}

static const char *join_op_name(LgJoinOp op) {
    if (op == LG_JOIN_SUB_SUM) return "sub_sum";
    if (op == LG_JOIN_MUL_SUM) return "mul_sum";
    return "add_sum";
}

const char *lg_strategy_name(LgPhysStrategy s) {
    if (s == LG_PHYS_LINEAR_SCAN) return "linear_scan";
    if (s == LG_PHYS_SORTED_ARRAY) return "sorted_array";
    if (s == LG_PHYS_BTREE_BRANCHLESS) return "btree_branchless";
    return "robin_hood_hash";
}

void lg_hash_node(LgNode *n) {
    uint64_t h = fnv_init();
    h = fnv_str(h, lg_kind_name(n->kind));
    h = fnv_str(h, n->name);
    if (n->kind == LG_NODE_RELATION) {
        for (int i = 0; i < n->field_count; i++) {
            h = fnv_str(h, n->fields[i].name);
            h = fnv_str(h, n->fields[i].type);
        }
        for (int i = 0; i < n->invariant_count; i++) {
            h = fnv_str(h, n->invariants[i]);
        }
    } else if (n->kind == LG_NODE_INDEX) {
        h = fnv_str(h, n->relation);
        h = fnv_str(h, n->key_field);
        h = fnv_str(h, n->val_field);
        for (int i = 0; i < n->effect_count; i++) {
            h = fnv_str(h, n->effects[i]);
        }
    } else if (n->kind == LG_NODE_JOIN) {
        h = fnv_str(h, n->left_index);
        h = fnv_str(h, n->right_index);
        h = fnv_str(h, join_op_name(n->join_op));
    } else if (n->kind == LG_NODE_TX) {
        h = fnv_str(h, n->tx_target);
        h = fnv_str(h, n->tx_target2);
        h = fnv_str(h, n->tx_fk_target);
        h = fnv_i64(h, (n->tx_atomic ? 1 : 0) | (n->tx_snapshot ? 2 : 0));
    } else if (n->kind == LG_NODE_VIEW) {
        h = fnv_str(h, n->view_source);
        h = fnv_i64(h, n->has_where ? ((int64_t)n->where_col << 40) | ((int64_t)n->where_op << 32) | (uint32_t)n->where_imm : -1);
        h = fnv_i64(h, (int64_t)n->view_agg | (n->view_group_aux ? 16 : 0) | (n->view_incremental ? 32 : 0));
        h = fnv_i64(h, n->view_limit);
    } else {
        h = fnv_str(h, n->target);
        h = fnv_str(h, lg_strategy_name(n->strategy));
        h = fnv_i64(h, n->capacity);
        h = fnv_i64(h, n->wal_enabled ? 1 : 0);
    }
    n->hash = h;
}

/* ============================================================================
 * Canonical S-Expression Parser & Printer (~45% fewer tokens than JSON)
 *
 * Grammar:
 *   (rel  <Name> (<field:type> ...) [(inv <expr> ...)])
 *   (idx  <Name> <Rel> <key> -> <val> [(eff <expr> ...)])
 *   (phys <Name> -> <Target> <strategy> [(cap <N>)])
 * ============================================================================ */

static void skip_sexpr_ws(const char **p) {
    for (;;) {
        while (**p == ' ' || **p == '\t' || **p == '\r' || **p == '\n') (*p)++;
        if (**p == ';') {
            while (**p && **p != '\n') (*p)++;
        } else {
            break;
        }
    }
}

/* Read one S-expr atom (identifier, number, or "->") */
static bool read_atom(const char **p, char *out, size_t max_sz) {
    skip_sexpr_ws(p);
    if (**p == '\0' || **p == '(' || **p == ')') return false;
    size_t n = 0;
    while (**p && **p != ' ' && **p != '\t' && **p != '\r' && **p != '\n' &&
           **p != '(' && **p != ')' && **p != ';') {
        if (n + 1 < max_sz) out[n++] = **p;
        (*p)++;
    }
    out[n] = '\0';
    return n > 0;
}

/* Read either an atom or a nested balanced S-expr like `(unique page_id)` as a string */
static bool read_sexpr_item(const char **p, char *out, size_t max_sz) {
    skip_sexpr_ws(p);
    if (**p == '\0' || **p == ')') return false;
    if (**p != '(') return read_atom(p, out, max_sz);
    size_t n = 0;
    int depth = 0;
    while (**p) {
        char c = *(*p)++;
        if (c == '(') depth++;
        else if (c == ')') depth--;
        if (n + 1 < max_sz) out[n++] = c;
        if (depth == 0) break;
    }
    out[n] = '\0';
    return depth == 0;
}

static bool parse_one_sexpr(const char **p, LgNode *out) {
    memset(out, 0, sizeof(*out));
    skip_sexpr_ws(p);
    if (**p != '(') return false;
    (*p)++;

    char kw[32];
    if (!read_atom(p, kw, sizeof(kw))) return false;
    if (!read_atom(p, out->name, sizeof(out->name))) return false;

    if (strcmp(kw, "rel") == 0 || strcmp(kw, "relation") == 0) {
        out->kind = LG_NODE_RELATION;
        skip_sexpr_ws(p);
        if (**p == '(') {
            (*p)++;
            char tok[64];
            while (read_atom(p, tok, sizeof(tok)) && out->field_count < LG_MAX_FIELDS) {
                char *col = strchr(tok, ':');
                LgField *f = &out->fields[out->field_count++];
                if (col) {
                    *col = '\0';
                    snprintf(f->name, LG_MAX_NAME, "%.63s", tok);
                    snprintf(f->type, sizeof(f->type), "%.15s", col + 1);
                } else {
                    snprintf(f->name, LG_MAX_NAME, "%.63s", tok);
                    snprintf(f->type, sizeof(f->type), "i64");
                }
            }
            skip_sexpr_ws(p);
            if (**p == ')') (*p)++;
        }
        /* Optional clauses: (inv ...) */
        skip_sexpr_ws(p);
        while (**p == '(') {
            (*p)++;
            char ck[32];
            if (!read_atom(p, ck, sizeof(ck))) return false;
            if (strcmp(ck, "inv") == 0) {
                while (out->invariant_count < LG_MAX_ITEMS &&
                       read_sexpr_item(p, out->invariants[out->invariant_count], 64)) {
                    parse_invariant_item(out, out->invariants[out->invariant_count]);
                    out->invariant_count++;
                }
            } else {
                char dummy[64];
                while (read_sexpr_item(p, dummy, sizeof(dummy))) {}
            }
            skip_sexpr_ws(p);
            if (**p == ')') (*p)++;
            skip_sexpr_ws(p);
        }
    } else if (strcmp(kw, "idx") == 0 || strcmp(kw, "index") == 0) {
        out->kind = LG_NODE_INDEX;
        if (!read_atom(p, out->relation, sizeof(out->relation))) return false;
        if (!read_atom(p, out->key_field, sizeof(out->key_field))) return false;
        char arrow[16];
        if (!read_atom(p, arrow, sizeof(arrow))) return false;
        if (strcmp(arrow, "->") == 0) {
            if (!read_atom(p, out->val_field, sizeof(out->val_field))) return false;
        } else {
            snprintf(out->val_field, sizeof(out->val_field), "%.63s", arrow);
        }
        skip_sexpr_ws(p);
        while (**p == '(') {
            (*p)++;
            char ck[32];
            if (!read_atom(p, ck, sizeof(ck))) return false;
            if (strcmp(ck, "eff") == 0) {
                while (out->effect_count < LG_MAX_ITEMS &&
                       read_sexpr_item(p, out->effects[out->effect_count], 64)) {
                    out->effect_count++;
                }
            } else if (strcmp(ck, "on") == 0) {
                char col[64];
                if (read_atom(p, col, sizeof(col))) {
                    if (strcmp(col, "aux") == 0) out->join_on_aux = true;
                }
            } else if (strcmp(ck, "where") == 0) {
                char col_s[32], op_s[16], imm_s[32];
                if (read_atom(p, col_s, sizeof(col_s)) &&
                    read_atom(p, op_s, sizeof(op_s)) &&
                    read_atom(p, imm_s, sizeof(imm_s)) &&
                    parse_cmp_op(op_s, &out->join_where_op)) {
                    out->join_has_where = true;
                    out->join_where_col = parse_col_ref(col_s);
                    out->join_where_imm = (int32_t)strtol(imm_s, NULL, 10);
                }
            } else {
                char dummy[64];
                while (read_sexpr_item(p, dummy, sizeof(dummy))) {}
            }
            skip_sexpr_ws(p);
            if (**p == ')') (*p)++;
            skip_sexpr_ws(p);
        }
    } else if (strcmp(kw, "join") == 0) {
        out->kind = LG_NODE_JOIN;
        if (!read_atom(p, out->left_index, sizeof(out->left_index))) return false;
        if (!read_atom(p, out->right_index, sizeof(out->right_index))) return false;
        char op_s[32];
        if (!read_atom(p, op_s, sizeof(op_s))) return false;
        if (strcmp(op_s, "sub_sum") == 0) out->join_op = LG_JOIN_SUB_SUM;
        else if (strcmp(op_s, "mul_sum") == 0) out->join_op = LG_JOIN_MUL_SUM;
        else if (strcmp(op_s, "add_sum") == 0) out->join_op = LG_JOIN_ADD_SUM;
        else return false;
        skip_sexpr_ws(p);
        while (**p == '(') {
            (*p)++;
            char ck[32];
            if (!read_atom(p, ck, sizeof(ck))) return false;
            if (strcmp(ck, "eff") == 0) {
                while (out->effect_count < LG_MAX_ITEMS &&
                       read_sexpr_item(p, out->effects[out->effect_count], 64)) {
                    out->effect_count++;
                }
            } else if (strcmp(ck, "on") == 0) {
                char col[64];
                if (read_atom(p, col, sizeof(col))) {
                    if (strcmp(col, "aux") == 0) out->join_on_aux = true;
                }
            } else if (strcmp(ck, "where") == 0) {
                char col_s[32], op_s[16], imm_s[32];
                if (read_atom(p, col_s, sizeof(col_s)) &&
                    read_atom(p, op_s, sizeof(op_s)) &&
                    read_atom(p, imm_s, sizeof(imm_s)) &&
                    parse_cmp_op(op_s, &out->join_where_op)) {
                    out->join_has_where = true;
                    out->join_where_col = parse_col_ref(col_s);
                    out->join_where_imm = (int32_t)strtol(imm_s, NULL, 10);
                }
            } else {
                char dummy[64];
                while (read_sexpr_item(p, dummy, sizeof(dummy))) {}
            }
            skip_sexpr_ws(p);
            if (**p == ')') (*p)++;
            skip_sexpr_ws(p);
        }
    } else if (strcmp(kw, "tx") == 0) {
        out->kind = LG_NODE_TX;
        if (!read_atom(p, out->tx_target, sizeof(out->tx_target))) return false;
        skip_sexpr_ws(p);
        /* Optional second target index for multi-relation atomic TX: `(tx Name IdxA IdxB ...)` */
        if (**p && **p != '(' && **p != ')') {
            read_atom(p, out->tx_target2, sizeof(out->tx_target2));
        }
        skip_sexpr_ws(p);
        while (**p == '(') {
            (*p)++;
            char ck[32];
            if (!read_atom(p, ck, sizeof(ck))) return false;
            if (strcmp(ck, "eff") == 0) {
                while (out->effect_count < LG_MAX_ITEMS &&
                       read_sexpr_item(p, out->effects[out->effect_count], 64)) {
                    if (strcmp(out->effects[out->effect_count], "atomic") == 0) out->tx_atomic = true;
                    if (strcmp(out->effects[out->effect_count], "snapshot") == 0) out->tx_snapshot = true;
                    out->effect_count++;
                }
            } else if (strcmp(ck, "fk") == 0) {
                read_atom(p, out->tx_fk_target, sizeof(out->tx_fk_target));
            } else if (strcmp(ck, "updates") == 0) {
                read_atom(p, out->tx_updates_view, sizeof(out->tx_updates_view));
            } else {
                char dummy[64];
                while (read_sexpr_item(p, dummy, sizeof(dummy))) {}
            }
            skip_sexpr_ws(p);
            if (**p == ')') (*p)++;
            skip_sexpr_ws(p);
        }
    } else if (strcmp(kw, "view") == 0) {
        out->kind = LG_NODE_VIEW;
        if (!read_atom(p, out->view_source, sizeof(out->view_source))) return false;
        skip_sexpr_ws(p);
        while (**p == '(') {
            (*p)++;
            char ck[32];
            if (!read_atom(p, ck, sizeof(ck))) return false;
            if (strcmp(ck, "where") == 0) {
                char col_s[32], op_s[16], imm_s[32];
                if (read_atom(p, col_s, sizeof(col_s)) &&
                    read_atom(p, op_s, sizeof(op_s)) &&
                    read_atom(p, imm_s, sizeof(imm_s)) &&
                    parse_cmp_op(op_s, &out->where_op)) {
                    out->has_where = true;
                    out->where_col = parse_col_ref(col_s);
                    out->where_imm = (int32_t)strtol(imm_s, NULL, 10);
                }
            } else if (strcmp(ck, "group-by") == 0) {
                char col_s[32];
                if (read_atom(p, col_s, sizeof(col_s)) && strcmp(col_s, "aux") == 0) {
                    out->view_group_aux = true;
                }
            } else if (strcmp(ck, "agg") == 0) {
                char ag[32];
                if (read_atom(p, ag, sizeof(ag))) {
                    if (strcmp(ag, "sum") == 0) out->view_agg = LG_AGG_SUM;
                    else if (strcmp(ag, "count") == 0) out->view_agg = LG_AGG_COUNT;
                    else if (strcmp(ag, "min") == 0) out->view_agg = LG_AGG_MIN;
                    else if (strcmp(ag, "max") == 0) out->view_agg = LG_AGG_MAX;
                }
            } else if (strcmp(ck, "limit") == 0) {
                char lim_s[32];
                if (read_atom(p, lim_s, sizeof(lim_s))) out->view_limit = atoll(lim_s);
            } else if (strcmp(ck, "eff") == 0) {
                while (out->effect_count < LG_MAX_ITEMS &&
                       read_sexpr_item(p, out->effects[out->effect_count], 64)) {
                    if (strcmp(out->effects[out->effect_count], "incremental") == 0) {
                        out->view_incremental = true;
                    }
                    out->effect_count++;
                }
            } else {
                char dummy[64];
                while (read_sexpr_item(p, dummy, sizeof(dummy))) {}
            }
            skip_sexpr_ws(p);
            if (**p == ')') (*p)++;
            skip_sexpr_ws(p);
        }
    } else if (strcmp(kw, "phys") == 0 || strcmp(kw, "physical") == 0) {
        out->kind = LG_NODE_PHYSICAL;
        out->capacity = 65536;
        char tok[64];
        if (!read_atom(p, tok, sizeof(tok))) return false;
        if (strcmp(tok, "->") == 0) {
            if (!read_atom(p, out->target, sizeof(out->target))) return false;
        } else {
            snprintf(out->target, sizeof(out->target), "%.63s", tok);
        }
        char strat[64];
        if (!read_atom(p, strat, sizeof(strat))) return false;
        if (strcmp(strat, "linear_scan") == 0) out->strategy = LG_PHYS_LINEAR_SCAN;
        else if (strcmp(strat, "sorted_array") == 0) out->strategy = LG_PHYS_SORTED_ARRAY;
        else if (strcmp(strat, "btree_branchless") == 0) out->strategy = LG_PHYS_BTREE_BRANCHLESS;
        else if (strcmp(strat, "robin_hood_hash") == 0) out->strategy = LG_PHYS_ROBIN_HOOD_HASH;
        else if (strcmp(strat, "auto") == 0) { out->auto_strategy = true; out->strategy = LG_PHYS_ROBIN_HOOD_HASH; }
        else return false;

        skip_sexpr_ws(p);
        while (**p == '(') {
            (*p)++;
            char ck[32], val[64];
            if (!read_atom(p, ck, sizeof(ck))) return false;
            if (strcmp(ck, "cap") == 0 && read_atom(p, val, sizeof(val))) {
                out->capacity = atoll(val);
            } else if (strcmp(ck, "wal") == 0 && read_atom(p, val, sizeof(val))) {
                out->wal_enabled = true;
            } else if (strcmp(ck, "workload") == 0) {
                char item[64];
                while (read_sexpr_item(p, item, sizeof(item))) {
                    char wkey[32]; long long wv = 0;
                    if (sscanf(item, "(%31s %lld)", wkey, &wv) == 2) {
                        if (strcmp(wkey, "rows") == 0) out->wl_rows = (int64_t)wv;
                        else if (strcmp(wkey, "point_reads") == 0) out->wl_point_reads = (int)wv;
                        else if (strcmp(wkey, "range_scans") == 0) out->wl_range_scans = (int)wv;
                    }
                }
            } else {
                while (read_sexpr_item(p, val, sizeof(val))) {}
            }
            skip_sexpr_ws(p);
            if (**p == ')') (*p)++;
            skip_sexpr_ws(p);
        }
        /* Cost-based physical strategy auto-selection */
        if (out->auto_strategy) {
            if (out->wl_rows > 0 && out->wl_rows <= 32) out->strategy = LG_PHYS_LINEAR_SCAN;
            else if (out->wl_range_scans >= 25) out->strategy = LG_PHYS_BTREE_BRANCHLESS;
            else out->strategy = LG_PHYS_ROBIN_HOOD_HASH;
        }
    } else {
        return false;
    }

    skip_sexpr_ws(p);
    if (**p != ')') return false;
    (*p)++;
    lg_hash_node(out);
    return true;
}

bool lg_parse_node_sexpr(const char *src, LgNode *out) {
    const char *p = src;
    return parse_one_sexpr(&p, out);
}

void lg_print_node_sexpr(FILE *f, const LgNode *n, bool include_hash) {
    if (n->kind == LG_NODE_RELATION) {
        fprintf(f, "(rel %s (", n->name);
        for (int i = 0; i < n->field_count; i++) {
            fprintf(f, "%s%s:%s", i ? " " : "", n->fields[i].name, n->fields[i].type);
        }
        fprintf(f, ")");
        if (n->invariant_count > 0) {
            fprintf(f, " (inv");
            for (int i = 0; i < n->invariant_count; i++) fprintf(f, " %s", n->invariants[i]);
            fprintf(f, ")");
        }
        fprintf(f, ")");
    } else if (n->kind == LG_NODE_INDEX) {
        fprintf(f, "(idx %s %s %s -> %s", n->name, n->relation, n->key_field, n->val_field);
        if (n->effect_count > 0) {
            fprintf(f, " (eff");
            for (int i = 0; i < n->effect_count; i++) fprintf(f, " %s", n->effects[i]);
            fprintf(f, ")");
        }
        fprintf(f, ")");
    } else if (n->kind == LG_NODE_JOIN) {
        fprintf(f, "(join %s %s %s %s", n->name, n->left_index, n->right_index, join_op_name(n->join_op));
        if (n->join_on_aux) fprintf(f, " (on aux)");
        if (n->effect_count > 0) {
            fprintf(f, " (eff");
            for (int i = 0; i < n->effect_count; i++) fprintf(f, " %s", n->effects[i]);
            fprintf(f, ")");
        }
        fprintf(f, ")");
    } else if (n->kind == LG_NODE_TX) {
        fprintf(f, "(tx %s %s", n->name, n->tx_target);
        if (n->tx_target2[0]) fprintf(f, " %s", n->tx_target2);
        if (n->tx_fk_target[0]) fprintf(f, " (fk %s)", n->tx_fk_target);
        if (n->effect_count > 0) {
            fprintf(f, " (eff");
            for (int i = 0; i < n->effect_count; i++) fprintf(f, " %s", n->effects[i]);
            fprintf(f, ")");
        }
        fprintf(f, ")");
    } else if (n->kind == LG_NODE_VIEW) {
        fprintf(f, "(view %s %s", n->name, n->view_source);
        if (n->has_where) {
            fprintf(f, " (where %s %s %d)", col_ref_name(n->where_col),
                    cmp_op_name(n->where_op), (int)n->where_imm);
        }
        if (n->view_group_aux) fprintf(f, " (group-by aux)");
        if (n->view_agg != LG_AGG_NONE) fprintf(f, " (agg %s)", agg_op_name(n->view_agg));
        if (n->view_limit > 0) fprintf(f, " (limit %" PRId64 ")", n->view_limit);
        if (n->effect_count > 0) {
            fprintf(f, " (eff");
            for (int i = 0; i < n->effect_count; i++) fprintf(f, " %s", n->effects[i]);
            fprintf(f, ")");
        }
        fprintf(f, ")");
    } else {
        fprintf(f, "(phys %s -> %s %s (cap %" PRId64 ")",
                n->name, n->target, lg_strategy_name(n->strategy), n->capacity);
        if (n->wal_enabled) fprintf(f, " (wal crc32_odsync)");
        fprintf(f, ")");
    }
    if (include_hash) fprintf(f, "  ; #%016" PRIx64, n->hash);
    fprintf(f, "\n");
}

/* Legacy JSONL node parser (backwards compatibility for .latg) */
static const char *find_json_key(const char *json, const char *key) {
    char pat[128];
    snprintf(pat, sizeof(pat), "\"%s\"", key);
    const char *p = strstr(json, pat);
    if (!p) return NULL;
    p += strlen(pat);
    while (*p && (*p == ' ' || *p == '\t' || *p == ':')) p++;
    return p;
}

static bool extract_json_str(const char *json, const char *key, char *out, size_t out_sz) {
    const char *p = find_json_key(json, key);
    if (!p || *p != '"') return false;
    p++;
    size_t n = 0;
    while (*p && *p != '"') {
        if (n + 1 < out_sz) out[n++] = *p;
        p++;
    }
    out[n] = '\0';
    return true;
}

static bool extract_json_i64(const char *json, const char *key, int64_t *out) {
    const char *p = find_json_key(json, key);
    if (!p) return false;
    char *end = NULL;
    long long v = strtoll(p, &end, 10);
    if (end == p) return false;
    *out = (int64_t)v;
    return true;
}

static int extract_json_str_array(const char *json, const char *key,
                                  char out[][64], int max_items) {
    const char *p = find_json_key(json, key);
    if (!p || *p != '[') return 0;
    p++;
    int count = 0;
    while (*p && *p != ']' && count < max_items) {
        while (*p && *p != '"' && *p != ']') p++;
        if (*p != '"') break;
        p++;
        size_t n = 0;
        while (*p && *p != '"') {
            if (n < 63) out[count][n++] = *p;
            p++;
        }
        out[count][n] = '\0';
        if (*p == '"') p++;
        count++;
    }
    return count;
}

bool lg_parse_node_json(const char *json, LgNode *out) {
    memset(out, 0, sizeof(*out));
    char kind_s[32];
    if (!extract_json_str(json, "kind", kind_s, sizeof(kind_s))) return false;
    if (!extract_json_str(json, "name", out->name, sizeof(out->name))) return false;

    if (strcmp(kind_s, "relation") == 0) {
        out->kind = LG_NODE_RELATION;
        char raw[LG_MAX_FIELDS][64];
        int nf = extract_json_str_array(json, "fields", raw, LG_MAX_FIELDS);
        for (int i = 0; i < nf; i++) {
            char *colon = strchr(raw[i], ':');
            if (colon) {
                *colon = '\0';
                snprintf(out->fields[i].name, LG_MAX_NAME, "%.63s", raw[i]);
                snprintf(out->fields[i].type, sizeof(out->fields[i].type), "%.15s", colon + 1);
            } else {
                snprintf(out->fields[i].name, LG_MAX_NAME, "%.63s", raw[i]);
                snprintf(out->fields[i].type, sizeof(out->fields[i].type), "i64");
            }
            out->field_count++;
        }
        out->invariant_count = extract_json_str_array(json, "invariants", out->invariants, LG_MAX_ITEMS);
    } else if (strcmp(kind_s, "index") == 0) {
        out->kind = LG_NODE_INDEX;
        extract_json_str(json, "relation", out->relation, sizeof(out->relation));
        extract_json_str(json, "key", out->key_field, sizeof(out->key_field));
        extract_json_str(json, "val", out->val_field, sizeof(out->val_field));
        out->effect_count = extract_json_str_array(json, "effects", out->effects, LG_MAX_ITEMS);
    } else if (strcmp(kind_s, "physical") == 0) {
        out->kind = LG_NODE_PHYSICAL;
        extract_json_str(json, "target", out->target, sizeof(out->target));
        char strat[64] = {0};
        extract_json_str(json, "strategy", strat, sizeof(strat));
        if (strcmp(strat, "linear_scan") == 0) out->strategy = LG_PHYS_LINEAR_SCAN;
        else if (strcmp(strat, "sorted_array") == 0) out->strategy = LG_PHYS_SORTED_ARRAY;
        else if (strcmp(strat, "robin_hood_hash") == 0) out->strategy = LG_PHYS_ROBIN_HOOD_HASH;
        else if (strcmp(strat, "btree_branchless") == 0) out->strategy = LG_PHYS_BTREE_BRANCHLESS;
        else return false;
        out->capacity = 65536;
        extract_json_i64(json, "capacity", &out->capacity);
    } else {
        return false;
    }

    lg_hash_node(out);
    return true;
}

int lg_find_node(const LgGraph *g, const char *name) {
    for (int i = 0; i < g->node_count; i++) {
        if (strcmp(g->nodes[i].name, name) == 0) return i;
    }
    return -1;
}

bool lg_put_node(LgGraph *g, const LgNode *node) {
    int idx = lg_find_node(g, node->name);
    if (idx >= 0) {
        g->nodes[idx] = *node;
        return true;
    }
    if (g->node_count >= LG_MAX_NODES) return false;
    g->nodes[g->node_count++] = *node;
    return true;
}

bool lg_save_binary(const char *path, const LgGraph *g) {
    FILE *f = fopen(path, "wb");
    if (!f) return false;
    LatbHeader hdr;
    hdr.magic = LATB_MAGIC;
    hdr.version = LATB_VERSION;
    hdr.node_count = (uint32_t)g->node_count;
    hdr.reserved = 0;
    bool ok = (fwrite(&hdr, sizeof(hdr), 1, f) == 1);
    if (ok && g->node_count > 0) {
        ok = (fwrite(g->nodes, sizeof(LgNode), (size_t)g->node_count, f) == (size_t)g->node_count);
    }
    fclose(f);
    return ok;
}

static bool ends_with(const char *s, const char *suf) {
    size_t sl = strlen(s), fl = strlen(suf);
    return sl >= fl && strcmp(s + sl - fl, suf) == 0;
}

bool lg_save_graph(const char *path, const LgGraph *g) {
    if (ends_with(path, ".latb")) {
        return lg_save_binary(path, g);
    }
    /* Default text format: canonical S-expressions (.lats) */
    FILE *f = fopen(path, "wb");
    if (!f) return false;
    for (int i = 0; i < g->node_count; i++) {
        lg_print_node_sexpr(f, &g->nodes[i], false);
    }
    fclose(f);
    return true;
}

bool lg_load_graph(const char *path, LgGraph *g) {
    memset(g, 0, sizeof(*g));
    snprintf(g->path, sizeof(g->path), "%s", path);
    FILE *f = fopen(path, "rb");
    if (!f) return false;

    fseek(f, 0, SEEK_END);
    long sz = ftell(f);
    fseek(f, 0, SEEK_SET);
    if (sz < 0) { fclose(f); return false; }

    /* Fast path: binary `.latb` ("LATB" magic) */
    if (sz >= (long)sizeof(LatbHeader)) {
        LatbHeader hdr;
        if (fread(&hdr, sizeof(hdr), 1, f) == 1 && hdr.magic == LATB_MAGIC) {
            if (hdr.version != LATB_VERSION || hdr.node_count > LG_MAX_NODES) {
                fclose(f);
                return false;
            }
            if (hdr.node_count > 0 &&
                fread(g->nodes, sizeof(LgNode), hdr.node_count, f) != hdr.node_count) {
                fclose(f);
                return false;
            }
            g->node_count = (int)hdr.node_count;
            fclose(f);
            return true;
        }
        fseek(f, 0, SEEK_SET);
    }

    char *buf = (char *)malloc((size_t)sz + 1);
    if (!buf) { fclose(f); return false; }
    size_t nr = fread(buf, 1, (size_t)sz, f);
    buf[nr] = '\0';
    fclose(f);

    const char *p = buf;
    skip_sexpr_ws(&p);
    bool ok = true;
    if (*p == '{') {
        /* Legacy JSONL (.latg) */
        char *line = buf;
        while (*line) {
            char *nl = strchr(line, '\n');
            if (nl) *nl = '\0';
            char *s = line;
            while (*s == ' ' || *s == '\t' || *s == '\r') s++;
            if (*s && *s != '#') {
                LgNode n;
                if (!lg_parse_node_json(s, &n)) { ok = false; break; }
                lg_put_node(g, &n);
            }
            if (!nl) break;
            line = nl + 1;
        }
    } else {
        /* Canonical S-expressions (.lats) */
        while (*p) {
            LgNode n;
            if (!parse_one_sexpr(&p, &n)) { ok = false; break; }
            lg_put_node(g, &n);
            skip_sexpr_ws(&p);
        }
    }

    free(buf);
    return ok;
}

bool lg_verify_graph(const LgGraph *g, bool as_json) {
    int errs = 0;
    for (int i = 0; i < g->node_count; i++) {
        const LgNode *n = &g->nodes[i];
        if (n->kind == LG_NODE_INDEX) {
            int ridx = lg_find_node(g, n->relation);
            if (ridx < 0 || g->nodes[ridx].kind != LG_NODE_RELATION) {
                fprintf(stderr, "graph error: index '%s' references unknown relation '%s'\n",
                        n->name, n->relation);
                errs++;
            }
        } else if (n->kind == LG_NODE_JOIN) {
            int l = lg_find_node(g, n->left_index);
            int r = lg_find_node(g, n->right_index);
            if (l < 0 || g->nodes[l].kind != LG_NODE_INDEX ||
                r < 0 || g->nodes[r].kind != LG_NODE_INDEX) {
                fprintf(stderr, "graph error: join '%s' references unknown index '%s' or '%s'\n",
                        n->name, n->left_index, n->right_index);
                errs++;
            }
        } else if (n->kind == LG_NODE_TX) {
            int t = lg_find_node(g, n->tx_target);
            if (t < 0 || g->nodes[t].kind != LG_NODE_INDEX) {
                fprintf(stderr, "graph error: tx '%s' targets unknown index '%s'\n",
                        n->name, n->tx_target);
                errs++;
            }
            if (n->tx_target2[0]) {
                int t2 = lg_find_node(g, n->tx_target2);
                if (t2 < 0 || g->nodes[t2].kind != LG_NODE_INDEX) {
                    fprintf(stderr, "graph error: tx '%s' targets unknown 2nd index '%s'\n",
                            n->name, n->tx_target2);
                    errs++;
                }
            }
            if (n->tx_fk_target[0]) {
                int tf = lg_find_node(g, n->tx_fk_target);
                if (tf < 0 || g->nodes[tf].kind != LG_NODE_INDEX) {
                    fprintf(stderr, "graph error: tx '%s' FK references unknown index '%s'\n",
                            n->name, n->tx_fk_target);
                    errs++;
                }
            }
        } else if (n->kind == LG_NODE_VIEW) {
            int s = lg_find_node(g, n->view_source);
            if (s < 0 || g->nodes[s].kind != LG_NODE_INDEX) {
                fprintf(stderr, "graph error: view '%s' references unknown index '%s'\n",
                        n->name, n->view_source);
                errs++;
            }
        } else if (n->kind == LG_NODE_PHYSICAL) {
            int tidx = lg_find_node(g, n->target);
            if (tidx < 0 || g->nodes[tidx].kind != LG_NODE_INDEX) {
                fprintf(stderr, "graph error: physical '%s' targets unknown index '%s'\n",
                        n->name, n->target);
                errs++;
            }
            if (n->strategy == LG_PHYS_ROBIN_HOOD_HASH &&
                (n->capacity <= 0 || (n->capacity & (n->capacity - 1)) != 0)) {
                fprintf(stderr, "graph error: physical '%s' robin_hood_hash requires power-of-2 capacity (got %" PRId64 ")\n",
                        n->name, n->capacity);
                errs++;
            }
        }
    }
    if (errs == 0) {
        if (as_json) printf("{\"ok\":true,\"nodes\":%d}\n", g->node_count);
        else printf("(ok (graph %s) (nodes %d))\n", g->path, g->node_count);
    }
    return errs == 0;
}
