#ifndef LATTICE_GRAPH_H
#define LATTICE_GRAPH_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

/*
 * Lattice Semantic Graph (Post-C Representation)
 *
 * Instead of text files with imperative `while` loops and manual pointers,
 * a program is a content-addressed graph of typed Relations, Indexes,
 * Views, Joins, Transitions, Invariants, Effects, and orthogonal Physical
 * Realizations (with optional CRC32C WAL durability, MVCC snapshots, and
 * variable-length bytes payload arenas).
 */

#define LG_MAX_NAME   64
#define LG_MAX_NODES  256
#define LG_MAX_FIELDS 16
#define LG_MAX_ITEMS  16
#define LG_MAX_CHECKS 8

typedef enum {
    LG_NODE_RELATION = 0,
    LG_NODE_INDEX    = 1,
    LG_NODE_PHYSICAL = 2,
    LG_NODE_JOIN     = 3,
    LG_NODE_TX       = 4,
    LG_NODE_VIEW     = 5,
} LgNodeKind;

typedef enum {
    LG_JOIN_ADD_SUM = 0, /* sum(valA + valB) on matching keys */
    LG_JOIN_SUB_SUM = 1, /* sum(valA - valB) on matching keys */
    LG_JOIN_MUL_SUM = 2, /* sum(valA * valB) on matching keys */
} LgJoinOp;

typedef enum {
    LG_CMP_GE = 0,
    LG_CMP_LE = 1,
    LG_CMP_GT = 2,
    LG_CMP_LT = 3,
    LG_CMP_EQ = 4,
    LG_CMP_NE = 5,
} LgCmpOp;

typedef enum {
    LG_COL_VAL = 0,
    LG_COL_KEY = 1,
    LG_COL_AUX = 2,
} LgColRef;

typedef enum {
    LG_AGG_NONE  = 0, /* filter + limit into output arrays */
    LG_AGG_SUM   = 1,
    LG_AGG_COUNT = 2,
    LG_AGG_MIN   = 3,
    LG_AGG_MAX   = 4,
} LgAggOp;

typedef enum {
    LG_PHYS_LINEAR_SCAN      = 0,
    LG_PHYS_SORTED_ARRAY     = 1,
    LG_PHYS_ROBIN_HOOD_HASH  = 2,
    LG_PHYS_BTREE_BRANCHLESS = 3,
} LgPhysStrategy;

typedef struct {
    char name[LG_MAX_NAME];
    char type[16]; /* "i64", "i32", "f32", "bytes", "str" */
} LgField;

/* Runtime write guard lowered directly into synthesized upsert/tx prologue */
typedef struct {
    LgColRef col;
    LgCmpOp  op;
    int32_t  imm;
} LgCheck;

typedef struct {
    LgCheck checks[LG_MAX_CHECKS];
    int     check_count;
} LgGuardSpec;

typedef struct {
    LgNodeKind kind;
    char name[LG_MAX_NAME];
    uint64_t hash;

    /* For RELATION */
    LgField fields[LG_MAX_FIELDS];
    int field_count;
    char invariants[LG_MAX_ITEMS][64];
    int invariant_count;
    LgCheck checks[LG_MAX_CHECKS];
    int check_count;
    char fk_target[LG_MAX_NAME]; /* optional `(fk aux TargetIdx)` */

    /* For INDEX */
    char relation[LG_MAX_NAME];
    char key_field[LG_MAX_NAME];
    char val_field[LG_MAX_NAME];
    char effects[LG_MAX_ITEMS][64];
    int effect_count;

    /* For PHYSICAL */
    char target[LG_MAX_NAME];
    LgPhysStrategy strategy;
    int64_t capacity;
    bool wal_enabled; /* `(wal crc32_odsync)` */
    bool auto_strategy;
    int64_t wl_rows;
    int wl_point_reads;
    int wl_range_scans;

    /* For JOIN (equi-join left_idx x right_idx -> aggregate, with optional predicate pushdown) */
    char left_index[LG_MAX_NAME];
    char right_index[LG_MAX_NAME];
    LgJoinOp join_op;
    bool join_on_aux; /* true = probe right using left->aux[i] (foreign-key join!) */
    bool join_has_where;
    LgColRef join_where_col;
    LgCmpOp  join_where_op;
    int32_t  join_where_imm;

    /* For TX (atomic/snapshot single- or multi-relation state transition) */
    char tx_target[LG_MAX_NAME];
    char tx_target2[LG_MAX_NAME]; /* optional 2nd target for multi-relation atomic TX */
    char tx_fk_target[LG_MAX_NAME]; /* optional FK index probed before mutating */
    char tx_updates_view[LG_MAX_NAME]; /* optional `(updates ViewName)` for auto-wired O(1) delta */
    bool tx_atomic;
    bool tx_snapshot; /* `(eff snapshot)` -> bumps st->tx_seq & records st->vers[slot] */

    /* For VIEW (predicated filter/aggregate/group-by/incremental delta view) */
    char view_source[LG_MAX_NAME];
    bool has_where;
    LgColRef where_col;
    LgCmpOp  where_op;
    int32_t  where_imm;
    bool view_group_aux;
    LgAggOp view_agg;
    int64_t view_limit;
    bool view_incremental; /* `(eff incremental)` -> emits O(1) delta hook */
} LgNode;

typedef struct {
    char path[512];
    LgNode nodes[LG_MAX_NODES];
    int node_count;
} LgGraph;

/*
 * Uniform runtime state header for all synthesized native index realizations:
 *   [0]   keys      : int64_t[capacity]  (for hash: 0=empty, -1=tombstone, keys stored as key+1)
 *   [8]   vals      : int64_t[capacity]  (primary value column, or packed (off<<24)|len blob handle)
 *   [16]  len       : int64_t            (active entry count)
 *   [24]  capacity  : int64_t            (max slots; power of 2 for hash)
 *   [32]  mask      : int64_t            (capacity - 1 for hash)
 *   [40]  lock      : int64_t            (atomic spinlock word for `(tx ... atomic)`)
 *   [48]  aux       : int64_t*           (optional secondary/foreign-key column, NULL if unused)
 *   [56]  arena     : uint8_t*           (optional variable-length bytes/str payload arena)
 *   [64]  arena_len : int64_t            (current bytes used in arena)
 *   [72]  arena_cap : int64_t            (arena capacity in bytes)
 *   [80]  vers      : int64_t*           (optional MVCC slot commit version array)
 *   [88]  tx_seq    : int64_t            (monotonic MVCC commit sequence counter)
 *   [96]  wal_buf   : uint8_t*           (optional 32B-record CRC32C WAL buffer)
 *   [104] wal_len   : int64_t            (current WAL bytes written)
 *   [112] wal_cap   : int64_t            (WAL buffer capacity in bytes)
 *
 * Synthesized native x86-64 ABI (System V AMD64):
 *   lookup(st, key) -> val (or -1)
 *   lookup_at(st, key, read_ts) -> val (or -1 if missing or ver > read_ts)
 *   upsert(st, key, val [, aux_val]) -> 0=updated, 1=inserted, -1=full, -2=check_fail
 *   delete(st, key) -> 1=deleted, 0=not found
 *   range_scan(st, lo, hi, out_keys, out_vals, limit) -> count written
 *   upsert_blob(st, key, data_ptr, data_len, aux_val) -> 0/1 or -4=arena_full
 *   lookup_blob(st, key, out_len_ptr) -> data_ptr (or 0 if miss)
 *   recover(st, wal_buf, wal_len) -> replayed record count
 *   join(left_st, right_st) -> aggregate sum
 *   view(st [, out_keys, out_vals, limit]) -> aggregate or count
 *   view_delta(dst_hash_st, group_key, delta_val) -> new group aggregate
 */
typedef struct {
    int64_t *keys;
    int64_t *vals;
    int64_t len;
    int64_t capacity;
    int64_t mask;
    int64_t lock;
    int64_t *aux;
    uint8_t *arena;
    int64_t arena_len;
    int64_t arena_cap;
    int64_t *vers;
    int64_t tx_seq;
    uint8_t *wal_buf;
    int64_t wal_len;
    int64_t wal_cap;
} LgIndexState;

typedef int64_t (*LgLookupFn)(const LgIndexState *st, int64_t key);
typedef int64_t (*LgLookupAtFn)(const LgIndexState *st, int64_t key, int64_t read_ts);
typedef int64_t (*LgUpsertFn)(LgIndexState *st, int64_t key, int64_t val);
typedef int64_t (*LgUpsertAuxFn)(LgIndexState *st, int64_t key, int64_t val, int64_t aux_val);
typedef int64_t (*LgDeleteFn)(LgIndexState *st, int64_t key);
typedef int64_t (*LgRangeScanFn)(const LgIndexState *st, int64_t lo, int64_t hi,
                                 int64_t *out_keys, int64_t *out_vals, int64_t limit);
typedef int64_t (*LgUpsertBlobFn)(LgIndexState *st, int64_t key, const uint8_t *data,
                                  int64_t data_len, int64_t aux_val);
typedef uint8_t *(*LgLookupBlobFn)(const LgIndexState *st, int64_t key, int64_t *out_len);
typedef int64_t (*LgRecoverFn)(LgIndexState *st, const uint8_t *wal_buf, int64_t wal_len);
typedef int64_t (*LgJoinFn)(const LgIndexState *left, const LgIndexState *right);

typedef struct {
    uint8_t *code;
    size_t code_size;
    size_t mmap_size;
    size_t lookup_off;
    size_t lookup_size;
    size_t lookup_aux_off;
    size_t lookup_aux_size;
    size_t upsert_off;
    size_t upsert_size;
    size_t delete_off;
    size_t delete_size;
    size_t range_off;
    size_t range_size;
    size_t upsert_blob_off;
    size_t upsert_blob_size;
    size_t lookup_blob_off;
    size_t lookup_blob_size;
    size_t lookup_at_off;
    size_t lookup_at_size;
    size_t recover_off;
    size_t recover_size;
    size_t batch_be_off;
    size_t batch_be_size;
    size_t delta_off;
    size_t delta_size;
    size_t ret_relocs[64];
    int    ret_reloc_count;
    LgLookupFn lookup_fn;
    LgLookupFn lookup_aux_fn;
    LgUpsertFn upsert_fn;
    LgDeleteFn delete_fn;
    LgRangeScanFn range_fn;
    LgUpsertBlobFn upsert_blob_fn;
    LgLookupBlobFn lookup_blob_fn;
    LgLookupAtFn lookup_at_fn;
    LgRecoverFn recover_fn;
    double compile_us;
} LgSynthIndex;

/* graph_db.c */
void lg_hash_node(LgNode *n);
bool lg_load_graph(const char *path, LgGraph *g);
bool lg_save_graph(const char *path, const LgGraph *g);
bool lg_save_binary(const char *path, const LgGraph *g);
bool lg_parse_node_sexpr(const char *src, LgNode *out);
bool lg_parse_node_json(const char *json, LgNode *out);
void lg_print_node_sexpr(FILE *f, const LgNode *n, bool include_hash);
bool lg_put_node(LgGraph *g, const LgNode *node);
int  lg_find_node(const LgGraph *g, const char *name);
bool lg_verify_graph(const LgGraph *g, bool as_json);
const char *lg_kind_name(LgNodeKind k);
const char *lg_strategy_name(LgPhysStrategy s);

/* synth_x64.c */
void lg_synth_set_return_thunk(bool enable);
bool lg_synth_index_x64(LgPhysStrategy strategy, LgSynthIndex *out);
bool lg_synth_index_full_x64(LgPhysStrategy strategy, const LgGuardSpec *guards,
                             bool wal_enabled, LgSynthIndex *out);
bool lg_synth_atomic_upsert_x64(LgPhysStrategy strategy, LgSynthIndex *out);
bool lg_synth_tx_x64(LgPhysStrategy strat1, LgPhysStrategy strat2,
                     bool has_target2, LgPhysStrategy fk_strat, bool has_fk,
                     const LgGuardSpec *guards, bool snapshot, bool wal_enabled,
                     LgSynthIndex *out);
bool lg_synth_join_x64(LgPhysStrategy right_strategy, LgJoinOp op, bool on_aux, LgSynthIndex *out);
bool lg_synth_join_pred_x64(LgPhysStrategy right_strategy, LgJoinOp op, bool on_aux,
                            bool has_where, LgColRef wcol, LgCmpOp wop, int32_t wimm,
                            LgSynthIndex *out);
bool lg_synth_tx_delta_x64(LgPhysStrategy strat, const LgGuardSpec *guards,
                           LgAggOp view_agg, bool wal_enabled, LgSynthIndex *out);
bool lg_synth_view_x64(const LgNode *view, LgPhysStrategy src_strategy, LgSynthIndex *out);
void lg_free_synth(LgSynthIndex *s);
int  lg_cli_dispatch(int argc, char **argv);

#endif /* LATTICE_GRAPH_H */
