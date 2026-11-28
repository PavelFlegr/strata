#ifndef LATTICE_H
#define LATTICE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * Lattice: A Two-Plane (Logical Semantics + Physical Realization) Toolchain
 *
 * Logical Plane:  tables, contracts (require), pure SSA dataflow, where masks, reductions
 * Physical Plane: memory layout (aos/soa), vectorization (scalar/avx2), unroll, fma, parallel
 */

#define LAT_MAX_NAME       64
#define LAT_MAX_FIELDS     32
#define LAT_MAX_PARAMS     16
#define LAT_MAX_REQUIRES   32
#define LAT_MAX_INSTS      1024
#define LAT_MAX_TABLES     64
#define LAT_MAX_KERNELS    64
#define LAT_MAX_PLANS      128
#define LAT_MAX_DIAGS      128
#define LAT_MAX_LOCALS     256
#define LAT_MAX_REDUCTIONS 8

typedef enum {
    LAT_TYPE_F32 = 0,
    LAT_TYPE_U8  = 1, /* 8-bit unsigned pixel/sample: AVX2 vpmovzxbd + saturating vpackuswb */
    LAT_TYPE_U16 = 2, /* 10/16-bit unsigned pixel/sample: AVX2 vpmovzxwd + saturating vpackusdw */
    LAT_TYPE_I16 = 3, /* 16-bit signed PCM/DCT coeff: AVX2 vpmovsxwd + saturating vpackssdw */
    LAT_TYPE_I32 = 4, /* 32-bit signed integer: AVX2 vcvtdq2ps / vcvtps2dq */
} LatScalarType;

typedef enum {
    LAT_PARAM_TABLE  = 0,
    LAT_PARAM_SCALAR = 1,
    LAT_PARAM_REDUCE = 2,
} LatParamKind;

typedef enum {
    LAT_RED_SUM = 0,
    LAT_RED_MIN = 1,
    LAT_RED_MAX = 2,
} LatReduceOp;

typedef enum {
    LAT_CMP_LT = 1,   /* AVX vcmpps imm8: LT_OS */
    LAT_CMP_LE = 2,   /* AVX vcmpps imm8: LE_OS */
    LAT_CMP_GE = 13,  /* AVX vcmpps imm8: GE_OS */
    LAT_CMP_GT = 14,  /* AVX vcmpps imm8: GT_OS */
} LatCmpOp;

typedef enum {
    LAT_REQ_NO_ALIAS = 0,
    LAT_REQ_FINITE   = 1,
    LAT_REQ_COUNT_EQ = 2,
    LAT_REQ_COUNT_GE_ZERO = 3,
} LatRequireKind;

typedef enum {
    LAT_OP_CONST_F32 = 0,
    LAT_OP_LOAD_SCALAR,   /* arg0 = scalar_slot */
    LAT_OP_LOAD_FIELD,    /* arg0 = table_param_idx, arg1 = field_idx */
    LAT_OP_STORE_FIELD,   /* arg0 = table_param_idx, arg1 = field_idx, arg2 = val_inst */
    LAT_OP_EMIT_REDUCE,   /* arg0 = reduce_slot, arg1 = LatReduceOp, arg2 = val_inst */
    LAT_OP_ADD,           /* arg0 = lhs, arg1 = rhs */
    LAT_OP_SUB,
    LAT_OP_MUL,
    LAT_OP_DIV,
    LAT_OP_MIN,
    LAT_OP_MAX,
    LAT_OP_NEG,           /* arg0 = val */
    LAT_OP_ABS,           /* arg0 = val */
    LAT_OP_SQRT,          /* arg0 = val */
    LAT_OP_FMA,           /* arg0 = a, arg1 = b, arg2 = c  =>  a*b + c */
    LAT_OP_CMP,           /* arg0 = lhs, arg1 = rhs, arg2 = LatCmpOp => mask */
    LAT_OP_MASK_AND,      /* arg0 = mask_a, arg1 = mask_b */
    LAT_OP_MASK_OR,       /* arg0 = mask_a, arg1 = mask_b */
} LatOp;

typedef enum {
    LAT_LAYOUT_AOS = 0,
    LAT_LAYOUT_SOA = 1,
} LatLayout;

typedef enum {
    LAT_VEC_SCALAR = 0,
    LAT_VEC_AVX2   = 1,
} LatVecMode;

typedef enum {
    LAT_TARGET_CPU_X64    = 0,
    LAT_TARGET_SPIRV_COMP = 1, /* Vulkan / WebGPU Compute Shader (.spv) */
    LAT_TARGET_PTX        = 2, /* NVIDIA CUDA PTX (.ptx) */
    LAT_TARGET_SPIRV_VERT = 3, /* Vulkan / SDL3_gpu Vertex Shader (.spv) */
    LAT_TARGET_SPIRV_FRAG = 4, /* Vulkan / SDL3_gpu Fragment Shader (.spv) */
    LAT_TARGET_WGSL_COMP  = 5, /* WebGPU WGSL Compute (.wgsl) */
    LAT_TARGET_WGSL_VERT  = 6, /* WebGPU WGSL Vertex (.wgsl) */
    LAT_TARGET_WGSL_FRAG  = 7, /* WebGPU WGSL Fragment (.wgsl) */
    LAT_TARGET_GLSL_COMP  = 8, /* OpenGL/Vulkan GLSL 450 Compute (.comp) */
    LAT_TARGET_GLSL_VERT  = 9, /* OpenGL/Vulkan GLSL 450 Vertex (.vert) */
    LAT_TARGET_GLSL_FRAG  = 10,/* OpenGL/Vulkan GLSL 450 Fragment (.frag) */
    LAT_TARGET_MSL_COMP   = 11,/* Apple Metal Compute (.metal) */
    LAT_TARGET_MSL_VERT   = 12,/* Apple Metal Vertex (.metal) */
    LAT_TARGET_MSL_FRAG   = 13,/* Apple Metal Fragment (.metal) */
    LAT_TARGET_HLSL_COMP  = 14,/* DirectX 12 HLSL Compute (.hlsl) */
    LAT_TARGET_HLSL_VERT  = 15,/* DirectX 12 HLSL Vertex (.hlsl) */
    LAT_TARGET_HLSL_FRAG  = 16,/* DirectX 12 HLSL Fragment (.hlsl) */
    LAT_TARGET_CPU_ARM64  = 17,/* AArch64 + ARM NEON 128-bit SIMD ELF64 (.o) */
} LatTarget;

typedef struct {
    int line;
    int col;
    char message[256];
} LatDiag;

typedef struct {
    char name[LAT_MAX_NAME];
    LatScalarType type;
} LatField;

typedef struct {
    char name[LAT_MAX_NAME];
    int line;
    LatField fields[LAT_MAX_FIELDS];
    int field_count;
    uint64_t content_hash;
} LatTable;

typedef struct {
    char name[LAT_MAX_NAME];
    LatParamKind kind;
    int table_idx;        /* for LAT_PARAM_TABLE */
    int scalar_slot;      /* for LAT_PARAM_SCALAR */
    int reduce_slot;      /* for LAT_PARAM_REDUCE */
    LatReduceOp reduce_op;
} LatParam;

typedef struct {
    LatRequireKind kind;
    int param_a;
    int param_b;
    int line;
} LatRequire;

typedef struct {
    LatOp op;
    int32_t arg0;
    int32_t arg1;
    int32_t arg2;
    float imm_f32;
    int16_t off_x; /* 2D stencil x-offset (0 for 1D) */
    int16_t off_y; /* 2D stencil y-offset (0 for 1D) */
    int line;
    bool dead;
    bool hoisted; /* loop-invariant value loaded once in prologue */
} LatInst;

typedef struct {
    char name[LAT_MAX_NAME];
    int line;
    LatParam params[LAT_MAX_PARAMS];
    int param_count;
    int table_param_count;
    int scalar_param_count;
    int reduce_param_count;

    LatRequire requires[LAT_MAX_REQUIRES];
    int require_count;

    LatInst insts[LAT_MAX_INSTS];
    int inst_count;

    /* Optional where predicate inst index (-1 if unconditional) */
    int32_t where_inst;
    bool is_2d; /* true if any LOAD_FIELD uses 2D stencil [dx, dy] */

    /* Bitmasks of fields read/written per table param */
    uint32_t reads_mask[LAT_MAX_PARAMS];
    uint32_t writes_mask[LAT_MAX_PARAMS];
    uint32_t emitted_reduce_mask;

    uint64_t content_hash;
} LatKernel;

typedef struct {
    char name[LAT_MAX_NAME];
    char kernel_name[LAT_MAX_NAME];
    int kernel_idx;
    int line;

    LatLayout layouts[LAT_MAX_PARAMS];
    bool layout_specified[LAT_MAX_PARAMS];
    char layout_param_names[LAT_MAX_PARAMS][LAT_MAX_NAME];
    LatLayout layout_param_vals[LAT_MAX_PARAMS];
    int layout_spec_count;

    LatVecMode vec_mode;
    LatTarget target;
    int workgroup_size; /* GPU compute workgroup/block size (default 64) */
    int unroll;
    bool fma;
    bool fast_math;    /* enables reciprocal div->mul and aggressive algebraic rewrites */
    bool stream_store; /* emits non-temporal vmovntps + sfence to eliminate RFO traffic */
    int block_size;    /* 0 = 1D/2D loop, 4 = 4x4 block kernel, 8 = 8x8 block kernel */
    bool transpose;    /* true = in-register 4x4/8x8 AVX2 transpose before block store */
    int parallel; /* number of worker threads (1 = single-threaded) */

    uint64_t content_hash;
} LatPlan;

typedef struct {
    char source_path[512];

    LatTable tables[LAT_MAX_TABLES];
    int table_count;

    LatKernel kernels[LAT_MAX_KERNELS];
    int kernel_count;

    LatPlan plans[LAT_MAX_PLANS];
    int plan_count;

    LatDiag diags[LAT_MAX_DIAGS];
    int diag_count;
} LatModule;

/* Lowered IR for a specific (Kernel, Plan) pair */
typedef struct {
    const LatModule *mod;
    int kernel_idx;
    int plan_idx;

    LatInst insts[LAT_MAX_INSTS];
    int inst_count;
    int32_t where_inst;

    int table_stream_base[LAT_MAX_PARAMS];
    int total_streams;

    /* Hoisted stream pointers: stream_gpr[stream_slot] = GPR id (or -1 if loaded from r12) */
    int stream_gpr[LAT_MAX_PARAMS * LAT_MAX_FIELDS];
    int hoisted_stream_count;

    /* Register allocation results (inst -> xmm/ymm reg or spill slot) */
    int reg_of[LAT_MAX_INSTS];
    int spill_of[LAT_MAX_INSTS];
    int hoisted_reg_count;
    int body_reg_base;
    int body_reg_count;
    int max_reg_used;
    int spill_count;

    uint64_t lowered_hash;
} LatLowered;

/*
 * Native compiled kernel ABI (System V AMD64):
 *   rdi = float **streams     (SoA: 1 ptr per field; AoS: 1 ptr per table)
 *   rsi = const float *scalars
 *   rdx = float *reductions   (may be NULL if kernel has 0 reductions)
 *   rcx = int64_t count
 */
typedef void (*LatKernelFn)(float **streams, const float *scalars,
                            float *reductions, int64_t count);

typedef struct {
    uint8_t *code;
    size_t code_size;
    size_t mmap_size;
    LatKernelFn fn;
    double compile_us;
} LatCompiled;

/* Diagnostics */
void lat_add_diag(LatModule *mod, int line, int col, const char *fmt, ...);

/* parser.c */
bool lat_parse_file(const char *path, LatModule *out_mod);
bool lat_parse_source(const char *source, const char *path, LatModule *out_mod);

/* sema.c */
bool lat_verify_and_hash(LatModule *mod);
bool lat_lower_plan(const LatModule *mod, int kernel_idx, int plan_idx, LatLowered *out);
const char *lat_op_name(LatOp op);
const char *lat_reduce_name(LatReduceOp op);
int lat_find_table(const LatModule *mod, const char *name);
int lat_find_kernel(const LatModule *mod, const char *name);
int lat_find_plan(const LatModule *mod, const char *name);

/* codegen_x64.c & codegen_arm64.c */
bool lat_compile_x64(const LatLowered *low, LatCompiled *out);
bool lat_compile_x64_ex(const LatLowered *low, LatCompiled *out, bool start_from_r8);
bool lat_compile_arm64(const LatLowered *low, LatCompiled *out);

/* gpu_emit.c (direct zero-dependency SPIR-V, PTX, WGSL, GLSL, MSL, HLSL emitter) */
bool lat_emit_spirv(const LatLowered *low, const char *out_path, size_t *out_bytes, double *out_us);
bool lat_emit_ptx(const LatLowered *low, const char *out_path, size_t *out_bytes, double *out_us);
bool lat_emit_ptx_mem(const LatLowered *low, char **out_buf, size_t *out_len);
bool lat_emit_shader_text(const LatLowered *low, const char *out_path, size_t *out_bytes, double *out_us);
int  lat_spirv_disassemble_and_validate(const char *spv_path);
void lat_free_compiled(LatCompiled *c);

/* elf_emit.c */
bool lat_write_elf64_object(const char *out_path, const char *symbol_name,
                            const uint8_t *code, size_t code_size);
bool lat_write_elf64_object_arm64(const char *out_path, const char *symbol_name,
                                  const uint8_t *code, size_t code_size);

/* runtime.c */
typedef struct {
    bool passed;
    int64_t count;
    double max_abs_err;
    double max_rel_err;
    int fail_table;
    int fail_field;
    int64_t fail_index;
    float expected;
    float actual;
    double compile_us;
} LatDiffResult;

typedef struct {
    int plan_idx;
    int64_t count;
    int iters;
    double compile_us;
    size_t code_bytes;
    double best_ms;
    double avg_ms;
    double ns_per_elem;
    double gb_per_sec;
    double gflops;
    int threads;
    int hoisted_vals;
    int hoisted_ptrs;
} LatBenchResult;

void lat_eval_reference(const LatModule *mod, int kernel_idx,
                        float **soa_streams, const float *scalars,
                        float *reductions, int64_t count);
void lat_exec_plan(const LatModule *mod, const LatLowered *low, const LatCompiled *comp,
                   float **streams, const float *scalars, float *reductions, int64_t count);
bool lat_run_diff_test(const LatModule *mod, int kernel_idx, int plan_idx,
                       LatDiffResult *out);
bool lat_run_bench(const LatModule *mod, int kernel_idx, int plan_idx,
                   int64_t count, int iters, LatBenchResult *out);

#endif /* LATTICE_H */
