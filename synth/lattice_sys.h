#ifndef LATTICE_SYS_H
#define LATTICE_SYS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * Plane-0 Systems Layer ("fn" + "extern fn" + "const")
 *
 * Provides the minimal, explicit low-level systems core needed to write
 * standalone native programs and self-host the Lattice compiler itself.
 */

typedef struct {
    char name[64];
    size_t offset;
    size_t size;
    bool is_extern;
} LatElfFunc;

typedef struct {
    size_t text_offset; /* offset in .text where 32-bit disp sits */
    int sym_index;      /* >=0: funcs[idx], -1: .rodata section sym, -2: .bss section sym */
    uint32_t r_type;    /* R_X86_64_PLT32 (4) or R_X86_64_PC32 (2) */
    int64_t addend;
} LatElfReloc;

typedef struct {
    size_t text_offset;
    int line;
} LatLineEntry;

typedef struct {
    const uint8_t *text;
    size_t text_size;
    const uint8_t *rodata;
    size_t rodata_size;
    size_t bss_size;
    size_t bss_align;
    const LatElfFunc *funcs;
    int func_count;
    const LatElfReloc *relocs;
    int reloc_count;
    const char *source_file;
    const LatLineEntry *lines;
    int line_count;
    uint16_t e_machine; /* 0 = EM_X86_64, EM_AARCH64 (183) for ARM64 */
} LatElfObject;

/* elf_emit.c & coff_emit.c */
bool lat_write_elf64_multi(const char *out_path, const LatElfObject *obj);
bool lat_write_elf64_exe(const char *out_path, const LatElfObject *obj,
                         const char *entry_name);
bool lat_write_coff64_object(const char *out_path, const LatElfObject *obj);

/* sys_compiler.c (stage0 exact-match bootstrap compiler) */
bool lat_compile_sys_file(const char *in_path, const char *out_obj_path);

typedef struct {
    bool link_exe;
    bool freestanding;
    bool win64;
    bool sanitize;
    bool direct_elf;
    bool mcmodel_kernel;
    bool no_red_zone;
    bool no_sse;
    bool return_thunk;
    bool safe_default;
    char ldflags[512];
} LatCompileOpts;

/* lats_frontend.c (unified .lats S-expression canonical frontend) */
bool lat_lower_lats_source(const char *lats_src, const char *path,
                           char **out_lat_src, char **out_graph_src);

/* unified_compiler.c (unified Plane 0 + Plane 1/2 optimizing compiler) */
bool lat_compile_unified_opts(const char *in_path, const char *out_path,
                              const LatCompileOpts *opts);
bool lat_compile_unified(const char *in_path, const char *out_path,
                         bool link_exe, bool freestanding, bool win64,
                         bool sanitize, bool direct_elf);

#endif /* LATTICE_SYS_H */
