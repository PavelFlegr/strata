#include "lattice.h"
#include "lattice_sys.h"

#include <elf.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

/*
 * Direct ELF64 Emitter for Linux x86-64:
 *   - lat_write_elf64_multi: relocatable .o with .text, .rodata, .rela.text,
 *     .symtab, .strtab, .shstrtab, .note.GNU-stack, optional .bss, and
 *     optional DWARF v4 .debug_line + .rela.debug_line!
 *   - lat_write_elf64_exe: built-in linker emitting a directly executable
 *     standalone Linux x86-64 ELF64 binary (ET_EXEC, zero gcc/ld/libc!).
 */

static size_t align_up(size_t v, size_t align) {
    return (v + align - 1) & ~(align - 1);
}

/* Emit unsigned LEB128 into buffer */
static size_t put_uleb128(uint8_t *dst, uint64_t v) {
    size_t n = 0;
    do {
        uint8_t b = (uint8_t)(v & 0x7Fu);
        v >>= 7;
        if (v != 0) b |= 0x80u;
        dst[n++] = b;
    } while (v != 0);
    return n;
}

/* Emit signed LEB128 into buffer */
static size_t put_sleb128(uint8_t *dst, int64_t v) {
    size_t n = 0;
    bool more = true;
    while (more) {
        uint8_t b = (uint8_t)(v & 0x7F);
        v >>= 7;
        if ((v == 0 && (b & 0x40) == 0) || (v == -1 && (b & 0x40) != 0)) {
            more = false;
        } else {
            b |= 0x80u;
        }
        dst[n++] = b;
    }
    return n;
}

/* Build a standards-compliant DWARF v4 .debug_line section */
static uint8_t *build_dwarf_debug_line(const char *source_file,
                                       const LatLineEntry *lines, int line_count,
                                       size_t text_size, size_t *out_len) {
    size_t cap = 512 + (size_t)line_count * 16;
    uint8_t *buf = (uint8_t *)calloc(1, cap);
    if (!buf) return NULL;
    size_t p = 0;

    /* Unit length placeholder (4 bytes, patched at end) */
    p += 4;
    /* Version = 4 (2 bytes) */
    buf[p++] = 4; buf[p++] = 0;
    /* Header length placeholder (4 bytes) */
    size_t hdr_len_off = p;
    p += 4;
    size_t hdr_start = p;

    buf[p++] = 1;  /* minimum_instruction_length = 1 */
    buf[p++] = 1;  /* maximum_operations_per_instruction = 1 */
    buf[p++] = 1;  /* default_is_stmt = 1 */
    buf[p++] = (uint8_t)(int8_t)-5; /* line_base = -5 */
    buf[p++] = 14; /* line_range = 14 */
    buf[p++] = 13; /* opcode_base = 13 */
    /* standard_opcode_lengths[1..12] */
    static const uint8_t std_lens[12] = {0, 1, 1, 1, 1, 0, 0, 0, 1, 0, 0, 1};
    memcpy(buf + p, std_lens, 12);
    p += 12;

    /* include_directories: empty (single NUL) */
    buf[p++] = 0;

    /* file_names: "<source_file>\0", dir=0, mtime=0, size=0, then NUL */
    const char *fname = source_file ? source_file : "input.lat";
    size_t flen = strlen(fname);
    memcpy(buf + p, fname, flen + 1);
    p += flen + 1;
    buf[p++] = 0; /* dir_index */
    buf[p++] = 0; /* mtime */
    buf[p++] = 0; /* length */
    buf[p++] = 0; /* end of file_names */

    uint32_t hdr_len = (uint32_t)(p - hdr_start);
    memcpy(buf + hdr_len_off, &hdr_len, 4);

    /* Line number program:
     * DW_LNE_set_address (0, 9, 2, addr64=0) */
    buf[p++] = 0; buf[p++] = 9; buf[p++] = 2;
    memset(buf + p, 0, 8);
    p += 8;

    size_t cur_addr = 0;
    int cur_line = 1;
    for (int i = 0; i < line_count; i++) {
        if (lines[i].line <= 0) continue;
        if (lines[i].text_offset < cur_addr) continue;
        size_t d_addr = lines[i].text_offset - cur_addr;
        int d_line = lines[i].line - cur_line;
        if (d_addr > 0) {
            buf[p++] = 2; /* DW_LNS_advance_pc */
            p += put_uleb128(buf + p, (uint64_t)d_addr);
            cur_addr = lines[i].text_offset;
        }
        if (d_line != 0) {
            buf[p++] = 3; /* DW_LNS_advance_line */
            p += put_sleb128(buf + p, (int64_t)d_line);
            cur_line = lines[i].line;
        }
        buf[p++] = 1; /* DW_LNS_copy */
    }

    /* Advance to end of .text and emit DW_LNE_end_sequence */
    if (text_size > cur_addr) {
        buf[p++] = 2;
        p += put_uleb128(buf + p, (uint64_t)(text_size - cur_addr));
    }
    buf[p++] = 0; buf[p++] = 1; buf[p++] = 1; /* DW_LNE_end_sequence */

    uint32_t unit_len = (uint32_t)(p - 4);
    memcpy(buf, &unit_len, 4);
    *out_len = p;
    return buf;
}

bool lat_write_elf64_multi(const char *out_path, const LatElfObject *obj) {
    /*
     * Keep exact 8-section layout when bss_size == 0 && line_count == 0
     * so stage0/stage1/stage2 bootstrap objects remain bit-for-bit identical.
     */
    const bool has_bss = (obj->bss_size > 0);
    const bool has_dbg = (obj->line_count > 0 && obj->lines != NULL);
    const bool extended = has_bss || has_dbg;

    static const char shstrtab_base[] =
        "\0"
        ".text\0"
        ".rodata\0"
        ".rela.text\0"
        ".symtab\0"
        ".strtab\0"
        ".shstrtab\0"
        ".note.GNU-stack\0";
    static const char shstrtab_ext[] =
        "\0"
        ".text\0"
        ".rodata\0"
        ".rela.text\0"
        ".symtab\0"
        ".strtab\0"
        ".shstrtab\0"
        ".note.GNU-stack\0"
        ".bss\0"
        ".debug_line\0";

    const char *shstrtab = extended ? shstrtab_ext : shstrtab_base;
    const size_t shstrtab_sz = extended ? sizeof(shstrtab_ext) : sizeof(shstrtab_base);

    const uint32_t sh_text_off     = 1;
    const uint32_t sh_rodata_off   = 7;
    const uint32_t sh_rela_off     = 15;
    const uint32_t sh_symtab_off   = 26;
    const uint32_t sh_strtab_off   = 34;
    const uint32_t sh_shstrtab_off = 42;
    const uint32_t sh_gnustack_off = 52;
    const uint32_t sh_bss_off      = 68;
    const uint32_t sh_dbgline_off  = 73;

    enum {
        SEC_TEXT     = 1,
        SEC_RODATA   = 2,
        SEC_RELA     = 3,
        SEC_SYMTAB   = 4,
        SEC_STRTAB   = 5,
        SEC_SHSTRTAB = 6,
        SEC_GNUSTACK = 7,
        SEC_BSS      = 8,
        SEC_DBGLINE  = 9,
    };
    const int num_sections = has_dbg ? 10 : (has_bss ? 9 : 8);
    const int first_global_sym = extended ? 3 : 2;

    uint8_t *dbg_buf = NULL;
    size_t dbg_sz = 0;
    if (has_dbg) {
        dbg_buf = build_dwarf_debug_line(obj->source_file, obj->lines, obj->line_count,
                                         obj->text_size, &dbg_sz);
    }

    size_t strtab_cap = 256;
    for (int i = 0; i < obj->func_count; i++) {
        strtab_cap += strlen(obj->funcs[i].name) + 1;
    }
    char *strtab = (char *)calloc(1, strtab_cap);
    if (!strtab) { free(dbg_buf); return false; }
    size_t strtab_len = 1;

    int num_syms = first_global_sym + obj->func_count;
    Elf64_Sym *syms = (Elf64_Sym *)calloc((size_t)num_syms, sizeof(Elf64_Sym));
    if (!syms) { free(strtab); free(dbg_buf); return false; }

    syms[1].st_info  = ELF64_ST_INFO(STB_LOCAL, STT_SECTION);
    syms[1].st_shndx = SEC_RODATA;
    if (extended) {
        syms[2].st_info  = ELF64_ST_INFO(STB_LOCAL, STT_SECTION);
        syms[2].st_shndx = SEC_BSS;
    }

    for (int i = 0; i < obj->func_count; i++) {
        const LatElfFunc *fn = &obj->funcs[i];
        Elf64_Sym *s = &syms[first_global_sym + i];
        s->st_name = (Elf64_Word)strtab_len;
        size_t nlen = strlen(fn->name);
        memcpy(strtab + strtab_len, fn->name, nlen + 1);
        strtab_len += nlen + 1;

        if (fn->is_extern) {
            s->st_info  = ELF64_ST_INFO(STB_GLOBAL, STT_NOTYPE);
            s->st_shndx = SHN_UNDEF;
            s->st_value = 0;
            s->st_size  = 0;
        } else {
            s->st_info  = ELF64_ST_INFO(STB_GLOBAL, STT_FUNC);
            s->st_shndx = SEC_TEXT;
            s->st_value = (Elf64_Addr)fn->offset;
            s->st_size  = (Elf64_Xword)fn->size;
        }
    }

    size_t rela_size = (size_t)obj->reloc_count * sizeof(Elf64_Rela);
    Elf64_Rela *relas = NULL;
    if (obj->reloc_count > 0) {
        relas = (Elf64_Rela *)calloc((size_t)obj->reloc_count, sizeof(Elf64_Rela));
        if (!relas) { free(syms); free(strtab); free(dbg_buf); return false; }
        for (int i = 0; i < obj->reloc_count; i++) {
            const LatElfReloc *r = &obj->relocs[i];
            uint32_t sym_idx;
            if (r->sym_index == -1) sym_idx = 1u;
            else if (r->sym_index == -2) sym_idx = 2u;
            else sym_idx = (uint32_t)(first_global_sym + r->sym_index);
            relas[i].r_offset = (Elf64_Addr)r->text_offset;
            relas[i].r_info   = ELF64_R_INFO(sym_idx, r->r_type);
            relas[i].r_addend = (Elf64_Sxword)r->addend;
        }
    }

    size_t rodata_sz = obj->rodata_size > 0 ? obj->rodata_size : 1;
    size_t symtab_sz = (size_t)num_syms * sizeof(Elf64_Sym);

    size_t text_off     = align_up(sizeof(Elf64_Ehdr), 16);
    size_t rodata_off   = align_up(text_off + obj->text_size, 16);
    size_t rela_off     = align_up(rodata_off + rodata_sz, 8);
    size_t symtab_off   = align_up(rela_off + rela_size, 8);
    size_t strtab_off   = symtab_off + symtab_sz;
    size_t shstrtab_off = strtab_off + strtab_len;
    size_t dbgline_off  = shstrtab_off + shstrtab_sz;
    size_t shdr_off     = align_up(dbgline_off + dbg_sz, 8);

    Elf64_Ehdr ehdr;
    memset(&ehdr, 0, sizeof(ehdr));
    memcpy(ehdr.e_ident, ELFMAG, SELFMAG);
    ehdr.e_ident[EI_CLASS]   = ELFCLASS64;
    ehdr.e_ident[EI_DATA]    = ELFDATA2LSB;
    ehdr.e_ident[EI_VERSION] = EV_CURRENT;
    ehdr.e_type      = ET_REL;
    ehdr.e_machine   = obj->e_machine ? obj->e_machine : EM_X86_64;
    ehdr.e_version   = EV_CURRENT;
    ehdr.e_shoff     = (Elf64_Off)shdr_off;
    ehdr.e_ehsize    = sizeof(Elf64_Ehdr);
    ehdr.e_shentsize = sizeof(Elf64_Shdr);
    ehdr.e_shnum     = (Elf64_Half)num_sections;
    ehdr.e_shstrndx  = SEC_SHSTRTAB;

    Elf64_Shdr shdrs[10];
    memset(shdrs, 0, sizeof(shdrs));

    shdrs[SEC_TEXT].sh_name      = sh_text_off;
    shdrs[SEC_TEXT].sh_type      = SHT_PROGBITS;
    shdrs[SEC_TEXT].sh_flags     = SHF_ALLOC | SHF_EXECINSTR;
    shdrs[SEC_TEXT].sh_offset    = (Elf64_Off)text_off;
    shdrs[SEC_TEXT].sh_size      = (Elf64_Xword)obj->text_size;
    shdrs[SEC_TEXT].sh_addralign = 16;

    shdrs[SEC_RODATA].sh_name      = sh_rodata_off;
    shdrs[SEC_RODATA].sh_type      = SHT_PROGBITS;
    shdrs[SEC_RODATA].sh_flags     = SHF_ALLOC;
    shdrs[SEC_RODATA].sh_offset    = (Elf64_Off)rodata_off;
    shdrs[SEC_RODATA].sh_size      = (Elf64_Xword)rodata_sz;
    shdrs[SEC_RODATA].sh_addralign = 16;

    shdrs[SEC_RELA].sh_name      = sh_rela_off;
    shdrs[SEC_RELA].sh_type      = SHT_RELA;
    shdrs[SEC_RELA].sh_offset    = (Elf64_Off)rela_off;
    shdrs[SEC_RELA].sh_size      = (Elf64_Xword)rela_size;
    shdrs[SEC_RELA].sh_link      = SEC_SYMTAB;
    shdrs[SEC_RELA].sh_info      = SEC_TEXT;
    shdrs[SEC_RELA].sh_addralign = 8;
    shdrs[SEC_RELA].sh_entsize   = sizeof(Elf64_Rela);

    shdrs[SEC_SYMTAB].sh_name      = sh_symtab_off;
    shdrs[SEC_SYMTAB].sh_type      = SHT_SYMTAB;
    shdrs[SEC_SYMTAB].sh_offset    = (Elf64_Off)symtab_off;
    shdrs[SEC_SYMTAB].sh_size      = (Elf64_Xword)symtab_sz;
    shdrs[SEC_SYMTAB].sh_link      = SEC_STRTAB;
    shdrs[SEC_SYMTAB].sh_info      = (Elf64_Word)first_global_sym;
    shdrs[SEC_SYMTAB].sh_addralign = 8;
    shdrs[SEC_SYMTAB].sh_entsize   = sizeof(Elf64_Sym);

    shdrs[SEC_STRTAB].sh_name      = sh_strtab_off;
    shdrs[SEC_STRTAB].sh_type      = SHT_STRTAB;
    shdrs[SEC_STRTAB].sh_offset    = (Elf64_Off)strtab_off;
    shdrs[SEC_STRTAB].sh_size      = (Elf64_Xword)strtab_len;
    shdrs[SEC_STRTAB].sh_addralign = 1;

    shdrs[SEC_SHSTRTAB].sh_name      = sh_shstrtab_off;
    shdrs[SEC_SHSTRTAB].sh_type      = SHT_STRTAB;
    shdrs[SEC_SHSTRTAB].sh_offset    = (Elf64_Off)shstrtab_off;
    shdrs[SEC_SHSTRTAB].sh_size      = (Elf64_Xword)shstrtab_sz;
    shdrs[SEC_SHSTRTAB].sh_addralign = 1;

    shdrs[SEC_GNUSTACK].sh_name      = sh_gnustack_off;
    shdrs[SEC_GNUSTACK].sh_type      = SHT_PROGBITS;
    shdrs[SEC_GNUSTACK].sh_offset    = (Elf64_Off)shdr_off;
    shdrs[SEC_GNUSTACK].sh_size      = 0;
    shdrs[SEC_GNUSTACK].sh_addralign = 1;

    if (extended) {
        shdrs[SEC_BSS].sh_name      = sh_bss_off;
        shdrs[SEC_BSS].sh_type      = SHT_NOBITS;
        shdrs[SEC_BSS].sh_flags     = SHF_ALLOC | SHF_WRITE;
        shdrs[SEC_BSS].sh_offset    = (Elf64_Off)shdr_off;
        shdrs[SEC_BSS].sh_size      = (Elf64_Xword)obj->bss_size;
        shdrs[SEC_BSS].sh_addralign = (Elf64_Xword)(obj->bss_align > 16 ? obj->bss_align : 16);
    }
    if (has_dbg) {
        shdrs[SEC_DBGLINE].sh_name      = sh_dbgline_off;
        shdrs[SEC_DBGLINE].sh_type      = SHT_PROGBITS;
        shdrs[SEC_DBGLINE].sh_offset    = (Elf64_Off)dbgline_off;
        shdrs[SEC_DBGLINE].sh_size      = (Elf64_Xword)dbg_sz;
        shdrs[SEC_DBGLINE].sh_addralign = 1;
    }

    size_t shdrs_bytes = (size_t)num_sections * sizeof(Elf64_Shdr);
    size_t total_size = shdr_off + shdrs_bytes;
    uint8_t *filebuf = (uint8_t *)calloc(1, total_size);
    if (!filebuf) {
        free(relas); free(syms); free(strtab); free(dbg_buf);
        return false;
    }

    memcpy(filebuf, &ehdr, sizeof(ehdr));
    if (obj->text_size > 0) memcpy(filebuf + text_off, obj->text, obj->text_size);
    if (obj->rodata_size > 0) memcpy(filebuf + rodata_off, obj->rodata, obj->rodata_size);
    if (rela_size > 0) memcpy(filebuf + rela_off, relas, rela_size);
    memcpy(filebuf + symtab_off, syms, symtab_sz);
    memcpy(filebuf + strtab_off, strtab, strtab_len);
    memcpy(filebuf + shstrtab_off, shstrtab, shstrtab_sz);
    if (dbg_sz > 0) memcpy(filebuf + dbgline_off, dbg_buf, dbg_sz);
    memcpy(filebuf + shdr_off, shdrs, shdrs_bytes);

    FILE *f = fopen(out_path, "wb");
    bool ok = false;
    if (f) {
        ok = (fwrite(filebuf, 1, total_size, f) == total_size);
        fclose(f);
    }

    free(filebuf); free(relas); free(syms); free(strtab); free(dbg_buf);
    return ok;
}

/*
 * Built-In Direct Linux x86-64 ELF64 Executable Linker (ET_EXEC, zero gcc/ld/libc!)
 *
 * Resolves all internal function & .rodata/.bss relocations in-memory and writes
 * a standalone executable Linux binary with a 16-byte `_start` stub that calls
 * `entry_name` and exits via Linux `sys_exit` (syscall 60).
 */
bool lat_write_elf64_exe(const char *out_path, const LatElfObject *obj,
                         const char *entry_name) {
    int entry_idx = -1;
    for (int i = 0; i < obj->func_count; i++) {
        if (!obj->funcs[i].is_extern && strcmp(obj->funcs[i].name, entry_name) == 0) {
            entry_idx = i;
            break;
        }
    }
    if (entry_idx < 0) {
        fprintf(stderr, "direct-elf error: entry function '%s' not defined\n", entry_name);
        return false;
    }

    const uint64_t BASE_VADDR = 0x400000ULL;
    const size_t HDR_SIZE = sizeof(Elf64_Ehdr) + 2 * sizeof(Elf64_Phdr);
    const size_t STUB_OFF = align_up(HDR_SIZE, 16);
    /* _start stub (16 bytes): call entry; mov edi, eax; mov eax, 60; syscall */
    const size_t STUB_LEN = 16;
    const size_t TEXT_OFF = STUB_OFF + STUB_LEN;
    const size_t RODATA_OFF = align_up(TEXT_OFF + obj->text_size, 16);
    const size_t FILESZ = RODATA_OFF + (obj->rodata_size > 0 ? obj->rodata_size : 1);
    const size_t BSS_OFF = align_up(FILESZ, 16);
    const size_t MEMSZ = BSS_OFF + obj->bss_size;

    uint8_t *buf = (uint8_t *)calloc(1, FILESZ);
    if (!buf) return false;

    /* Copy .text & .rodata */
    if (obj->text_size > 0) memcpy(buf + TEXT_OFF, obj->text, obj->text_size);
    if (obj->rodata_size > 0) memcpy(buf + RODATA_OFF, obj->rodata, obj->rodata_size);

    /* Emit _start stub */
    uint8_t *st = buf + STUB_OFF;
    uint64_t entry_vaddr = BASE_VADDR + TEXT_OFF + obj->funcs[entry_idx].offset;
    uint64_t call_next_vaddr = BASE_VADDR + STUB_OFF + 5;
    int32_t entry_rel = (int32_t)(entry_vaddr - call_next_vaddr);
    st[0] = 0xE8; memcpy(st + 1, &entry_rel, 4); /* call main */
    st[5] = 0x89; st[6] = 0xC7;                  /* mov edi, eax */
    st[7] = 0xB8; st[8] = 60; st[9] = 0; st[10] = 0; st[11] = 0; /* mov eax, 60 */
    st[12] = 0x0F; st[13] = 0x05;                /* syscall */
    st[14] = 0x90; st[15] = 0x90;

    /* Resolve all relocations directly in-memory */
    for (int i = 0; i < obj->reloc_count; i++) {
        const LatElfReloc *r = &obj->relocs[i];
        uint64_t target_vaddr = 0;
        if (r->sym_index == -1) {
            target_vaddr = BASE_VADDR + RODATA_OFF;
        } else if (r->sym_index == -2) {
            target_vaddr = BASE_VADDR + BSS_OFF;
        } else {
            if (obj->funcs[r->sym_index].is_extern) {
                fprintf(stderr, "direct-elf error: unresolved extern symbol '%s'\n",
                        obj->funcs[r->sym_index].name);
                free(buf);
                return false;
            }
            target_vaddr = BASE_VADDR + TEXT_OFF + obj->funcs[r->sym_index].offset;
        }
        uint64_t patch_vaddr = BASE_VADDR + TEXT_OFF + r->text_offset;
        int32_t disp = (int32_t)((int64_t)target_vaddr + r->addend - (int64_t)patch_vaddr);
        memcpy(buf + TEXT_OFF + r->text_offset, &disp, 4);
    }

    /* ELF64 Executable Header */
    Elf64_Ehdr ehdr;
    memset(&ehdr, 0, sizeof(ehdr));
    memcpy(ehdr.e_ident, ELFMAG, SELFMAG);
    ehdr.e_ident[EI_CLASS]   = ELFCLASS64;
    ehdr.e_ident[EI_DATA]    = ELFDATA2LSB;
    ehdr.e_ident[EI_VERSION] = EV_CURRENT;
    ehdr.e_type      = ET_EXEC;
    ehdr.e_machine   = EM_X86_64;
    ehdr.e_version   = EV_CURRENT;
    ehdr.e_entry     = BASE_VADDR + STUB_OFF;
    ehdr.e_phoff     = sizeof(Elf64_Ehdr);
    ehdr.e_ehsize    = sizeof(Elf64_Ehdr);
    ehdr.e_phentsize = sizeof(Elf64_Phdr);
    ehdr.e_phnum     = 2;

    /* Program Header 0: PT_LOAD (RWX for simplicity in tiny standalone binary) */
    Elf64_Phdr phdrs[2];
    memset(phdrs, 0, sizeof(phdrs));
    phdrs[0].p_type   = PT_LOAD;
    phdrs[0].p_flags  = PF_R | PF_W | PF_X;
    phdrs[0].p_offset = 0;
    phdrs[0].p_vaddr  = BASE_VADDR;
    phdrs[0].p_paddr  = BASE_VADDR;
    phdrs[0].p_filesz = FILESZ;
    phdrs[0].p_memsz  = MEMSZ;
    phdrs[0].p_align  = 0x1000;

    /* Program Header 1: PT_GNU_STACK (non-executable stack) */
    phdrs[1].p_type   = PT_GNU_STACK;
    phdrs[1].p_flags  = PF_R | PF_W;

    memcpy(buf, &ehdr, sizeof(ehdr));
    memcpy(buf + sizeof(ehdr), phdrs, sizeof(phdrs));

    FILE *f = fopen(out_path, "wb");
    bool ok = false;
    if (f) {
        ok = (fwrite(buf, 1, FILESZ, f) == FILESZ);
        fclose(f);
        if (ok) chmod(out_path, 0755);
    }
    free(buf);
    return ok;
}

bool lat_write_elf64_object(const char *out_path, const char *symbol_name,
                            const uint8_t *code, size_t code_size) {
    LatElfFunc fn;
    memset(&fn, 0, sizeof(fn));
    size_t len = strlen(symbol_name);
    if (len >= sizeof(fn.name)) len = sizeof(fn.name) - 1;
    memcpy(fn.name, symbol_name, len);
    fn.offset = 0;
    fn.size = code_size;
    fn.is_extern = false;

    LatElfObject obj;
    memset(&obj, 0, sizeof(obj));
    obj.text = code;
    obj.text_size = code_size;
    obj.funcs = &fn;
    obj.func_count = 1;
    return lat_write_elf64_multi(out_path, &obj);
}

bool lat_write_elf64_object_arm64(const char *out_path, const char *symbol_name,
                                  const uint8_t *code, size_t code_size) {
    LatElfFunc fn;
    memset(&fn, 0, sizeof(fn));
    size_t len = strlen(symbol_name);
    if (len >= sizeof(fn.name)) len = sizeof(fn.name) - 1;
    memcpy(fn.name, symbol_name, len);
    fn.offset = 0;
    fn.size = code_size;
    fn.is_extern = false;

    LatElfObject obj;
    memset(&obj, 0, sizeof(obj));
    obj.text = code;
    obj.text_size = code_size;
    obj.funcs = &fn;
    obj.func_count = 1;
    obj.e_machine = EM_AARCH64;
    return lat_write_elf64_multi(out_path, &obj);
}
