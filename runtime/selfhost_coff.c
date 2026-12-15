/* Translate the self compiler's single-text-section ELF objects to AMD64 COFF.
 * The Judecca emitter and its internal call convention are shared by both hosts.
 */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static uint64_t coff_read(const uint8_t *p, unsigned width) {
    uint64_t value = 0;
    for (unsigned i = 0; i < width; ++i) value |= (uint64_t)p[i] << (8 * i);
    return value;
}

static void coff_write(uint8_t *p, unsigned width, uint64_t value) {
    for (unsigned i = 0; i < width; ++i) p[i] = (uint8_t)(value >> (8 * i));
}

static const uint8_t *coff_slice(const uint8_t *data, size_t size, uint64_t offset,
                                 uint64_t length) {
    if (offset > size || length > size - offset) return NULL;
    return data + (size_t)offset;
}

static const uint8_t *coff_elf_section(const uint8_t *data, size_t size,
                                       const uint8_t *header, uint64_t *length) {
    *length = coff_read(header + 32, 8);
    return coff_slice(data, size, coff_read(header + 24, 8), *length);
}

static uint8_t *selfhost_elf_to_coff(const uint8_t *elf, size_t size, size_t *out_size) {
    if (size < 64 || memcmp(elf, "\177ELF\2\1\1", 7) ||
        coff_read(elf + 16, 2) != 1 || coff_read(elf + 18, 2) != 62 ||
        coff_read(elf + 58, 2) != 64) return NULL;

    unsigned section_count = (unsigned)coff_read(elf + 60, 2);
    const uint8_t *sections = coff_slice(elf, size, coff_read(elf + 40, 8),
                                         section_count * 64u);
    if (!sections || section_count < 4) return NULL;
    const uint8_t *symbol_header = NULL, *rela_header = NULL;
    for (unsigned i = 2; i < section_count; ++i) {
        const uint8_t *header = sections + i * 64u;
        uint64_t type = coff_read(header + 4, 4);
        if (type == 2 && !symbol_header) symbol_header = header;
        else if (type == 4 && !rela_header) rela_header = header;
        else if (type != 3) return NULL;
    }
    if (!symbol_header || coff_read(sections + 68, 4) != 1 ||
        coff_read(sections + 72, 8) != 6 || coff_read(symbol_header + 56, 8) != 24) return NULL;
    uint64_t string_index = coff_read(symbol_header + 40, 4);
    if (string_index >= section_count ||
        coff_read(sections + string_index * 64 + 4, 4) != 3) return NULL;

    uint64_t text_size, symbol_size, string_size, rela_size = 0;
    const uint8_t *code = coff_elf_section(elf, size, sections + 64, &text_size);
    const uint8_t *symbols = coff_elf_section(elf, size, symbol_header, &symbol_size);
    const uint8_t *strings = coff_elf_section(elf, size, sections + string_index * 64, &string_size);
    if (!code || !symbols || !strings || symbol_size < 24 || symbol_size % 24) return NULL;
    const uint8_t *relocs = NULL;
    if (rela_header) {
        if (coff_read(rela_header + 40, 4) != (uint64_t)(symbol_header - sections) / 64 ||
            coff_read(rela_header + 44, 4) != 1 || coff_read(rela_header + 56, 8) != 24)
            return NULL;
        relocs = coff_elf_section(elf, size, rela_header, &rela_size);
        if (!relocs || rela_size % 24 || rela_size / 24 >= UINT16_MAX) return NULL;
    }

    uint64_t symbol_count = symbol_size / 24 - 1; /* Skip ELF's null symbol. */
    uint64_t reloc_count = rela_size / 24;
    if (text_size > UINT32_MAX || symbol_size > UINT32_MAX || string_size > UINT32_MAX) return NULL;
    uint64_t reloc_offset = 60 + text_size;
    uint64_t symbol_offset = reloc_offset + reloc_count * 10;
    uint64_t string_offset = symbol_offset + symbol_count * 18;
    uint64_t total = string_offset + 4 + string_size;
    if (total > UINT32_MAX || total > SIZE_MAX) return NULL;
    uint8_t *coff = calloc(1, (size_t)total);
    if (!coff) return NULL;

    coff_write(coff, 2, 0x8664);
    coff_write(coff + 2, 2, 1);
    coff_write(coff + 8, 4, symbol_offset);
    coff_write(coff + 12, 4, symbol_count);
    memcpy(coff + 20, ".text", 5);
    coff_write(coff + 36, 4, text_size);
    coff_write(coff + 40, 4, 60);
    if (reloc_count) coff_write(coff + 44, 4, reloc_offset);
    coff_write(coff + 52, 2, reloc_count);
    coff_write(coff + 56, 4, 0x60100020); /* Code, read, execute, byte alignment. */
    memcpy(coff + 60, code, (size_t)text_size);
    coff_write(coff + string_offset, 4, 4 + string_size);
    memcpy(coff + string_offset + 4, strings, (size_t)string_size);

    for (uint64_t i = 0; i < symbol_count; ++i) {
        const uint8_t *src = symbols + (i + 1) * 24;
        uint8_t *dst = coff + symbol_offset + i * 18;
        uint64_t name = coff_read(src, 4);
        uint64_t section = coff_read(src + 6, 2);
        uint64_t value = coff_read(src + 8, 8);
        unsigned binding = src[4] >> 4, type = src[4] & 15;
        if (section > 1 || value > text_size || binding > 1 ||
            (type != 0 && type != 2 && type != 3)) goto invalid;
        if (type == 3 && section == 1) {
            memcpy(dst, ".text", 5);
        } else {
            if (name >= string_size || !strings[name] ||
                !memchr(strings + name, 0, (size_t)(string_size - name))) goto invalid;
            coff_write(dst + 4, 4, name + 4);
        }
        coff_write(dst + 8, 4, value);
        coff_write(dst + 12, 2, section);
        coff_write(dst + 14, 2, type == 2 ? 0x20 : 0);
        dst[16] = binding ? 2 : 3;
    }

    for (uint64_t i = 0; i < reloc_count; ++i) {
        const uint8_t *src = relocs + i * 24;
        uint8_t *dst = coff + reloc_offset + i * 10;
        uint64_t site = coff_read(src, 8);
        uint64_t symbol = coff_read(src + 12, 4);
        uint64_t type = coff_read(src + 8, 4);
        /* ELF uses S + A - P. COFF uses S + A - (P + 4). */
        uint64_t addend = coff_read(src + 16, 8) + 4;
        if (site > text_size || text_size - site < 4 ||
            !symbol || symbol > symbol_count || (type != 2 && type != 4) ||
            (addend > INT32_MAX && addend < UINT64_MAX - INT32_MAX)) goto invalid;
        coff_write(coff + 60 + site, 4, addend);
        coff_write(dst, 4, site);
        coff_write(dst + 4, 4, symbol - 1);
        coff_write(dst + 8, 2, 4); /* IMAGE_REL_AMD64_REL32 */
    }
    *out_size = (size_t)total;
    return coff;

invalid:
    free(coff);
    return NULL;
}
