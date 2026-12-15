/* Build two small ELF objects in the layout used by compiler-self/object.jud. */
#include <stdio.h>
#include "../runtime/selfhost_coff.c"

static void section(uint8_t *header, unsigned type, unsigned offset,
                    unsigned size, unsigned link, unsigned info, unsigned entry_size) {
    coff_write(header + 4, 4, type);
    coff_write(header + 24, 8, offset);
    coff_write(header + 32, 8, size);
    coff_write(header + 40, 4, link);
    coff_write(header + 44, 4, info);
    coff_write(header + 56, 8, entry_size);
}

static int fixture(const char *path, const uint8_t *code, size_t code_size,
                   const char *names, size_t names_size, unsigned calls) {
    uint8_t elf[704] = "\177ELF\2\1\1";
    coff_write(elf + 16, 2, 1);
    coff_write(elf + 18, 2, 62);
    coff_write(elf + 40, 8, 320);
    coff_write(elf + 58, 2, 64);
    coff_write(elf + 60, 2, calls ? 6 : 5);
    section(elf + 384, 1, 64, (unsigned)code_size, 0, 0, 0);
    coff_write(elf + 392, 8, 6);
    section(elf + 448, 3, 96, 1, 0, 0, 0);
    section(elf + 512, 3, 97, (unsigned)names_size, 0, 0, 0);
    section(elf + 576, 2, 144, (3 + calls) * 24, 3, 2, 24);
    memcpy(elf + 64, code, code_size);
    memcpy(elf + 97, names, names_size);
    elf[172] = 3;
    elf[174] = 1;
    elf[192] = 1;
    elf[196] = 0x12;
    elf[198] = 1;
    if (calls) {
        section(elf + 640, 4, 264, calls * 24, 4, 1, 24);
        unsigned name = (unsigned)strlen(names + 1) + 2;
        for (unsigned i = 0; i < calls; ++i) {
            uint8_t *symbol = elf + 216 + i * 24;
            uint8_t *rela = elf + 264 + i * 24;
            coff_write(symbol, 4, name);
            symbol[4] = 0x10;
            name += (unsigned)strlen(names + name) + 1;
            coff_write(rela, 8, 5 + i * 5);
            coff_write(rela + 8, 8, ((uint64_t)(3 + i) << 32) | 4);
            /* The first call skips the helper's initial int3 byte. */
            coff_write(rela + 16, 8, i == 0 ? UINT64_MAX - 2 : UINT64_MAX - 3);
        }
    }
    size_t length;
    uint8_t *object = selfhost_elf_to_coff(elf, sizeof(elf), &length);
    if (!object) return 1;
    FILE *out = fopen(path, "wb");
    int ok = out && fwrite(object, 1, length, out) == length;
    if (out && fclose(out)) ok = 0;
    free(object);
    /* Truncation must fail even when the section table starts inside the file. */
    object = selfhost_elf_to_coff(elf, 350, &length);
    if (object) {
        free(object);
        return 1;
    }
    return !ok;
}

int main(int argc, char **argv) {
    if (argc != 3) return 1;
    /* sub rsp,40; call helper; call native_increment; add rsp,40; ret */
    const uint8_t entry[] = {0x48, 0x83, 0xec, 40, 0xe8, 0, 0, 0, 0, 0xe8,
                             0, 0, 0, 0, 0x48, 0x83, 0xc4, 40, 0xc3};
    /* int3; mov ecx,41; ret */
    const uint8_t helper[] = {0xcc, 0xb9, 41, 0, 0, 0, 0xc3};
    const char entry_names[] = "\0judecca_entry\0judecca_helper\0native_increment";
    const char helper_names[] = "\0judecca_helper";
    return fixture(argv[1], entry, sizeof(entry), entry_names, sizeof(entry_names), 2) ||
           fixture(argv[2], helper, sizeof(helper), helper_names, sizeof(helper_names), 0);
}
