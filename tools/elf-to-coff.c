#include <stdio.h>
#include "../runtime/selfhost_coff.c"

int main(int argc, char **argv) {
    if (argc != 3) {
        fprintf(stderr, "usage: elf-to-coff input.o output.obj\n");
        return 2;
    }
    FILE *input = fopen(argv[1], "rb");
    if (!input) {
        perror(argv[1]);
        return 1;
    }
    /* Compiler units fit in a 16-bit byte buffer. */
    uint8_t elf[65536];
    size_t size = fread(elf, 1, sizeof(elf), input);
    int failed = ferror(input) || size == sizeof(elf);
    fclose(input);
    size_t coff_size;
    uint8_t *coff = failed ? NULL : selfhost_elf_to_coff(elf, size, &coff_size);
    if (!coff) {
        fprintf(stderr, "unsupported or invalid Judecca object: %s\n", argv[1]);
        return 1;
    }
    FILE *output = fopen(argv[2], "wb");
    if (!output) {
        perror(argv[2]);
        free(coff);
        return 1;
    }
    failed = fwrite(coff, 1, coff_size, output) != coff_size;
    if (fclose(output) != 0) failed = 1;
    free(coff);
    return failed;
}
