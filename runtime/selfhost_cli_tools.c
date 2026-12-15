/*
 * JUDECCA self-hosted developer CLI tools & Rust-free standalone self-rebuild.
 *
 * Included by runtime/selfhost_driver.c (inside #ifndef JUDECCA_RUNTIME_ONLY).
 * Implements:
 *   - version / --version / -V
 *   - check <file> [--json]
 *   - fmt <file> [-w|--write]
 *   - init <dir>
 *   - selfc build-standalone <output> [--self-dir <dir>] [--driver-c <file>] [--work-dir <dir>]
 */

#include <dirent.h>

#define JUDECCA_SELFHOST_VERSION "1.2.5"

/* Weak symbols from compiler-self/fir_cli_tools_self.jud */
extern void judecca_fn_cli_fmt_jds(void) __attribute__((weak));
extern void judecca_fn_cli_json_escape(void) __attribute__((weak));
extern void judecca_fn_cli_diag_ok_json(void) __attribute__((weak));
extern void judecca_fn_cli_diag_err_json(void) __attribute__((weak));

static int cli_mkdir_p(const char *path) {
    char tmp[4096];
    size_t len = strlen(path);
    if (len == 0 || len >= sizeof(tmp)) return -1;
    memcpy(tmp, path, len + 1);
    char *start = tmp + 1;
#ifdef _WIN32
    for (char *p = tmp; *p; ++p) if (*p == '\\') *p = '/';
    if (len >= 3 && tmp[1] == ':' && tmp[2] == '/') start = tmp + 3;
    if (tmp[0] == '/' && tmp[1] == '/') {
        char *server = strchr(tmp + 2, '/');
        char *share = server ? strchr(server + 1, '/') : NULL;
        if (!share) return 0;
        start = share + 1;
    }
#endif
    for (char *p = start; *p; p++) {
        if (*p == '/') {
            *p = '\0';
            if (mkdir(tmp, 0755) != 0 && errno != EEXIST) return -1;
            *p = '/';
        }
    }
    if (mkdir(tmp, 0755) != 0 && errno != EEXIST) return -1;
    return 0;
}

static int cli_ensure_parent_dir(const char *file_path) {
    const char *slash = strrchr(file_path, '/');
#ifdef _WIN32
    const char *backslash = strrchr(file_path, '\\');
    if (backslash && (!slash || backslash > slash)) slash = backslash;
    if (slash && slash == file_path + 2 && file_path[1] == ':') return 0;
#endif
    if (!slash || slash == file_path) return 0;
    size_t n = (size_t)(slash - file_path);
    if (n >= 4096) return -1;
    char dir[4096];
    memcpy(dir, file_path, n);
    dir[n] = '\0';
    return cli_mkdir_p(dir);
}

static void cli_rm_rf(const char *path) {
    struct stat st;
    if (lstat(path, &st) != 0) return;
    if (S_ISDIR(st.st_mode)) {
        DIR *d = opendir(path);
        if (d) {
            struct dirent *ent;
            while ((ent = readdir(d)) != NULL) {
                if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0) continue;
                char child[4608];
                snprintf(child, sizeof(child), "%s/%s", path, ent->d_name);
                cli_rm_rf(child);
            }
            closedir(d);
        }
        rmdir(path);
    } else {
#ifdef _WIN32
        win_remove_tree_leaf(path);
#else
        unlink(path);
#endif
    }
}

static uint64_t cli_fnv1a_64(const uint8_t *data, size_t len) {
    uint64_t h = 0xcbf29ce484222325ULL;
    for (size_t i = 0; i < len; i++) {
        h ^= (uint64_t)data[i];
        h *= 0x100000001b3ULL;
    }
    return h;
}

/* Heuristic 1-based (line, col) scanner for syntax diagnostics when compilation fails. */
static void cli_locate_syntax_error(
    const uint8_t *src,
    size_t len,
    uint16_t *out_line,
    uint16_t *out_col
) {
    uint16_t line = 1;
    uint16_t col = 1;
    int brace_depth = 0;
    int paren_depth = 0;
    uint16_t last_open_brace_line = 1, last_open_brace_col = 1;
    uint16_t last_open_paren_line = 1, last_open_paren_col = 1;
    int in_str = 0;
    int in_comment = 0;

    for (size_t i = 0; i < len; i++) {
        uint8_t c = src[i];
        if (c == '\n') {
            in_comment = 0;
            line++;
            col = 1;
            continue;
        }
        if (in_comment) {
            col++;
            continue;
        }
        if (in_str) {
            if (c == '\\' && i + 1 < len) {
                i++;
                col += 2;
                continue;
            }
            if (c == '"') in_str = 0;
            col++;
            continue;
        }
        if (c == '"') {
            in_str = 1;
        } else if (c == '/' && i + 1 < len && src[i + 1] == '/') {
            in_comment = 1;
        } else if (c == '{') {
            brace_depth++;
            last_open_brace_line = line;
            last_open_brace_col = col;
        } else if (c == '}') {
            if (brace_depth == 0) {
                *out_line = line;
                *out_col = col;
                return;
            }
            brace_depth--;
        } else if (c == '(') {
            paren_depth++;
            last_open_paren_line = line;
            last_open_paren_col = col;
        } else if (c == ')') {
            if (paren_depth == 0) {
                *out_line = line;
                *out_col = col;
                return;
            }
            paren_depth--;
        }
        col++;
    }

    if (brace_depth > 0) {
        *out_line = last_open_brace_line;
        *out_col = last_open_brace_col;
        return;
    }
    if (paren_depth > 0) {
        *out_line = last_open_paren_line;
        *out_col = last_open_paren_col;
        return;
    }
    *out_line = 1;
    *out_col = 1;
}

static size_t cli_extract_jud_functions(const uint8_t *jud, size_t jud_len, StrBuf *out_names) {
    size_t count = 0;
    size_t i = 0;
    while (i < jud_len) {
        size_t lstart = i;
        while (i < jud_len && jud[i] != '\n') i++;
        size_t lend = i;
        if (i < jud_len && jud[i] == '\n') i++;

        size_t p = lstart;
        while (p < lend && (jud[p] == ' ' || jud[p] == '\t' || jud[p] == '\r')) p++;
        if (p < lend && jud[p] == ':') {
            p++;
            size_t nstart = p;
            while (p < lend && (isalnum((unsigned char)jud[p]) || jud[p] == '_')) p++;
            size_t nlen = p - nstart;
            if (nlen > 0 && p < lend && jud[p] == '<') {
                sb_append(out_names, (const char *)(jud + nstart), nlen);
                sb_append_char(out_names, '\n');
                count++;
            }
        }
    }
    return count;
}

static void cli_emit_err_diag(
    const char *in_path,
    int json_mode,
    const char *code,
    uint16_t line,
    uint16_t col,
    const char *msg
) {
    if (!json_mode) {
        fprintf(stderr, "error[%s] %s:%u:%u: %s\n",
                code, in_path, (unsigned)line, (unsigned)col, msg);
        return;
    }
    if (judecca_fn_cli_diag_err_json != NULL) {
        NativeMemoryContext ctx;
        ctx_init(&ctx);
        uint64_t h_code = ctx_alloc_bytes(&ctx, (const uint8_t *)code, strlen(code));
        uint64_t h_msg = ctx_alloc_bytes(&ctx, (const uint8_t *)msg, strlen(msg));
        if (h_code != UINT64_MAX && h_msg != UINT64_MAX) {
            JudeccaRet r = call_judecca_4(
                (void *)judecca_fn_cli_diag_err_json,
                &ctx,
                h_code,
                (uint64_t)line,
                (uint64_t)col,
                h_msg
            );
            if (r.rdx == 0) {
                MemSlot *res = ctx_resolve(&ctx, r.rax);
                if (res && res->len > 0) {
                    fwrite(res->data, 1, (size_t)res->len, stdout);
                    fputc('\n', stdout);
                    ctx_destroy(&ctx);
                    return;
                }
            }
        }
        ctx_destroy(&ctx);
    }
    printf("{\"ok\":false,\"code\":\"%s\",\"line\":%u,\"col\":%u,\"message\":\"%s\"}\n",
           code, (unsigned)line, (unsigned)col, msg);
}

static int cmd_version(void) {
    printf("judeccaFIR %s\n", JUDECCA_SELFHOST_VERSION);
    return 0;
}

static int cmd_check(const char *in_path, int json_mode) {
    size_t orig_len = 0;
    uint8_t *orig = read_entire_file(in_path, &orig_len);
    if (!orig) {
        cli_emit_err_diag(in_path, json_mode, "E4001", 1, 1, "failed to read source file");
        return json_mode ? 0 : 1;
    }

    uint8_t *jud = NULL;
    size_t jud_len = 0;
    if (judecca_fn_surface_normalize_to_jud != NULL && orig_len > 0 && orig_len < 65535) {
        if (compile_source_bytes(
                (void *)judecca_fn_surface_normalize_to_jud,
                orig, orig_len, &jud, &jud_len) != 0 || jud_len == 0) {
            uint16_t line = 1, col = 1;
            cli_locate_syntax_error(orig, orig_len, &line, &col);
            free(orig);
            free(jud);
            cli_emit_err_diag(in_path, json_mode, "E2001", line, col, "surface normalization failed");
            return json_mode ? 0 : 1;
        }
    } else {
        jud = (uint8_t *)malloc(orig_len ? orig_len : 1);
        if (!jud) {
            free(orig);
            cli_emit_err_diag(in_path, json_mode, "E6001", 1, 1, "out of memory");
            return json_mode ? 0 : 1;
        }
        if (orig_len > 0) memcpy(jud, orig, orig_len);
        jud_len = orig_len;
    }

    uint8_t *obj = NULL;
    size_t obj_len = 0;
    int rc = compile_source_bytes(
        (void *)judecca_fn_compile_program_symbol_object,
        jud, jud_len, &obj, &obj_len
    );
    if (rc != 0 || obj_len == 0) {
        uint16_t line = 1, col = 1;
        cli_locate_syntax_error(orig, orig_len, &line, &col);
        free(orig);
        free(jud);
        free(obj);
        cli_emit_err_diag(in_path, json_mode, "E2002", line, col, "compilation check failed");
        return json_mode ? 0 : 1;
    }

    StrBuf fn_names;
    sb_init(&fn_names);
    size_t fn_count = cli_extract_jud_functions(jud, jud_len, &fn_names);
    char digest_hex[17];
    snprintf(digest_hex, sizeof(digest_hex), "%016llx",
             (unsigned long long)cli_fnv1a_64(obj, obj_len));

    if (json_mode) {
        int emitted = 0;
        if (judecca_fn_cli_diag_ok_json != NULL) {
            NativeMemoryContext ctx;
            ctx_init(&ctx);
            uint64_t h_path = ctx_alloc_bytes(&ctx, (const uint8_t *)in_path, strlen(in_path));
            uint64_t h_fns = ctx_alloc_bytes(
                &ctx,
                (const uint8_t *)(fn_names.data ? fn_names.data : ""),
                fn_names.len
            );
            uint64_t h_dig = ctx_alloc_bytes(&ctx, (const uint8_t *)digest_hex, strlen(digest_hex));
            if (h_path != UINT64_MAX && h_fns != UINT64_MAX && h_dig != UINT64_MAX) {
                JudeccaRet r = call_judecca_4(
                    (void *)judecca_fn_cli_diag_ok_json,
                    &ctx,
                    h_path,
                    h_fns,
                    h_dig,
                    0
                );
                if (r.rdx == 0) {
                    MemSlot *res = ctx_resolve(&ctx, r.rax);
                    if (res && res->len > 0) {
                        fwrite(res->data, 1, (size_t)res->len, stdout);
                        fputc('\n', stdout);
                        emitted = 1;
                    }
                }
            }
            ctx_destroy(&ctx);
        }
        if (!emitted) {
            printf("{\"ok\":true,\"path\":\"%s\",\"functions\":[],\"digest\":\"%s\"}\n",
                   in_path, digest_hex);
        }
    } else {
        printf("OK %s functions=%zu digest=%s\n", in_path, fn_count, digest_hex);
    }

    free(fn_names.data);
    free(orig);
    free(jud);
    free(obj);
    return 0;
}

static int cmd_fmt(const char *in_path, int write_in_place) {
    if (judecca_fn_cli_fmt_jds == NULL) {
        fprintf(stderr, "fmt is not linked in this binary\n");
        return 1;
    }
    size_t src_len = 0;
    uint8_t *src = read_entire_file(in_path, &src_len);
    if (!src) return 1;

    uint8_t *formatted = NULL;
    size_t fmt_len = 0;
    int rc = compile_source_bytes(
        (void *)judecca_fn_cli_fmt_jds,
        src, src_len, &formatted, &fmt_len
    );
    free(src);
    if (rc != 0) {
        fprintf(stderr, "fmt failed for %s\n", in_path);
        return 1;
    }

    int status = 0;
    if (write_in_place) {
        if (write_entire_file(in_path, formatted, fmt_len) != 0) {
            status = 1;
        }
    } else {
        if (fmt_len > 0 && fwrite(formatted, 1, fmt_len, stdout) != fmt_len) {
            perror("fwrite");
            status = 1;
        }
    }
    free(formatted);
    return status;
}

static int cmd_init(const char *dir) {
    char src_dir[4096];
    char main_jds[4200];
    char manifest[4200];
    snprintf(src_dir, sizeof(src_dir), "%s/src", dir);
    snprintf(main_jds, sizeof(main_jds), "%s/src/main.jds", dir);
    snprintf(manifest, sizeof(manifest), "%s/judecca.toml", dir);

    if (cli_mkdir_p(src_dir) != 0) {
        fprintf(stderr, "failed to create project directory %s\n", src_dir);
        return 1;
    }

    static const char *STARTER_JDS =
        "word u8;\n"
        "\n"
        "fn add(a: word, b: word) -> word {\n"
        "    let sum = a + b;\n"
        "    return sum;\n"
        "}\n"
        "\n"
        "print(add(19, 23));\n";

    static const char *STARTER_TOML =
        "[package]\n"
        "name = \"judecca-app\"\n"
        "version = \"0.1.0\"\n"
        "entry = \"src/main.jds\"\n";

    if (write_entire_file(main_jds, (const uint8_t *)STARTER_JDS, strlen(STARTER_JDS)) != 0) {
        return 1;
    }
    if (write_entire_file(manifest, (const uint8_t *)STARTER_TOML, strlen(STARTER_TOML)) != 0) {
        return 1;
    }

    printf("Initialized Judecca FIR project in %s\n", dir);
    return 0;
}

static int cli_files_identical(const char *path_a, const char *path_b, size_t *out_size) {
    size_t len_a = 0, len_b = 0;
    uint8_t *a = read_entire_file(path_a, &len_a);
    uint8_t *b = read_entire_file(path_b, &len_b);
    if (!a || !b) {
        free(a);
        free(b);
        return 0;
    }
    int eq = (len_a == len_b) && (len_a == 0 || memcmp(a, b, len_a) == 0);
    if (out_size) *out_size = len_a;
    free(a);
    free(b);
    return eq;
}

static int cli_compile_extensions(const char *compiler, const char *self_dir,
                                  char *ext_dir, char *ext_o) {
    static const char *modules[] = {
        "fir_surface_5tier", "fir_forge_self", "fir_shield_self", "fir_stdlib_self",
        "fir_pe_self", "fir_cli_tools_self", "fir_pkg_self", "fir_sync_self",
        "fir_json_http_self", "fir_arm64_self"
    };
    enum { count = sizeof(modules) / sizeof(modules[0]) };
    char paths[count][4200];
    char *argv[count + 5] = {(char *)compiler, "compile-modules", ext_dir, ext_o};
    for (int i = 0; i < count; ++i) {
        snprintf(paths[i], sizeof(paths[i]), "%s/%s.jud", self_dir, modules[i]);
        argv[4 + i] = paths[i];
    }
    if (!compiler) return cmd_compile_modules(ext_dir, ext_o, count, argv + 4);
    return run_process(argv);
}

static int cmd_selfc_build_standalone(int argc, char **argv) {
    if (argc < 1) {
        fprintf(stderr,
            "Usage: judecca-selfhost selfc build-standalone <output> "
            "[--self-dir <dir>] [--driver-c <file>] [--work-dir <dir>]\n");
        return 2;
    }

    const char *out_bin = argv[0];
    const char *self_dir = "compiler-self";
    const char *driver_c = "runtime/selfhost_driver.c";
    const char *work_dir_arg = NULL;

    for (int i = 1; i < argc; ) {
        if (i + 1 >= argc) {
            fprintf(stderr, "missing value for option: %s\n", argv[i]);
            return 2;
        }
        if (strcmp(argv[i], "--self-dir") == 0) {
            self_dir = argv[i + 1];
            i += 2;
        } else if (strcmp(argv[i], "--driver-c") == 0) {
            driver_c = argv[i + 1];
            i += 2;
        } else if (strcmp(argv[i], "--work-dir") == 0) {
            work_dir_arg = argv[i + 1];
            i += 2;
        } else {
            fprintf(stderr, "unknown selfc build-standalone option: %s\n", argv[i]);
            return 2;
        }
    }

    char temp_work[4096];
    int owned_temp = 0;
    const char *work = work_dir_arg;
    if (!work) {
        const char *temp = HOST_TEMP_ROOT();
        if (!temp) return 1;
        snprintf(temp_work, sizeof(temp_work),
                 "%s/judecca_selfhost_rebuild_%ld", temp, (long)getpid());
        cli_rm_rf(temp_work);
        work = temp_work;
        owned_temp = 1;
    }

    if (cli_mkdir_p(work) != 0) {
        fprintf(stderr, "failed to create work directory %s\n", work);
        return 1;
    }

    char driver_o[4200];
    char b1_dir[4200];
    char b1_o[4300];
    char b1_exe[4200];
    char b2_dir[4200];
    char b2_o[4300];
    char b2_exe[4200];
    char ext_dir[4200];
    char ext_o[4200];

    snprintf(driver_o, sizeof(driver_o), "%s/driver.o", work);
    snprintf(b1_dir, sizeof(b1_dir), "%s/b1", work);
    snprintf(b1_o, sizeof(b1_o), "%s/b1/compiler.o", work);
    snprintf(b1_exe, sizeof(b1_exe), "%s/B1" HOST_EXE_SUFFIX, work);
    snprintf(b2_dir, sizeof(b2_dir), "%s/b2", work);
    snprintf(b2_o, sizeof(b2_o), "%s/b2/compiler.o", work);
    snprintf(b2_exe, sizeof(b2_exe), "%s/B2" HOST_EXE_SUFFIX, work);
    snprintf(ext_dir, sizeof(ext_dir), "%s/ext", work);
    snprintf(ext_o, sizeof(ext_o), "%s/ext.o", work);

    /* 1. Compile host driver C into driver.o */
    {
        char *cc_argv[9];
        cc_argv[0] = "cc";
        cc_argv[1] = "-O2";
        cc_argv[2] = "-Wall";
        cc_argv[3] = "-Wextra";
        cc_argv[4] = "-c";
        cc_argv[5] = (char *)driver_c;
        cc_argv[6] = "-o";
        cc_argv[7] = driver_o;
        cc_argv[8] = NULL;
        if (run_process(cc_argv) != 0) {
            if (owned_temp) cli_rm_rf(work);
            return 1;
        }
    }

    const char *bootstrap_extensions = NULL;
#ifdef _WIN32
    /* PE linkers may emit strong references through GCC refptrs even for
     * weak ELF-style declarations. Use real extensions in both stages. */
    if (cli_compile_extensions(NULL, self_dir, ext_dir, ext_o) != 0) {
        if (owned_temp) cli_rm_rf(work);
        return 1;
    }
    bootstrap_extensions = ext_o;
#endif

    /* 2. Self-compile core 9 modules into B1.o and link B1 (0% Rust) */
    if (cmd_compile_self(self_dir, b1_dir, driver_o, b1_exe, bootstrap_extensions) != 0) {
        if (owned_temp) cli_rm_rf(work);
        return 1;
    }

    /* 3. Run B1 to compile B2.o and link B2 */
    {
        char *b1_argv[11];
        b1_argv[0] = b1_exe;
        b1_argv[1] = "compile-self";
        b1_argv[2] = (char *)self_dir;
        b1_argv[3] = b2_dir;
        b1_argv[4] = "--driver-obj";
        b1_argv[5] = driver_o;
        b1_argv[6] = "--out-exe";
        b1_argv[7] = b2_exe;
        size_t n = 8;
        if (bootstrap_extensions) {
            b1_argv[n++] = "--extensions-obj";
            b1_argv[n++] = (char *)bootstrap_extensions;
        }
        b1_argv[n] = NULL;
        if (run_process(b1_argv) != 0) {
            if (owned_temp) cli_rm_rf(work);
            return 1;
        }
    }

    /* 4. Verify fixed point: B1.o == B2.o and B1 == B2 */
    size_t obj_size = 0;
    if (!cli_files_identical(b1_o, b2_o, &obj_size)) {
        fprintf(stderr, "selfc build-standalone fixed-point mismatch: B1.o != B2.o\n");
        if (owned_temp) cli_rm_rf(work);
        return 1;
    }
    size_t exe_size = 0;
    if (!cli_files_identical(b1_exe, b2_exe, &exe_size)) {
        fprintf(stderr, "selfc build-standalone fixed-point mismatch: B1 != B2\n");
        if (owned_temp) cli_rm_rf(work);
        return 1;
    }

    /* Run B2 to produce the extensions shipped with the compiler. */
    if (cli_compile_extensions(b2_exe, self_dir, ext_dir, ext_o) != 0) {
        if (owned_temp) cli_rm_rf(work);
        return 1;
    }

    /* 6. Link final standalone judecca-selfhost binary */
    if (cli_ensure_parent_dir(out_bin) != 0) {
        fprintf(stderr, "failed to create parent directory for %s\n", out_bin);
        if (owned_temp) cli_rm_rf(work);
        return 1;
    }
    if (link_selfhost_exe(driver_o, b2_o, ext_o, out_bin) != 0) {
        if (owned_temp) cli_rm_rf(work);
        return 1;
    }

    struct stat out_st;
    unsigned long long bin_bytes = 0;
    if (stat(out_bin, &out_st) == 0) {
        bin_bytes = (unsigned long long)out_st.st_size;
    }
    printf("selfc build-standalone OK: %s (%lluB, B1.o==B2.o=%zuB, B1==B2=%zuB)\n",
           out_bin, bin_bytes, obj_size, exe_size);

    if (owned_temp) cli_rm_rf(work);
    return 0;
}

static int dispatch_cli_tools(int argc, char **argv) {
    if (strcmp(argv[1], "--version") == 0 ||
        strcmp(argv[1], "-V") == 0 ||
        strcmp(argv[1], "version") == 0) {
        return cmd_version();
    }
    if (strcmp(argv[1], "check") == 0 && argc >= 3) {
        int json_mode = 0;
        for (int i = 3; i < argc; i++) {
            if (strcmp(argv[i], "--json") == 0) {
                json_mode = 1;
            } else {
                fprintf(stderr, "unknown check option: %s\n", argv[i]);
                return 2;
            }
        }
        return cmd_check(argv[2], json_mode);
    }
    if (strcmp(argv[1], "fmt") == 0 && argc >= 3) {
        int write_in_place = 0;
        for (int i = 3; i < argc; i++) {
            if (strcmp(argv[i], "-w") == 0 || strcmp(argv[i], "--write") == 0) {
                write_in_place = 1;
            } else {
                fprintf(stderr, "unknown fmt option: %s\n", argv[i]);
                return 2;
            }
        }
        return cmd_fmt(argv[2], write_in_place);
    }
    if (strcmp(argv[1], "init") == 0 && argc == 3) {
        return cmd_init(argv[2]);
    }
    if (strcmp(argv[1], "selfc") == 0 && argc >= 3 &&
        strcmp(argv[2], "build-standalone") == 0) {
        return cmd_selfc_build_standalone(argc - 3, &argv[3]);
    }
    return -1;
}
