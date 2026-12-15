/*
 * JUDECCA Zero-Rust Package Manager (`judecca-selfhost pkg`).
 *
 * Included by runtime/selfhost_driver.c (inside #ifndef JUDECCA_RUNTIME_ONLY).
 * Delegates package-name validation, 64-bit FNV-1a content hashing, and
 * dependency-line parsing to pure-JUDECCA functions in compiler-self/fir_pkg_self.jud:
 *   - judecca_fn_pkg_validate_name
 *   - judecca_fn_pkg_hash_bytes
 *   - judecca_fn_pkg_hash_update
 *   - judecca_fn_pkg_parse_dep_line
 */

extern void judecca_fn_pkg_validate_name(void) __attribute__((weak));
extern void judecca_fn_pkg_hash_bytes(void) __attribute__((weak));
extern void judecca_fn_pkg_hash_update(void) __attribute__((weak));
extern void judecca_fn_pkg_parse_dep_line(void) __attribute__((weak));

#include <signal.h>

#define PKG_MAX_DEPS 128
#define PKG_HASH_CHUNK 32768
#define PKG_FNV1A_BASIS 0xcbf29ce484222325ULL

typedef struct {
    char name[128];
    char spec[1024];
} PkgEntry;

typedef struct {
    char name[128];
    char version[64];
    char entry[512];
    PkgEntry deps[PKG_MAX_DEPS];
    int dep_count;
} PkgManifest;

typedef struct {
    PkgEntry entries[PKG_MAX_DEPS];
    int count;
} PkgLock;

typedef struct {
    char **items;
    size_t len;
    size_t cap;
} PkgStrList;

static void pkg_strlist_init(PkgStrList *l) {
    l->items = NULL;
    l->len = 0;
    l->cap = 0;
}

static void pkg_strlist_push(PkgStrList *l, const char *s) {
    if (l->len + 1 > l->cap) {
        size_t ncap = l->cap == 0 ? 16 : l->cap * 2;
        char **ni = (char **)realloc(l->items, ncap * sizeof(char *));
        if (!ni) { perror("realloc"); exit(1); }
        l->items = ni;
        l->cap = ncap;
    }
    l->items[l->len++] = xstrndup(s, strlen(s));
}

static void pkg_strlist_free(PkgStrList *l) {
    for (size_t i = 0; i < l->len; i++) free(l->items[i]);
    free(l->items);
    l->items = NULL;
    l->len = 0;
    l->cap = 0;
}

static void pkg_copy_str(char *dst, size_t cap, const char *src) {
    if (cap == 0) return;
    size_t n = strlen(src);
    if (n >= cap) n = cap - 1;
    memcpy(dst, src, n);
    dst[n] = '\0';
}

static int pkg_cmp_strptr(const void *a, const void *b) {
    const char *sa = *(const char *const *)a;
    const char *sb = *(const char *const *)b;
    return strcmp(sa, sb);
}

static int pkg_ensure_jud_linked(void) {
    if (judecca_fn_pkg_validate_name == NULL ||
        judecca_fn_pkg_hash_bytes == NULL ||
        judecca_fn_pkg_hash_update == NULL ||
        judecca_fn_pkg_parse_dep_line == NULL) {
        fprintf(stderr, "E5000: pure-JUDECCA pkg module (fir_pkg_self) is not linked in this binary\n");
        return -1;
    }
    return 0;
}

static int pkg_validate_name_jud(const char *name) {
    if (!name) return 0;
    size_t len = strlen(name);
    if (len == 0 || len > 255) return 0;
    if (pkg_ensure_jud_linked() != 0) return 0;
    NativeMemoryContext ctx;
    ctx_init(&ctx);
    uint64_t ok = call_selfc_word((void *)judecca_fn_pkg_validate_name, &ctx, (const uint8_t *)name, len);
    ctx_destroy(&ctx);
    return ok == 1 ? 1 : 0;
}

static uint64_t pkg_hash_update_jud(uint64_t h0, const uint8_t *data, size_t len) {
    if (pkg_ensure_jud_linked() != 0) exit(1);
    NativeMemoryContext ctx;
    ctx_init(&ctx);
    uint64_t h = h0;
    size_t off = 0;
    while (off < len) {
        size_t chunk = len - off;
        if (chunk > PKG_HASH_CHUNK) chunk = PKG_HASH_CHUNK;
        ctx_reset(&ctx);
        uint64_t handle = ctx_alloc_bytes(&ctx, data + off, chunk);
        if (handle == UINT64_MAX) {
            fprintf(stderr, "E5003: pkg_hash_update alloc failed\n");
            ctx_destroy(&ctx);
            exit(1);
        }
        JudeccaRet r = call_judecca_2((void *)judecca_fn_pkg_hash_update, &ctx, h, handle);
        if (r.rdx != 0) {
            fprintf(stderr, "E5003: pkg_hash_update trapped: rdx=0x%llx\n", (unsigned long long)r.rdx);
            ctx_destroy(&ctx);
            exit(1);
        }
        h = r.rax;
        off += chunk;
    }
    ctx_destroy(&ctx);
    return h;
}

static uint64_t pkg_hash_bytes_jud(const uint8_t *data, size_t len) {
    if (pkg_ensure_jud_linked() != 0) exit(1);
    if (len <= PKG_HASH_CHUNK) {
        NativeMemoryContext ctx;
        ctx_init(&ctx);
        uint64_t h = call_selfc_word((void *)judecca_fn_pkg_hash_bytes, &ctx, data, len);
        ctx_destroy(&ctx);
        return h;
    }
    return pkg_hash_update_jud(PKG_FNV1A_BASIS, data, len);
}

static int pkg_parse_dep_line_jud(
    const char *line,
    size_t len,
    char *out_name,
    size_t name_cap,
    char *out_spec,
    size_t spec_cap
) {
    if (len == 0 || len > 4096) return 0;
    if (pkg_ensure_jud_linked() != 0) return 0;
    NativeMemoryContext ctx;
    ctx_init(&ctx);
    size_t res_len = 0;
    uint8_t *res = call_selfc_bytes((void *)judecca_fn_pkg_parse_dep_line, &ctx, (const uint8_t *)line, len, &res_len);
    ctx_destroy(&ctx);
    if (!res || res_len == 0) {
        free(res);
        return 0;
    }
    uint8_t *tab = (uint8_t *)memchr(res, '\t', res_len);
    if (!tab) {
        free(res);
        return 0;
    }
    size_t nlen = (size_t)(tab - res);
    size_t slen = res_len - nlen - 1;
    if (nlen == 0 || slen == 0 || nlen >= name_cap || slen >= spec_cap) {
        free(res);
        return 0;
    }
    memcpy(out_name, res, nlen);
    out_name[nlen] = '\0';
    memcpy(out_spec, tab + 1, slen);
    out_spec[slen] = '\0';
    free(res);
    return 1;
}

static int pkg_is_section_header(const char *line, size_t len, const char *sec_name) {
    size_t i = 0;
    while (i < len && (line[i] == ' ' || line[i] == '\t')) i++;
    size_t j = len;
    while (j > i && (line[j - 1] == ' ' || line[j - 1] == '\t' || line[j - 1] == '\r' || line[j - 1] == '\n')) j--;
    size_t slen = strlen(sec_name);
    if (j - i != slen + 2) return 0;
    return line[i] == '[' && line[j - 1] == ']' && memcmp(line + i + 1, sec_name, slen) == 0;
}

static int pkg_line_starts_section(const char *line, size_t len) {
    size_t i = 0;
    while (i < len && (line[i] == ' ' || line[i] == '\t')) i++;
    return (i < len && line[i] == '[');
}

static int pkg_manifest_load(const char *path, PkgManifest *m) {
    memset(m, 0, sizeof(*m));
    snprintf(m->name, sizeof(m->name), "judecca-app");
    snprintf(m->version, sizeof(m->version), "0.1.0");
    snprintf(m->entry, sizeof(m->entry), "src/main.jds");

    size_t len = 0;
    uint8_t *buf = read_entire_file(path, &len);
    if (!buf) return -1;

    int section = 0; /* 0=none, 1=package, 2=dependencies, 3=other */
    size_t pos = 0;
    while (pos < len) {
        size_t start = pos;
        while (pos < len && buf[pos] != '\n') pos++;
        size_t line_len = pos - start;
        if (pos < len && buf[pos] == '\n') pos++;

        const char *line = (const char *)(buf + start);
        if (pkg_line_starts_section(line, line_len)) {
            if (pkg_is_section_header(line, line_len, "package")) section = 1;
            else if (pkg_is_section_header(line, line_len, "dependencies")) section = 2;
            else section = 3;
            continue;
        }
        char k[128], v[1024];
        if (!pkg_parse_dep_line_jud(line, line_len, k, sizeof(k), v, sizeof(v))) {
            continue;
        }
        if (section == 1) {
            if (strcmp(k, "name") == 0) pkg_copy_str(m->name, sizeof(m->name), v);
            else if (strcmp(k, "version") == 0) pkg_copy_str(m->version, sizeof(m->version), v);
            else if (strcmp(k, "entry") == 0) pkg_copy_str(m->entry, sizeof(m->entry), v);
        } else if (section == 2) {
            int found = -1;
            for (int i = 0; i < m->dep_count; i++) {
                if (strcmp(m->deps[i].name, k) == 0) { found = i; break; }
            }
            if (found >= 0) {
                snprintf(m->deps[found].spec, sizeof(m->deps[found].spec), "%s", v);
            } else if (m->dep_count < PKG_MAX_DEPS) {
                snprintf(m->deps[m->dep_count].name, sizeof(m->deps[m->dep_count].name), "%s", k);
                snprintf(m->deps[m->dep_count].spec, sizeof(m->deps[m->dep_count].spec), "%s", v);
                m->dep_count++;
            }
        }
    }
    free(buf);
    return 0;
}

static int pkg_manifest_save(const char *path, const PkgManifest *m) {
    StrBuf sb;
    sb_init(&sb);
    sb_append_cstr(&sb, "[package]\n");
    sb_append_cstr(&sb, "name = \"");
    sb_append_cstr(&sb, m->name);
    sb_append_cstr(&sb, "\"\nversion = \"");
    sb_append_cstr(&sb, m->version);
    sb_append_cstr(&sb, "\"\nentry = \"");
    sb_append_cstr(&sb, m->entry);
    sb_append_cstr(&sb, "\"\n\n[dependencies]\n");
    for (int i = 0; i < m->dep_count; i++) {
        sb_append_cstr(&sb, m->deps[i].name);
        sb_append_cstr(&sb, " = \"");
        sb_append_cstr(&sb, m->deps[i].spec);
        sb_append_cstr(&sb, "\"\n");
    }
    int rc = write_entire_file(path, (const uint8_t *)sb.data, sb.len);
    free(sb.data);
    return rc;
}

static int pkg_lock_exists(const char *path) {
    struct stat st;
    return stat(path, &st) == 0 && S_ISREG(st.st_mode);
}

static int pkg_lock_load(const char *path, PkgLock *lk) {
    memset(lk, 0, sizeof(*lk));
    if (!pkg_lock_exists(path)) return -1;
    size_t len = 0;
    uint8_t *buf = read_entire_file(path, &len);
    if (!buf) return -1;

    int in_pkgs = 0;
    size_t pos = 0;
    while (pos < len) {
        size_t start = pos;
        while (pos < len && buf[pos] != '\n') pos++;
        size_t line_len = pos - start;
        if (pos < len && buf[pos] == '\n') pos++;

        const char *line = (const char *)(buf + start);
        if (pkg_line_starts_section(line, line_len)) {
            in_pkgs = pkg_is_section_header(line, line_len, "packages");
            continue;
        }
        if (!in_pkgs) continue;
        char k[128], v[1024];
        if (!pkg_parse_dep_line_jud(line, line_len, k, sizeof(k), v, sizeof(v))) {
            continue;
        }
        int found = -1;
        for (int i = 0; i < lk->count; i++) {
            if (strcmp(lk->entries[i].name, k) == 0) { found = i; break; }
        }
        if (found >= 0) {
            snprintf(lk->entries[found].spec, sizeof(lk->entries[found].spec), "%s", v);
        } else if (lk->count < PKG_MAX_DEPS) {
            snprintf(lk->entries[lk->count].name, sizeof(lk->entries[lk->count].name), "%s", k);
            snprintf(lk->entries[lk->count].spec, sizeof(lk->entries[lk->count].spec), "%s", v);
            lk->count++;
        }
    }
    free(buf);
    return 0;
}

static int pkg_lock_save(const char *path, const PkgLock *lk) {
    StrBuf sb;
    sb_init(&sb);
    sb_append_cstr(&sb, "# JUDECCA lockfile (auto-generated by judecca-selfhost pkg)\n");
    sb_append_cstr(&sb, "version = 1\n\n[packages]\n");
    for (int i = 0; i < lk->count; i++) {
        sb_append_cstr(&sb, lk->entries[i].name);
        sb_append_cstr(&sb, " = \"");
        sb_append_cstr(&sb, lk->entries[i].spec);
        sb_append_cstr(&sb, "\"\n");
    }
    int rc = write_entire_file(path, (const uint8_t *)sb.data, sb.len);
    free(sb.data);
    return rc;
}

static const char *pkg_lock_find(const PkgLock *lk, const char *name) {
    for (int i = 0; i < lk->count; i++) {
        if (strcmp(lk->entries[i].name, name) == 0) return lk->entries[i].spec;
    }
    return NULL;
}

static void pkg_lock_set(PkgLock *lk, const char *name, const char *digest) {
    for (int i = 0; i < lk->count; i++) {
        if (strcmp(lk->entries[i].name, name) == 0) {
            snprintf(lk->entries[i].spec, sizeof(lk->entries[i].spec), "%s", digest);
            return;
        }
    }
    if (lk->count < PKG_MAX_DEPS) {
        snprintf(lk->entries[lk->count].name, sizeof(lk->entries[lk->count].name), "%s", name);
        snprintf(lk->entries[lk->count].spec, sizeof(lk->entries[lk->count].spec), "%s", digest);
        lk->count++;
    }
}

static void pkg_lock_remove(PkgLock *lk, const char *name) {
    for (int i = 0; i < lk->count; i++) {
        if (strcmp(lk->entries[i].name, name) == 0) {
            for (int j = i; j + 1 < lk->count; j++) {
                lk->entries[j] = lk->entries[j + 1];
            }
            lk->count--;
            return;
        }
    }
}

static int pkg_skip_dir_entry(const char *dname) {
    return strcmp(dname, ".") == 0 ||
           strcmp(dname, "..") == 0 ||
           strcmp(dname, ".git") == 0 ||
           strcmp(dname, ".judecca_packages") == 0 ||
           strcmp(dname, "judecca.lock") == 0;
}

static int pkg_copy_dir_recursive(const char *src_dir, const char *dst_dir) {
    if (cli_mkdir_p(dst_dir) != 0) {
        fprintf(stderr, "E5004: failed to create directory %s\n", dst_dir);
        return -1;
    }
    DIR *d = opendir(src_dir);
    if (!d) {
        fprintf(stderr, "E5004: failed to open directory %s: %s\n", src_dir, strerror(errno));
        return -1;
    }
    struct dirent *ent;
    while ((ent = readdir(d)) != NULL) {
        if (pkg_skip_dir_entry(ent->d_name)) continue;
        char src_child[4608];
        char dst_child[4608];
        snprintf(src_child, sizeof(src_child), "%s/%s", src_dir, ent->d_name);
        snprintf(dst_child, sizeof(dst_child), "%s/%s", dst_dir, ent->d_name);

        struct stat st;
        if (lstat(src_child, &st) != 0) continue;
        if (S_ISDIR(st.st_mode)) {
            if (pkg_copy_dir_recursive(src_child, dst_child) != 0) {
                closedir(d);
                return -1;
            }
        } else if (S_ISREG(st.st_mode)) {
            size_t flen = 0;
            uint8_t *fbuf = read_entire_file(src_child, &flen);
            if (!fbuf) {
                closedir(d);
                return -1;
            }
            int wrc = write_entire_file(dst_child, fbuf, flen);
            free(fbuf);
            if (wrc != 0) {
                closedir(d);
                return -1;
            }
        }
    }
    closedir(d);
    return 0;
}

static void pkg_collect_files_recursive(const char *root_dir, const char *rel_prefix, PkgStrList *out) {
    char cur_dir[4608];
    if (rel_prefix[0] == '\0') {
        snprintf(cur_dir, sizeof(cur_dir), "%s", root_dir);
    } else {
        snprintf(cur_dir, sizeof(cur_dir), "%s/%s", root_dir, rel_prefix);
    }
    DIR *d = opendir(cur_dir);
    if (!d) return;
    struct dirent *ent;
    while ((ent = readdir(d)) != NULL) {
        if (pkg_skip_dir_entry(ent->d_name)) continue;
        char rel[4096];
        char full[8704];
        if (rel_prefix[0] == '\0') {
            pkg_copy_str(rel, sizeof(rel), ent->d_name);
        } else {
            snprintf(rel, sizeof(rel), "%.3800s/%.255s", rel_prefix, ent->d_name);
        }
        snprintf(full, sizeof(full), "%.4095s/%.4095s", root_dir, rel);

        struct stat st;
        if (lstat(full, &st) != 0) continue;
        if (S_ISDIR(st.st_mode)) {
            pkg_collect_files_recursive(root_dir, rel, out);
        } else if (S_ISREG(st.st_mode)) {
            pkg_strlist_push(out, rel);
        }
    }
    closedir(d);
}

static int pkg_hash_directory(const char *dir_path, char out_hex[17]) {
    PkgStrList files;
    pkg_strlist_init(&files);
    pkg_collect_files_recursive(dir_path, "", &files);
    if (files.len > 1) {
        qsort(files.items, files.len, sizeof(char *), pkg_cmp_strptr);
    }

    uint64_t h = pkg_hash_bytes_jud((const uint8_t *)"judecca-pkg-v1", 14);
    uint8_t nul = 0;
    for (size_t i = 0; i < files.len; i++) {
        const char *rel = files.items[i];
        h = pkg_hash_update_jud(h, (const uint8_t *)rel, strlen(rel));
        h = pkg_hash_update_jud(h, &nul, 1);

        char full[4608];
        snprintf(full, sizeof(full), "%s/%s", dir_path, rel);
        size_t flen = 0;
        uint8_t *fbuf = read_entire_file(full, &flen);
        if (!fbuf) {
            pkg_strlist_free(&files);
            return -1;
        }
        if (flen > 0) {
            h = pkg_hash_update_jud(h, fbuf, flen);
        }
        free(fbuf);
        h = pkg_hash_update_jud(h, &nul, 1);
    }
    pkg_strlist_free(&files);
    snprintf(out_hex, 17, "%016llx", (unsigned long long)h);
    return 0;
}


/* =========================================================================
 * Zero-Rust Package Registry (HTTP/1.1 Server + Client)
 * ========================================================================= */

#define PKG_HTTP_MAX_HEADERS 16384
#define PKG_HTTP_MAX_BODY    (64U * 1024U * 1024U)

typedef struct {
    int status_code;
    char digest[64];
    char content_type[128];
    uint8_t *body;
    size_t body_len;
} PkgHttpResponse;

static int pkg_ascii_tolower(int c) {
    if (c >= 'A' && c <= 'Z') return c - 'A' + 'a';
    return c;
}

static int pkg_ascii_strncasecmp(const char *a, const char *b, size_t n) {
    for (size_t i = 0; i < n; i++) {
        int ca = pkg_ascii_tolower((unsigned char)a[i]);
        int cb = pkg_ascii_tolower((unsigned char)b[i]);
        if (ca != cb) return ca - cb;
        if (ca == 0) return 0;
    }
    return 0;
}

static int pkg_contains_ci(const char *haystack, const char *needle) {
    if (!needle || needle[0] == '\0') return 1;
    size_t hlen = strlen(haystack);
    size_t nlen = strlen(needle);
    if (nlen > hlen) return 0;
    for (size_t i = 0; i + nlen <= hlen; i++) {
        if (pkg_ascii_strncasecmp(haystack + i, needle, nlen) == 0) return 1;
    }
    return 0;
}

static void pkg_sanitize_version(const char *in, char *out, size_t cap) {
    if (cap == 0) return;
    size_t j = 0;
    if (in) {
        for (size_t i = 0; in[i] != '\0' && j + 1 < cap && j < 48; i++) {
            unsigned char c = (unsigned char)in[i];
            if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                (c >= '0' && c <= '9') || c == '.' || c == '-' || c == '_' || c == '+') {
                out[j++] = (char)c;
            }
        }
    }
    out[j] = '\0';
    if (j == 0) pkg_copy_str(out, cap, "0.1.0");
}

static int pkg_hex_val(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static void pkg_url_decode(const char *src, char *dst, size_t cap) {
    if (cap == 0) return;
    size_t j = 0;
    for (size_t i = 0; src[i] != '\0' && j + 1 < cap; i++) {
        if (src[i] == '+') {
            dst[j++] = ' ';
        } else if (src[i] == '%' && src[i + 1] != '\0' && src[i + 2] != '\0') {
            int hi = pkg_hex_val(src[i + 1]);
            int lo = pkg_hex_val(src[i + 2]);
            if (hi >= 0 && lo >= 0) {
                dst[j++] = (char)((hi << 4) | lo);
                i += 2;
                continue;
            }
            dst[j++] = src[i];
        } else {
            dst[j++] = src[i];
        }
    }
    dst[j] = '\0';
}

static void pkg_url_encode(const char *src, char *dst, size_t cap) {
    static const char HEX[] = "0123456789ABCDEF";
    if (cap == 0) return;
    size_t j = 0;
    for (size_t i = 0; src[i] != '\0'; i++) {
        unsigned char c = (unsigned char)src[i];
        if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
            (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' || c == '~') {
            if (j + 1 >= cap) break;
            dst[j++] = (char)c;
        } else {
            if (j + 3 >= cap) break;
            dst[j++] = '%';
            dst[j++] = HEX[(c >> 4) & 0x0F];
            dst[j++] = HEX[c & 0x0F];
        }
    }
    dst[j] = '\0';
}

static int pkg_send_all(HostSocket fd, const uint8_t *buf, size_t len) {
    size_t sent = 0;
    while (sent < len) {
        size_t remaining = len - sent;
        int chunk = remaining > INT_MAX ? INT_MAX : (int)remaining;
        ssize_t n = send(fd, (const char *)buf + sent, chunk, 0);
        if (n < 0) {
            if (HOST_SOCKET_INTERRUPTED) continue;
            return -1;
        }
        if (n == 0) return -1;
        sent += (size_t)n;
    }
    return 0;
}

static int pkg_parse_http_url(
    const char *url,
    char *host,
    size_t host_cap,
    int *out_port,
    char *base_path,
    size_t path_cap
) {
    if (!url || strncmp(url, "http://", 7) != 0) return -1;
    const char *p = url + 7;
    const char *slash = strchr(p, '/');
    const char *host_end = slash ? slash : p + strlen(p);

    const char *colon = NULL;
    for (const char *q = p; q < host_end; q++) {
        if (*q == ':') colon = q;
    }

    size_t hlen = colon ? (size_t)(colon - p) : (size_t)(host_end - p);
    if (hlen == 0 || hlen >= host_cap) return -1;
    memcpy(host, p, hlen);
    host[hlen] = '\0';

    int port = 80;
    if (colon) {
        char pbuf[16];
        size_t plen = (size_t)(host_end - (colon + 1));
        if (plen == 0 || plen >= sizeof(pbuf)) return -1;
        memcpy(pbuf, colon + 1, plen);
        pbuf[plen] = '\0';
        port = atoi(pbuf);
        if (port <= 0 || port > 65535) return -1;
    }
    *out_port = port;

    if (slash) {
        size_t blen = strlen(slash);
        while (blen > 0 && slash[blen - 1] == '/') blen--;
        if (blen >= path_cap) return -1;
        memcpy(base_path, slash, blen);
        base_path[blen] = '\0';
    } else {
        if (path_cap > 0) base_path[0] = '\0';
    }
    return 0;
}

#define PKG_DEFAULT_REGISTRY_URL "https://jud.a2side.com"

static int pkg_json_extract_str(const char *obj, size_t obj_len, const char *key, char *out, size_t cap) {
    char pat[128];
    int pn = snprintf(pat, sizeof(pat), "\"%s\"", key);
    if (pn <= 0 || (size_t)pn >= sizeof(pat)) {
        if (cap > 0) out[0] = '\0';
        return 0;
    }
    size_t pat_len = (size_t)pn;
    for (size_t i = 0; i + pat_len < obj_len; i++) {
        if (memcmp(obj + i, pat, pat_len) != 0) continue;
        size_t p = i + pat_len;
        while (p < obj_len && (obj[p] == ' ' || obj[p] == '\t' || obj[p] == '\r' || obj[p] == '\n')) p++;
        if (p >= obj_len || obj[p] != ':') continue;
        p++;
        while (p < obj_len && (obj[p] == ' ' || obj[p] == '\t' || obj[p] == '\r' || obj[p] == '\n')) p++;
        if (p >= obj_len || obj[p] != '"') continue;
        p++;
        size_t s = p;
        size_t e = s;
        while (e < obj_len && obj[e] != '"') {
            if (obj[e] == '\\' && e + 1 < obj_len) { e += 2; continue; }
            e++;
        }
        size_t n = e - s;
        if (n >= cap) n = cap - 1;
        memcpy(out, obj + s, n);
        out[n] = '\0';
        return 1;
    }
    if (cap > 0) out[0] = '\0';
    return 0;
}

static size_t pkg_json_extract_size(const char *obj, size_t obj_len, const char *key) {
    char pat[128];
    int pn = snprintf(pat, sizeof(pat), "\"%s\"", key);
    if (pn <= 0 || (size_t)pn >= sizeof(pat)) return 0;
    size_t pat_len = (size_t)pn;
    for (size_t i = 0; i + pat_len < obj_len; i++) {
        if (memcmp(obj + i, pat, pat_len) != 0) continue;
        size_t p = i + pat_len;
        while (p < obj_len && (obj[p] == ' ' || obj[p] == '\t')) p++;
        if (p >= obj_len || obj[p] != ':') continue;
        p++;
        while (p < obj_len && (obj[p] == ' ' || obj[p] == '\t')) p++;
        return (size_t)strtoull(obj + p, NULL, 10);
    }
    return 0;
}

static int pkg_validate_handle(const char *handle) {
    if (!handle) return 0;
    size_t len = strlen(handle);
    if (len < 2 || len > 32) return 0;
    return pkg_validate_name_jud(handle);
}

static void pkg_sanitize_owner(const char *in, char *out, size_t cap) {
    if (cap == 0) return;
    if (!in || in[0] == '\0') {
        out[0] = '\0';
        return;
    }
    size_t j = 0;
    for (size_t i = 0; in[i] != '\0' && j + 1 < cap; i++) {
        unsigned char c = (unsigned char)in[i];
        if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
            (c >= '0' && c <= '9') || c == ':' || c == '_' || c == '-' || c == '.' || c == '@') {
            out[j++] = (char)c;
        }
    }
    out[j] = '\0';
}

static int pkg_credentials_path(char *out, size_t cap) {
    const char *home = getenv("HOME");
    if (!home || home[0] == '\0') return -1;
    int n = snprintf(out, cap, "%s/.judecca/credentials", home);
    if (n <= 0 || (size_t)n >= cap) return -1;
    return 0;
}

static int pkg_credentials_save(const char *token) {
    const char *home = getenv("HOME");
    if (!home || home[0] == '\0' || !token || token[0] == '\0') return -1;
    char dir_path[4096];
    int dn = snprintf(dir_path, sizeof(dir_path), "%s/.judecca", home);
    if (dn <= 0 || (size_t)dn >= sizeof(dir_path)) return -1;
    if (cli_mkdir_p(dir_path) != 0) return -1;

    char cred_path[4200];
    if (pkg_credentials_path(cred_path, sizeof(cred_path)) != 0) return -1;

    char buf[512];
    int bn = snprintf(buf, sizeof(buf), "token=%s\n", token);
    if (bn <= 0 || (size_t)bn >= sizeof(buf)) return -1;
    if (write_entire_file(cred_path, (const uint8_t *)buf, (size_t)bn) != 0) return -1;
    chmod(cred_path, 0600);
    return 0;
}

static int pkg_credentials_load(char *out, size_t cap) {
    if (cap > 0) out[0] = '\0';
    char cred_path[4200];
    if (pkg_credentials_path(cred_path, sizeof(cred_path)) != 0) return -1;
    struct stat cst;
    if (stat(cred_path, &cst) != 0) return -1;
    size_t len = 0;
    uint8_t *buf = read_entire_file(cred_path, &len);
    if (!buf) return -1;

    int found = 0;
    size_t pos = 0;
    while (pos < len) {
        size_t start = pos;
        while (pos < len && buf[pos] != '\n') pos++;
        size_t llen = pos - start;
        if (llen > 0 && buf[start + llen - 1] == '\r') llen--;
        if (pos < len && buf[pos] == '\n') pos++;

        const char *line = (const char *)(buf + start);
        if (llen > 6 && strncmp(line, "token=", 6) == 0) {
            const char *val = line + 6;
            size_t vlen = llen - 6;
            while (vlen > 0 && (val[vlen - 1] == ' ' || val[vlen - 1] == '\t')) vlen--;
            if (vlen > 0) {
                size_t cpy = vlen < cap - 1 ? vlen : cap - 1;
                memcpy(out, val, cpy);
                out[cpy] = '\0';
                found = 1;
                break;
            }
        }
    }
    free(buf);
    return found ? 0 : -1;
}

static int pkg_resolve_registry_url(const char *explicit_url, char *out, size_t cap) {
    const char *raw = (explicit_url && explicit_url[0] != '\0')
                          ? explicit_url
                          : getenv("JUDECCA_REGISTRY");
    if (!raw || raw[0] == '\0') {
        raw = PKG_DEFAULT_REGISTRY_URL;
    }
    size_t len = strlen(raw);
    while (len > 0 && raw[len - 1] == '/') len--;
    if (len == 0 || len >= cap) {
        fprintf(stderr, "E5010: invalid registry URL\n");
        return -1;
    }
    memcpy(out, raw, len);
    out[len] = '\0';
    if (strncmp(out, "http://", 7) != 0 && strncmp(out, "https://", 8) != 0) {
        fprintf(stderr, "E5010: registry URL must start with http:// or https:// (got '%s')\n", out);
        return -1;
    }
    return 0;
}

static void pkg_http_response_free(PkgHttpResponse *r) {
    free(r->body);
    memset(r, 0, sizeof(*r));
}

static int pkg_https_request_curl(
    const char *method,
    const char *registry_url,
    const char *req_path,
    const char *token,
    const char *extra_headers,
    const uint8_t *body,
    size_t body_len,
    PkgHttpResponse *out_resp
) {
    static unsigned long curl_seq = 0;
    curl_seq++;
    unsigned long long pid = (unsigned long long)getpid();

    char full_url[2048];
    int ulen = snprintf(full_url, sizeof(full_url), "%s%s", registry_url, req_path ? req_path : "");
    if (ulen <= 0 || (size_t)ulen >= sizeof(full_url)) {
        fprintf(stderr, "E5011: HTTPS URL too long\n");
        return -1;
    }

    char hdr_tmp[4096];
    char body_tmp[4096];
    char req_tmp[4096];
    const char *temp_root = HOST_TEMP_ROOT();
    if (!temp_root) return -1;
    snprintf(hdr_tmp, sizeof(hdr_tmp), "%s/judecca_curl_hdr_%llu_%lu.tmp", temp_root, pid, curl_seq);
    snprintf(body_tmp, sizeof(body_tmp), "%s/judecca_curl_body_%llu_%lu.tmp", temp_root, pid, curl_seq);
    snprintf(req_tmp, sizeof(req_tmp), "%s/judecca_curl_req_%llu_%lu.tmp", temp_root, pid, curl_seq);
    unlink(hdr_tmp);
    unlink(body_tmp);
    unlink(req_tmp);

    int has_body = (body && body_len > 0);
    if (has_body) {
        if (write_entire_file(req_tmp, body, body_len) != 0) {
            fprintf(stderr, "E5011: failed to stage HTTPS request body\n");
            return -1;
        }
    }

    char auth_hdr[600];
    char extra_lines[8][256];
    int extra_count = 0;
    if (extra_headers && extra_headers[0] != '\0') {
        const char *p = extra_headers;
        while (*p != '\0' && extra_count < 8) {
            const char *eol = strchr(p, '\n');
            size_t llen = eol ? (size_t)(eol - p) : strlen(p);
            while (llen > 0 && (p[llen - 1] == '\r' || p[llen - 1] == '\n')) llen--;
            if (llen > 0) {
                size_t cpy = llen < sizeof(extra_lines[0]) - 1 ? llen : sizeof(extra_lines[0]) - 1;
                memcpy(extra_lines[extra_count], p, cpy);
                extra_lines[extra_count][cpy] = '\0';
                extra_count++;
            }
            if (!eol) break;
            p = eol + 1;
        }
    }

    char data_arg[sizeof(req_tmp) + 1];
    char *argv[64];
    int argc = 0;
    argv[argc++] = "curl";
    argv[argc++] = "-sS";
    argv[argc++] = "--max-time";
    argv[argc++] = "30";
    argv[argc++] = "-X";
    argv[argc++] = (char *)method;
    argv[argc++] = "-A";
    argv[argc++] = "judeccaFIR-pkg/1.2.5";
    argv[argc++] = "-D";
    argv[argc++] = hdr_tmp;
    argv[argc++] = "-o";
    argv[argc++] = body_tmp;
    if (token && token[0] != '\0') {
        snprintf(auth_hdr, sizeof(auth_hdr), "Authorization: Bearer %s", token);
        argv[argc++] = "-H";
        argv[argc++] = auth_hdr;
    }
    for (int i = 0; i < extra_count; i++) {
        argv[argc++] = "-H";
        argv[argc++] = extra_lines[i];
    }
    if (has_body) {
        snprintf(data_arg, sizeof(data_arg), "@%s", req_tmp);
        argv[argc++] = "--data-binary";
        argv[argc++] = data_arg;
    }
    argv[argc++] = "--";
    argv[argc++] = full_url;
    argv[argc] = NULL;

    int rc = run_process(argv);
    if (has_body) unlink(req_tmp);
    if (rc != 0) {
        unlink(hdr_tmp);
        unlink(body_tmp);
        fprintf(stderr, "E5011: HTTPS request to %s failed (curl exit %d)\n", full_url, rc);
        return -1;
    }

    size_t hlen = 0;
    uint8_t *hbuf = read_entire_file(hdr_tmp, &hlen);
    unlink(hdr_tmp);
    if (!hbuf || hlen == 0) {
        free(hbuf);
        unlink(body_tmp);
        fprintf(stderr, "E5011: empty HTTPS response headers from %s\n", full_url);
        return -1;
    }

    /* Find the last HTTP/ status block (handles 100 Continue or redirects) */
    size_t block_start = 0;
    for (size_t i = 0; i + 5 < hlen; i++) {
        if ((i == 0 || hbuf[i - 1] == '\n') && memcmp(hbuf + i, "HTTP/", 5) == 0) {
            block_start = i;
        }
    }

    const char *sline = (const char *)(hbuf + block_start);
    const char *sp1 = (const char *)memchr(sline, ' ', hlen - block_start);
    if (!sp1) {
        free(hbuf);
        unlink(body_tmp);
        fprintf(stderr, "E5011: malformed HTTPS status line\n");
        return -1;
    }
    out_resp->status_code = atoi(sp1 + 1);

    size_t pos = block_start;
    while (pos < hlen) {
        size_t lstart = pos;
        while (pos < hlen && hbuf[pos] != '\n') pos++;
        size_t llen = pos - lstart;
        if (llen > 0 && hbuf[lstart + llen - 1] == '\r') llen--;
        if (pos < hlen && hbuf[pos] == '\n') pos++;
        if (llen == 0) continue;

        const char *h = (const char *)(hbuf + lstart);
        const char *col = (const char *)memchr(h, ':', llen);
        if (!col) continue;
        size_t klen = (size_t)(col - h);
        const char *val = col + 1;
        size_t vlen = llen - klen - 1;
        while (vlen > 0 && (*val == ' ' || *val == '\t')) { val++; vlen--; }

        if (klen == 16 && pkg_ascii_strncasecmp(h, "X-Judecca-Digest", 16) == 0) {
            size_t cpy = vlen < sizeof(out_resp->digest) - 1 ? vlen : sizeof(out_resp->digest) - 1;
            memcpy(out_resp->digest, val, cpy);
            out_resp->digest[cpy] = '\0';
        } else if (klen == 12 && pkg_ascii_strncasecmp(h, "Content-Type", 12) == 0) {
            size_t cpy = vlen < sizeof(out_resp->content_type) - 1 ? vlen : sizeof(out_resp->content_type) - 1;
            memcpy(out_resp->content_type, val, cpy);
            out_resp->content_type[cpy] = '\0';
        }
    }
    free(hbuf);

    size_t blen = 0;
    uint8_t *bbuf = read_entire_file(body_tmp, &blen);
    unlink(body_tmp);
    out_resp->body = (uint8_t *)malloc(blen + 1);
    if (!out_resp->body) {
        free(bbuf);
        return -1;
    }
    if (bbuf && blen > 0) memcpy(out_resp->body, bbuf, blen);
    out_resp->body[blen] = '\0';
    out_resp->body_len = blen;
    free(bbuf);
    return 0;
}

static int pkg_http_request(
    const char *method,
    const char *registry_url,
    const char *req_path,
    const char *token,
    const char *extra_headers,
    const uint8_t *body,
    size_t body_len,
    PkgHttpResponse *out_resp
) {
    memset(out_resp, 0, sizeof(*out_resp));
    if (registry_url && strncmp(registry_url, "https://", 8) == 0) {
        return pkg_https_request_curl(method, registry_url, req_path, token, extra_headers, body, body_len, out_resp);
    }
    char host[256];
    char base_path[512];
    int port = 80;
    if (pkg_parse_http_url(registry_url, host, sizeof(host), &port, base_path, sizeof(base_path)) != 0) {
        fprintf(stderr, "E5011: invalid registry URL '%s'\n", registry_url);
        return -1;
    }

    char port_str[16];
    snprintf(port_str, sizeof(port_str), "%d", port);

    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;

    struct addrinfo *res = NULL;
    int gai = getaddrinfo(host, port_str, &hints, &res);
    if (gai != 0 || !res) {
        fprintf(stderr, "E5011: failed to resolve registry host '%s:%d'\n", host, port);
        return -1;
    }

    HostSocket fd = HOST_BAD_SOCKET;
    for (struct addrinfo *ai = res; ai != NULL; ai = ai->ai_next) {
        fd = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (fd == HOST_BAD_SOCKET) continue;
        host_socket_timeout(fd, 30);
        if (connect(fd, ai->ai_addr, ai->ai_addrlen) == 0) {
            break;
        }
        host_socket_close(fd);
        fd = HOST_BAD_SOCKET;
    }
    freeaddrinfo(res);

    if (fd == HOST_BAD_SOCKET) {
        fprintf(stderr, "E5011: failed to connect to registry %s:%d: %s\n", host, port, strerror(errno));
        return -1;
    }

    char full_path[1536];
    snprintf(full_path, sizeof(full_path), "%s%s", base_path, req_path);

    StrBuf req;
    sb_init(&req);
    char line[2048];
    snprintf(line, sizeof(line),
             "%s %s HTTP/1.1\r\n"
             "Host: %s:%d\r\n"
             "User-Agent: judeccaFIR-pkg/1.2.5\r\n"
             "Connection: close\r\n",
             method, full_path, host, port);
    sb_append_cstr(&req, line);

    if (token && token[0] != '\0') {
        sb_append_cstr(&req, "Authorization: Bearer ");
        sb_append_cstr(&req, token);
        sb_append_cstr(&req, "\r\n");
    }
    if (extra_headers && extra_headers[0] != '\0') {
        sb_append_cstr(&req, extra_headers);
    }
    if (body && body_len > 0) {
        snprintf(line, sizeof(line), "Content-Length: %zu\r\n", body_len);
        sb_append_cstr(&req, line);
    }
    sb_append_cstr(&req, "\r\n");

    int send_rc = pkg_send_all(fd, (const uint8_t *)req.data, req.len);
    free(req.data);
    if (send_rc != 0) {
        host_socket_close(fd);
        fprintf(stderr, "E5011: failed to send HTTP request to %s\n", registry_url);
        return -1;
    }
    if (body && body_len > 0) {
        if (pkg_send_all(fd, body, body_len) != 0) {
            host_socket_close(fd);
            fprintf(stderr, "E5011: failed to send HTTP request body to %s\n", registry_url);
            return -1;
        }
    }

    size_t cap = 4096;
    size_t len = 0;
    uint8_t *raw = (uint8_t *)malloc(cap);
    if (!raw) {
        host_socket_close(fd);
        return -1;
    }
    for (;;) {
        if (len + 4096 > cap) {
            if (cap > PKG_HTTP_MAX_BODY + PKG_HTTP_MAX_HEADERS) {
                free(raw);
                host_socket_close(fd);
                fprintf(stderr, "E5011: HTTP response too large\n");
                return -1;
            }
            cap *= 2;
            uint8_t *nraw = (uint8_t *)realloc(raw, cap);
            if (!nraw) {
                free(raw);
                host_socket_close(fd);
                return -1;
            }
            raw = nraw;
        }
        ssize_t n = recv(fd, (char *)raw + len, cap - len, 0);
        if (n < 0) {
            if (HOST_SOCKET_INTERRUPTED) continue;
            free(raw);
            host_socket_close(fd);
            fprintf(stderr, "E5011: failed to read HTTP response: %s\n", strerror(errno));
            return -1;
        }
        if (n == 0) break;
        len += (size_t)n;
    }
    host_socket_close(fd);

    /* Find \r\n\r\n separator */
    size_t hdr_end = 0;
    int found_sep = 0;
    for (size_t i = 0; i + 3 < len; i++) {
        if (raw[i] == '\r' && raw[i + 1] == '\n' && raw[i + 2] == '\r' && raw[i + 3] == '\n') {
            hdr_end = i;
            found_sep = 1;
            break;
        }
    }
    if (!found_sep) {
        free(raw);
        fprintf(stderr, "E5011: malformed HTTP response from %s\n", registry_url);
        return -1;
    }

    /* Parse status line */
    const char *sline = (const char *)raw;
    const char *sp1 = memchr(sline, ' ', hdr_end);
    if (!sp1) {
        free(raw);
        fprintf(stderr, "E5011: malformed HTTP status line\n");
        return -1;
    }
    out_resp->status_code = atoi(sp1 + 1);

    /* Parse response headers */
    size_t pos = 0;
    while (pos < hdr_end) {
        size_t lstart = pos;
        while (pos < hdr_end && raw[pos] != '\n') pos++;
        size_t llen = pos - lstart;
        if (llen > 0 && raw[lstart + llen - 1] == '\r') llen--;
        if (pos < hdr_end && raw[pos] == '\n') pos++;

        const char *h = (const char *)(raw + lstart);
        const char *col = (const char *)memchr(h, ':', llen);
        if (!col) continue;
        size_t klen = (size_t)(col - h);
        const char *val = col + 1;
        size_t vlen = llen - klen - 1;
        while (vlen > 0 && (*val == ' ' || *val == '\t')) { val++; vlen--; }

        if (klen == 16 && pkg_ascii_strncasecmp(h, "X-Judecca-Digest", 16) == 0) {
            size_t cpy = vlen < sizeof(out_resp->digest) - 1 ? vlen : sizeof(out_resp->digest) - 1;
            memcpy(out_resp->digest, val, cpy);
            out_resp->digest[cpy] = '\0';
        } else if (klen == 12 && pkg_ascii_strncasecmp(h, "Content-Type", 12) == 0) {
            size_t cpy = vlen < sizeof(out_resp->content_type) - 1 ? vlen : sizeof(out_resp->content_type) - 1;
            memcpy(out_resp->content_type, val, cpy);
            out_resp->content_type[cpy] = '\0';
        }
    }

    size_t body_off = hdr_end + 4;
    size_t blen = len - body_off;
    out_resp->body = (uint8_t *)malloc(blen + 1);
    if (!out_resp->body) {
        free(raw);
        return -1;
    }
    if (blen > 0) memcpy(out_resp->body, raw + body_off, blen);
    out_resp->body[blen] = '\0';
    out_resp->body_len = blen;
    free(raw);
    return 0;
}

static int pkg_meta_write(
    const char *meta_path,
    const char *version,
    const char *digest,
    size_t size,
    const char *owner
) {
    char safe_owner[128];
    pkg_sanitize_owner(owner, safe_owner, sizeof(safe_owner));
    char buf[768];
    int n;
    if (safe_owner[0] != '\0') {
        n = snprintf(buf, sizeof(buf),
                     "version = \"%s\"\n"
                     "digest = \"%s\"\n"
                     "size = \"%zu\"\n"
                     "owner = \"%s\"\n",
                     version, digest, size, safe_owner);
    } else {
        n = snprintf(buf, sizeof(buf),
                     "version = \"%s\"\n"
                     "digest = \"%s\"\n"
                     "size = \"%zu\"\n",
                     version, digest, size);
    }
    if (n < 0 || (size_t)n >= sizeof(buf)) return -1;
    return write_entire_file(meta_path, (const uint8_t *)buf, (size_t)n);
}

static int pkg_meta_read(
    const char *meta_path,
    char *out_version,
    size_t vcap,
    char *out_digest,
    size_t dcap,
    size_t *out_size,
    char *out_owner,
    size_t ocap
) {
    pkg_copy_str(out_version, vcap, "0.1.0");
    if (dcap > 0) out_digest[0] = '\0';
    if (out_size) *out_size = 0;
    if (out_owner && ocap > 0) out_owner[0] = '\0';

    struct stat mst;
    if (stat(meta_path, &mst) != 0) return -1;
    size_t len = 0;
    uint8_t *buf = read_entire_file(meta_path, &len);
    if (!buf) return -1;

    size_t pos = 0;
    while (pos < len) {
        size_t start = pos;
        while (pos < len && buf[pos] != '\n') pos++;
        size_t llen = pos - start;
        if (llen > 0 && buf[start + llen - 1] == '\r') llen--;
        if (pos < len && buf[pos] == '\n') pos++;

        const char *line = (const char *)(buf + start);
        char k[128], v[512];
        if (pkg_parse_dep_line_jud(line, llen, k, sizeof(k), v, sizeof(v))) {
            if (strcmp(k, "version") == 0) {
                pkg_sanitize_version(v, out_version, vcap);
            } else if (strcmp(k, "digest") == 0) {
                pkg_copy_str(out_digest, dcap, v);
            } else if (strcmp(k, "size") == 0 && out_size) {
                *out_size = (size_t)strtoull(v, NULL, 10);
            } else if (strcmp(k, "owner") == 0 && out_owner) {
                pkg_sanitize_owner(v, out_owner, ocap);
            }
        } else if (out_owner && llen > 6 && strncmp(line, "owner=", 6) == 0) {
            char raw_owner[128];
            size_t rlen = llen - 6;
            if (rlen >= sizeof(raw_owner)) rlen = sizeof(raw_owner) - 1;
            memcpy(raw_owner, line + 6, rlen);
            raw_owner[rlen] = '\0';
            pkg_sanitize_owner(raw_owner, out_owner, ocap);
        }
    }
    free(buf);
    return 0;
}

static int pkg_build_index_json(const char *reg_dir, const char *query, StrBuf *out_json) {
    DIR *d = opendir(reg_dir);
    if (!d) return -1;

    PkgStrList names;
    pkg_strlist_init(&names);
    struct dirent *ent;
    while ((ent = readdir(d)) != NULL) {
        const char *fn = ent->d_name;
        size_t fnlen = strlen(fn);
        if (fnlen <= 7 || strcmp(fn + fnlen - 7, ".tar.gz") != 0) continue;
        char pname[128];
        size_t nlen = fnlen - 7;
        if (nlen == 0 || nlen >= sizeof(pname)) continue;
        memcpy(pname, fn, nlen);
        pname[nlen] = '\0';
        if (!pkg_validate_name_jud(pname)) continue;
        if (query && query[0] != '\0' && !pkg_contains_ci(pname, query)) continue;
        pkg_strlist_push(&names, pname);
    }
    closedir(d);

    if (names.len > 1) {
        qsort(names.items, names.len, sizeof(char *), pkg_cmp_strptr);
    }

    sb_append_char(out_json, '[');
    for (size_t i = 0; i < names.len; i++) {
        const char *name = names.items[i];
        char tar_path[4608];
        char meta_path[4608];
        snprintf(tar_path, sizeof(tar_path), "%s/%s.tar.gz", reg_dir, name);
        snprintf(meta_path, sizeof(meta_path), "%s/%s.meta", reg_dir, name);

        char ver[64];
        char dig[32];
        char owner[128];
        size_t sz = 0;
        int has_meta = (pkg_meta_read(meta_path, ver, sizeof(ver), dig, sizeof(dig), &sz, owner, sizeof(owner)) == 0);
        if (!has_meta || dig[0] == '\0' || sz == 0) {
            size_t tlen = 0;
            uint8_t *tbuf = read_entire_file(tar_path, &tlen);
            if (tbuf) {
                sz = tlen;
                if (dig[0] == '\0') {
                    uint64_t h = pkg_hash_bytes_jud(tbuf, tlen);
                    snprintf(dig, sizeof(dig), "%016llx", (unsigned long long)h);
                }
                free(tbuf);
            }
        }
        if (i > 0) sb_append_char(out_json, ',');
        char item[640];
        snprintf(item, sizeof(item),
                 "{\"name\":\"%s\",\"version\":\"%s\",\"digest\":\"%s\",\"size\":%zu,\"owner\":\"%s\"}",
                 name, ver, dig, sz, owner);
        sb_append_cstr(out_json, item);
    }
    sb_append_char(out_json, ']');
    pkg_strlist_free(&names);
    return 0;
}

static void pkg_serve_send_response(
    int client_fd,
    int status_code,
    const char *reason,
    const char *content_type,
    const char *extra_headers,
    const uint8_t *body,
    size_t body_len
) {
    char hdr[2048];
    int n = snprintf(hdr, sizeof(hdr),
                     "HTTP/1.1 %d %s\r\n"
                     "Content-Type: %s\r\n"
                     "Content-Length: %zu\r\n"
                     "%s"
                     "Connection: close\r\n"
                     "\r\n",
                     status_code, reason, content_type, body_len,
                     extra_headers ? extra_headers : "");
    if (n > 0 && (size_t)n < sizeof(hdr)) {
        if (pkg_send_all(client_fd, (const uint8_t *)hdr, (size_t)n) == 0 && body && body_len > 0) {
            pkg_send_all(client_fd, body, body_len);
        }
    }
}

static void pkg_serve_send_json(HostSocket client_fd, int code, const char *reason, const char *json) {
    pkg_serve_send_response(client_fd, code, reason, "application/json", NULL,
                            (const uint8_t *)json, strlen(json));
}

static int pkg_users_handle_exists(const char *reg_dir, const char *handle) {
    char users_path[4608];
    snprintf(users_path, sizeof(users_path), "%s/.users", reg_dir);
    struct stat ust;
    if (stat(users_path, &ust) != 0) return 0;
    size_t len = 0;
    uint8_t *buf = read_entire_file(users_path, &len);
    if (!buf) return 0;

    int found = 0;
    size_t pos = 0;
    while (pos < len) {
        size_t start = pos;
        while (pos < len && buf[pos] != '\n') pos++;
        size_t llen = pos - start;
        if (llen > 0 && buf[start + llen - 1] == '\r') llen--;
        if (pos < len && buf[pos] == '\n') pos++;
        if (llen == 0) continue;

        char line[256];
        size_t cpy = llen < sizeof(line) - 1 ? llen : sizeof(line) - 1;
        memcpy(line, buf + start, cpy);
        line[cpy] = '\0';

        char h[64] = {0};
        char d[64] = {0};
        if (sscanf(line, "%63s %63s", h, d) == 2 && strcmp(h, handle) == 0) {
            found = 1;
            break;
        }
    }
    free(buf);
    return found;
}

static int pkg_users_lookup_digest(const char *reg_dir, const char *digest, char *out_handle, size_t cap) {
    if (cap > 0) out_handle[0] = '\0';
    char users_path[4608];
    snprintf(users_path, sizeof(users_path), "%s/.users", reg_dir);
    struct stat ust;
    if (stat(users_path, &ust) != 0) return 0;
    size_t len = 0;
    uint8_t *buf = read_entire_file(users_path, &len);
    if (!buf) return 0;

    int found = 0;
    size_t pos = 0;
    while (pos < len) {
        size_t start = pos;
        while (pos < len && buf[pos] != '\n') pos++;
        size_t llen = pos - start;
        if (llen > 0 && buf[start + llen - 1] == '\r') llen--;
        if (pos < len && buf[pos] == '\n') pos++;
        if (llen == 0) continue;

        char line[256];
        size_t cpy = llen < sizeof(line) - 1 ? llen : sizeof(line) - 1;
        memcpy(line, buf + start, cpy);
        line[cpy] = '\0';

        char h[64] = {0};
        char d[64] = {0};
        if (sscanf(line, "%63s %63s", h, d) == 2 && strcmp(d, digest) == 0) {
            pkg_copy_str(out_handle, cap, h);
            found = 1;
            break;
        }
    }
    free(buf);
    return found;
}

static int pkg_users_append(const char *reg_dir, const char *handle, const char *digest) {
    char users_path[4608];
    snprintf(users_path, sizeof(users_path), "%s/.users", reg_dir);
    FILE *fp = fopen(users_path, "a");
    if (!fp) return -1;
    int rc = fprintf(fp, "%s %s\n", handle, digest);
    fclose(fp);
    chmod(users_path, 0600);
    return rc > 0 ? 0 : -1;
}

static int pkg_generate_reg_token(char out_tok[64]) {
    uint8_t rnd[24];
#ifdef _WIN32
    if (!win_random(rnd, sizeof(rnd))) return -1;
#else
    FILE *fp = fopen("/dev/urandom", "rb");
    if (!fp) return -1;
    size_t got = fread(rnd, 1, sizeof(rnd), fp);
    fclose(fp);
    if (got != sizeof(rnd)) return -1;
#endif

    static const char HEX[] = "0123456789abcdef";
    memcpy(out_tok, "jreg_", 5);
    for (size_t i = 0; i < sizeof(rnd); i++) {
        out_tok[5 + i * 2] = HEX[(rnd[i] >> 4) & 0xf];
        out_tok[5 + i * 2 + 1] = HEX[rnd[i] & 0xf];
    }
    out_tok[5 + sizeof(rnd) * 2] = '\0';
    return 0;
}

static int pkg_extract_register_handle(const uint8_t *body, size_t body_len, char *out, size_t cap) {
    if (cap > 0) out[0] = '\0';
    if (!body || body_len == 0) return 0;

    if (memchr(body, '{', body_len) != NULL) {
        if (pkg_json_extract_str((const char *)body, body_len, "handle", out, cap) && out[0] != '\0') {
            return 1;
        }
    }

    /* Form-encoded fallback: handle=<name> */
    char tmp[512];
    size_t cpy = body_len < sizeof(tmp) - 1 ? body_len : sizeof(tmp) - 1;
    memcpy(tmp, body, cpy);
    tmp[cpy] = '\0';

    const char *p = NULL;
    if (strncmp(tmp, "handle=", 7) == 0) {
        p = tmp + 7;
    } else {
        const char *f = strstr(tmp, "&handle=");
        if (f) p = f + 8;
    }
    if (!p) return 0;

    char raw[128];
    size_t rlen = 0;
    while (p[rlen] != '\0' && p[rlen] != '&' && p[rlen] != '\r' && p[rlen] != '\n' &&
           p[rlen] != ' ' && p[rlen] != '\t' && rlen + 1 < sizeof(raw)) {
        raw[rlen] = p[rlen];
        rlen++;
    }
    raw[rlen] = '\0';
    pkg_url_decode(raw, out, cap);
    return out[0] != '\0' ? 1 : 0;
}

static int pkg_resolve_caller_identity(
    const char *reg_dir,
    const char *admin_token,
    const char *a2id_url,
    const char *auth_hdr,
    char *out_id,
    size_t id_cap
) {
    if (id_cap > 0) out_id[0] = '\0';
    if (!auth_hdr || pkg_ascii_strncasecmp(auth_hdr, "Bearer ", 7) != 0) {
        return -1;
    }
    const char *raw_tok = auth_hdr + 7;
    while (*raw_tok == ' ' || *raw_tok == '\t') raw_tok++;
    char bearer[512];
    pkg_copy_str(bearer, sizeof(bearer), raw_tok);
    size_t blen = strlen(bearer);
    while (blen > 0 && (bearer[blen - 1] == ' ' || bearer[blen - 1] == '\t' ||
                        bearer[blen - 1] == '\r' || bearer[blen - 1] == '\n')) {
        bearer[--blen] = '\0';
    }
    if (blen == 0) return -1;

    /* 1. Admin token */
    if (admin_token && admin_token[0] != '\0' && strcmp(bearer, admin_token) == 0) {
        pkg_copy_str(out_id, id_cap, "admin");
        return 0;
    }

    /* 2. Self-registered user token in <reg_dir>/.users */
    uint64_t h = pkg_hash_bytes_jud((const uint8_t *)bearer, blen);
    char dig[17];
    snprintf(dig, sizeof(dig), "%016llx", (unsigned long long)h);
    char handle[64];
    if (pkg_users_lookup_digest(reg_dir, dig, handle, sizeof(handle))) {
        snprintf(out_id, id_cap, "user:%s", handle);
        return 0;
    }

    /* 3. OIDC userinfo verification via --a2id-url */
    if (a2id_url && a2id_url[0] != '\0') {
        PkgHttpResponse resp;
        if (pkg_http_request("GET", a2id_url, "", bearer, NULL, NULL, 0, &resp) == 0) {
            int ok = 0;
            if (resp.status_code == 200 && resp.body && resp.body_len > 0) {
                char uname[128] = {0};
                if (!pkg_json_extract_str((const char *)resp.body, resp.body_len, "preferred_username", uname, sizeof(uname)) ||
                    uname[0] == '\0') {
                    pkg_json_extract_str((const char *)resp.body, resp.body_len, "sub", uname, sizeof(uname));
                }
                char safe_u[96];
                pkg_sanitize_owner(uname, safe_u, sizeof(safe_u));
                if (safe_u[0] != '\0') {
                    snprintf(out_id, id_cap, "a2id:%s", safe_u);
                    ok = 1;
                }
            }
            pkg_http_response_free(&resp);
            if (ok) return 0;
        }
    }

    return -1;
}

static void pkg_serve_handle_client(HostSocket client_fd, const char *reg_dir, const char *token, const char *a2id_url) {
    host_socket_timeout(client_fd, 30);

    uint8_t hdr_buf[PKG_HTTP_MAX_HEADERS + 1];
    size_t received = 0;
    size_t hdr_end = 0;
    int found_sep = 0;

    while (received < PKG_HTTP_MAX_HEADERS) {
        ssize_t n = recv(client_fd, (char *)hdr_buf + received, PKG_HTTP_MAX_HEADERS - received, 0);
        if (n < 0) {
            if (HOST_SOCKET_INTERRUPTED) continue;
            return;
        }
        if (n == 0) break;
        received += (size_t)n;
        for (size_t i = 0; i + 3 < received; i++) {
            if (hdr_buf[i] == '\r' && hdr_buf[i + 1] == '\n' &&
                hdr_buf[i + 2] == '\r' && hdr_buf[i + 3] == '\n') {
                hdr_end = i;
                found_sep = 1;
                break;
            }
        }
        if (found_sep) break;
    }
    if (!found_sep) {
        pkg_serve_send_json(client_fd, 400, "Bad Request", "{\"error\":\"malformed http request\"}");
        return;
    }
    hdr_buf[hdr_end] = '\0';

    /* Parse request line: METHOD TARGET HTTP/1.x */
    char *first_eol = strstr((char *)hdr_buf, "\r\n");
    size_t rline_len = first_eol ? (size_t)(first_eol - (char *)hdr_buf) : hdr_end;
    char rline[2048];
    if (rline_len >= sizeof(rline)) {
        pkg_serve_send_json(client_fd, 400, "Bad Request", "{\"error\":\"request line too long\"}");
        return;
    }
    memcpy(rline, hdr_buf, rline_len);
    rline[rline_len] = '\0';

    char method[16] = {0};
    char target[1024] = {0};
    if (sscanf(rline, "%15s %1023s", method, target) != 2) {
        pkg_serve_send_json(client_fd, 400, "Bad Request", "{\"error\":\"invalid request line\"}");
        return;
    }

    /* Parse headers */
    size_t content_length = 0;
    char auth_hdr[512] = {0};
    char ver_hdr[64] = {0};
    char dig_hdr[64] = {0};
    int expect_continue = 0;

    size_t pos = first_eol ? (size_t)(first_eol - (char *)hdr_buf) + 2 : hdr_end;
    while (pos < hdr_end) {
        size_t lstart = pos;
        while (pos < hdr_end && hdr_buf[pos] != '\n') pos++;
        size_t llen = pos - lstart;
        if (llen > 0 && hdr_buf[lstart + llen - 1] == '\r') llen--;
        if (pos < hdr_end && hdr_buf[pos] == '\n') pos++;

        const char *h = (const char *)(hdr_buf + lstart);
        const char *col = (const char *)memchr(h, ':', llen);
        if (!col) continue;
        size_t klen = (size_t)(col - h);
        const char *val = col + 1;
        size_t vlen = llen - klen - 1;
        while (vlen > 0 && (*val == ' ' || *val == '\t')) { val++; vlen--; }

        if (klen == 14 && pkg_ascii_strncasecmp(h, "Content-Length", 14) == 0) {
            char clbuf[32];
            size_t cpy = vlen < sizeof(clbuf) - 1 ? vlen : sizeof(clbuf) - 1;
            memcpy(clbuf, val, cpy);
            clbuf[cpy] = '\0';
            content_length = (size_t)strtoull(clbuf, NULL, 10);
        } else if (klen == 13 && pkg_ascii_strncasecmp(h, "Authorization", 13) == 0) {
            size_t cpy = vlen < sizeof(auth_hdr) - 1 ? vlen : sizeof(auth_hdr) - 1;
            memcpy(auth_hdr, val, cpy);
            auth_hdr[cpy] = '\0';
        } else if (klen == 17 && pkg_ascii_strncasecmp(h, "X-Judecca-Version", 17) == 0) {
            size_t cpy = vlen < sizeof(ver_hdr) - 1 ? vlen : sizeof(ver_hdr) - 1;
            memcpy(ver_hdr, val, cpy);
            ver_hdr[cpy] = '\0';
        } else if (klen == 16 && pkg_ascii_strncasecmp(h, "X-Judecca-Digest", 16) == 0) {
            size_t cpy = vlen < sizeof(dig_hdr) - 1 ? vlen : sizeof(dig_hdr) - 1;
            memcpy(dig_hdr, val, cpy);
            dig_hdr[cpy] = '\0';
        } else if (klen == 6 && pkg_ascii_strncasecmp(h, "Expect", 6) == 0) {
            if (vlen >= 12 && pkg_ascii_strncasecmp(val, "100-continue", 12) == 0) {
                expect_continue = 1;
            }
        }
    }

    if (content_length > PKG_HTTP_MAX_BODY) {
        pkg_serve_send_json(client_fd, 413, "Payload Too Large", "{\"error\":\"payload too large\"}");
        return;
    }

    /* Read body if Content-Length > 0 */
    uint8_t *body = NULL;
    size_t body_len = 0;
    if (content_length > 0) {
        if (expect_continue) {
            static const char CONT[] = "HTTP/1.1 100 Continue\r\n\r\n";
            pkg_send_all(client_fd, (const uint8_t *)CONT, sizeof(CONT) - 1);
        }
        body = (uint8_t *)malloc(content_length);
        if (!body) {
            pkg_serve_send_json(client_fd, 500, "Internal Server Error", "{\"error\":\"out of memory\"}");
            return;
        }
        size_t already = received - (hdr_end + 4);
        if (already > content_length) already = content_length;
        if (already > 0) {
            memcpy(body, hdr_buf + hdr_end + 4, already);
            body_len = already;
        }
        while (body_len < content_length) {
            ssize_t n = recv(client_fd, (char *)body + body_len, content_length - body_len, 0);
            if (n < 0) {
                if (HOST_SOCKET_INTERRUPTED) continue;
                free(body);
                return;
            }
            if (n == 0) break;
            body_len += (size_t)n;
        }
        if (body_len < content_length) {
            free(body);
            pkg_serve_send_json(client_fd, 400, "Bad Request", "{\"error\":\"incomplete request body\"}");
            return;
        }
    }

    /* Split target into path and query */
    char path_only[1024];
    char query_only[512] = {0};
    const char *qmark = strchr(target, '?');
    if (qmark) {
        size_t plen = (size_t)(qmark - target);
        if (plen >= sizeof(path_only)) plen = sizeof(path_only) - 1;
        memcpy(path_only, target, plen);
        path_only[plen] = '\0';
        pkg_copy_str(query_only, sizeof(query_only), qmark + 1);
    } else {
        pkg_copy_str(path_only, sizeof(path_only), target);
    }

    /* Route endpoints */
    if (strcmp(method, "GET") == 0 && strcmp(path_only, "/index.json") == 0) {
        StrBuf json;
        sb_init(&json);
        if (pkg_build_index_json(reg_dir, NULL, &json) != 0) {
            free(json.data);
            pkg_serve_send_json(client_fd, 500, "Internal Server Error", "{\"error\":\"failed to read registry\"}");
        } else {
            pkg_serve_send_response(client_fd, 200, "OK", "application/json", NULL,
                                    (const uint8_t *)json.data, json.len);
            free(json.data);
        }
    } else if (strcmp(method, "GET") == 0 && strcmp(path_only, "/search") == 0) {
        char qval[256] = {0};
        if (strncmp(query_only, "q=", 2) == 0) {
            const char *amp = strchr(query_only + 2, '&');
            char raw_q[256];
            size_t rlen = amp ? (size_t)(amp - (query_only + 2)) : strlen(query_only + 2);
            if (rlen >= sizeof(raw_q)) rlen = sizeof(raw_q) - 1;
            memcpy(raw_q, query_only + 2, rlen);
            raw_q[rlen] = '\0';
            pkg_url_decode(raw_q, qval, sizeof(qval));
        }
        StrBuf json;
        sb_init(&json);
        if (pkg_build_index_json(reg_dir, qval, &json) != 0) {
            free(json.data);
            pkg_serve_send_json(client_fd, 500, "Internal Server Error", "{\"error\":\"failed to search registry\"}");
        } else {
            pkg_serve_send_response(client_fd, 200, "OK", "application/json", NULL,
                                    (const uint8_t *)json.data, json.len);
            free(json.data);
        }
    } else if (strcmp(method, "POST") == 0 && strcmp(path_only, "/register") == 0) {
        char handle[64] = {0};
        if (!pkg_extract_register_handle(body, body_len, handle, sizeof(handle)) || !pkg_validate_handle(handle)) {
            pkg_serve_send_json(client_fd, 400, "Bad Request",
                                "{\"ok\":false,\"error\":\"invalid handle (2..32 chars of [a-z0-9_-])\"}");
        } else if (pkg_users_handle_exists(reg_dir, handle)) {
            pkg_serve_send_json(client_fd, 409, "Conflict",
                                "{\"ok\":false,\"error\":\"handle already taken\"}");
        } else {
            char new_tok[64];
            if (pkg_generate_reg_token(new_tok) != 0) {
                pkg_serve_send_json(client_fd, 500, "Internal Server Error",
                                    "{\"ok\":false,\"error\":\"failed to generate token\"}");
            } else {
                uint64_t th = pkg_hash_bytes_jud((const uint8_t *)new_tok, strlen(new_tok));
                char tok_dig[17];
                snprintf(tok_dig, sizeof(tok_dig), "%016llx", (unsigned long long)th);
                if (pkg_users_append(reg_dir, handle, tok_dig) != 0) {
                    pkg_serve_send_json(client_fd, 500, "Internal Server Error",
                                        "{\"ok\":false,\"error\":\"failed to save user\"}");
                } else {
                    char resp_json[256];
                    snprintf(resp_json, sizeof(resp_json),
                             "{\"ok\":true,\"handle\":\"%s\",\"token\":\"%s\"}",
                             handle, new_tok);
                    pkg_serve_send_json(client_fd, 201, "Created", resp_json);
                }
            }
        }
    } else if (strncmp(path_only, "/pkg/", 5) == 0) {
        const char *name = path_only + 5;
        if (!pkg_validate_name_jud(name)) {
            pkg_serve_send_json(client_fd, 400, "Bad Request", "{\"error\":\"invalid package name\"}");
        } else if (strcmp(method, "GET") == 0) {
            char tar_path[4608];
            char meta_path[4608];
            snprintf(tar_path, sizeof(tar_path), "%s/%s.tar.gz", reg_dir, name);
            snprintf(meta_path, sizeof(meta_path), "%s/%s.meta", reg_dir, name);

            size_t tlen = 0;
            uint8_t *tbuf = read_entire_file(tar_path, &tlen);
            if (!tbuf) {
                pkg_serve_send_json(client_fd, 404, "Not Found", "{\"error\":\"package not found\"}");
            } else {
                char ver[64];
                char dig[32];
                size_t msz = 0;
                if (pkg_meta_read(meta_path, ver, sizeof(ver), dig, sizeof(dig), &msz, NULL, 0) != 0 || dig[0] == '\0') {
                    uint64_t h = pkg_hash_bytes_jud(tbuf, tlen);
                    snprintf(dig, sizeof(dig), "%016llx", (unsigned long long)h);
                }
                char extra[128];
                snprintf(extra, sizeof(extra), "X-Judecca-Digest: %s\r\n", dig);
                pkg_serve_send_response(client_fd, 200, "OK", "application/gzip", extra, tbuf, tlen);
                free(tbuf);
            }
        } else if (strcmp(method, "PUT") == 0) {
            char caller_id[128] = {0};
            if (pkg_resolve_caller_identity(reg_dir, token, a2id_url, auth_hdr, caller_id, sizeof(caller_id)) != 0) {
                pkg_serve_send_json(client_fd, 401, "Unauthorized", "{\"ok\":false,\"error\":\"unauthorized\"}");
                free(body);
                return;
            }
            if (!body || body_len == 0) {
                pkg_serve_send_json(client_fd, 400, "Bad Request", "{\"error\":\"empty package archive\"}");
                free(body);
                return;
            }
            uint64_t h = pkg_hash_bytes_jud(body, body_len);
            char computed_dig[17];
            snprintf(computed_dig, sizeof(computed_dig), "%016llx", (unsigned long long)h);

            if (dig_hdr[0] != '\0' && strcmp(dig_hdr, computed_dig) != 0) {
                pkg_serve_send_json(client_fd, 400, "Bad Request", "{\"error\":\"digest mismatch\"}");
                free(body);
                return;
            }

            char tar_path[4608];
            char meta_path[4608];
            snprintf(tar_path, sizeof(tar_path), "%s/%s.tar.gz", reg_dir, name);
            snprintf(meta_path, sizeof(meta_path), "%s/%s.meta", reg_dir, name);

            char existing_ver[64];
            char existing_dig[32];
            char existing_owner[128];
            size_t existing_sz = 0;
            int has_existing = (pkg_meta_read(meta_path, existing_ver, sizeof(existing_ver),
                                              existing_dig, sizeof(existing_dig), &existing_sz,
                                              existing_owner, sizeof(existing_owner)) == 0);
            if (has_existing && existing_owner[0] != '\0' &&
                strcmp(caller_id, "admin") != 0 && strcmp(caller_id, existing_owner) != 0) {
                pkg_serve_send_json(client_fd, 403, "Forbidden",
                                    "{\"ok\":false,\"error\":\"package owned by another publisher\"}");
                free(body);
                return;
            }

            const char *stored_owner = caller_id;
            if (has_existing && existing_owner[0] != '\0' && strcmp(caller_id, "admin") == 0) {
                stored_owner = existing_owner;
            }

            if (write_entire_file(tar_path, body, body_len) != 0) {
                pkg_serve_send_json(client_fd, 500, "Internal Server Error", "{\"error\":\"failed to store package\"}");
                free(body);
                return;
            }

            char safe_ver[64];
            pkg_sanitize_version(ver_hdr, safe_ver, sizeof(safe_ver));
            if (pkg_meta_write(meta_path, safe_ver, computed_dig, body_len, stored_owner) != 0) {
                pkg_serve_send_json(client_fd, 500, "Internal Server Error", "{\"error\":\"failed to store metadata\"}");
                free(body);
                return;
            }

            char resp_json[384];
            snprintf(resp_json, sizeof(resp_json),
                     "{\"ok\":true,\"name\":\"%.64s\",\"digest\":\"%.32s\",\"owner\":\"%.128s\"}",
                     name, computed_dig, stored_owner);
            pkg_serve_send_json(client_fd, 201, "Created", resp_json);
        } else {
            pkg_serve_send_json(client_fd, 405, "Method Not Allowed", "{\"error\":\"method not allowed\"}");
        }
    } else {
        pkg_serve_send_json(client_fd, 404, "Not Found", "{\"error\":\"not found\"}");
    }

    free(body);
}

static int pkg_fetch_from_registry(const char *spec, const char *out_dir) {
    /* spec format: registry:http://host:port[/prefix]/<name> */
    const char *rest = spec + 9;
    const char *last_slash = strrchr(rest, '/');
    if (!last_slash || last_slash == rest || last_slash[1] == '\0') {
        fprintf(stderr, "E5013: malformed registry dependency spec '%s'\n", spec);
        return -1;
    }
    char reg_url[1024];
    size_t ulen = (size_t)(last_slash - rest);
    if (ulen >= sizeof(reg_url)) {
        fprintf(stderr, "E5013: registry URL too long in '%s'\n", spec);
        return -1;
    }
    memcpy(reg_url, rest, ulen);
    reg_url[ulen] = '\0';

    const char *pkg_name = last_slash + 1;
    if (!pkg_validate_name_jud(pkg_name)) {
        fprintf(stderr, "E5001: invalid package name '%s' in registry spec\n", pkg_name);
        return -1;
    }

    char req_path[256];
    snprintf(req_path, sizeof(req_path), "/pkg/%s", pkg_name);

    PkgHttpResponse resp;
    if (pkg_http_request("GET", reg_url, req_path, NULL, NULL, NULL, 0, &resp) != 0) {
        return -1;
    }
    if (resp.status_code != 200 || !resp.body || resp.body_len == 0) {
        fprintf(stderr, "E5013: registry GET %s%s failed (HTTP %d)\n", reg_url, req_path, resp.status_code);
        pkg_http_response_free(&resp);
        return -1;
    }

    /* Verify tarball digest via pure-JUDECCA FNV-1a hash */
    uint64_t h = pkg_hash_bytes_jud(resp.body, resp.body_len);
    char computed_dig[17];
    snprintf(computed_dig, sizeof(computed_dig), "%016llx", (unsigned long long)h);
    if (resp.digest[0] != '\0' && strcmp(resp.digest, computed_dig) != 0) {
        fprintf(stderr, "E5013: registry download digest mismatch for '%s' (header %s, computed %s)\n",
                pkg_name, resp.digest, computed_dig);
        pkg_http_response_free(&resp);
        return -1;
    }

    char tmp_tar[4096];
    const char *temp_root = HOST_TEMP_ROOT();
    if (!temp_root) {
        pkg_http_response_free(&resp);
        return -1;
    }
    snprintf(tmp_tar, sizeof(tmp_tar), "%s/judecca_reg_dl_%llu.tar.gz", temp_root, (unsigned long long)getpid());
    if (write_entire_file(tmp_tar, resp.body, resp.body_len) != 0) {
        fprintf(stderr, "E5013: failed to write temporary archive %s\n", tmp_tar);
        pkg_http_response_free(&resp);
        return -1;
    }
    pkg_http_response_free(&resp);

    if (cli_mkdir_p(out_dir) != 0) {
        unlink(tmp_tar);
        fprintf(stderr, "E5004: failed to create directory %s\n", out_dir);
        return -1;
    }

    char *tar_argv[6];
    tar_argv[0] = "tar";
    tar_argv[1] = "-xzf";
    tar_argv[2] = tmp_tar;
    tar_argv[3] = "-C";
    tar_argv[4] = (char *)out_dir;
    tar_argv[5] = NULL;
    int trc = run_process(tar_argv);
    unlink(tmp_tar);
    if (trc != 0) {
        fprintf(stderr, "E5013: failed to extract package archive for '%s'\n", pkg_name);
        return -1;
    }
    return 0;
}

static int pkg_is_git_url(const char *spec) {
    return strncmp(spec, "http://", 7) == 0 ||
           strncmp(spec, "https://", 8) == 0 ||
           strncmp(spec, "git@", 4) == 0 ||
           strncmp(spec, "file://", 7) == 0;
}

static int pkg_fetch_dep(const char *name, const char *spec, char *out_dir, size_t out_cap) {
    if (cli_mkdir_p(".judecca_packages") != 0) {
        fprintf(stderr, "E5004: failed to create .judecca_packages\n");
        return -1;
    }
    snprintf(out_dir, out_cap, ".judecca_packages/%s", name);
    cli_rm_rf(out_dir);

    if (strncmp(spec, "registry:", 9) == 0) {
        return pkg_fetch_from_registry(spec, out_dir);
    }

    if (pkg_is_git_url(spec)) {
        char *git_argv[7];
        git_argv[0] = "git";
        git_argv[1] = "clone";
        git_argv[2] = "--depth";
        git_argv[3] = "1";
        git_argv[4] = (char *)spec;
        git_argv[5] = out_dir;
        git_argv[6] = NULL;
        if (run_process(git_argv) != 0) {
            fprintf(stderr, "E5004: git clone failed for %s (%s)\n", name, spec);
            return -1;
        }
        char git_dir[4608];
        snprintf(git_dir, sizeof(git_dir), "%s/.git", out_dir);
        cli_rm_rf(git_dir);
        return 0;
    }

    struct stat st;
    if (stat(spec, &st) != 0 || !S_ISDIR(st.st_mode)) {
        fprintf(stderr, "E5004: local package path not found or not a directory: %s\n", spec);
        return -1;
    }
    return pkg_copy_dir_recursive(spec, out_dir);
}

static int pkg_is_word_header_line(const char *line, size_t len) {
    size_t i = 0;
    while (i < len && (line[i] == ' ' || line[i] == '\t')) i++;
    size_t j = len;
    while (j > i && (line[j - 1] == ' ' || line[j - 1] == '\t' || line[j - 1] == '\r' || line[j - 1] == '\n')) j--;
    size_t n = j - i;
    const char *s = line + i;
    return (n == 8 && memcmp(s, "word u8;", 8) == 0) ||
           (n == 9 && memcmp(s, "word u16;", 9) == 0) ||
           (n == 9 && memcmp(s, "word u32;", 9) == 0) ||
           (n == 9 && memcmp(s, "word u64;", 9) == 0) ||
           (n == 4 && memcmp(s, "%u8;", 4) == 0) ||
           (n == 5 && memcmp(s, "%u16;", 5) == 0) ||
           (n == 5 && memcmp(s, "%u32;", 5) == 0) ||
           (n == 5 && memcmp(s, "%u64;", 5) == 0);
}

static void pkg_extract_header_line(const uint8_t *buf, size_t len, char *out_hdr, size_t cap) {
    snprintf(out_hdr, cap, "word u8;");
    size_t pos = 0;
    while (pos < len) {
        size_t start = pos;
        while (pos < len && buf[pos] != '\n') pos++;
        size_t llen = pos - start;
        if (pos < len && buf[pos] == '\n') pos++;
        const char *line = (const char *)(buf + start);
        if (pkg_is_word_header_line(line, llen)) {
            size_t i = 0;
            while (i < llen && (line[i] == ' ' || line[i] == '\t')) i++;
            size_t j = llen;
            while (j > i && (line[j - 1] == ' ' || line[j - 1] == '\t' || line[j - 1] == '\r' || line[j - 1] == '\n')) j--;
            size_t n = j - i;
            if (n < cap) {
                memcpy(out_hdr, line + i, n);
                out_hdr[n] = '\0';
            }
            return;
        }
    }
}

static void pkg_append_source_stripped(StrBuf *sb, const uint8_t *buf, size_t len) {
    size_t pos = 0;
    while (pos < len) {
        size_t start = pos;
        while (pos < len && buf[pos] != '\n') pos++;
        size_t llen = pos - start;
        int had_nl = (pos < len && buf[pos] == '\n');
        if (had_nl) pos++;

        const char *line = (const char *)(buf + start);
        if (pkg_is_word_header_line(line, llen)) {
            continue;
        }
        sb_append(sb, line, llen);
        sb_append_char(sb, '\n');
    }
    sb_append_char(sb, '\n');
}

static int pkg_has_suffix(const char *s, const char *suf) {
    size_t slen = strlen(s);
    size_t suflen = strlen(suf);
    return slen >= suflen && strcmp(s + slen - suflen, suf) == 0;
}

static int pkg_bundle_sources(const PkgManifest *m, const char *out_bundle_path) {
    size_t entry_len = 0;
    uint8_t *entry_buf = read_entire_file(m->entry, &entry_len);
    if (!entry_buf) {
        fprintf(stderr, "E5005: failed to read entry file %s\n", m->entry);
        return -1;
    }

    char header[32];
    pkg_extract_header_line(entry_buf, entry_len, header, sizeof(header));

    StrBuf sb;
    sb_init(&sb);
    sb_append_cstr(&sb, header);
    sb_append_cstr(&sb, "\n\n");

    for (int i = 0; i < m->dep_count; i++) {
        char dep_src_dir[4608];
        snprintf(dep_src_dir, sizeof(dep_src_dir), ".judecca_packages/%s/src", m->deps[i].name);
        DIR *d = opendir(dep_src_dir);
        if (!d) {
            fprintf(stderr, "E5005: dependency '%s' is not installed (missing %s; run `pkg install`)\n",
                    m->deps[i].name, dep_src_dir);
            free(sb.data);
            free(entry_buf);
            return -1;
        }

        PkgStrList dep_files;
        pkg_strlist_init(&dep_files);
        int has_non_main = 0;
        struct dirent *ent;
        while ((ent = readdir(d)) != NULL) {
            if (pkg_has_suffix(ent->d_name, ".jds") || pkg_has_suffix(ent->d_name, ".jud")) {
                if (strcmp(ent->d_name, "main.jds") != 0 && strcmp(ent->d_name, "main.jud") != 0) {
                    has_non_main = 1;
                }
                pkg_strlist_push(&dep_files, ent->d_name);
            }
        }
        closedir(d);

        if (dep_files.len > 1) {
            qsort(dep_files.items, dep_files.len, sizeof(char *), pkg_cmp_strptr);
        }

        for (size_t fi = 0; fi < dep_files.len; fi++) {
            const char *fname = dep_files.items[fi];
            if (has_non_main && (strcmp(fname, "main.jds") == 0 || strcmp(fname, "main.jud") == 0)) {
                continue;
            }
            char fpath[4800];
            snprintf(fpath, sizeof(fpath), "%s/%s", dep_src_dir, fname);
            size_t flen = 0;
            uint8_t *fbuf = read_entire_file(fpath, &flen);
            if (!fbuf) {
                pkg_strlist_free(&dep_files);
                free(sb.data);
                free(entry_buf);
                return -1;
            }
            pkg_append_source_stripped(&sb, fbuf, flen);
            free(fbuf);
        }
        pkg_strlist_free(&dep_files);
    }

    pkg_append_source_stripped(&sb, entry_buf, entry_len);
    free(entry_buf);

    int wrc = write_entire_file(out_bundle_path, (const uint8_t *)sb.data, sb.len);
    free(sb.data);
    return wrc;
}

static int pkg_exec_exit_code(const char *exe_path) {
#ifdef _WIN32
    char *run_argv[] = {(char *)exe_path, NULL};
    DWORD code;
    if (win_process_wait(exe_path, run_argv, &code) != 0) {
        fprintf(stderr, "%s: Windows error %lu\n", exe_path, (unsigned long)GetLastError());
        return 127;
    }
    return (int)code;
#else
    pid_t pid = fork();
    if (pid < 0) {
        perror("fork");
        return 1;
    }
    if (pid == 0) {
        char *run_argv[2];
        run_argv[0] = (char *)exe_path;
        run_argv[1] = NULL;
        execv(exe_path, run_argv);
        perror(exe_path);
        _exit(127);
    }
    int status = 0;
    if (waitpid(pid, &status, 0) < 0) {
        perror("waitpid");
        return 1;
    }
    if (WIFEXITED(status)) return WEXITSTATUS(status);
    if (WIFSIGNALED(status)) return 128 + WTERMSIG(status);
    return 1;
#endif
}

static void pkg_derive_cwd_name(char *out, size_t cap) {
    char cwd[4096];
    if (!getcwd(cwd, sizeof(cwd))) {
        snprintf(out, cap, "judecca-app");
        return;
    }
    const char *base = strrchr(cwd, '/');
#ifdef _WIN32
    const char *backslash = strrchr(cwd, '\\');
    if (backslash && (!base || backslash > base)) base = backslash;
#endif
    base = base ? base + 1 : cwd;
    size_t j = 0;
    for (size_t i = 0; base[i] != '\0' && j + 1 < cap && j < 64; i++) {
        unsigned char c = (unsigned char)base[i];
        if (c >= 'A' && c <= 'Z') c = (unsigned char)(c - 'A' + 'a');
        if ((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '-') {
            out[j++] = (char)c;
        } else {
            out[j++] = '-';
        }
    }
    out[j] = '\0';
    if (j == 0) snprintf(out, cap, "judecca-app");
}

static int cmd_pkg_init(int argc, char **argv) {
    char pkg_name[128];
    const char *project = ".";
    if (argc >= 4) {
        if (!pkg_validate_name_jud(argv[3])) {
            fprintf(stderr, "E5001: invalid package name '%s' (must be 1..64 chars of [a-z0-9_-])\n", argv[3]);
            return 1;
        }
        snprintf(pkg_name, sizeof(pkg_name), "%s", argv[3]);
#ifdef _WIN32
        project = pkg_name;
#endif
    } else {
        pkg_derive_cwd_name(pkg_name, sizeof(pkg_name));
    }

    char src_dir[256], deps_dir[256], manifest[256], entry[256];
    snprintf(src_dir, sizeof(src_dir), "%s/src", project);
    snprintf(deps_dir, sizeof(deps_dir), "%s/.judecca_packages", project);
    snprintf(manifest, sizeof(manifest), "%s/judecca.toml", project);
    snprintf(entry, sizeof(entry), "%s/src/main.jds", project);
    if (cli_mkdir_p(src_dir) != 0 || cli_mkdir_p(deps_dir) != 0) {
        fprintf(stderr, "E5004: failed to create project directories\n");
        return 1;
    }

    PkgManifest m;
    memset(&m, 0, sizeof(m));
    snprintf(m.name, sizeof(m.name), "%s", pkg_name);
    snprintf(m.version, sizeof(m.version), "0.1.0");
    snprintf(m.entry, sizeof(m.entry), "src/main.jds");
    m.dep_count = 0;

    if (pkg_manifest_save(manifest, &m) != 0) {
        fprintf(stderr, "E5004: failed to write judecca.toml\n");
        return 1;
    }

    static const char *MAIN_TEMPLATE =
        "word u8;\n"
        "\n"
        "fn main() -> word {\n"
        "    return 0;\n"
        "}\n";

    struct stat st;
    if (stat(entry, &st) != 0) {
        if (write_entire_file(entry, (const uint8_t *)MAIN_TEMPLATE, strlen(MAIN_TEMPLATE)) != 0) {
            fprintf(stderr, "E5004: failed to write src/main.jds\n");
            return 1;
        }
    }

    printf("Initialized JUDECCA package '%s' (judecca.toml, src/main.jds, .judecca_packages/)\n", pkg_name);
    return 0;
}

static int cmd_pkg_add(int argc, char **argv) {
    if (argc < 4) {
        fprintf(stderr, "Usage: %s pkg add <name> [<path_or_git_url>] [--registry <url>]\n", argv[0]);
        return 2;
    }
    const char *name = argv[3];
    const char *spec = NULL;
    const char *reg_arg = NULL;
    char reg_spec_buf[1024];

    for (int i = 4; i < argc; i++) {
        if (strcmp(argv[i], "--registry") == 0 && i + 1 < argc) {
            reg_arg = argv[++i];
        } else if (spec == NULL && argv[i][0] != '-') {
            spec = argv[i];
        } else {
            fprintf(stderr, "Unknown pkg add option: %s\n", argv[i]);
            return 2;
        }
    }

    if (!pkg_validate_name_jud(name)) {
        fprintf(stderr, "E5001: invalid package name '%s' (must be 1..64 chars of [a-z0-9_-])\n", name);
        return 1;
    }

    if (spec == NULL) {
        char reg_url[900];
        if (pkg_resolve_registry_url(reg_arg, reg_url, sizeof(reg_url)) != 0) {
            return 1;
        }
        snprintf(reg_spec_buf, sizeof(reg_spec_buf), "registry:%.900s/%.64s", reg_url, name);
        spec = reg_spec_buf;
    }

    PkgManifest m;
    if (pkg_manifest_load("judecca.toml", &m) != 0) {
        fprintf(stderr, "E5004: judecca.toml not found in current directory\n");
        return 1;
    }

    char dep_dir[4608];
    if (pkg_fetch_dep(name, spec, dep_dir, sizeof(dep_dir)) != 0) {
        return 1;
    }

    char digest[17];
    if (pkg_hash_directory(dep_dir, digest) != 0) {
        fprintf(stderr, "E5003: failed to compute digest for %s\n", name);
        return 1;
    }

    int found = -1;
    for (int i = 0; i < m.dep_count; i++) {
        if (strcmp(m.deps[i].name, name) == 0) { found = i; break; }
    }
    if (found >= 0) {
        snprintf(m.deps[found].spec, sizeof(m.deps[found].spec), "%s", spec);
    } else if (m.dep_count < PKG_MAX_DEPS) {
        snprintf(m.deps[m.dep_count].name, sizeof(m.deps[m.dep_count].name), "%s", name);
        snprintf(m.deps[m.dep_count].spec, sizeof(m.deps[m.dep_count].spec), "%s", spec);
        m.dep_count++;
    } else {
        fprintf(stderr, "E5004: maximum dependency limit (%d) reached\n", PKG_MAX_DEPS);
        return 1;
    }

    if (pkg_manifest_save("judecca.toml", &m) != 0) {
        fprintf(stderr, "E5004: failed to update judecca.toml\n");
        return 1;
    }

    PkgLock lk;
    memset(&lk, 0, sizeof(lk));
    pkg_lock_load("judecca.lock", &lk);
    pkg_lock_set(&lk, name, digest);
    if (pkg_lock_save("judecca.lock", &lk) != 0) {
        fprintf(stderr, "E5004: failed to write judecca.lock\n");
        return 1;
    }

    printf("Added dependency '%s' (%s) [digest: %s]\n", name, spec, digest);
    return 0;
}

static int cmd_pkg_remove(int argc, char **argv) {
    if (argc < 4) {
        fprintf(stderr, "Usage: %s pkg remove <name>\n", argv[0]);
        return 2;
    }
    const char *name = argv[3];
    if (!pkg_validate_name_jud(name)) {
        fprintf(stderr, "E5001: invalid package name '%s'\n", name);
        return 1;
    }

    PkgManifest m;
    if (pkg_manifest_load("judecca.toml", &m) != 0) {
        fprintf(stderr, "E5004: judecca.toml not found in current directory\n");
        return 1;
    }

    int found = -1;
    for (int i = 0; i < m.dep_count; i++) {
        if (strcmp(m.deps[i].name, name) == 0) { found = i; break; }
    }
    if (found < 0) {
        fprintf(stderr, "E5004: dependency '%s' not found in judecca.toml\n", name);
        return 1;
    }

    for (int j = found; j + 1 < m.dep_count; j++) {
        m.deps[j] = m.deps[j + 1];
    }
    m.dep_count--;

    if (pkg_manifest_save("judecca.toml", &m) != 0) {
        fprintf(stderr, "E5004: failed to update judecca.toml\n");
        return 1;
    }

    char dep_dir[4608];
    snprintf(dep_dir, sizeof(dep_dir), ".judecca_packages/%s", name);
    cli_rm_rf(dep_dir);

    if (pkg_lock_exists("judecca.lock")) {
        PkgLock lk;
        if (pkg_lock_load("judecca.lock", &lk) == 0) {
            pkg_lock_remove(&lk, name);
            pkg_lock_save("judecca.lock", &lk);
        }
    }

    printf("Removed dependency '%s'\n", name);
    return 0;
}

static int cmd_pkg_install(int argc, char **argv) {
    int update_lock = 0;
    for (int i = 3; i < argc; i++) {
        if (strcmp(argv[i], "--update-lock") == 0) {
            update_lock = 1;
        } else {
            fprintf(stderr, "Unknown pkg install option: %s\n", argv[i]);
            return 2;
        }
    }

    PkgManifest m;
    if (pkg_manifest_load("judecca.toml", &m) != 0) {
        fprintf(stderr, "E5004: judecca.toml not found in current directory\n");
        return 1;
    }

    int has_lock = pkg_lock_exists("judecca.lock");
    PkgLock existing_lk;
    memset(&existing_lk, 0, sizeof(existing_lk));
    if (has_lock && !update_lock) {
        if (pkg_lock_load("judecca.lock", &existing_lk) != 0) {
            fprintf(stderr, "E5002: failed to parse judecca.lock\n");
            return 1;
        }
    }

    PkgLock new_lk;
    memset(&new_lk, 0, sizeof(new_lk));

    if (cli_mkdir_p(".judecca_packages") != 0) {
        fprintf(stderr, "E5004: failed to create .judecca_packages\n");
        return 1;
    }

    for (int i = 0; i < m.dep_count; i++) {
        const char *name = m.deps[i].name;
        const char *spec = m.deps[i].spec;
        if (!pkg_validate_name_jud(name)) {
            fprintf(stderr, "E5001: invalid dependency name '%s' in judecca.toml\n", name);
            return 1;
        }
        char dep_dir[4608];
        if (pkg_fetch_dep(name, spec, dep_dir, sizeof(dep_dir)) != 0) {
            return 1;
        }
        char digest[17];
        if (pkg_hash_directory(dep_dir, digest) != 0) {
            fprintf(stderr, "E5003: failed to compute digest for '%s'\n", name);
            return 1;
        }
        if (has_lock && !update_lock) {
            const char *expected = pkg_lock_find(&existing_lk, name);
            if (!expected || strcmp(expected, digest) != 0) {
                fprintf(stderr,
                    "E5002: lockfile digest mismatch for '%s' (expected %s, got %s)\n",
                    name, expected ? expected : "<missing>", digest);
                return 1;
            }
        }
        pkg_lock_set(&new_lk, name, digest);
        printf("  installed %-20s %s [%s]\n", name, spec, digest);
    }

    if (!has_lock || update_lock) {
        if (pkg_lock_save("judecca.lock", &new_lk) != 0) {
            fprintf(stderr, "E5004: failed to write judecca.lock\n");
            return 1;
        }
    }

    printf("Installed %d package(s) for '%s'%s\n",
           m.dep_count, m.name,
           (has_lock && !update_lock) ? " (lockfile verified)" : "");
    return 0;
}

static int cmd_pkg_list(void) {
    PkgManifest m;
    if (pkg_manifest_load("judecca.toml", &m) != 0) {
        fprintf(stderr, "E5004: judecca.toml not found in current directory\n");
        return 1;
    }

    PkgLock lk;
    memset(&lk, 0, sizeof(lk));
    int has_lock = (pkg_lock_load("judecca.lock", &lk) == 0);

    printf("Package: %s v%s (entry: %s)\n", m.name, m.version, m.entry);
    if (m.dep_count == 0) {
        printf("Dependencies: (none)\n");
        return 0;
    }
    printf("Dependencies (%d):\n", m.dep_count);
    for (int i = 0; i < m.dep_count; i++) {
        const char *digest = has_lock ? pkg_lock_find(&lk, m.deps[i].name) : NULL;
        printf("  - %-20s %s  [lock: %s]\n",
               m.deps[i].name,
               m.deps[i].spec,
               digest ? digest : "unlocked");
    }
    return 0;
}

static int pkg_do_build(
    const char *prog_argv0,
    const PkgManifest *m,
    const char *out_path,
    int use_fir,
    int with_stdlib,
    int print_result,
    const char *target
) {
    char bundle_path[4096];
    const char *temp_root = HOST_TEMP_ROOT();
    if (!temp_root) return 1;
    snprintf(bundle_path, sizeof(bundle_path), "%s/judecca_pkg_bundle_%llu.jds", temp_root,
             (unsigned long long)getpid());
    if (pkg_bundle_sources(m, bundle_path) != 0) {
        unlink(bundle_path);
        return 1;
    }

    int rc = 0;
    if (use_fir || target != NULL) {
        char *b_argv[10];
        int bi = 0;
        b_argv[bi++] = (char *)prog_argv0;
        b_argv[bi++] = "build";
        b_argv[bi++] = bundle_path;
        b_argv[bi++] = "-o";
        b_argv[bi++] = (char *)out_path;
        if (use_fir) b_argv[bi++] = "--fir";
        if (target != NULL) {
            b_argv[bi++] = "--target";
            b_argv[bi++] = (char *)target;
        }
        b_argv[bi] = NULL;
        rc = cmd_build_fir(bi, b_argv);
    } else {
        rc = cmd_build_or_run(0, bundle_path, out_path, with_stdlib, NULL, print_result, 0, 0);
    }

    unlink(bundle_path);
    return rc;
}

static int cmd_pkg_build(int argc, char **argv) {
    const char *out_path = NULL;
    const char *target = NULL;
    int use_fir = 0;
    int with_stdlib = 0;
    int print_result = 0;

    for (int i = 3; i < argc; i++) {
        if ((strcmp(argv[i], "-o") == 0 || strcmp(argv[i], "--output") == 0) && i + 1 < argc) {
            out_path = argv[++i];
        } else if (strcmp(argv[i], "--fir") == 0) {
            use_fir = 1;
        } else if (strcmp(argv[i], "--with-stdlib") == 0) {
            with_stdlib = 1;
        } else if (strcmp(argv[i], "--print-result") == 0) {
            print_result = 1;
        } else if (strcmp(argv[i], "--target") == 0 && i + 1 < argc) {
            target = argv[++i];
        } else {
            fprintf(stderr, "Unknown pkg build option: %s\n", argv[i]);
            return 2;
        }
    }

    PkgManifest m;
    if (pkg_manifest_load("judecca.toml", &m) != 0) {
        fprintf(stderr, "E5004: judecca.toml not found in current directory\n");
        return 1;
    }

    char default_out[256];
    if (!out_path) {
        snprintf(default_out, sizeof(default_out), "./%s" HOST_EXE_SUFFIX, m.name);
        out_path = default_out;
    }

    return pkg_do_build(argv[0], &m, out_path, use_fir, with_stdlib, print_result, target);
}

static int cmd_pkg_run(int argc, char **argv) {
    int use_fir = -1;
    int with_stdlib = 0;
    int print_result = 0;

    for (int i = 3; i < argc; i++) {
        if (strcmp(argv[i], "--fir") == 0) {
            use_fir = 1;
        } else if (strcmp(argv[i], "--with-stdlib") == 0) {
            with_stdlib = 1;
            if (use_fir < 0) use_fir = 0;
        } else if (strcmp(argv[i], "--print-result") == 0) {
            print_result = 1;
        } else {
            fprintf(stderr, "Unknown pkg run option: %s\n", argv[i]);
            return 2;
        }
    }
    if (use_fir < 0) {
#ifdef _WIN32
        use_fir = 0;
#else
        use_fir = 1;
#endif
    }

    PkgManifest m;
    if (pkg_manifest_load("judecca.toml", &m) != 0) {
        fprintf(stderr, "E5004: judecca.toml not found in current directory\n");
        return 1;
    }

    char tmp_exe[4096];
    const char *temp_root = HOST_TEMP_ROOT();
    if (!temp_root) return 1;
    snprintf(tmp_exe, sizeof(tmp_exe), "%s/judecca_pkg_run_%llu" HOST_EXE_SUFFIX, temp_root, (unsigned long long)getpid());
    int brc = pkg_do_build(argv[0], &m, tmp_exe, use_fir, with_stdlib, print_result, NULL);
    if (brc != 0) {
        unlink(tmp_exe);
        return brc;
    }

    int rrc = pkg_exec_exit_code(tmp_exe);
    unlink(tmp_exe);
    return rrc;
}


static int cmd_pkg_serve(int argc, char **argv) {
    const char *bind_addr = "127.0.0.1:8080";
    const char *reg_dir = ".judecca_registry";
    const char *token = NULL;
    const char *a2id_url = NULL;
    int max_requests = 0;

    for (int i = 3; i < argc; i++) {
        if (strcmp(argv[i], "--bind") == 0 && i + 1 < argc) {
            bind_addr = argv[++i];
        } else if (strcmp(argv[i], "--dir") == 0 && i + 1 < argc) {
            reg_dir = argv[++i];
        } else if (strcmp(argv[i], "--token") == 0 && i + 1 < argc) {
            token = argv[++i];
        } else if (strcmp(argv[i], "--a2id-url") == 0 && i + 1 < argc) {
            a2id_url = argv[++i];
        } else if (strcmp(argv[i], "--max-requests") == 0 && i + 1 < argc) {
            max_requests = atoi(argv[++i]);
        } else {
            fprintf(stderr, "Unknown pkg serve option: %s\n", argv[i]);
            return 2;
        }
    }

    const char *colon = strrchr(bind_addr, ':');
    if (!colon || colon == bind_addr || colon[1] == '\0') {
        fprintf(stderr, "E5010: --bind must be <addr:port> (got '%s')\n", bind_addr);
        return 2;
    }
    char host[256];
    size_t hlen = (size_t)(colon - bind_addr);
    if (hlen >= sizeof(host)) {
        fprintf(stderr, "E5010: bind address too long\n");
        return 2;
    }
    memcpy(host, bind_addr, hlen);
    host[hlen] = '\0';
    const char *port_str = colon + 1;
    int port = atoi(port_str);
    if (port <= 0 || port > 65535) {
        fprintf(stderr, "E5010: invalid port in --bind '%s'\n", bind_addr);
        return 2;
    }

    if (cli_mkdir_p(reg_dir) != 0) {
        fprintf(stderr, "E5004: failed to create registry directory %s\n", reg_dir);
        return 1;
    }

#ifndef _WIN32
    signal(SIGPIPE, SIG_IGN);
#endif

    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_flags = AI_PASSIVE;

    struct addrinfo *res = NULL;
    if (getaddrinfo(host, port_str, &hints, &res) != 0 || !res) {
        fprintf(stderr, "E5011: failed to resolve bind address '%s'\n", bind_addr);
        return 1;
    }

    HostSocket listen_fd = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
    if (listen_fd == HOST_BAD_SOCKET) {
        perror("socket");
        freeaddrinfo(res);
        return 1;
    }
    int yes = 1;
#ifdef _WIN32
    setsockopt(listen_fd, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, HOST_SOCKET_OPTION &yes, sizeof(yes));
#else
    setsockopt(listen_fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
#endif

    if (bind(listen_fd, res->ai_addr, res->ai_addrlen) != 0) {
        fprintf(stderr, "E5011: failed to bind %s: %s\n", bind_addr, strerror(errno));
        host_socket_close(listen_fd);
        freeaddrinfo(res);
        return 1;
    }
    freeaddrinfo(res);

    if (listen(listen_fd, 64) != 0) {
        perror("listen");
        host_socket_close(listen_fd);
        return 1;
    }

    printf("judeccaFIR pkg registry listening on http://%s (dir: %s)\n", bind_addr, reg_dir);
    fflush(stdout);

    int handled = 0;
    while (max_requests <= 0 || handled < max_requests) {
        HostSocket client_fd = accept(listen_fd, NULL, NULL);
        if (client_fd == HOST_BAD_SOCKET) {
            if (HOST_SOCKET_INTERRUPTED) continue;
            perror("accept");
            break;
        }
        pkg_serve_handle_client(client_fd, reg_dir, token, a2id_url);
        host_socket_close(client_fd);
        handled++;
    }

    host_socket_close(listen_fd);
    return 0;
}

static int cmd_pkg_publish(int argc, char **argv) {
    const char *reg_arg = NULL;
    const char *token = NULL;

    for (int i = 3; i < argc; i++) {
        if (strcmp(argv[i], "--registry") == 0 && i + 1 < argc) {
            reg_arg = argv[++i];
        } else if (strcmp(argv[i], "--token") == 0 && i + 1 < argc) {
            token = argv[++i];
        } else {
            fprintf(stderr, "Unknown pkg publish option: %s\n", argv[i]);
            return 2;
        }
    }
    char saved_token[256] = {0};
    if (!token || token[0] == '\0') {
        token = getenv("JUDECCA_TOKEN");
    }
    if (!token || token[0] == '\0') {
        token = getenv("JUDECCA_REGISTRY_TOKEN");
    }
    if (!token || token[0] == '\0') {
        if (pkg_credentials_load(saved_token, sizeof(saved_token)) == 0 && saved_token[0] != '\0') {
            token = saved_token;
        }
    }

    char reg_url[1024];
    if (pkg_resolve_registry_url(reg_arg, reg_url, sizeof(reg_url)) != 0) {
        return 1;
    }

    PkgManifest m;
    if (pkg_manifest_load("judecca.toml", &m) != 0) {
        fprintf(stderr, "E5004: judecca.toml not found in current directory\n");
        return 1;
    }
    if (!pkg_validate_name_jud(m.name)) {
        fprintf(stderr, "E5001: invalid package name '%s' in judecca.toml\n", m.name);
        return 1;
    }
    struct stat st;
    if (stat("src", &st) != 0 || !S_ISDIR(st.st_mode)) {
        fprintf(stderr, "E5004: src/ directory not found in current directory\n");
        return 1;
    }

    char tmp_tar[4096];
    const char *temp_root = HOST_TEMP_ROOT();
    if (!temp_root) return 1;
    snprintf(tmp_tar, sizeof(tmp_tar), "%s/judecca_pub_%llu.tar.gz", temp_root, (unsigned long long)getpid());
    unlink(tmp_tar);

    char *tar_argv[6];
    tar_argv[0] = "tar";
    tar_argv[1] = "-czf";
    tar_argv[2] = tmp_tar;
    tar_argv[3] = "judecca.toml";
    tar_argv[4] = "src";
    tar_argv[5] = NULL;
    if (run_process(tar_argv) != 0) {
        unlink(tmp_tar);
        fprintf(stderr, "E5012: failed to pack project archive with tar\n");
        return 1;
    }

    size_t tar_len = 0;
    uint8_t *tar_buf = read_entire_file(tmp_tar, &tar_len);
    unlink(tmp_tar);
    if (!tar_buf || tar_len == 0) {
        free(tar_buf);
        fprintf(stderr, "E5012: failed to read packed archive\n");
        return 1;
    }

    uint64_t h = pkg_hash_bytes_jud(tar_buf, tar_len);
    char digest[17];
    snprintf(digest, sizeof(digest), "%016llx", (unsigned long long)h);

    char safe_ver[64];
    pkg_sanitize_version(m.version, safe_ver, sizeof(safe_ver));

    char req_path[256];
    snprintf(req_path, sizeof(req_path), "/pkg/%s", m.name);

    char extra[256];
    snprintf(extra, sizeof(extra),
             "Content-Type: application/gzip\r\n"
             "X-Judecca-Version: %s\r\n"
             "X-Judecca-Digest: %s\r\n",
             safe_ver, digest);

    PkgHttpResponse resp;
    int hrc = pkg_http_request("PUT", reg_url, req_path, token, extra, tar_buf, tar_len, &resp);
    free(tar_buf);
    if (hrc != 0) {
        return 1;
    }

    if (resp.status_code == 401) {
        fprintf(stderr, "E5012: registry rejected publish (HTTP 401 Unauthorized)\n");
        pkg_http_response_free(&resp);
        return 1;
    }
    if (resp.status_code == 403) {
        fprintf(stderr, "E5013: package owned by another publisher (HTTP 403 Forbidden)\n");
        pkg_http_response_free(&resp);
        return 1;
    }
    if (resp.status_code != 200 && resp.status_code != 201) {
        fprintf(stderr, "E5012: publish failed (HTTP %d): %s\n",
                resp.status_code, resp.body ? (const char *)resp.body : "");
        pkg_http_response_free(&resp);
        return 1;
    }

    pkg_http_response_free(&resp);
    printf("Published '%s' v%s to %s [digest: %s] (%zu bytes)\n",
           m.name, safe_ver, reg_url, digest, tar_len);
    return 0;
}

static int cmd_pkg_register(int argc, char **argv) {
    const char *handle = NULL;
    const char *reg_arg = NULL;

    for (int i = 3; i < argc; i++) {
        if (strcmp(argv[i], "--registry") == 0 && i + 1 < argc) {
            reg_arg = argv[++i];
        } else if (handle == NULL && argv[i][0] != '-') {
            handle = argv[i];
        } else {
            fprintf(stderr, "Unknown pkg register option: %s\n", argv[i]);
            return 2;
        }
    }
    if (!handle || handle[0] == '\0') {
        fprintf(stderr, "Usage: %s pkg register <handle> [--registry <url>]\n", argv[0]);
        return 2;
    }
    if (!pkg_validate_handle(handle)) {
        fprintf(stderr, "E5014: invalid handle '%s' (must be 2..32 chars of [a-z0-9_-])\n", handle);
        return 1;
    }

    char reg_url[1024];
    if (pkg_resolve_registry_url(reg_arg, reg_url, sizeof(reg_url)) != 0) {
        return 1;
    }

    char req_body[128];
    int blen = snprintf(req_body, sizeof(req_body), "{\"handle\":\"%s\"}", handle);
    if (blen <= 0 || (size_t)blen >= sizeof(req_body)) return 1;

    PkgHttpResponse resp;
    if (pkg_http_request("POST", reg_url, "/register", NULL,
                         "Content-Type: application/json\r\n",
                         (const uint8_t *)req_body, (size_t)blen, &resp) != 0) {
        return 1;
    }

    if (resp.status_code == 409) {
        fprintf(stderr, "E5014: handle '%s' is already taken (HTTP 409 Conflict)\n", handle);
        pkg_http_response_free(&resp);
        return 1;
    }
    if (resp.status_code != 200 && resp.status_code != 201) {
        fprintf(stderr, "E5014: registration failed (HTTP %d): %s\n",
                resp.status_code, resp.body ? (const char *)resp.body : "");
        pkg_http_response_free(&resp);
        return 1;
    }

    char tok[256] = {0};
    if (!resp.body || !pkg_json_extract_str((const char *)resp.body, resp.body_len, "token", tok, sizeof(tok)) || tok[0] == '\0') {
        fprintf(stderr, "E5014: registry did not return a token\n");
        pkg_http_response_free(&resp);
        return 1;
    }
    pkg_http_response_free(&resp);

    if (pkg_credentials_save(tok) != 0) {
        fprintf(stderr, "E5014: failed to save credentials to ~/.judecca/credentials\n");
        return 1;
    }

    char cred_path[4200];
    pkg_credentials_path(cred_path, sizeof(cred_path));
    printf("Registered handle '%s' on %s (credentials saved to %s)\n", handle, reg_url, cred_path);
    return 0;
}

static int cmd_pkg_search(int argc, char **argv) {
    const char *query = NULL;
    const char *reg_arg = NULL;

    for (int i = 3; i < argc; i++) {
        if (strcmp(argv[i], "--registry") == 0 && i + 1 < argc) {
            reg_arg = argv[++i];
        } else if (query == NULL && argv[i][0] != '-') {
            query = argv[i];
        } else {
            fprintf(stderr, "Unknown pkg search option: %s\n", argv[i]);
            return 2;
        }
    }

    char reg_url[1024];
    if (pkg_resolve_registry_url(reg_arg, reg_url, sizeof(reg_url)) != 0) {
        return 1;
    }

    char req_path[512];
    if (query && query[0] != '\0') {
        char enc[384];
        pkg_url_encode(query, enc, sizeof(enc));
        snprintf(req_path, sizeof(req_path), "/search?q=%s", enc);
    } else {
        snprintf(req_path, sizeof(req_path), "/index.json");
    }

    PkgHttpResponse resp;
    if (pkg_http_request("GET", reg_url, req_path, NULL, NULL, NULL, 0, &resp) != 0) {
        return 1;
    }
    if (resp.status_code != 200 || !resp.body) {
        fprintf(stderr, "E5013: registry search failed (HTTP %d)\n", resp.status_code);
        pkg_http_response_free(&resp);
        return 1;
    }

    const char *js = (const char *)resp.body;
    size_t jlen = resp.body_len;
    int count = 0;

    size_t pos = 0;
    while (pos < jlen) {
        const char *lbrace = (const char *)memchr(js + pos, '{', jlen - pos);
        if (!lbrace) break;
        size_t ostart = (size_t)(lbrace - js);
        const char *rbrace = (const char *)memchr(js + ostart, '}', jlen - ostart);
        if (!rbrace) break;
        size_t olen = (size_t)(rbrace - lbrace) + 1;

        char name[128], ver[64], dig[32], owner[128];
        if (pkg_json_extract_str(lbrace, olen, "name", name, sizeof(name))) {
            pkg_json_extract_str(lbrace, olen, "version", ver, sizeof(ver));
            pkg_json_extract_str(lbrace, olen, "digest", dig, sizeof(dig));
            pkg_json_extract_str(lbrace, olen, "owner", owner, sizeof(owner));
            size_t sz = pkg_json_extract_size(lbrace, olen, "size");
            if (count == 0) {
                printf("Registry %s:\n", reg_url);
            }
            printf("  %-20s v%-10s [owner: %-16s] [digest: %s] (%zu bytes)\n",
                   name, ver[0] ? ver : "0.1.0", owner[0] ? owner : "-", dig[0] ? dig : "-", sz);
            count++;
        }
        pos = ostart + olen;
    }

    if (count == 0) {
        if (query && query[0]) {
            printf("No packages found in %s matching '%s'\n", reg_url, query);
        } else {
            printf("No packages found in %s\n", reg_url);
        }
    }
    pkg_http_response_free(&resp);
    return 0;
}

static int cmd_pkg(int argc, char **argv) {
    if (argc < 3) {
        fprintf(stderr,
            "Usage:\n"
            "  %s pkg init [name]\n"
            "  %s pkg add <name> [<path_or_git_url>] [--registry <url>]\n"
            "  %s pkg remove <name>\n"
            "  %s pkg install [--update-lock]\n"
            "  %s pkg list\n"
            "  %s pkg search [query] [--registry <url>]\n"
            "  %s pkg publish [--registry <url>] [--token <secret>]\n"
            "  %s pkg register <handle> [--registry <url>]\n"
            "  %s pkg serve [--bind <addr:port>] [--dir <registry_dir>] [--token <secret>] [--a2id-url <url>] [--max-requests N]\n"
            "  %s pkg build [-o <out>] [--fir] [--with-stdlib] [--target linux-x86_64|windows-x86_64]\n"
            "  %s pkg run [--fir] [--with-stdlib] [--print-result]\n",
            argv[0], argv[0], argv[0], argv[0], argv[0],
            argv[0], argv[0], argv[0], argv[0], argv[0], argv[0]);
        return 2;
    }
    if (pkg_ensure_jud_linked() != 0) return 1;

    const char *sub = argv[2];
    if (strcmp(sub, "init") == 0) return cmd_pkg_init(argc, argv);
    if (strcmp(sub, "add") == 0) return cmd_pkg_add(argc, argv);
    if (strcmp(sub, "remove") == 0) return cmd_pkg_remove(argc, argv);
    if (strcmp(sub, "install") == 0) return cmd_pkg_install(argc, argv);
    if (strcmp(sub, "list") == 0) return cmd_pkg_list();
    if (strcmp(sub, "search") == 0) return cmd_pkg_search(argc, argv);
    if (strcmp(sub, "publish") == 0) return cmd_pkg_publish(argc, argv);
    if (strcmp(sub, "register") == 0) return cmd_pkg_register(argc, argv);
    if (strcmp(sub, "serve") == 0) return cmd_pkg_serve(argc, argv);
    if (strcmp(sub, "build") == 0) return cmd_pkg_build(argc, argv);
    if (strcmp(sub, "run") == 0) return cmd_pkg_run(argc, argv);

    fprintf(stderr, "Unknown pkg subcommand: %s\n", sub);
    return 2;
}
