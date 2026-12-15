/* JUDECCA FIR Standard Library — JSON Parser/Serializer & HTTP/1.1 + HTTPS(TLS) Runtime
 *
 * Included by runtime/fir_stdlib_rt.c (pure C99, zero static OpenSSL linkage).
 * HTTPS(TLS) dynamically loads libssl.so.3 / libssl.so.1.1 / libssl.so via dlopen/dlsym.
 *
 * Handle tags (non-canonical upper 32-bit tags so handles never collide with
 * C string literal pointers or small integer keys):
 *   - Buffer / String handle:  0x4A425546_xxxxxxxxULL ("JBUF")
 *   - JSON Object handle:      0x4A4F424A_xxxxxxxxULL ("JOBJ")
 *   - HTTP Server handle:      0x48535256_xxxxxxxxULL ("HSRV")
 *   - HTTP Response handle:    0x48525350_xxxxxxxxULL ("HRSP")
 */

#ifndef _WIN32
#include <netdb.h>
#endif

#define FIR_BUF_TAG   0x4A42554600000000ULL
#define FIR_JOBJ_TAG  0x4A4F424A00000000ULL
#define FIR_HSRV_TAG  0x4853525600000000ULL
#define FIR_HRSP_TAG  0x4852535000000000ULL
#define FIR_TAG_MASK  0xFFFFFFFF00000000ULL

/* =========================================================================
 * 1. Arena-Managed String / Byte Buffer Table
 * ========================================================================= */

#define FIR_BUF_MAX 2048

typedef struct {
    int used;
    char *data;
    size_t len;
} FirBufSlot;

static FirBufSlot fir_buf_table[FIR_BUF_MAX];

static uint64_t fir_buf_alloc(const char *data, size_t len) {
    for (int i = 1; i < FIR_BUF_MAX; i++) {
        if (!fir_buf_table[i].used) {
            char *p = (char *)malloc(len + 1);
            if (!p) return 0ULL;
            if (len > 0 && data) memcpy(p, data, len);
            p[len] = '\0';
            fir_buf_table[i].used = 1;
            fir_buf_table[i].data = p;
            fir_buf_table[i].len = len;
            return FIR_BUF_TAG | (uint64_t)(uint32_t)i;
        }
    }
    return 0ULL;
}

static int fir_buf_get(uint64_t handle, const char **out_ptr, size_t *out_len) {
    if ((handle & FIR_TAG_MASK) != FIR_BUF_TAG) return -1;
    uint32_t idx = (uint32_t)(handle & 0xFFFFFFFFULL);
    if (idx == 0 || idx >= FIR_BUF_MAX || !fir_buf_table[idx].used) return -1;
    *out_ptr = fir_buf_table[idx].data;
    *out_len = fir_buf_table[idx].len;
    return 0;
}

static void fir_buf_free(uint64_t handle) {
    if ((handle & FIR_TAG_MASK) != FIR_BUF_TAG) return;
    uint32_t idx = (uint32_t)(handle & 0xFFFFFFFFULL);
    if (idx == 0 || idx >= FIR_BUF_MAX || !fir_buf_table[idx].used) return;
    free(fir_buf_table[idx].data);
    fir_buf_table[idx].data = NULL;
    fir_buf_table[idx].len = 0;
    fir_buf_table[idx].used = 0;
}

/* Resolve a .jds argument that may be:
 *   1. A FIR buffer handle (FIR_BUF_TAG | idx)
 *   2. A C string literal pointer (>= 0x10000 and untagged)
 *   3. A small integer key (0..0xFFFF) formatted as decimal ASCII
 */
static int fir_resolve_str_arg(
    uint64_t arg,
    char *num_scratch,
    size_t scratch_sz,
    const char **out_ptr,
    size_t *out_len
) {
    if (arg == 0ULL) return -1;
    if ((arg & FIR_TAG_MASK) == FIR_BUF_TAG) {
        return fir_buf_get(arg, out_ptr, out_len);
    }
    if (arg < 0x10000ULL) {
        int n = snprintf(num_scratch, scratch_sz, "%llu", (unsigned long long)arg);
        if (n < 0 || (size_t)n >= scratch_sz) return -1;
        *out_ptr = num_scratch;
        *out_len = (size_t)n;
        return 0;
    }
    if ((arg & FIR_TAG_MASK) == FIR_JOBJ_TAG ||
        (arg & FIR_TAG_MASK) == FIR_HSRV_TAG ||
        (arg & FIR_TAG_MASK) == FIR_HRSP_TAG) {
        return -1;
    }
    const char *s = (const char *)(uintptr_t)arg;
    *out_ptr = s;
    *out_len = strlen(s);
    return 0;
}

/* =========================================================================
 * 2. Handle-Based JSON Object Parser & Serializer
 * ========================================================================= */

#define FIR_JSON_MAX_OBJS 1024

typedef enum {
    FIR_JV_INT = 0,
    FIR_JV_STR = 1,
    FIR_JV_BOOL = 2,
    FIR_JV_NULL = 3
} FirJsonValKind;

typedef struct {
    char *key;
    FirJsonValKind kind;
    int64_t int_val;
    char *str_val;
} FirJsonEntry;

typedef struct {
    int used;
    FirJsonEntry *entries;
    size_t count;
    size_t cap;
} FirJsonObj;

static FirJsonObj fir_json_objs[FIR_JSON_MAX_OBJS];

static FirJsonObj *fir_json_lookup(uint64_t h) {
    if ((h & FIR_TAG_MASK) != FIR_JOBJ_TAG) return NULL;
    uint32_t idx = (uint32_t)(h & 0xFFFFFFFFULL);
    if (idx == 0 || idx >= FIR_JSON_MAX_OBJS || !fir_json_objs[idx].used) return NULL;
    return &fir_json_objs[idx];
}

static uint64_t fir_json_new_obj(void) {
    for (int i = 1; i < FIR_JSON_MAX_OBJS; i++) {
        if (!fir_json_objs[i].used) {
            memset(&fir_json_objs[i], 0, sizeof(fir_json_objs[i]));
            fir_json_objs[i].used = 1;
            return FIR_JOBJ_TAG | (uint64_t)(uint32_t)i;
        }
    }
    return 0ULL;
}

static uint64_t fir_json_free(uint64_t h) {
    FirJsonObj *obj = fir_json_lookup(h);
    if (!obj) return (uint64_t)(int64_t)-1;
    for (size_t i = 0; i < obj->count; i++) {
        free(obj->entries[i].key);
        free(obj->entries[i].str_val);
    }
    free(obj->entries);
    memset(obj, 0, sizeof(*obj));
    return 0ULL;
}

static int fir_json_put_entry(
    FirJsonObj *obj,
    const char *key,
    size_t key_len,
    FirJsonValKind kind,
    int64_t int_val,
    const char *str_val,
    size_t str_len
) {
    for (size_t i = 0; i < obj->count; i++) {
        if (strlen(obj->entries[i].key) == key_len &&
            memcmp(obj->entries[i].key, key, key_len) == 0) {
            free(obj->entries[i].str_val);
            obj->entries[i].str_val = NULL;
            obj->entries[i].kind = kind;
            obj->entries[i].int_val = int_val;
            if (kind == FIR_JV_STR && str_val) {
                char *sv = (char *)malloc(str_len + 1);
                if (!sv) return -1;
                memcpy(sv, str_val, str_len);
                sv[str_len] = '\0';
                obj->entries[i].str_val = sv;
            }
            return 0;
        }
    }
    if (obj->count >= obj->cap) {
        size_t ncap = obj->cap ? obj->cap * 2 : 16;
        FirJsonEntry *ne = (FirJsonEntry *)realloc(obj->entries, ncap * sizeof(FirJsonEntry));
        if (!ne) return -1;
        obj->entries = ne;
        obj->cap = ncap;
    }
    char *kcopy = (char *)malloc(key_len + 1);
    if (!kcopy) return -1;
    memcpy(kcopy, key, key_len);
    kcopy[key_len] = '\0';

    char *scopy = NULL;
    if (kind == FIR_JV_STR && str_val) {
        scopy = (char *)malloc(str_len + 1);
        if (!scopy) { free(kcopy); return -1; }
        memcpy(scopy, str_val, str_len);
        scopy[str_len] = '\0';
    }
    FirJsonEntry *e = &obj->entries[obj->count++];
    e->key = kcopy;
    e->kind = kind;
    e->int_val = int_val;
    e->str_val = scopy;
    return 0;
}

static uint64_t fir_json_set_int(uint64_t h, uint64_t key_arg, int64_t val) {
    FirJsonObj *obj = fir_json_lookup(h);
    if (!obj) return (uint64_t)(int64_t)-1;
    char scratch[32];
    const char *kp = NULL;
    size_t klen = 0;
    if (fir_resolve_str_arg(key_arg, scratch, sizeof(scratch), &kp, &klen) != 0) {
        return (uint64_t)(int64_t)-1;
    }
    return (fir_json_put_entry(obj, kp, klen, FIR_JV_INT, val, NULL, 0) == 0)
        ? 0ULL : (uint64_t)(int64_t)-1;
}

static uint64_t fir_json_get_int(uint64_t h, uint64_t key_arg) {
    FirJsonObj *obj = fir_json_lookup(h);
    if (!obj) return 0ULL;
    char scratch[32];
    const char *kp = NULL;
    size_t klen = 0;
    if (fir_resolve_str_arg(key_arg, scratch, sizeof(scratch), &kp, &klen) != 0) {
        return 0ULL;
    }
    for (size_t i = 0; i < obj->count; i++) {
        if (strlen(obj->entries[i].key) == klen &&
            memcmp(obj->entries[i].key, kp, klen) == 0) {
            return (uint64_t)obj->entries[i].int_val;
        }
    }
    return 0ULL;
}

static uint64_t fir_json_has_key(uint64_t h, uint64_t key_arg) {
    FirJsonObj *obj = fir_json_lookup(h);
    if (!obj) return 0ULL;
    char scratch[32];
    const char *kp = NULL;
    size_t klen = 0;
    if (fir_resolve_str_arg(key_arg, scratch, sizeof(scratch), &kp, &klen) != 0) {
        return 0ULL;
    }
    for (size_t i = 0; i < obj->count; i++) {
        if (strlen(obj->entries[i].key) == klen &&
            memcmp(obj->entries[i].key, kp, klen) == 0) {
            return 1ULL;
        }
    }
    return 0ULL;
}

/* Recursive-descent JSON parser */
typedef struct {
    const char *src;
    size_t len;
    size_t pos;
    int depth;
} FirJsonParser;

static void fir_jp_ws(FirJsonParser *p) {
    while (p->pos < p->len) {
        char c = p->src[p->pos];
        if (c == ' ' || c == '\t' || c == '\r' || c == '\n') p->pos++;
        else break;
    }
}

static int fir_jp_parse_string(FirJsonParser *p, char **out_str, size_t *out_len) {
    if (p->pos >= p->len || p->src[p->pos] != '"') return -1;
    p->pos++;
    size_t cap = 64, len = 0;
    char *buf = (char *)malloc(cap);
    if (!buf) return -1;
    while (p->pos < p->len) {
        unsigned char c = (unsigned char)p->src[p->pos++];
        if (c == '"') {
            buf[len] = '\0';
            if (out_str) *out_str = buf; else free(buf);
            if (out_len) *out_len = len;
            return 0;
        }
        if (c < 0x20) { free(buf); return -1; }
        if (c == '\\') {
            if (p->pos >= p->len) { free(buf); return -1; }
            char esc = p->src[p->pos++];
            switch (esc) {
                case '"':  c = '"'; break;
                case '\\': c = '\\'; break;
                case '/':  c = '/'; break;
                case 'b':  c = '\b'; break;
                case 'f':  c = '\f'; break;
                case 'n':  c = '\n'; break;
                case 'r':  c = '\r'; break;
                case 't':  c = '\t'; break;
                case 'u': {
                    if (p->pos + 4 > p->len) { free(buf); return -1; }
                    unsigned val = 0;
                    for (int k = 0; k < 4; k++) {
                        char h = p->src[p->pos++];
                        val <<= 4;
                        if (h >= '0' && h <= '9') val |= (unsigned)(h - '0');
                        else if (h >= 'a' && h <= 'f') val |= (unsigned)(h - 'a' + 10);
                        else if (h >= 'A' && h <= 'F') val |= (unsigned)(h - 'A' + 10);
                        else { free(buf); return -1; }
                    }
                    c = (unsigned char)(val < 128 ? val : '?');
                    break;
                }
                default: free(buf); return -1;
            }
        }
        if (len + 2 > cap) {
            cap *= 2;
            char *nb = (char *)realloc(buf, cap);
            if (!nb) { free(buf); return -1; }
            buf = nb;
        }
        buf[len++] = (char)c;
    }
    free(buf);
    return -1;
}

static int fir_jp_parse_number(FirJsonParser *p, int64_t *out_int) {
    size_t start = p->pos;
    int neg = 0;
    if (p->pos < p->len && p->src[p->pos] == '-') { neg = 1; p->pos++; }
    if (p->pos >= p->len || p->src[p->pos] < '0' || p->src[p->pos] > '9') return -1;
    uint64_t acc = 0;
    while (p->pos < p->len && p->src[p->pos] >= '0' && p->src[p->pos] <= '9') {
        acc = acc * 10ULL + (uint64_t)(p->src[p->pos++] - '0');
    }
    if (p->pos < p->len && p->src[p->pos] == '.') {
        p->pos++;
        if (p->pos >= p->len || p->src[p->pos] < '0' || p->src[p->pos] > '9') return -1;
        while (p->pos < p->len && p->src[p->pos] >= '0' && p->src[p->pos] <= '9') p->pos++;
    }
    if (p->pos < p->len && (p->src[p->pos] == 'e' || p->src[p->pos] == 'E')) {
        p->pos++;
        if (p->pos < p->len && (p->src[p->pos] == '+' || p->src[p->pos] == '-')) p->pos++;
        if (p->pos >= p->len || p->src[p->pos] < '0' || p->src[p->pos] > '9') return -1;
        while (p->pos < p->len && p->src[p->pos] >= '0' && p->src[p->pos] <= '9') p->pos++;
    }
    if (p->pos == start) return -1;
    if (out_int) *out_int = neg ? -(int64_t)acc : (int64_t)acc;
    return 0;
}

static int fir_jp_skip_value(FirJsonParser *p);

static int fir_jp_skip_array(FirJsonParser *p) {
    if (p->depth > 64) return -1;
    p->depth++;
    p->pos++; /* '[' */
    fir_jp_ws(p);
    if (p->pos < p->len && p->src[p->pos] == ']') {
        p->pos++;
        p->depth--;
        return 0;
    }
    for (;;) {
        if (fir_jp_skip_value(p) != 0) { p->depth--; return -1; }
        fir_jp_ws(p);
        if (p->pos < p->len && p->src[p->pos] == ',') { p->pos++; continue; }
        if (p->pos < p->len && p->src[p->pos] == ']') { p->pos++; p->depth--; return 0; }
        p->depth--;
        return -1;
    }
}

static int fir_jp_skip_object(FirJsonParser *p) {
    if (p->depth > 64) return -1;
    p->depth++;
    p->pos++; /* '{' */
    fir_jp_ws(p);
    if (p->pos < p->len && p->src[p->pos] == '}') {
        p->pos++;
        p->depth--;
        return 0;
    }
    for (;;) {
        fir_jp_ws(p);
        if (fir_jp_parse_string(p, NULL, NULL) != 0) { p->depth--; return -1; }
        fir_jp_ws(p);
        if (p->pos >= p->len || p->src[p->pos] != ':') { p->depth--; return -1; }
        p->pos++;
        if (fir_jp_skip_value(p) != 0) { p->depth--; return -1; }
        fir_jp_ws(p);
        if (p->pos < p->len && p->src[p->pos] == ',') { p->pos++; continue; }
        if (p->pos < p->len && p->src[p->pos] == '}') { p->pos++; p->depth--; return 0; }
        p->depth--;
        return -1;
    }
}

static int fir_jp_skip_value(FirJsonParser *p) {
    fir_jp_ws(p);
    if (p->pos >= p->len) return -1;
    char c = p->src[p->pos];
    if (c == '{') return fir_jp_skip_object(p);
    if (c == '[') return fir_jp_skip_array(p);
    if (c == '"') return fir_jp_parse_string(p, NULL, NULL);
    if (c == '-' || (c >= '0' && c <= '9')) return fir_jp_parse_number(p, NULL);
    if (p->pos + 4 <= p->len && memcmp(p->src + p->pos, "true", 4) == 0) { p->pos += 4; return 0; }
    if (p->pos + 5 <= p->len && memcmp(p->src + p->pos, "false", 5) == 0) { p->pos += 5; return 0; }
    if (p->pos + 4 <= p->len && memcmp(p->src + p->pos, "null", 4) == 0) { p->pos += 4; return 0; }
    return -1;
}

static uint64_t fir_json_parse(uint64_t str_or_buf) {
    char scratch[32];
    const char *src = NULL;
    size_t len = 0;
    if (fir_resolve_str_arg(str_or_buf, scratch, sizeof(scratch), &src, &len) != 0) {
        return 0ULL;
    }
    FirJsonParser p;
    p.src = src;
    p.len = len;
    p.pos = 0;
    p.depth = 0;

    fir_jp_ws(&p);
    if (p.pos >= p.len || p.src[p.pos] != '{') return 0ULL;
    p.pos++;

    uint64_t h = fir_json_new_obj();
    if (h == 0ULL) return 0ULL;
    FirJsonObj *obj = fir_json_lookup(h);

    fir_jp_ws(&p);
    if (p.pos < p.len && p.src[p.pos] == '}') {
        p.pos++;
        fir_jp_ws(&p);
        if (p.pos != p.len) { fir_json_free(h); return 0ULL; }
        return h;
    }

    for (;;) {
        fir_jp_ws(&p);
        char *key = NULL;
        size_t klen = 0;
        if (fir_jp_parse_string(&p, &key, &klen) != 0) {
            fir_json_free(h);
            return 0ULL;
        }
        fir_jp_ws(&p);
        if (p.pos >= p.len || p.src[p.pos] != ':') {
            free(key);
            fir_json_free(h);
            return 0ULL;
        }
        p.pos++;
        fir_jp_ws(&p);
        if (p.pos >= p.len) {
            free(key);
            fir_json_free(h);
            return 0ULL;
        }
        char vc = p.src[p.pos];
        int ok = 0;
        if (vc == '-' || (vc >= '0' && vc <= '9')) {
            int64_t iv = 0;
            if (fir_jp_parse_number(&p, &iv) != 0) ok = -1;
            else ok = fir_json_put_entry(obj, key, klen, FIR_JV_INT, iv, NULL, 0);
        } else if (vc == '"') {
            char *sv = NULL;
            size_t slen = 0;
            if (fir_jp_parse_string(&p, &sv, &slen) != 0) ok = -1;
            else {
                ok = fir_json_put_entry(obj, key, klen, FIR_JV_STR, 0, sv, slen);
                free(sv);
            }
        } else if (p.pos + 4 <= p.len && memcmp(p.src + p.pos, "true", 4) == 0) {
            p.pos += 4;
            ok = fir_json_put_entry(obj, key, klen, FIR_JV_BOOL, 1, NULL, 0);
        } else if (p.pos + 5 <= p.len && memcmp(p.src + p.pos, "false", 5) == 0) {
            p.pos += 5;
            ok = fir_json_put_entry(obj, key, klen, FIR_JV_BOOL, 0, NULL, 0);
        } else if (p.pos + 4 <= p.len && memcmp(p.src + p.pos, "null", 4) == 0) {
            p.pos += 4;
            ok = fir_json_put_entry(obj, key, klen, FIR_JV_NULL, 0, NULL, 0);
        } else if (vc == '{' || vc == '[') {
            if (fir_jp_skip_value(&p) != 0) ok = -1;
            else ok = fir_json_put_entry(obj, key, klen, FIR_JV_NULL, 0, NULL, 0);
        } else {
            ok = -1;
        }
        free(key);
        if (ok != 0) { fir_json_free(h); return 0ULL; }

        fir_jp_ws(&p);
        if (p.pos < p.len && p.src[p.pos] == ',') {
            p.pos++;
            continue;
        }
        if (p.pos < p.len && p.src[p.pos] == '}') {
            p.pos++;
            break;
        }
        fir_json_free(h);
        return 0ULL;
    }

    fir_jp_ws(&p);
    if (p.pos != p.len) {
        fir_json_free(h);
        return 0ULL;
    }
    return h;
}

/* JSON stringifier with dynamic buffer */
typedef struct {
    char *data;
    size_t len;
    size_t cap;
} FirDynStr;

static int fir_ds_reserve(FirDynStr *ds, size_t extra) {
    if (ds->len + extra + 1 <= ds->cap) return 0;
    size_t ncap = ds->cap ? ds->cap * 2 : 128;
    while (ncap < ds->len + extra + 1) ncap *= 2;
    char *nd = (char *)realloc(ds->data, ncap);
    if (!nd) return -1;
    ds->data = nd;
    ds->cap = ncap;
    return 0;
}

static int fir_ds_append(FirDynStr *ds, const char *s, size_t n) {
    if (fir_ds_reserve(ds, n) != 0) return -1;
    if (n > 0) memcpy(ds->data + ds->len, s, n);
    ds->len += n;
    ds->data[ds->len] = '\0';
    return 0;
}

static int fir_ds_append_json_str(FirDynStr *ds, const char *s) {
    if (fir_ds_append(ds, "\"", 1) != 0) return -1;
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
        unsigned char c = *p;
        if (c == '"') { if (fir_ds_append(ds, "\\\"", 2) != 0) return -1; }
        else if (c == '\\') { if (fir_ds_append(ds, "\\\\", 2) != 0) return -1; }
        else if (c == '\n') { if (fir_ds_append(ds, "\\n", 2) != 0) return -1; }
        else if (c == '\r') { if (fir_ds_append(ds, "\\r", 2) != 0) return -1; }
        else if (c == '\t') { if (fir_ds_append(ds, "\\t", 2) != 0) return -1; }
        else { char ch = (char)c; if (fir_ds_append(ds, &ch, 1) != 0) return -1; }
    }
    return fir_ds_append(ds, "\"", 1);
}

static uint64_t fir_json_stringify(uint64_t h) {
    FirJsonObj *obj = fir_json_lookup(h);
    if (!obj) return 0ULL;
    FirDynStr ds = { NULL, 0, 0 };
    if (fir_ds_append(&ds, "{", 1) != 0) { free(ds.data); return 0ULL; }
    for (size_t i = 0; i < obj->count; i++) {
        if (i > 0 && fir_ds_append(&ds, ",", 1) != 0) { free(ds.data); return 0ULL; }
        if (fir_ds_append_json_str(&ds, obj->entries[i].key) != 0) { free(ds.data); return 0ULL; }
        if (fir_ds_append(&ds, ":", 1) != 0) { free(ds.data); return 0ULL; }
        if (obj->entries[i].kind == FIR_JV_INT) {
            char nbuf[32];
            int n = snprintf(nbuf, sizeof(nbuf), "%lld", (long long)obj->entries[i].int_val);
            if (n < 0 || fir_ds_append(&ds, nbuf, (size_t)n) != 0) { free(ds.data); return 0ULL; }
        } else if (obj->entries[i].kind == FIR_JV_STR) {
            if (fir_ds_append_json_str(&ds, obj->entries[i].str_val ? obj->entries[i].str_val : "") != 0) {
                free(ds.data);
                return 0ULL;
            }
        } else if (obj->entries[i].kind == FIR_JV_BOOL) {
            const char *bv = obj->entries[i].int_val ? "true" : "false";
            if (fir_ds_append(&ds, bv, strlen(bv)) != 0) { free(ds.data); return 0ULL; }
        } else {
            if (fir_ds_append(&ds, "null", 4) != 0) { free(ds.data); return 0ULL; }
        }
    }
    if (fir_ds_append(&ds, "}", 1) != 0) { free(ds.data); return 0ULL; }
    uint64_t bh = fir_buf_alloc(ds.data, ds.len);
    free(ds.data);
    return bh;
}

/* =========================================================================
 * 3. Dynamic OpenSSL Loader (Zero Static OpenSSL Link Dependency)
 * ========================================================================= */

#ifndef _WIN32
typedef const void *(*fir_tls_method_fn)(void);
typedef void *(*fir_ssl_ctx_new_fn)(const void *);
typedef void  (*fir_ssl_ctx_free_fn)(void *);
typedef void *(*fir_ssl_new_fn)(void *);
typedef void  (*fir_ssl_free_fn)(void *);
typedef int   (*fir_ssl_set_fd_fn)(void *, int);
typedef long  (*fir_ssl_ctrl_fn)(void *, int, long, void *);
typedef int   (*fir_ssl_connect_fn)(void *);
typedef int   (*fir_ssl_write_fn)(void *, const void *, int);
typedef int   (*fir_ssl_read_fn)(void *, void *, int);
typedef int   (*fir_ssl_shutdown_fn)(void *);

typedef struct {
    int loaded;
    int ok;
    void *crypto_handle;
    void *ssl_handle;
    fir_tls_method_fn tls_client_method;
    fir_ssl_ctx_new_fn ssl_ctx_new;
    fir_ssl_ctx_free_fn ssl_ctx_free;
    fir_ssl_new_fn ssl_new;
    fir_ssl_free_fn ssl_free;
    fir_ssl_set_fd_fn ssl_set_fd;
    fir_ssl_ctrl_fn ssl_ctrl;
    fir_ssl_connect_fn ssl_connect;
    fir_ssl_write_fn ssl_write;
    fir_ssl_read_fn ssl_read;
    fir_ssl_shutdown_fn ssl_shutdown;
} FirOpenSslApi;

static FirOpenSslApi fir_ossl;

static int fir_ossl_load(void) {
    if (fir_ossl.loaded) return fir_ossl.ok ? 0 : -1;
    fir_ossl.loaded = 1;
    fir_ossl.ok = 0;

    static const char *crypto_names[] = { "libcrypto.so.3", "libcrypto.so.1.1", "libcrypto.so", NULL };
    for (int i = 0; crypto_names[i]; i++) {
        fir_ossl.crypto_handle = dlopen(crypto_names[i], RTLD_LAZY | RTLD_GLOBAL);
        if (fir_ossl.crypto_handle) break;
    }
    static const char *ssl_names[] = { "libssl.so.3", "libssl.so.1.1", "libssl.so", NULL };
    for (int i = 0; ssl_names[i]; i++) {
        fir_ossl.ssl_handle = dlopen(ssl_names[i], RTLD_LAZY);
        if (fir_ossl.ssl_handle) break;
    }
    if (!fir_ossl.ssl_handle) return -1;

    fir_ossl.tls_client_method = (fir_tls_method_fn)dlsym(fir_ossl.ssl_handle, "TLS_client_method");
    if (!fir_ossl.tls_client_method) {
        fir_ossl.tls_client_method = (fir_tls_method_fn)dlsym(fir_ossl.ssl_handle, "SSLv23_client_method");
    }
    fir_ossl.ssl_ctx_new  = (fir_ssl_ctx_new_fn)dlsym(fir_ossl.ssl_handle, "SSL_CTX_new");
    fir_ossl.ssl_ctx_free = (fir_ssl_ctx_free_fn)dlsym(fir_ossl.ssl_handle, "SSL_CTX_free");
    fir_ossl.ssl_new      = (fir_ssl_new_fn)dlsym(fir_ossl.ssl_handle, "SSL_new");
    fir_ossl.ssl_free     = (fir_ssl_free_fn)dlsym(fir_ossl.ssl_handle, "SSL_free");
    fir_ossl.ssl_set_fd   = (fir_ssl_set_fd_fn)dlsym(fir_ossl.ssl_handle, "SSL_set_fd");
    fir_ossl.ssl_ctrl     = (fir_ssl_ctrl_fn)dlsym(fir_ossl.ssl_handle, "SSL_ctrl");
    fir_ossl.ssl_connect  = (fir_ssl_connect_fn)dlsym(fir_ossl.ssl_handle, "SSL_connect");
    fir_ossl.ssl_write    = (fir_ssl_write_fn)dlsym(fir_ossl.ssl_handle, "SSL_write");
    fir_ossl.ssl_read     = (fir_ssl_read_fn)dlsym(fir_ossl.ssl_handle, "SSL_read");
    fir_ossl.ssl_shutdown = (fir_ssl_shutdown_fn)dlsym(fir_ossl.ssl_handle, "SSL_shutdown");

    if (!fir_ossl.tls_client_method || !fir_ossl.ssl_ctx_new || !fir_ossl.ssl_ctx_free ||
        !fir_ossl.ssl_new || !fir_ossl.ssl_free || !fir_ossl.ssl_set_fd ||
        !fir_ossl.ssl_connect || !fir_ossl.ssl_write || !fir_ossl.ssl_read) {
        return -1;
    }
    fir_ossl.ok = 1;
    return 0;
}
#endif

/* =========================================================================
 * 4. HTTP/1.1 & HTTPS(TLS) Server & Client
 * ========================================================================= */

#define FIR_HTTP_MAX_SRVS  128
#define FIR_HTTP_MAX_RESPS 512

typedef struct {
    int used;
    int64_t fd;
    uint16_t port;
} FirHttpSrv;

typedef struct {
    int used;
    uint64_t status;
    uint64_t body_buf;
} FirHttpResp;

static FirHttpSrv fir_http_srvs[FIR_HTTP_MAX_SRVS];
static FirHttpResp fir_http_resps[FIR_HTTP_MAX_RESPS];

static int fir_send_all(int fd, const char *buf, size_t len) {
    size_t sent = 0;
    while (sent < len) {
        ssize_t n = send(fd, buf + sent, len - sent, 0);
        if (n <= 0) return -1;
        sent += (size_t)n;
    }
    return 0;
}

static uint64_t fir_http_listen(uint64_t port) {
    int64_t fd = (int64_t)fir_hostcall(
        FIR_HC_NET_LISTEN,
        (uint64_t)(uintptr_t)"127.0.0.1",
        port & 0xFFFFULL,
        16ULL, 0, 0, 0
    );
    if (fd < 0) return 0ULL;
    int64_t actual_port = fir_net_local_port(fd);
    if (actual_port <= 0) {
        (void)fir_hostcall(FIR_HC_NET_CLOSE, (uint64_t)fd, 0, 0, 0, 0, 0);
        return 0ULL;
    }
    for (int i = 1; i < FIR_HTTP_MAX_SRVS; i++) {
        if (!fir_http_srvs[i].used) {
            fir_http_srvs[i].used = 1;
            fir_http_srvs[i].fd = fd;
            fir_http_srvs[i].port = (uint16_t)actual_port;
            return FIR_HSRV_TAG | (uint64_t)(uint32_t)i;
        }
    }
    (void)fir_hostcall(FIR_HC_NET_CLOSE, (uint64_t)fd, 0, 0, 0, 0, 0);
    return 0ULL;
}

static uint64_t fir_http_server_port(uint64_t srv_h) {
    if ((srv_h & FIR_TAG_MASK) != FIR_HSRV_TAG) return 0ULL;
    uint32_t idx = (uint32_t)(srv_h & 0xFFFFFFFFULL);
    if (idx == 0 || idx >= FIR_HTTP_MAX_SRVS || !fir_http_srvs[idx].used) return 0ULL;
    return (uint64_t)fir_http_srvs[idx].port;
}

static const char *fir_http_find_hdr_end(const char *buf, size_t len) {
    if (len < 4) return NULL;
    for (size_t i = 0; i + 3 < len; i++) {
        if (buf[i] == '\r' && buf[i + 1] == '\n' && buf[i + 2] == '\r' && buf[i + 3] == '\n') {
            return buf + i + 4;
        }
    }
    return NULL;
}

static int fir_ascii_tolower(int c) {
    return (c >= 'A' && c <= 'Z') ? (c + 32) : c;
}

static int fir_strncasecmp(const char *a, const char *b, size_t n) {
    for (size_t i = 0; i < n; i++) {
        int ca = fir_ascii_tolower((unsigned char)a[i]);
        int cb = fir_ascii_tolower((unsigned char)b[i]);
        if (ca != cb) return ca - cb;
        if (ca == 0) return 0;
    }
    return 0;
}

static size_t fir_http_parse_content_length(const char *hdrs, size_t hdr_len) {
    const char *p = hdrs;
    const char *end = hdrs + hdr_len;
    while (p < end) {
        const char *nl = p;
        while (nl < end && *nl != '\n') nl++;
        size_t line_len = (size_t)(nl - p);
        if (line_len > 15 && fir_strncasecmp(p, "content-length:", 15) == 0) {
            const char *v = p + 15;
            while (v < nl && (*v == ' ' || *v == '\t')) v++;
            size_t cl = 0;
            while (v < nl && *v >= '0' && *v <= '9') {
                cl = cl * 10 + (size_t)(*v - '0');
                v++;
            }
            return cl;
        }
        p = (nl < end) ? nl + 1 : end;
    }
    return 0;
}

static int fir_http_is_chunked(const char *hdrs, size_t hdr_len) {
    const char *p = hdrs;
    const char *end = hdrs + hdr_len;
    while (p < end) {
        const char *nl = p;
        while (nl < end && *nl != '\n') nl++;
        size_t line_len = (size_t)(nl - p);
        if (line_len > 18 && fir_strncasecmp(p, "transfer-encoding:", 18) == 0) {
            for (const char *q = p + 18; q + 7 <= nl; q++) {
                if (fir_strncasecmp(q, "chunked", 7) == 0) return 1;
            }
        }
        p = (nl < end) ? nl + 1 : end;
    }
    return 0;
}

static int fir_http_decode_chunked(const char *in, size_t in_len, char **out_buf, size_t *out_len) {
    FirDynStr ds = { NULL, 0, 0 };
    size_t pos = 0;
    while (pos < in_len) {
        size_t chunk_sz = 0;
        int has_hex = 0;
        while (pos < in_len) {
            char c = in[pos];
            if (c >= '0' && c <= '9') { chunk_sz = (chunk_sz << 4) | (size_t)(c - '0'); has_hex = 1; pos++; }
            else if (c >= 'a' && c <= 'f') { chunk_sz = (chunk_sz << 4) | (size_t)(c - 'a' + 10); has_hex = 1; pos++; }
            else if (c >= 'A' && c <= 'F') { chunk_sz = (chunk_sz << 4) | (size_t)(c - 'A' + 10); has_hex = 1; pos++; }
            else break;
        }
        if (!has_hex) break;
        while (pos < in_len && in[pos] != '\n') pos++;
        if (pos < in_len && in[pos] == '\n') pos++;
        if (chunk_sz == 0) break;
        if (pos + chunk_sz > in_len) chunk_sz = in_len - pos;
        if (fir_ds_append(&ds, in + pos, chunk_sz) != 0) { free(ds.data); return -1; }
        pos += chunk_sz;
        if (pos + 1 < in_len && in[pos] == '\r' && in[pos + 1] == '\n') pos += 2;
        else if (pos < in_len && in[pos] == '\n') pos++;
    }
    if (!ds.data) {
        ds.data = (char *)malloc(1);
        if (!ds.data) return -1;
        ds.data[0] = '\0';
        ds.len = 0;
    }
    *out_buf = ds.data;
    *out_len = ds.len;
    return 0;
}

static uint64_t fir_http_accept_reply(uint64_t srv_h, uint64_t status, uint64_t body_arg) {
    if ((srv_h & FIR_TAG_MASK) != FIR_HSRV_TAG) return 0ULL;
    uint32_t idx = (uint32_t)(srv_h & 0xFFFFFFFFULL);
    if (idx == 0 || idx >= FIR_HTTP_MAX_SRVS || !fir_http_srvs[idx].used) return 0ULL;

    int64_t cfd = (int64_t)fir_hostcall(
        FIR_HC_NET_ACCEPT, (uint64_t)fir_http_srvs[idx].fd, 0, 0, 0, 0, 0
    );
    if (cfd < 0) return 0ULL;

    FirDynStr req = { NULL, 0, 0 };
    char tmp[4096];
    const char *body_start = NULL;
    size_t hdr_len = 0;
    size_t content_len = 0;

    while (req.len < 1024 * 1024) {
        ssize_t n = recv((int)cfd, tmp, sizeof(tmp), 0);
        if (n <= 0) break;
        if (fir_ds_append(&req, tmp, (size_t)n) != 0) break;
        if (!body_start) {
            body_start = fir_http_find_hdr_end(req.data, req.len);
            if (body_start) {
                hdr_len = (size_t)(body_start - req.data);
                content_len = fir_http_parse_content_length(req.data, hdr_len);
                if (req.len >= hdr_len + content_len) break;
            }
        } else if (req.len >= hdr_len + content_len) {
            break;
        }
    }

    const char *req_body = "";
    size_t req_body_len = 0;
    if (req.data && hdr_len > 0 && req.len >= hdr_len) {
        req_body = req.data + hdr_len;
        req_body_len = req.len - hdr_len;
        if (content_len > 0 && req_body_len > content_len) req_body_len = content_len;
    }
    uint64_t req_body_h = fir_buf_alloc(req_body, req_body_len);
    free(req.data);

    char scratch[32];
    const char *rbody = "";
    size_t rbody_len = 0;
    if (body_arg != 0ULL) {
        (void)fir_resolve_str_arg(body_arg, scratch, sizeof(scratch), &rbody, &rbody_len);
    }

    const char *reason = (status == 200) ? "OK" :
                         (status == 201) ? "Created" :
                         (status == 400) ? "Bad Request" :
                         (status == 404) ? "Not Found" : "OK";
    char hdr[512];
    int hlen = snprintf(
        hdr, sizeof(hdr),
        "HTTP/1.1 %llu %s\r\n"
        "Content-Type: application/json\r\n"
        "Content-Length: %zu\r\n"
        "Connection: close\r\n\r\n",
        (unsigned long long)status, reason, rbody_len
    );
    if (hlen > 0) {
        (void)fir_send_all((int)cfd, hdr, (size_t)hlen);
        if (rbody_len > 0) (void)fir_send_all((int)cfd, rbody, rbody_len);
    }
    (void)fir_hostcall(FIR_HC_NET_CLOSE, (uint64_t)cfd, 0, 0, 0, 0, 0);
    return req_body_h;
}

static int fir_parse_url(
    const char *url, size_t ulen,
    int *out_is_https,
    char *host, size_t host_cap,
    uint16_t *out_port,
    char *path, size_t path_cap
) {
    size_t off = 0;
    if (ulen >= 8 && memcmp(url, "https://", 8) == 0) {
        *out_is_https = 1;
        *out_port = 443;
        off = 8;
    } else if (ulen >= 7 && memcmp(url, "http://", 7) == 0) {
        *out_is_https = 0;
        *out_port = 80;
        off = 7;
    } else {
        return -1;
    }

    size_t hstart = off;
    size_t hend = hstart;
    while (hend < ulen && url[hend] != '/' && url[hend] != ':') hend++;
    size_t hlen = hend - hstart;
    if (hlen == 0 || hlen >= host_cap) return -1;
    memcpy(host, url + hstart, hlen);
    host[hlen] = '\0';

    size_t p = hend;
    if (p < ulen && url[p] == ':') {
        p++;
        uint32_t port = 0;
        int has_d = 0;
        while (p < ulen && url[p] >= '0' && url[p] <= '9') {
            port = port * 10u + (uint32_t)(url[p++] - '0');
            has_d = 1;
        }
        if (!has_d || port == 0 || port > 65535) return -1;
        *out_port = (uint16_t)port;
    }

    if (p < ulen && url[p] == '/') {
        size_t plen = ulen - p;
        if (plen >= path_cap) return -1;
        memcpy(path, url + p, plen);
        path[plen] = '\0';
    } else {
        if (path_cap < 2) return -1;
        path[0] = '/';
        path[1] = '\0';
    }
    return 0;
}

static uint64_t fir_http_parse_status(const char *resp, size_t len) {
    if (len < 12) return 0ULL;
    if (memcmp(resp, "HTTP/1.", 7) != 0) return 0ULL;
    if ((resp[7] != '0' && resp[7] != '1') || resp[8] != ' ') return 0ULL;
    if (resp[9] < '0' || resp[9] > '9' ||
        resp[10] < '0' || resp[10] > '9' ||
        resp[11] < '0' || resp[11] > '9') return 0ULL;
    uint64_t code = (uint64_t)(resp[9] - '0') * 100ULL +
                    (uint64_t)(resp[10] - '0') * 10ULL +
                    (uint64_t)(resp[11] - '0');
    return (code >= 100ULL && code <= 599ULL) ? code : 0ULL;
}

static uint64_t fir_http_do_request(const char *method, uint64_t url_arg, uint64_t body_arg) {
    char uscratch[32], bscratch[32];
    const char *url = NULL;
    size_t ulen = 0;
    if (fir_resolve_str_arg(url_arg, uscratch, sizeof(uscratch), &url, &ulen) != 0) return 0ULL;

    const char *body = "";
    size_t blen = 0;
    if (body_arg != 0ULL) {
        if (fir_resolve_str_arg(body_arg, bscratch, sizeof(bscratch), &body, &blen) != 0) {
            body = "";
            blen = 0;
        }
    }

    int is_https = 0;
    char host[256];
    uint16_t port = 80;
    char path[2048];
    if (fir_parse_url(url, ulen, &is_https, host, sizeof(host), &port, path, sizeof(path)) != 0) {
        return 0ULL;
    }

    int sock = -1;
#ifdef _WIN32
    if (fir_stdlib_wsa_init() != 0) return 0;
#endif
    {
        char port_str[16];
        snprintf(port_str, sizeof(port_str), "%u", (unsigned)port);
        struct addrinfo hints, *res = NULL;
        memset(&hints, 0, sizeof(hints));
        hints.ai_family = AF_INET;
        hints.ai_socktype = SOCK_STREAM;
        if (getaddrinfo(host, port_str, &hints, &res) != 0 || !res) return 0ULL;
        sock = (int)socket(res->ai_family, res->ai_socktype, res->ai_protocol);
        if (sock >= 0) {
            if (connect(sock, res->ai_addr, (int)res->ai_addrlen) != 0) {
#ifdef _WIN32
                closesocket(sock);
#else
                close(sock);
#endif
                sock = -1;
            }
        }
        freeaddrinfo(res);
    }
    if (sock < 0) return 0ULL;

    /* Build HTTP/1.1 request */
    FirDynStr req = { NULL, 0, 0 };
    char req_hdr[3072];
    int n = 0;
    if (strcmp(method, "POST") == 0) {
        n = snprintf(
            req_hdr, sizeof(req_hdr),
            "POST %s HTTP/1.1\r\n"
            "Host: %s:%u\r\n"
            "User-Agent: judecca-fir/1.0\r\n"
            "Content-Type: application/json\r\n"
            "Content-Length: %zu\r\n"
            "Connection: close\r\n\r\n",
            path, host, (unsigned)port, blen
        );
    } else {
        n = snprintf(
            req_hdr, sizeof(req_hdr),
            "GET %s HTTP/1.1\r\n"
            "Host: %s:%u\r\n"
            "User-Agent: judecca-fir/1.0\r\n"
            "Connection: close\r\n\r\n",
            path, host, (unsigned)port
        );
    }
    if (n <= 0 || fir_ds_append(&req, req_hdr, (size_t)n) != 0 ||
        (blen > 0 && fir_ds_append(&req, body, blen) != 0)) {
        free(req.data);
#ifdef _WIN32
        closesocket(sock);
#else
        close(sock);
#endif
        return 0ULL;
    }

    FirDynStr raw = { NULL, 0, 0 };
    char rbuf[4096];

    if (is_https) {
#ifndef _WIN32
        if (fir_ossl_load() != 0) {
            free(req.data);
            close(sock);
            return 0ULL;
        }
        void *ctx = fir_ossl.ssl_ctx_new(fir_ossl.tls_client_method());
        if (!ctx) { free(req.data); close(sock); return 0ULL; }
        void *ssl = fir_ossl.ssl_new(ctx);
        if (!ssl) { fir_ossl.ssl_ctx_free(ctx); free(req.data); close(sock); return 0ULL; }
        fir_ossl.ssl_set_fd(ssl, sock);
        if (fir_ossl.ssl_ctrl) {
            /* SSL_CTRL_SET_TLSEXT_HOSTNAME = 55, TLSEXT_NAMETYPE_host_name = 0 */
            (void)fir_ossl.ssl_ctrl(ssl, 55, 0, (void *)host);
        }
        if (fir_ossl.ssl_connect(ssl) <= 0) {
            fir_ossl.ssl_free(ssl);
            fir_ossl.ssl_ctx_free(ctx);
            free(req.data);
            close(sock);
            return 0ULL;
        }
        size_t sent = 0;
        while (sent < req.len) {
            int w = fir_ossl.ssl_write(ssl, req.data + sent, (int)(req.len - sent));
            if (w <= 0) break;
            sent += (size_t)w;
        }
        if (sent == req.len) {
            for (;;) {
                int r = fir_ossl.ssl_read(ssl, rbuf, (int)sizeof(rbuf));
                if (r <= 0) break;
                if (fir_ds_append(&raw, rbuf, (size_t)r) != 0) break;
            }
        }
        if (fir_ossl.ssl_shutdown) (void)fir_ossl.ssl_shutdown(ssl);
        fir_ossl.ssl_free(ssl);
        fir_ossl.ssl_ctx_free(ctx);
        close(sock);
#else
        free(req.data);
        closesocket(sock);
        return 0ULL;
#endif
    } else {
        if (fir_send_all(sock, req.data, req.len) == 0) {
            for (;;) {
                ssize_t r = recv(sock, rbuf, sizeof(rbuf), 0);
                if (r <= 0) break;
                if (fir_ds_append(&raw, rbuf, (size_t)r) != 0) break;
            }
        }
#ifdef _WIN32
        closesocket(sock);
#else
        close(sock);
#endif
    }
    free(req.data);

    if (!raw.data || raw.len == 0) {
        free(raw.data);
        return 0ULL;
    }

    uint64_t status = fir_http_parse_status(raw.data, raw.len);
    const char *body_ptr = fir_http_find_hdr_end(raw.data, raw.len);
    uint64_t body_h = 0ULL;
    if (body_ptr) {
        size_t hdr_len = (size_t)(body_ptr - raw.data);
        size_t resp_blen = raw.len - hdr_len;
        if (fir_http_is_chunked(raw.data, hdr_len)) {
            char *dec = NULL;
            size_t dlen = 0;
            if (fir_http_decode_chunked(body_ptr, resp_blen, &dec, &dlen) == 0) {
                body_h = fir_buf_alloc(dec, dlen);
                free(dec);
            }
        } else {
            body_h = fir_buf_alloc(body_ptr, resp_blen);
        }
    } else {
        body_h = fir_buf_alloc("", 0);
    }
    free(raw.data);

    for (int i = 1; i < FIR_HTTP_MAX_RESPS; i++) {
        if (!fir_http_resps[i].used) {
            fir_http_resps[i].used = 1;
            fir_http_resps[i].status = status;
            fir_http_resps[i].body_buf = body_h;
            return FIR_HRSP_TAG | (uint64_t)(uint32_t)i;
        }
    }
    fir_buf_free(body_h);
    return 0ULL;
}

static uint64_t fir_http_get(uint64_t url_arg) {
    return fir_http_do_request("GET", url_arg, 0ULL);
}

static uint64_t fir_http_post(uint64_t url_arg, uint64_t body_arg) {
    return fir_http_do_request("POST", url_arg, body_arg);
}

static uint64_t fir_http_resp_status(uint64_t resp_h) {
    if ((resp_h & FIR_TAG_MASK) != FIR_HRSP_TAG) return 0ULL;
    uint32_t idx = (uint32_t)(resp_h & 0xFFFFFFFFULL);
    if (idx == 0 || idx >= FIR_HTTP_MAX_RESPS || !fir_http_resps[idx].used) return 0ULL;
    return fir_http_resps[idx].status;
}

static uint64_t fir_http_resp_body(uint64_t resp_h) {
    if ((resp_h & FIR_TAG_MASK) != FIR_HRSP_TAG) return 0ULL;
    uint32_t idx = (uint32_t)(resp_h & 0xFFFFFFFFULL);
    if (idx == 0 || idx >= FIR_HTTP_MAX_RESPS || !fir_http_resps[idx].used) return 0ULL;
    return fir_http_resps[idx].body_buf;
}

static uint64_t fir_http_close(uint64_t h) {
    if ((h & FIR_TAG_MASK) == FIR_HSRV_TAG) {
        uint32_t idx = (uint32_t)(h & 0xFFFFFFFFULL);
        if (idx == 0 || idx >= FIR_HTTP_MAX_SRVS || !fir_http_srvs[idx].used) {
            return (uint64_t)(int64_t)-1;
        }
        (void)fir_hostcall(FIR_HC_NET_CLOSE, (uint64_t)fir_http_srvs[idx].fd, 0, 0, 0, 0, 0);
        memset(&fir_http_srvs[idx], 0, sizeof(fir_http_srvs[idx]));
        return 0ULL;
    }
    if ((h & FIR_TAG_MASK) == FIR_HRSP_TAG) {
        uint32_t idx = (uint32_t)(h & 0xFFFFFFFFULL);
        if (idx == 0 || idx >= FIR_HTTP_MAX_RESPS || !fir_http_resps[idx].used) {
            return (uint64_t)(int64_t)-1;
        }
        fir_buf_free(fir_http_resps[idx].body_buf);
        memset(&fir_http_resps[idx], 0, sizeof(fir_http_resps[idx]));
        return 0ULL;
    }
    if ((h & FIR_TAG_MASK) == FIR_BUF_TAG) {
        fir_buf_free(h);
        return 0ULL;
    }
    return (uint64_t)(int64_t)-1;
}
