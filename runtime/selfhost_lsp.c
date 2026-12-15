/*
 * JUDECCA Built-In Language Server Protocol (LSP 3.17) Server.
 *
 * Zero-Rust, zero-dependency JSON-RPC 2.0 stdio server included by
 * runtime/selfhost_driver.c. Supports:
 *   - initialize / initialized / shutdown / exit
 *   - textDocument/didOpen, didChange (full sync), didSave, didClose
 *   - textDocument/publishDiagnostics (real-time syntax/semantic checks)
 *   - textDocument/hover (keywords, stdlib/GPU/WASM/FFI/Forge APIs, user symbols)
 *   - textDocument/definition (go-to-definition for user symbols)
 *   - textDocument/completion (context-aware keywords, builtins, user symbols)
 *   - textDocument/documentSymbol (IDE outline for fn/function/word definitions)
 */

#include <ctype.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef _WIN32
#include <fcntl.h>
#include <io.h>
#endif

#ifndef JLSP_SERVER_NAME
#define JLSP_SERVER_NAME "judeccaFIR-lsp"
#endif

#ifndef JLSP_SERVER_VERSION
#define JLSP_SERVER_VERSION "1.2.5"
#endif

#ifndef JLSP_DIAG_SOURCE
#define JLSP_DIAG_SOURCE "judeccaFIR"
#endif

/* ---- Dynamic string buffer ---- */

typedef struct {
    char *data;
    size_t len;
    size_t cap;
} jlsp_buf_t;

static void jlsp_buf_init(jlsp_buf_t *b) {
    b->data = NULL;
    b->len = 0;
    b->cap = 0;
}

static void jlsp_buf_free(jlsp_buf_t *b) {
    free(b->data);
    b->data = NULL;
    b->len = 0;
    b->cap = 0;
}

static int jlsp_buf_reserve(jlsp_buf_t *b, size_t extra) {
    size_t need = b->len + extra + 1;
    if (need <= b->cap) return 1;
    size_t ncap = b->cap ? b->cap * 2 : 256;
    while (ncap < need) ncap *= 2;
    char *nd = (char *)realloc(b->data, ncap);
    if (!nd) return 0;
    b->data = nd;
    b->cap = ncap;
    return 1;
}

static void jlsp_buf_append_n(jlsp_buf_t *b, const char *s, size_t n) {
    if (n == 0) return;
    if (!jlsp_buf_reserve(b, n)) return;
    memcpy(b->data + b->len, s, n);
    b->len += n;
    b->data[b->len] = '\0';
}

static void jlsp_buf_append(jlsp_buf_t *b, const char *s) {
    if (!s) return;
    jlsp_buf_append_n(b, s, strlen(s));
}

static void jlsp_buf_append_ch(jlsp_buf_t *b, char c) {
    if (!jlsp_buf_reserve(b, 1)) return;
    b->data[b->len++] = c;
    b->data[b->len] = '\0';
}

static void jlsp_buf_appendf(jlsp_buf_t *b, const char *fmt, ...) {
    char tmp[1024];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(tmp, sizeof(tmp), fmt, ap);
    va_end(ap);
    if (n <= 0) return;
    if ((size_t)n < sizeof(tmp)) {
        jlsp_buf_append_n(b, tmp, (size_t)n);
    } else {
        char *heap = (char *)malloc((size_t)n + 1);
        if (!heap) return;
        va_start(ap, fmt);
        vsnprintf(heap, (size_t)n + 1, fmt, ap);
        va_end(ap);
        jlsp_buf_append_n(b, heap, (size_t)n);
        free(heap);
    }
}

static void jlsp_buf_append_json_str_n(jlsp_buf_t *b, const char *s, size_t n) {
    jlsp_buf_append_ch(b, '"');
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)s[i];
        switch (c) {
            case '"':  jlsp_buf_append(b, "\\\""); break;
            case '\\': jlsp_buf_append(b, "\\\\"); break;
            case '\b': jlsp_buf_append(b, "\\b"); break;
            case '\f': jlsp_buf_append(b, "\\f"); break;
            case '\n': jlsp_buf_append(b, "\\n"); break;
            case '\r': jlsp_buf_append(b, "\\r"); break;
            case '\t': jlsp_buf_append(b, "\\t"); break;
            default:
                if (c < 0x20) {
                    jlsp_buf_appendf(b, "\\u%04x", (unsigned int)c);
                } else {
                    jlsp_buf_append_ch(b, (char)c);
                }
                break;
        }
    }
    jlsp_buf_append_ch(b, '"');
}

static void jlsp_buf_append_json_str(jlsp_buf_t *b, const char *s) {
    if (!s) s = "";
    jlsp_buf_append_json_str_n(b, s, strlen(s));
}

/* ---- Minimal safe JSON scanner / extractor ---- */

static const char *jlsp_skip_ws(const char *p, const char *end) {
    while (p < end && (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n')) p++;
    return p;
}

static const char *jlsp_skip_string(const char *p, const char *end) {
    if (p >= end || *p != '"') return NULL;
    p++;
    while (p < end) {
        if (*p == '\\') {
            p += 2;
            continue;
        }
        if (*p == '"') return p + 1;
        p++;
    }
    return NULL;
}

static const char *jlsp_skip_value(const char *p, const char *end);

static const char *jlsp_skip_object(const char *p, const char *end) {
    if (p >= end || *p != '{') return NULL;
    p = jlsp_skip_ws(p + 1, end);
    if (p < end && *p == '}') return p + 1;
    while (p < end) {
        p = jlsp_skip_ws(p, end);
        p = jlsp_skip_string(p, end);
        if (!p) return NULL;
        p = jlsp_skip_ws(p, end);
        if (p >= end || *p != ':') return NULL;
        p = jlsp_skip_ws(p + 1, end);
        p = jlsp_skip_value(p, end);
        if (!p) return NULL;
        p = jlsp_skip_ws(p, end);
        if (p < end && *p == ',') {
            p++;
            continue;
        }
        if (p < end && *p == '}') return p + 1;
        return NULL;
    }
    return NULL;
}

static const char *jlsp_skip_array(const char *p, const char *end) {
    if (p >= end || *p != '[') return NULL;
    p = jlsp_skip_ws(p + 1, end);
    if (p < end && *p == ']') return p + 1;
    while (p < end) {
        p = jlsp_skip_ws(p, end);
        p = jlsp_skip_value(p, end);
        if (!p) return NULL;
        p = jlsp_skip_ws(p, end);
        if (p < end && *p == ',') {
            p++;
            continue;
        }
        if (p < end && *p == ']') return p + 1;
        return NULL;
    }
    return NULL;
}

static const char *jlsp_skip_value(const char *p, const char *end) {
    p = jlsp_skip_ws(p, end);
    if (p >= end) return NULL;
    if (*p == '"') return jlsp_skip_string(p, end);
    if (*p == '{') return jlsp_skip_object(p, end);
    if (*p == '[') return jlsp_skip_array(p, end);
    if (*p == '-' || isdigit((unsigned char)*p)) {
        if (*p == '-') p++;
        while (p < end && isdigit((unsigned char)*p)) p++;
        if (p < end && *p == '.') {
            p++;
            while (p < end && isdigit((unsigned char)*p)) p++;
        }
        if (p < end && (*p == 'e' || *p == 'E')) {
            p++;
            if (p < end && (*p == '+' || *p == '-')) p++;
            while (p < end && isdigit((unsigned char)*p)) p++;
        }
        return p;
    }
    if (end - p >= 4 && memcmp(p, "true", 4) == 0) return p + 4;
    if (end - p >= 5 && memcmp(p, "false", 5) == 0) return p + 5;
    if (end - p >= 4 && memcmp(p, "null", 4) == 0) return p + 4;
    return NULL;
}

static int jlsp_hex_val(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
    if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
    return -1;
}

static char *jlsp_json_unescape(const char *s, const char *e, size_t *out_len) {
    if (!s || !e || e - s < 2 || *s != '"' || *(e - 1) != '"') return NULL;
    jlsp_buf_t b;
    jlsp_buf_init(&b);
    const char *p = s + 1;
    const char *lim = e - 1;
    while (p < lim) {
        if (*p == '\\' && p + 1 < lim) {
            p++;
            switch (*p) {
                case '"':  jlsp_buf_append_ch(&b, '"'); p++; break;
                case '\\': jlsp_buf_append_ch(&b, '\\'); p++; break;
                case '/':  jlsp_buf_append_ch(&b, '/'); p++; break;
                case 'b':  jlsp_buf_append_ch(&b, '\b'); p++; break;
                case 'f':  jlsp_buf_append_ch(&b, '\f'); p++; break;
                case 'n':  jlsp_buf_append_ch(&b, '\n'); p++; break;
                case 'r':  jlsp_buf_append_ch(&b, '\r'); p++; break;
                case 't':  jlsp_buf_append_ch(&b, '\t'); p++; break;
                case 'u':
                    if (p + 5 <= lim) {
                        int h0 = jlsp_hex_val(p[1]);
                        int h1 = jlsp_hex_val(p[2]);
                        int h2 = jlsp_hex_val(p[3]);
                        int h3 = jlsp_hex_val(p[4]);
                        if (h0 >= 0 && h1 >= 0 && h2 >= 0 && h3 >= 0) {
                            unsigned int cp = (unsigned int)((h0 << 12) | (h1 << 8) | (h2 << 4) | h3);
                            if (cp < 0x80) {
                                jlsp_buf_append_ch(&b, (char)cp);
                            } else if (cp < 0x800) {
                                jlsp_buf_append_ch(&b, (char)(0xC0 | (cp >> 6)));
                                jlsp_buf_append_ch(&b, (char)(0x80 | (cp & 0x3F)));
                            } else {
                                jlsp_buf_append_ch(&b, (char)(0xE0 | (cp >> 12)));
                                jlsp_buf_append_ch(&b, (char)(0x80 | ((cp >> 6) & 0x3F)));
                                jlsp_buf_append_ch(&b, (char)(0x80 | (cp & 0x3F)));
                            }
                            p += 5;
                            break;
                        }
                    }
                    jlsp_buf_append_ch(&b, 'u');
                    p++;
                    break;
                default:
                    jlsp_buf_append_ch(&b, *p);
                    p++;
                    break;
            }
        } else {
            jlsp_buf_append_ch(&b, *p++);
        }
    }
    if (!b.data) {
        b.data = (char *)calloc(1, 1);
        b.len = 0;
    }
    if (out_len) *out_len = b.len;
    return b.data;
}

static int jlsp_obj_get(const char *obj, const char *end, const char *key,
                        const char **val_s, const char **val_e) {
    const char *p = jlsp_skip_ws(obj, end);
    if (p >= end || *p != '{') return 0;
    p = jlsp_skip_ws(p + 1, end);
    if (p < end && *p == '}') return 0;
    size_t klen = strlen(key);
    while (p < end) {
        p = jlsp_skip_ws(p, end);
        const char *ks = p;
        const char *ke = jlsp_skip_string(p, end);
        if (!ke) return 0;
        p = jlsp_skip_ws(ke, end);
        if (p >= end || *p != ':') return 0;
        p = jlsp_skip_ws(p + 1, end);
        const char *vs = p;
        const char *ve = jlsp_skip_value(p, end);
        if (!ve) return 0;
        if ((size_t)(ke - ks) == klen + 2 && memcmp(ks + 1, key, klen) == 0) {
            *val_s = vs;
            *val_e = ve;
            return 1;
        }
        p = jlsp_skip_ws(ve, end);
        if (p < end && *p == ',') {
            p++;
            continue;
        }
        break;
    }
    return 0;
}

static int jlsp_arr_last(const char *arr, const char *end,
                         const char **val_s, const char **val_e) {
    const char *p = jlsp_skip_ws(arr, end);
    if (p >= end || *p != '[') return 0;
    p = jlsp_skip_ws(p + 1, end);
    if (p < end && *p == ']') return 0;
    int found = 0;
    while (p < end) {
        p = jlsp_skip_ws(p, end);
        const char *vs = p;
        const char *ve = jlsp_skip_value(p, end);
        if (!ve) return found;
        *val_s = vs;
        *val_e = ve;
        found = 1;
        p = jlsp_skip_ws(ve, end);
        if (p < end && *p == ',') {
            p++;
            continue;
        }
        break;
    }
    return found;
}

static int jlsp_json_to_int(const char *s, const char *e, int *out) {
    if (!s || !e || s >= e) return 0;
    char tmp[64];
    size_t n = (size_t)(e - s);
    if (n >= sizeof(tmp)) n = sizeof(tmp) - 1;
    memcpy(tmp, s, n);
    tmp[n] = '\0';
    char *endp = NULL;
    long v = strtol(tmp, &endp, 10);
    if (endp == tmp) return 0;
    *out = (int)v;
    return 1;
}

/* ---- Built-in JUDECCA language & runtime documentation catalog ---- */

typedef struct {
    const char *name;
    int kind; /* LSP CompletionItemKind: 3=Function, 14=Keyword, 21=Constant */
    const char *detail;
    const char *doc;
} jlsp_builtin_t;

static const jlsp_builtin_t JLSP_BUILTINS[] = {
    /* Keywords & Types */
    {"fn", 14, "keyword", "```judecca\nfn name(params) { ... }\n```\nDeclare a JUDECCA function."},
    {"function", 14, "keyword", "```judecca\nfunction name(params) { ... }\n```\nDeclare a function (JavaScript-style `.jjs` / `.jds` frontend)."},
    {"let", 14, "keyword", "```judecca\nlet name = expr;\n```\nBind a mutable local variable."},
    {"const", 14, "keyword", "```judecca\nconst NAME = expr;\n```\nBind a constant value."},
    {"word", 14, "keyword", "```judecca\nword name ... ;\n```\nDeclare a Forth-style JUDECCA word."},
    {"u64", 14, "type", "```judecca\nu64\n```\nUnsigned 64-bit integer primitive type."},
    {"i64", 14, "type", "```judecca\ni64\n```\nSigned 64-bit integer primitive type."},
    {"f64", 14, "type", "```judecca\nf64\n```\nIEEE 754 64-bit floating-point type."},
    {"u8", 14, "type", "```judecca\nu8\n```\nUnsigned 8-bit byte primitive type."},
    {"bool", 14, "type", "```judecca\nbool\n```\nBoolean primitive type (`true` or `false`)."},
    {"if", 14, "keyword", "```judecca\nif (cond) { ... } else { ... }\n```\nConditional branch statement."},
    {"else", 14, "keyword", "```judecca\nelse { ... }\n```\nAlternate branch of an `if` statement."},
    {"while", 14, "keyword", "```judecca\nwhile (cond) { ... }\n```\nLoop while condition is truthy."},
    {"for", 14, "keyword", "```judecca\nfor (init; cond; step) { ... }\n```\nStructured iteration loop."},
    {"return", 14, "keyword", "```judecca\nreturn expr;\n```\nReturn a value from the current function."},
    {"true", 21, "bool", "Boolean literal `true` (1)."},
    {"false", 21, "bool", "Boolean literal `false` (0)."},

    /* Native Dynamic Vulkan 1.x Compute & Device APIs */
    {"vk_init", 3, "fn vk_init() -> u64", "```judecca\nvk_init() -> u64\n```\nDynamically load `libvulkan.so.1` and initialize a Vulkan 1.x instance and physical device. Returns `1` on success, `0` on failure."},
    {"vk_shutdown", 3, "fn vk_shutdown() -> u64", "```judecca\nvk_shutdown() -> u64\n```\nDestroy the active Vulkan device/instance and unload the dynamic library."},
    {"vk_device_count", 3, "fn vk_device_count() -> u64", "```judecca\nvk_device_count() -> u64\n```\nReturn the number of enumerated Vulkan physical GPU devices."},
    {"vk_device_vendor", 3, "fn vk_device_vendor() -> u64", "```judecca\nvk_device_vendor() -> u64\n```\nReturn the PCI vendor ID of the selected Vulkan physical device (e.g. `0x10DE` NVIDIA, `0x1002` AMD, `0x8086` Intel)."},
    {"vk_device_api_ver", 3, "fn vk_device_api_ver() -> u64", "```judecca\nvk_device_api_ver() -> u64\n```\nReturn the packed Vulkan API version supported by the selected GPU."},
    {"vk_alloc_buf", 3, "fn vk_alloc_buf(size_bytes: u64) -> u64", "```judecca\nvk_alloc_buf(size_bytes: u64) -> u64\n```\nAllocate a host-visible Vulkan `VkBuffer` of `size_bytes` and return its handle."},
    {"vk_free_buf", 3, "fn vk_free_buf(buf_handle: u64) -> u64", "```judecca\nvk_free_buf(buf_handle: u64) -> u64\n```\nFree a previously allocated Vulkan buffer handle."},
    {"vk_print_info", 3, "fn vk_print_info() -> u64", "```judecca\nvk_print_info() -> u64\n```\nPrint selected Vulkan physical device name, driver, and API version to stdout."},

    /* Native Dynamic Vulkan 1.x 3D Swapchain & Pipeline Renderer */
    {"vk3d_open", 3, "fn vk3d_open(width: u64, height: u64) -> u64", "```judecca\nvk3d_open(width: u64, height: u64) -> u64\n```\nOpen a native X11/Wayland window backed by a Vulkan 1.x 3D swapchain, depth buffer, and SPIR-V graphics pipeline. Returns `1` on success."},
    {"vk3d_begin", 3, "fn vk3d_begin(clear_rgb: u64) -> u64", "```judecca\nvk3d_begin(clear_rgb: u64) -> u64\n```\nBegin a Vulkan 3D render pass frame and clear color/depth buffers using `0xRRGGBB`."},
    {"vk3d_camera", 3, "fn vk3d_camera(x: u64, y: u64, z: u64, yaw: u64, pitch: u64) -> u64", "```judecca\nvk3d_camera(x, y, z, yaw, pitch) -> u64\n```\nSet the 3D perspective camera position and orientation (fixed-point scaled coordinates)."},
    {"vk3d_cube", 3, "fn vk3d_cube(x: u64, y: u64, z: u64, size: u64, rgb: u64, rx: u64, ry: u64) -> u64", "```judecca\nvk3d_cube(x, y, z, size, rgb, rx, ry) -> u64\n```\nDraw a shaded 3D cube in the active Vulkan 3D render pass."},
    {"vk3d_box", 3, "fn vk3d_box(x: u64, y: u64, z: u64, sx: u64, sy: u64, sz: u64, rgb: u64, yaw: u64) -> u64", "```judecca\nvk3d_box(x, y, z, sx, sy, sz, rgb, yaw) -> u64\n```\nDraw an axis-scaled 3D box in the active Vulkan 3D render pass."},
    {"vk3d_present", 3, "fn vk3d_present() -> u64", "```judecca\nvk3d_present() -> u64\n```\nSubmit the recorded Vulkan 3D command buffer and present the swapchain image."},
    {"vk3d_key", 3, "fn vk3d_key(keycode: u64) -> u64", "```judecca\nvk3d_key(keycode: u64) -> u64\n```\nPoll whether the given key is currently pressed in the Vulkan 3D window (`1` = down, `0` = up)."},
    {"vk3d_close", 3, "fn vk3d_close() -> u64", "```judecca\nvk3d_close() -> u64\n```\nClose the Vulkan 3D window and release swapchain, pipeline, and surface resources."},

    /* OpenGL 3D Renderer */
    {"gl3d_open", 3, "fn gl3d_open(width: u64, height: u64) -> u64", "```judecca\ngl3d_open(width: u64, height: u64) -> u64\n```\nOpen a native OpenGL 3D window with depth testing enabled."},
    {"gl3d_begin", 3, "fn gl3d_begin(clear_rgb: u64) -> u64", "```judecca\ngl3d_begin(clear_rgb: u64) -> u64\n```\nBegin an OpenGL 3D frame and clear the framebuffer with `clear_rgb`."},
    {"gl3d_camera", 3, "fn gl3d_camera(x: u64, y: u64, z: u64, yaw: u64, pitch: u64) -> u64", "```judecca\ngl3d_camera(x, y, z, yaw, pitch) -> u64\n```\nConfigure the OpenGL 3D camera position and Euler angles."},
    {"gl3d_cube", 3, "fn gl3d_cube(x: u64, y: u64, z: u64, size: u64, rgb: u64, rx: u64, ry: u64) -> u64", "```judecca\ngl3d_cube(x, y, z, size, rgb, rx, ry) -> u64\n```\nRender a lit 3D cube in the OpenGL 3D viewport."},
    {"gl3d_box", 3, "fn gl3d_box(x: u64, y: u64, z: u64, sx: u64, sy: u64, sz: u64, rgb: u64, yaw: u64) -> u64", "```judecca\ngl3d_box(x, y, z, sx, sy, sz, rgb, yaw) -> u64\n```\nRender a non-uniform 3D box in the OpenGL 3D viewport."},
    {"gl3d_hud_rect", 3, "fn gl3d_hud_rect(x: u64, y: u64, w: u64, h: u64, rgb: u64) -> u64", "```judecca\ngl3d_hud_rect(x, y, w, h, rgb) -> u64\n```\nDraw a 2D HUD overlay rectangle over the OpenGL 3D scene."},
    {"gl3d_hud_num", 3, "fn gl3d_hud_num(x: u64, y: u64, val: u64, rgb: u64) -> u64", "```judecca\ngl3d_hud_num(x, y, val, rgb) -> u64\n```\nDraw a 7-segment numeric HUD counter over the OpenGL 3D scene."},
    {"gl3d_present", 3, "fn gl3d_present() -> u64", "```judecca\ngl3d_present() -> u64\n```\nSwap OpenGL buffers and pump window input events."},
    {"gl3d_key", 3, "fn gl3d_key(keycode: u64) -> u64", "```judecca\ngl3d_key(keycode: u64) -> u64\n```\nQuery key state in the OpenGL 3D window."},
    {"gl3d_close", 3, "fn gl3d_close() -> u64", "```judecca\ngl3d_close() -> u64\n```\nDestroy the OpenGL context and close the window."},

    /* Dynamic C FFI */
    {"ffi_open", 3, "fn ffi_open(lib_path: u64) -> u64", "```judecca\nffi_open(lib_path) -> u64\n```\nDynamically load a shared library (`dlopen`) and return its handle."},
    {"ffi_sym", 3, "fn ffi_sym(lib: u64, sym_name: u64) -> u64", "```judecca\nffi_sym(lib, sym_name) -> u64\n```\nResolve a C symbol address (`dlsym`) from an open FFI library handle."},
    {"ffi_call0", 3, "fn ffi_call0(fn_ptr: u64) -> u64", "```judecca\nffi_call0(fn_ptr) -> u64\n```\nInvoke a 0-argument C function pointer and return its `u64` result."},
    {"ffi_call1", 3, "fn ffi_call1(fn_ptr: u64, a0: u64) -> u64", "```judecca\nffi_call1(fn_ptr, a0) -> u64\n```\nInvoke a 1-argument C function pointer."},
    {"ffi_call2", 3, "fn ffi_call2(fn_ptr: u64, a0: u64, a1: u64) -> u64", "```judecca\nffi_call2(fn_ptr, a0, a1) -> u64\n```\nInvoke a 2-argument C function pointer."},
    {"ffi_call3", 3, "fn ffi_call3(fn_ptr: u64, a0: u64, a1: u64, a2: u64) -> u64", "```judecca\nffi_call3(fn_ptr, a0, a1, a2) -> u64\n```\nInvoke a 3-argument C function pointer."},
    {"ffi_call4", 3, "fn ffi_call4(fn_ptr: u64, a0: u64, a1: u64, a2: u64, a3: u64) -> u64", "```judecca\nffi_call4(fn_ptr, a0, a1, a2, a3) -> u64\n```\nInvoke a 4-argument C function pointer."},
    {"ffi_close", 3, "fn ffi_close(lib: u64) -> u64", "```judecca\nffi_close(lib) -> u64\n```\nClose a dynamically loaded FFI library handle (`dlclose`)."},

    /* WebAssembly 1.0 / Web Canvas & Personal Forge */
    {"web_clear", 3, "fn web_clear(rgb: u64) -> u64", "```judecca\nweb_clear(rgb: u64) -> u64\n```\nClear the HTML5 Canvas 2D surface in a `wasm32` web bundle using `0xRRGGBB`."},
    {"web_rect", 3, "fn web_rect(x: u64, y: u64, w: u64, h: u64, rgb: u64) -> u64", "```judecca\nweb_rect(x, y, w, h, rgb) -> u64\n```\nDraw a filled rectangle on the HTML5 Canvas 2D surface in a `wasm32` web bundle."},
    {"web_log", 3, "fn web_log(val: u64) -> u64", "```judecca\nweb_log(val: u64) -> u64\n```\nLog a numeric value to the browser console from `wasm32`."},
    {"web_domain_hash", 3, "fn web_domain_hash() -> u64", "```judecca\nweb_domain_hash() -> u64\n```\nCompute the FNV-1a hash of the active browser `window.location.hostname`."},
    {"fir_decoy_guard", 3, "fn fir_decoy_guard(expected_hash: u64) -> u64", "```judecca\nfir_decoy_guard(expected_hash: u64) -> u64\n```\nPersonal Forge decoy gate: returns `1` when runtime domain/environment matches `expected_hash`, otherwise engages decoy execution path (`0`)."},
    {"fir_forge_id", 3, "fn fir_forge_id() -> u64", "```judecca\nfir_forge_id() -> u64\n```\nReturn the unique build-specific Personal Forge identifier embedded at compile time."},
#ifdef JLSP_INCLUDE_PRIVATE_APIS
    {"prv_decoy_guard", 3, "fn prv_decoy_guard(expected_hash: u64) -> u64", "```judecca\nprv_decoy_guard(expected_hash: u64) -> u64\n```\nPRIVATE Forge decoy gate: verifies runtime domain/environment integrity against `expected_hash` and routes unauthorized executions to the decoy path."},
    {"prv_forge_id", 3, "fn prv_forge_id() -> u64", "```judecca\nprv_forge_id() -> u64\n```\nReturn the PRIVATE polymorphic build forge identifier embedded at compile time."},
#endif

    /* Concurrency & Synchronization */
    {"thread_spawn", 3, "fn thread_spawn(fn_id: u64, arg: u64) -> u64", "```judecca\nthread_spawn(fn_id, arg) -> u64\n```\nSpawn a native OS thread executing `fn_id(arg)` and return its thread handle."},
    {"thread_join", 3, "fn thread_join(tid: u64) -> u64", "```judecca\nthread_join(tid) -> u64\n```\nWait for a spawned OS thread to finish and return its exit value."},
    {"chan_new", 3, "fn chan_new(capacity: u64) -> u64", "```judecca\nchan_new(capacity) -> u64\n```\nCreate a bounded thread-safe MPMC channel with the given capacity."},
    {"chan_send", 3, "fn chan_send(ch: u64, val: u64) -> u64", "```judecca\nchan_send(ch, val) -> u64\n```\nSend a 64-bit value into channel `ch` (blocks if full)."},
    {"chan_recv", 3, "fn chan_recv(ch: u64) -> u64", "```judecca\nchan_recv(ch) -> u64\n```\nReceive a 64-bit value from channel `ch` (blocks if empty)."},
    {"chan_close", 3, "fn chan_close(ch: u64) -> u64", "```judecca\nchan_close(ch) -> u64\n```\nClose a channel and wake all waiting receivers/senders."},
    {"mutex_new", 3, "fn mutex_new() -> u64", "```judecca\nmutex_new() -> u64\n```\nCreate a new native mutex handle."},
    {"mutex_lock", 3, "fn mutex_lock(m: u64) -> u64", "```judecca\nmutex_lock(m) -> u64\n```\nAcquire the mutex lock."},
    {"mutex_unlock", 3, "fn mutex_unlock(m: u64) -> u64", "```judecca\nmutex_unlock(m) -> u64\n```\nRelease the mutex lock."},
    {"atomic_new", 3, "fn atomic_new(init: u64) -> u64", "```judecca\natomic_new(init) -> u64\n```\nAllocate an atomic 64-bit cell initialized to `init`."},
    {"atomic_load", 3, "fn atomic_load(a: u64) -> u64", "```judecca\natomic_load(a) -> u64\n```\nAtomically load the 64-bit value from atomic cell `a`."},
    {"atomic_store", 3, "fn atomic_store(a: u64, val: u64) -> u64", "```judecca\natomic_store(a, val) -> u64\n```\nAtomically store `val` into atomic cell `a`."},
    {"atomic_add", 3, "fn atomic_add(a: u64, delta: u64) -> u64", "```judecca\natomic_add(a, delta) -> u64\n```\nAtomically add `delta` to `a` and return the previous value."},
    {"atomic_cas", 3, "fn atomic_cas(a: u64, expected: u64, desired: u64) -> u64", "```judecca\natomic_cas(a, expected, desired) -> u64\n```\nAtomic compare-and-swap on cell `a`."},

    /* Networking / HTTP / JSON */
    {"http_get", 3, "fn http_get(url: u64) -> u64", "```judecca\nhttp_get(url) -> u64\n```\nPerform an HTTP GET request and return a response handle."},
    {"http_post", 3, "fn http_post(url: u64, body: u64) -> u64", "```judecca\nhttp_post(url, body) -> u64\n```\nPerform an HTTP POST request and return a response handle."},
    {"http_listen", 3, "fn http_listen(port: u64) -> u64", "```judecca\nhttp_listen(port) -> u64\n```\nBind and listen on a local TCP HTTP server port."},
    {"http_resp_status", 3, "fn http_resp_status(resp: u64) -> u64", "```judecca\nhttp_resp_status(resp) -> u64\n```\nReturn the HTTP status code (e.g. `200`, `404`) from a response handle."},
    {"http_resp_body", 3, "fn http_resp_body(resp: u64) -> u64", "```judecca\nhttp_resp_body(resp) -> u64\n```\nReturn the response body string pointer from an HTTP response handle."},
    {"http_close", 3, "fn http_close(handle: u64) -> u64", "```judecca\nhttp_close(handle) -> u64\n```\nClose an HTTP server or response handle."},
    {"json_valid", 3, "fn json_valid(str: u64) -> u64", "```judecca\njson_valid(str) -> u64\n```\nValidate whether a string contains well-formed JSON (`1` = valid, `0` = invalid)."},
    {"json_parse", 3, "fn json_parse(str: u64) -> u64", "```judecca\njson_parse(str) -> u64\n```\nParse a JSON string into an in-memory object handle."},
    {"json_stringify", 3, "fn json_stringify(obj: u64) -> u64", "```judecca\njson_stringify(obj) -> u64\n```\nSerialize a JSON object handle back into a compact JSON string."},
    {"json_new_obj", 3, "fn json_new_obj() -> u64", "```judecca\njson_new_obj() -> u64\n```\nAllocate a new empty JSON object handle."},
    {"json_get_int", 3, "fn json_get_int(obj: u64, key: u64) -> u64", "```judecca\njson_get_int(obj, key) -> u64\n```\nRead an integer field from a parsed JSON object."},
    {"json_set_int", 3, "fn json_set_int(obj: u64, key: u64, val: u64) -> u64", "```judecca\njson_set_int(obj, key, val) -> u64\n```\nSet an integer field on a JSON object."},
    {"json_has_key", 3, "fn json_has_key(obj: u64, key: u64) -> u64", "```judecca\njson_has_key(obj, key) -> u64\n```\nReturn `1` if `key` exists in JSON object `obj`, else `0`."},
    {"json_free", 3, "fn json_free(obj: u64) -> u64", "```judecca\njson_free(obj) -> u64\n```\nFree a JSON object handle."}
};

static const size_t JLSP_BUILTINS_COUNT = sizeof(JLSP_BUILTINS) / sizeof(JLSP_BUILTINS[0]);

static const jlsp_builtin_t *jlsp_find_builtin(const char *name) {
    for (size_t i = 0; i < JLSP_BUILTINS_COUNT; i++) {
        if (strcmp(JLSP_BUILTINS[i].name, name) == 0) {
            return &JLSP_BUILTINS[i];
        }
    }
    return NULL;
}

/* ---- In-memory open document store ---- */

#define JLSP_MAX_DOCS 64

typedef struct {
    char *uri;
    char *text;
    size_t len;
} jlsp_doc_t;

typedef struct {
    jlsp_doc_t docs[JLSP_MAX_DOCS];
    int shutdown_requested;
} jlsp_state_t;

static jlsp_doc_t *jlsp_doc_find(jlsp_state_t *st, const char *uri) {
    if (!uri) return NULL;
    for (int i = 0; i < JLSP_MAX_DOCS; i++) {
        if (st->docs[i].uri && strcmp(st->docs[i].uri, uri) == 0) {
            return &st->docs[i];
        }
    }
    return NULL;
}

static jlsp_doc_t *jlsp_doc_upsert(jlsp_state_t *st, const char *uri, const char *text, size_t len) {
    if (!uri) return NULL;
    jlsp_doc_t *d = jlsp_doc_find(st, uri);
    if (!d) {
        for (int i = 0; i < JLSP_MAX_DOCS; i++) {
            if (!st->docs[i].uri) {
                d = &st->docs[i];
                break;
            }
        }
    }
    if (!d) d = &st->docs[0];
    if (d->uri && strcmp(d->uri, uri) != 0) {
        free(d->uri);
        d->uri = NULL;
    }
    if (!d->uri) {
        size_t ulen = strlen(uri);
        d->uri = (char *)malloc(ulen + 1);
        if (!d->uri) return NULL;
        memcpy(d->uri, uri, ulen + 1);
    }
    free(d->text);
    d->text = (char *)malloc(len + 1);
    if (!d->text) {
        d->len = 0;
        return NULL;
    }
    if (len > 0 && text) memcpy(d->text, text, len);
    d->text[len] = '\0';
    d->len = len;
    return d;
}

static void jlsp_doc_remove(jlsp_state_t *st, const char *uri) {
    jlsp_doc_t *d = jlsp_doc_find(st, uri);
    if (!d) return;
    free(d->uri);
    free(d->text);
    d->uri = NULL;
    d->text = NULL;
    d->len = 0;
}

static void jlsp_state_free(jlsp_state_t *st) {
    for (int i = 0; i < JLSP_MAX_DOCS; i++) {
        free(st->docs[i].uri);
        free(st->docs[i].text);
        st->docs[i].uri = NULL;
        st->docs[i].text = NULL;
        st->docs[i].len = 0;
    }
}

/* ---- Identifier & symbol extraction ---- */

static int jlsp_is_ident_start(char c) {
    return isalpha((unsigned char)c) || c == '_';
}

static int jlsp_is_ident_char(char c) {
    return isalnum((unsigned char)c) || c == '_';
}

typedef struct {
    char name[128];
    char signature[256];
    int kind; /* 12=Function, 13=Variable, 14=Constant */
    int def_line;
    int sel_start_col;
    int sel_end_col;
    int end_line;
    int end_col;
} jlsp_sym_t;

#define JLSP_MAX_SYMS 256

static int jlsp_find_matching_brace_end(const char *text, size_t len, size_t start_off,
                                        int start_line, int *out_end_line, int *out_end_col) {
    int depth = 0;
    int seen_open = 0;
    int line = start_line;
    int col = 0;
    int in_str = 0;
    char str_ch = 0;
    int in_line_cmt = 0;
    int in_blk_cmt = 0;

    /* Compute starting column on start_line */
    size_t scan = start_off;
    while (scan > 0 && text[scan - 1] != '\n') scan--;
    col = (int)(start_off - scan);

    for (size_t i = start_off; i < len; i++) {
        char c = text[i];
        char next = (i + 1 < len) ? text[i + 1] : '\0';
        if (c == '\n') {
            in_line_cmt = 0;
            line++;
            col = 0;
            continue;
        }
        if (in_line_cmt) { col++; continue; }
        if (in_blk_cmt) {
            if (c == '*' && next == '/') {
                in_blk_cmt = 0;
                i++;
                col += 2;
            } else {
                col++;
            }
            continue;
        }
        if (in_str) {
            if (c == '\\' && i + 1 < len) {
                i++;
                col += 2;
            } else if (c == str_ch) {
                in_str = 0;
                col++;
            } else {
                col++;
            }
            continue;
        }
        if (c == '/' && next == '/') { in_line_cmt = 1; i++; col += 2; continue; }
        if (c == '/' && next == '*') { in_blk_cmt = 1; i++; col += 2; continue; }
        if (c == '"' || c == '\'') { in_str = 1; str_ch = c; col++; continue; }
        if (c == '{') {
            depth++;
            seen_open = 1;
        } else if (c == '}') {
            if (seen_open) {
                depth--;
                if (depth == 0) {
                    *out_end_line = line;
                    *out_end_col = col + 1;
                    return 1;
                }
            }
        }
        col++;
    }
    return 0;
}

static size_t jlsp_extract_symbols(const char *text, size_t len, jlsp_sym_t *syms, size_t max_syms) {
    size_t count = 0;
    int line = 0;
    size_t pos = 0;
    int in_blk_cmt = 0;

    while (pos < len && count < max_syms) {
        size_t line_start = pos;
        while (pos < len && text[pos] != '\n') pos++;
        size_t line_end = pos;
        if (pos < len && text[pos] == '\n') pos++;

        /* Strip \r */
        size_t eff_end = line_end;
        if (eff_end > line_start && text[eff_end - 1] == '\r') eff_end--;

        /* Walk line tracking block comment state */
        size_t i = line_start;
        while (i < eff_end) {
            if (in_blk_cmt) {
                if (text[i] == '*' && i + 1 < eff_end && text[i + 1] == '/') {
                    in_blk_cmt = 0;
                    i += 2;
                } else {
                    i++;
                }
                continue;
            }
            while (i < eff_end && (text[i] == ' ' || text[i] == '\t')) i++;
            if (i >= eff_end) break;
            if (text[i] == '/' && i + 1 < eff_end && text[i + 1] == '/') break;
            if (text[i] == '/' && i + 1 < eff_end && text[i + 1] == '*') {
                in_blk_cmt = 1;
                i += 2;
                continue;
            }

            /* Check leading keyword */
            size_t kw_start = i;
            if (jlsp_is_ident_start(text[i])) {
                while (i < eff_end && jlsp_is_ident_char(text[i])) i++;
                size_t kw_len = i - kw_start;
                int sym_kind = 0;
                if ((kw_len == 2 && memcmp(text + kw_start, "fn", 2) == 0) ||
                    (kw_len == 8 && memcmp(text + kw_start, "function", 8) == 0) ||
                    (kw_len == 4 && memcmp(text + kw_start, "word", 4) == 0)) {
                    sym_kind = 12; /* Function */
                } else if (kw_len == 3 && (memcmp(text + kw_start, "let", 3) == 0 ||
                                           memcmp(text + kw_start, "var", 3) == 0)) {
                    sym_kind = 13; /* Variable */
                } else if (kw_len == 5 && memcmp(text + kw_start, "const", 5) == 0) {
                    sym_kind = 14; /* Constant */
                }

                if (sym_kind != 0) {
                    while (i < eff_end && (text[i] == ' ' || text[i] == '\t')) i++;
                    if (i < eff_end && jlsp_is_ident_start(text[i])) {
                        size_t name_start = i;
                        while (i < eff_end && jlsp_is_ident_char(text[i])) i++;
                        size_t name_len = i - name_start;
                        if (name_len > 0 && name_len < sizeof(syms[count].name)) {
                            jlsp_sym_t *sym = &syms[count++];
                            memset(sym, 0, sizeof(*sym));
                            memcpy(sym->name, text + name_start, name_len);
                            sym->name[name_len] = '\0';
                            sym->kind = sym_kind;
                            sym->def_line = line;
                            sym->sel_start_col = (int)(name_start - line_start);
                            sym->sel_end_col = (int)(i - line_start);
                            sym->end_line = line;
                            sym->end_col = (int)(eff_end - line_start);

                            /* Build clean signature up to '{' or '//' */
                            size_t sig_end = eff_end;
                            for (size_t k = kw_start; k < eff_end; k++) {
                                if (text[k] == '{' || (text[k] == '/' && k + 1 < eff_end && text[k + 1] == '/')) {
                                    sig_end = k;
                                    break;
                                }
                            }
                            while (sig_end > kw_start && (text[sig_end - 1] == ' ' || text[sig_end - 1] == '\t')) {
                                sig_end--;
                            }
                            size_t sig_len = sig_end - kw_start;
                            if (sig_len >= sizeof(sym->signature)) sig_len = sizeof(sym->signature) - 1;
                            memcpy(sym->signature, text + kw_start, sig_len);
                            sym->signature[sig_len] = '\0';

                            if (sym_kind == 12) {
                                int el = line, ec = sym->end_col;
                                if (jlsp_find_matching_brace_end(text, len, i, line, &el, &ec)) {
                                    sym->end_line = el;
                                    sym->end_col = ec;
                                }
                            }
                        }
                    }
                }
            }
            /* Scan rest of line only for block comment transitions */
            while (i < eff_end) {
                if (text[i] == '/' && i + 1 < eff_end && text[i + 1] == '/') break;
                if (text[i] == '/' && i + 1 < eff_end && text[i + 1] == '*') {
                    in_blk_cmt = 1;
                    i += 2;
                    while (i < eff_end) {
                        if (text[i] == '*' && i + 1 < eff_end && text[i + 1] == '/') {
                            in_blk_cmt = 0;
                            i += 2;
                            break;
                        }
                        i++;
                    }
                    continue;
                }
                i++;
            }
            break;
        }
        line++;
    }
    return count;
}

static int jlsp_word_at(const char *text, size_t len, int target_line, int target_col,
                        char *out_word, size_t out_cap) {
    int line = 0;
    size_t pos = 0;
    while (pos < len && line < target_line) {
        if (text[pos] == '\n') line++;
        pos++;
    }
    if (line != target_line) return 0;
    size_t line_start = pos;
    size_t line_end = pos;
    while (line_end < len && text[line_end] != '\n' && text[line_end] != '\r') line_end++;
    size_t line_len = line_end - line_start;
    if (target_col < 0) return 0;
    size_t col = (size_t)target_col;
    if (col > line_len) col = line_len;

    /* If cursor is right after an identifier, step back by 1 */
    if (col == line_len || !jlsp_is_ident_char(text[line_start + col])) {
        if (col > 0 && jlsp_is_ident_char(text[line_start + col - 1])) {
            col--;
        } else {
            return 0;
        }
    }
    size_t s = col;
    while (s > 0 && jlsp_is_ident_char(text[line_start + s - 1])) s--;
    size_t e = col;
    while (e < line_len && jlsp_is_ident_char(text[line_start + e])) e++;
    size_t wlen = e - s;
    if (wlen == 0 || wlen >= out_cap) return 0;
    memcpy(out_word, text + line_start + s, wlen);
    out_word[wlen] = '\0';
    return 1;
}

static void jlsp_prefix_at(const char *text, size_t len, int target_line, int target_col,
                           char *out_prefix, size_t out_cap) {
    out_prefix[0] = '\0';
    int line = 0;
    size_t pos = 0;
    while (pos < len && line < target_line) {
        if (text[pos] == '\n') line++;
        pos++;
    }
    if (line != target_line) return;
    size_t line_start = pos;
    size_t line_end = pos;
    while (line_end < len && text[line_end] != '\n' && text[line_end] != '\r') line_end++;
    size_t line_len = line_end - line_start;
    if (target_col <= 0) return;
    size_t col = (size_t)target_col;
    if (col > line_len) col = line_len;
    size_t s = col;
    while (s > 0 && jlsp_is_ident_char(text[line_start + s - 1])) s--;
    size_t plen = col - s;
    if (plen == 0 || plen >= out_cap) return;
    memcpy(out_prefix, text + line_start + s, plen);
    out_prefix[plen] = '\0';
}

/* ---- Real-time diagnostics analyzer ---- */

typedef struct {
    int line;
    int col_start;
    int col_end;
    int severity; /* 1=Error, 2=Warning */
    const char *code;
    char message[192];
} jlsp_diag_t;

#define JLSP_MAX_DIAGS 64

static void jlsp_add_diag(jlsp_diag_t *diags, size_t *count, int line, int c1, int c2,
                          int severity, const char *code, const char *msg) {
    if (*count >= JLSP_MAX_DIAGS) return;
    jlsp_diag_t *d = &diags[(*count)++];
    d->line = line;
    d->col_start = c1;
    d->col_end = (c2 > c1) ? c2 : c1 + 1;
    d->severity = severity;
    d->code = code;
    snprintf(d->message, sizeof(d->message), "%s", msg);
}

static size_t jlsp_analyze_diagnostics(const char *text, size_t len, jlsp_diag_t *diags) {
    size_t dcount = 0;
    struct {
        char ch;
        int line;
        int col;
    } stack[256];
    int sp = 0;

    int line = 0;
    int col = 0;
    int in_str = 0;
    char str_ch = 0;
    int str_line = 0, str_col = 0;
    int in_line_cmt = 0;
    int in_blk_cmt = 0;
    int blk_line = 0, blk_col = 0;
    int uses_braces = 0;

    /* Pass 1: delimiter balance, string & comment termination */
    for (size_t i = 0; i < len; i++) {
        char c = text[i];
        char next = (i + 1 < len) ? text[i + 1] : '\0';
        if (c == '\n') {
            if (in_str) {
                jlsp_add_diag(diags, &dcount, str_line, str_col, col, 1, "E1001",
                              "Unterminated string literal");
                in_str = 0;
            }
            in_line_cmt = 0;
            line++;
            col = 0;
            continue;
        }
        if (in_line_cmt) { col++; continue; }
        if (in_blk_cmt) {
            if (c == '*' && next == '/') {
                in_blk_cmt = 0;
                i++;
                col += 2;
            } else {
                col++;
            }
            continue;
        }
        if (in_str) {
            if (c == '\\' && i + 1 < len && next != '\n') {
                i++;
                col += 2;
            } else if (c == str_ch) {
                in_str = 0;
                col++;
            } else {
                col++;
            }
            continue;
        }
        if (c == '/' && next == '/') { in_line_cmt = 1; i++; col += 2; continue; }
        if (c == '/' && next == '*') {
            in_blk_cmt = 1;
            blk_line = line;
            blk_col = col;
            i++;
            col += 2;
            continue;
        }
        if (c == '"' || c == '\'') {
            in_str = 1;
            str_ch = c;
            str_line = line;
            str_col = col;
            col++;
            continue;
        }
        if (c == '(' || c == '{' || c == '[') {
            if (c == '{') uses_braces = 1;
            if (sp < 256) {
                stack[sp].ch = c;
                stack[sp].line = line;
                stack[sp].col = col;
                sp++;
            }
        } else if (c == ')' || c == '}' || c == ']') {
            char want = (c == ')') ? '(' : (c == '}') ? '{' : '[';
            if (sp == 0) {
                char msg[96];
                snprintf(msg, sizeof(msg), "Unexpected closing delimiter '%c'", c);
                jlsp_add_diag(diags, &dcount, line, col, col + 1, 1, "E1002", msg);
            } else if (stack[sp - 1].ch != want) {
                char msg[128];
                snprintf(msg, sizeof(msg), "Mismatched delimiter '%c' (expected closing for '%c' from line %d)",
                         c, stack[sp - 1].ch, stack[sp - 1].line + 1);
                jlsp_add_diag(diags, &dcount, line, col, col + 1, 1, "E1002", msg);
            } else {
                sp--;
            }
        }
        col++;
    }

    if (in_str) {
        jlsp_add_diag(diags, &dcount, str_line, str_col, col, 1, "E1001",
                      "Unterminated string literal at end of file");
    }
    if (in_blk_cmt) {
        jlsp_add_diag(diags, &dcount, blk_line, blk_col, blk_col + 2, 1, "E1001",
                      "Unterminated block comment '/*'");
    }
    while (sp > 0) {
        sp--;
        char msg[96];
        snprintf(msg, sizeof(msg), "Unclosed delimiter '%c'", stack[sp].ch);
        jlsp_add_diag(diags, &dcount, stack[sp].line, stack[sp].col, stack[sp].col + 1, 1, "E1003", msg);
    }

    /* Pass 2: statement-level syntax checks (fn header & missing semicolons) */
    int lnum = 0;
    size_t pos = 0;
    int blk = 0;
    while (pos < len) {
        size_t ls = pos;
        while (pos < len && text[pos] != '\n') pos++;
        size_t le = pos;
        if (pos < len && text[pos] == '\n') pos++;
        if (le > ls && text[le - 1] == '\r') le--;

        /* Find code slice on this line excluding comments */
        size_t i = ls;
        while (i < le && (text[i] == ' ' || text[i] == '\t')) i++;
        if (blk) {
            for (size_t k = ls; k + 1 < le; k++) {
                if (text[k] == '*' && text[k + 1] == '/') {
                    blk = 0;
                    i = k + 2;
                    break;
                }
            }
            if (blk) { lnum++; continue; }
            while (i < le && (text[i] == ' ' || text[i] == '\t')) i++;
        }
        if (i >= le || (text[i] == '/' && i + 1 < le && text[i + 1] == '/')) {
            lnum++;
            continue;
        }
        if (text[i] == '/' && i + 1 < le && text[i + 1] == '*') {
            blk = 1;
            for (size_t k = i + 2; k + 1 < le; k++) {
                if (text[k] == '*' && text[k + 1] == '/') {
                    blk = 0;
                    break;
                }
            }
            lnum++;
            continue;
        }

        /* Compute effective end before trailing // comment */
        size_t code_end = le;
        int q = 0;
        char qc = 0;
        for (size_t k = i; k < le; k++) {
            if (q) {
                if (text[k] == '\\' && k + 1 < le) { k++; continue; }
                if (text[k] == qc) q = 0;
                continue;
            }
            if (text[k] == '"' || text[k] == '\'') { q = 1; qc = text[k]; continue; }
            if (text[k] == '/' && k + 1 < le && text[k + 1] == '/') {
                code_end = k;
                break;
            }
            if (text[k] == '/' && k + 1 < le && text[k + 1] == '*') {
                code_end = k;
                int closed = 0;
                for (size_t m = k + 2; m + 1 < le; m++) {
                    if (text[m] == '*' && text[m + 1] == '/') { closed = 1; break; }
                }
                if (!closed) blk = 1;
                break;
            }
        }
        while (code_end > i && (text[code_end - 1] == ' ' || text[code_end - 1] == '\t')) code_end--;

        /* First token on line */
        if (i < code_end && jlsp_is_ident_start(text[i])) {
            size_t ts = i;
            size_t te = i;
            while (te < code_end && jlsp_is_ident_char(text[te])) te++;
            size_t tlen = te - ts;

            /* Check fn / function syntax */
            if ((tlen == 2 && memcmp(text + ts, "fn", 2) == 0) ||
                (tlen == 8 && memcmp(text + ts, "function", 8) == 0)) {
                size_t p = te;
                while (p < code_end && (text[p] == ' ' || text[p] == '\t')) p++;
                if (p >= code_end || !jlsp_is_ident_start(text[p])) {
                    jlsp_add_diag(diags, &dcount, lnum, (int)(ts - ls), (int)(te - ls), 1, "E1004",
                                  "Expected function identifier after 'fn'/'function'");
                } else {
                    while (p < code_end && jlsp_is_ident_char(text[p])) p++;
                    while (p < code_end && (text[p] == ' ' || text[p] == '\t')) p++;
                    if (p >= code_end || (text[p] != '(' && text[p] != '{')) {
                        jlsp_add_diag(diags, &dcount, lnum, (int)(p - ls), (int)(code_end - ls), 1, "E1004",
                                      "Expected '(' parameter list after function name");
                    }
                }
            }

            /* Check missing semicolon on let / return statements in brace-based JDS/JJS files */
            if (uses_braces &&
                ((tlen == 3 && memcmp(text + ts, "let", 3) == 0) ||
                 (tlen == 6 && memcmp(text + ts, "return", 6) == 0))) {
                char last = (code_end > i) ? text[code_end - 1] : '\0';
                int ok_end = (last == ';' || last == '{' || last == '}' || last == ',' ||
                              last == '(' || last == '[' || last == '+' || last == '-' ||
                              last == '*' || last == '/' || last == '=' || last == '&' ||
                              last == '|' || last == '?' || last == ':');
                if (!ok_end) {
                    int ec = (int)(code_end - ls);
                    jlsp_add_diag(diags, &dcount, lnum, (ec > 0 ? ec - 1 : 0), ec, 1, "E1005",
                                  "Missing semicolon ';' at end of statement");
                }
            }
        }
        lnum++;
    }
    return dcount;
}

/* ---- JSON-RPC stdio transport ---- */

static int jlsp_strncaseeq(const char *a, const char *b, size_t n) {
    for (size_t i = 0; i < n; i++) {
        if (tolower((unsigned char)a[i]) != tolower((unsigned char)b[i])) return 0;
    }
    return 1;
}

static char *jlsp_read_message(size_t *out_len) {
    char line[1024];
    size_t content_length = 0;
    int got_header = 0;

    while (fgets(line, (int)sizeof(line), stdin) != NULL) {
        got_header = 1;
        size_t l = strlen(line);
        while (l > 0 && (line[l - 1] == '\r' || line[l - 1] == '\n')) line[--l] = '\0';
        if (l == 0) {
            if (content_length > 0) break;
            continue;
        }
        if (l > 15 && jlsp_strncaseeq(line, "Content-Length:", 15)) {
            const char *p = line + 15;
            while (*p == ' ' || *p == '\t') p++;
            content_length = (size_t)strtoul(p, NULL, 10);
        }
    }
    if (!got_header || content_length == 0 || content_length > (32u * 1024u * 1024u)) {
        return NULL;
    }

    char *body = (char *)malloc(content_length + 1);
    if (!body) return NULL;
    size_t got = 0;
    while (got < content_length) {
        size_t r = fread(body + got, 1, content_length - got, stdin);
        if (r == 0) {
            free(body);
            return NULL;
        }
        got += r;
    }
    body[content_length] = '\0';
    if (out_len) *out_len = content_length;
    return body;
}

static void jlsp_write_message(const char *json, size_t len) {
    fprintf(stdout, "Content-Length: %zu\r\n\r\n", len);
    if (len > 0) fwrite(json, 1, len, stdout);
    fflush(stdout);
}

static void jlsp_send_result(const char *id_raw, size_t id_len, const char *result_json) {
    jlsp_buf_t b;
    jlsp_buf_init(&b);
    jlsp_buf_append(&b, "{\"jsonrpc\":\"2.0\",\"id\":");
    jlsp_buf_append_n(&b, id_raw, id_len);
    jlsp_buf_append(&b, ",\"result\":");
    jlsp_buf_append(&b, result_json ? result_json : "null");
    jlsp_buf_append_ch(&b, '}');
    jlsp_write_message(b.data, b.len);
    jlsp_buf_free(&b);
}

static void jlsp_send_error(const char *id_raw, size_t id_len, int code, const char *msg) {
    jlsp_buf_t b;
    jlsp_buf_init(&b);
    jlsp_buf_append(&b, "{\"jsonrpc\":\"2.0\",\"id\":");
    jlsp_buf_append_n(&b, id_raw, id_len);
    jlsp_buf_appendf(&b, ",\"error\":{\"code\":%d,\"message\":", code);
    jlsp_buf_append_json_str(&b, msg);
    jlsp_buf_append(&b, "}}");
    jlsp_write_message(b.data, b.len);
    jlsp_buf_free(&b);
}

static void jlsp_publish_diagnostics(const char *uri, const char *text, size_t len) {
    jlsp_diag_t diags[JLSP_MAX_DIAGS];
    size_t dcount = text ? jlsp_analyze_diagnostics(text, len, diags) : 0;

    jlsp_buf_t b;
    jlsp_buf_init(&b);
    jlsp_buf_append(&b, "{\"jsonrpc\":\"2.0\",\"method\":\"textDocument/publishDiagnostics\",\"params\":{\"uri\":");
    jlsp_buf_append_json_str(&b, uri);
    jlsp_buf_append(&b, ",\"diagnostics\":[");
    for (size_t i = 0; i < dcount; i++) {
        if (i > 0) jlsp_buf_append_ch(&b, ',');
        jlsp_buf_appendf(&b,
            "{\"range\":{\"start\":{\"line\":%d,\"character\":%d},\"end\":{\"line\":%d,\"character\":%d}},"
            "\"severity\":%d,\"code\":",
            diags[i].line, diags[i].col_start, diags[i].line, diags[i].col_end, diags[i].severity);
        jlsp_buf_append_json_str(&b, diags[i].code);
        jlsp_buf_append(&b, ",\"source\":");
        jlsp_buf_append_json_str(&b, JLSP_DIAG_SOURCE);
        jlsp_buf_append(&b, ",\"message\":");
        jlsp_buf_append_json_str(&b, diags[i].message);
        jlsp_buf_append_ch(&b, '}');
    }
    jlsp_buf_append(&b, "]}}");
    jlsp_write_message(b.data, b.len);
    jlsp_buf_free(&b);
}

/* ---- Request handlers ---- */

static int jlsp_extract_doc_pos(const char *params_s, const char *params_e,
                                char **out_uri, int *out_line, int *out_col) {
    const char *td_s = NULL, *td_e = NULL;
    const char *uri_s = NULL, *uri_e = NULL;
    const char *pos_s = NULL, *pos_e = NULL;
    const char *ln_s = NULL, *ln_e = NULL;
    const char *ch_s = NULL, *ch_e = NULL;
    if (!jlsp_obj_get(params_s, params_e, "textDocument", &td_s, &td_e)) return 0;
    if (!jlsp_obj_get(td_s, td_e, "uri", &uri_s, &uri_e)) return 0;
    *out_uri = jlsp_json_unescape(uri_s, uri_e, NULL);
    if (!*out_uri) return 0;
    if (out_line && out_col) {
        if (!jlsp_obj_get(params_s, params_e, "position", &pos_s, &pos_e) ||
            !jlsp_obj_get(pos_s, pos_e, "line", &ln_s, &ln_e) ||
            !jlsp_obj_get(pos_s, pos_e, "character", &ch_s, &ch_e) ||
            !jlsp_json_to_int(ln_s, ln_e, out_line) ||
            !jlsp_json_to_int(ch_s, ch_e, out_col)) {
            free(*out_uri);
            *out_uri = NULL;
            return 0;
        }
    }
    return 1;
}

static void jlsp_handle_hover(jlsp_state_t *st, const char *id_s, size_t id_len,
                              const char *params_s, const char *params_e) {
    char *uri = NULL;
    int line = 0, col = 0;
    if (!jlsp_extract_doc_pos(params_s, params_e, &uri, &line, &col)) {
        jlsp_send_result(id_s, id_len, "null");
        return;
    }
    jlsp_doc_t *doc = jlsp_doc_find(st, uri);
    free(uri);
    if (!doc || !doc->text) {
        jlsp_send_result(id_s, id_len, "null");
        return;
    }

    char word[128];
    if (!jlsp_word_at(doc->text, doc->len, line, col, word, sizeof(word))) {
        jlsp_send_result(id_s, id_len, "null");
        return;
    }

    jlsp_buf_t md;
    jlsp_buf_init(&md);
    const jlsp_builtin_t *bi = jlsp_find_builtin(word);
    if (bi) {
        jlsp_buf_append(&md, bi->doc);
    } else {
        jlsp_sym_t syms[JLSP_MAX_SYMS];
        size_t n = jlsp_extract_symbols(doc->text, doc->len, syms, JLSP_MAX_SYMS);
        for (size_t i = 0; i < n; i++) {
            if (strcmp(syms[i].name, word) == 0) {
                jlsp_buf_appendf(&md, "```judecca\n%s\n```\n\nDefined on line %d.",
                                 syms[i].signature, syms[i].def_line + 1);
                break;
            }
        }
    }

    if (md.len == 0) {
        jlsp_buf_free(&md);
        jlsp_send_result(id_s, id_len, "null");
        return;
    }

    jlsp_buf_t res;
    jlsp_buf_init(&res);
    jlsp_buf_append(&res, "{\"contents\":{\"kind\":\"markdown\",\"value\":");
    jlsp_buf_append_json_str(&res, md.data);
    jlsp_buf_append(&res, "}}");
    jlsp_send_result(id_s, id_len, res.data);
    jlsp_buf_free(&res);
    jlsp_buf_free(&md);
}

static void jlsp_handle_definition(jlsp_state_t *st, const char *id_s, size_t id_len,
                                   const char *params_s, const char *params_e) {
    char *uri = NULL;
    int line = 0, col = 0;
    if (!jlsp_extract_doc_pos(params_s, params_e, &uri, &line, &col)) {
        jlsp_send_result(id_s, id_len, "null");
        return;
    }
    jlsp_doc_t *doc = jlsp_doc_find(st, uri);
    if (!doc || !doc->text) {
        free(uri);
        jlsp_send_result(id_s, id_len, "null");
        return;
    }

    char word[128];
    if (!jlsp_word_at(doc->text, doc->len, line, col, word, sizeof(word))) {
        free(uri);
        jlsp_send_result(id_s, id_len, "null");
        return;
    }

    jlsp_sym_t syms[JLSP_MAX_SYMS];
    size_t n = jlsp_extract_symbols(doc->text, doc->len, syms, JLSP_MAX_SYMS);
    const jlsp_sym_t *hit = NULL;
    /* Prefer function definitions over local variables */
    for (size_t i = 0; i < n; i++) {
        if (strcmp(syms[i].name, word) == 0 && syms[i].kind == 12) {
            hit = &syms[i];
            break;
        }
    }
    if (!hit) {
        for (size_t i = 0; i < n; i++) {
            if (strcmp(syms[i].name, word) == 0) {
                hit = &syms[i];
                break;
            }
        }
    }

    if (!hit) {
        free(uri);
        jlsp_send_result(id_s, id_len, "null");
        return;
    }

    jlsp_buf_t res;
    jlsp_buf_init(&res);
    jlsp_buf_append(&res, "{\"uri\":");
    jlsp_buf_append_json_str(&res, uri);
    jlsp_buf_appendf(&res,
        ",\"range\":{\"start\":{\"line\":%d,\"character\":%d},\"end\":{\"line\":%d,\"character\":%d}}}",
        hit->def_line, hit->sel_start_col, hit->def_line, hit->sel_end_col);
    jlsp_send_result(id_s, id_len, res.data);
    jlsp_buf_free(&res);
    free(uri);
}

static int jlsp_matches_prefix(const char *label, const char *prefix) {
    if (!prefix || prefix[0] == '\0') return 1;
    size_t plen = strlen(prefix);
    size_t llen = strlen(label);
    if (llen < plen) return 0;
    /* Match prefix case-insensitively */
    return jlsp_strncaseeq(label, prefix, plen);
}

static void jlsp_handle_completion(jlsp_state_t *st, const char *id_s, size_t id_len,
                                   const char *params_s, const char *params_e) {
    char *uri = NULL;
    int line = 0, col = 0;
    char prefix[128];
    prefix[0] = '\0';

    jlsp_doc_t *doc = NULL;
    if (jlsp_extract_doc_pos(params_s, params_e, &uri, &line, &col)) {
        doc = jlsp_doc_find(st, uri);
        if (doc && doc->text) {
            jlsp_prefix_at(doc->text, doc->len, line, col, prefix, sizeof(prefix));
        }
        free(uri);
    }

    jlsp_buf_t res;
    jlsp_buf_init(&res);
    jlsp_buf_append_ch(&res, '[');
    int emitted = 0;

    /* Built-in keywords and runtime APIs */
    for (size_t i = 0; i < JLSP_BUILTINS_COUNT; i++) {
        if (!jlsp_matches_prefix(JLSP_BUILTINS[i].name, prefix)) continue;
        if (emitted > 0) jlsp_buf_append_ch(&res, ',');
        jlsp_buf_append(&res, "{\"label\":");
        jlsp_buf_append_json_str(&res, JLSP_BUILTINS[i].name);
        jlsp_buf_appendf(&res, ",\"kind\":%d,\"detail\":", JLSP_BUILTINS[i].kind);
        jlsp_buf_append_json_str(&res, JLSP_BUILTINS[i].detail);
        jlsp_buf_append(&res, ",\"documentation\":{\"kind\":\"markdown\",\"value\":");
        jlsp_buf_append_json_str(&res, JLSP_BUILTINS[i].doc);
        jlsp_buf_append(&res, "}}");
        emitted++;
    }

    /* User-defined functions and locals from the open document */
    if (doc && doc->text) {
        jlsp_sym_t syms[JLSP_MAX_SYMS];
        size_t n = jlsp_extract_symbols(doc->text, doc->len, syms, JLSP_MAX_SYMS);
        for (size_t i = 0; i < n; i++) {
            if (!jlsp_matches_prefix(syms[i].name, prefix)) continue;
            int dup = 0;
            for (size_t j = 0; j < i; j++) {
                if (strcmp(syms[j].name, syms[i].name) == 0) { dup = 1; break; }
            }
            if (dup) continue;
            int ckind = (syms[i].kind == 12) ? 3 : (syms[i].kind == 14) ? 21 : 6;
            if (emitted > 0) jlsp_buf_append_ch(&res, ',');
            jlsp_buf_append(&res, "{\"label\":");
            jlsp_buf_append_json_str(&res, syms[i].name);
            jlsp_buf_appendf(&res, ",\"kind\":%d,\"detail\":", ckind);
            jlsp_buf_append_json_str(&res, syms[i].signature);
            jlsp_buf_append_ch(&res, '}');
            emitted++;
        }
    }

    jlsp_buf_append_ch(&res, ']');
    jlsp_send_result(id_s, id_len, res.data);
    jlsp_buf_free(&res);
}

static void jlsp_handle_document_symbol(jlsp_state_t *st, const char *id_s, size_t id_len,
                                        const char *params_s, const char *params_e) {
    char *uri = NULL;
    if (!jlsp_extract_doc_pos(params_s, params_e, &uri, NULL, NULL)) {
        jlsp_send_result(id_s, id_len, "[]");
        return;
    }
    jlsp_doc_t *doc = jlsp_doc_find(st, uri);
    free(uri);
    if (!doc || !doc->text) {
        jlsp_send_result(id_s, id_len, "[]");
        return;
    }

    jlsp_sym_t syms[JLSP_MAX_SYMS];
    size_t n = jlsp_extract_symbols(doc->text, doc->len, syms, JLSP_MAX_SYMS);
    jlsp_buf_t res;
    jlsp_buf_init(&res);
    jlsp_buf_append_ch(&res, '[');
    int emitted = 0;
    for (size_t i = 0; i < n; i++) {
        if (syms[i].kind != 12) continue; /* Outline lists fn/function/word definitions */
        if (emitted > 0) jlsp_buf_append_ch(&res, ',');
        jlsp_buf_append(&res, "{\"name\":");
        jlsp_buf_append_json_str(&res, syms[i].name);
        jlsp_buf_append(&res, ",\"detail\":");
        jlsp_buf_append_json_str(&res, syms[i].signature);
        jlsp_buf_appendf(&res,
            ",\"kind\":%d,"
            "\"range\":{\"start\":{\"line\":%d,\"character\":0},\"end\":{\"line\":%d,\"character\":%d}},"
            "\"selectionRange\":{\"start\":{\"line\":%d,\"character\":%d},\"end\":{\"line\":%d,\"character\":%d}}}",
            syms[i].kind,
            syms[i].def_line, syms[i].end_line, syms[i].end_col,
            syms[i].def_line, syms[i].sel_start_col, syms[i].def_line, syms[i].sel_end_col);
        emitted++;
    }
    jlsp_buf_append_ch(&res, ']');
    jlsp_send_result(id_s, id_len, res.data);
    jlsp_buf_free(&res);
}

/* ---- Main LSP server loop ---- */

static int cmd_lsp(int argc, char **argv) {
    (void)argc;
    (void)argv;

#ifdef _WIN32
    if (_setmode(_fileno(stdin), _O_BINARY) == -1 ||
        _setmode(_fileno(stdout), _O_BINARY) == -1) {
        perror("lsp: binary stdio");
        return 1;
    }
#endif

    jlsp_state_t st;
    memset(&st, 0, sizeof(st));

    int exit_code = 0;
    for (;;) {
        size_t msg_len = 0;
        char *msg = jlsp_read_message(&msg_len);
        if (!msg) break;

        const char *end = msg + msg_len;
        const char *id_s = NULL, *id_e = NULL;
        const char *meth_s = NULL, *meth_e = NULL;
        const char *params_s = NULL, *params_e = NULL;

        int has_id = jlsp_obj_get(msg, end, "id", &id_s, &id_e);
        int has_meth = jlsp_obj_get(msg, end, "method", &meth_s, &meth_e);
        int has_params = jlsp_obj_get(msg, end, "params", &params_s, &params_e);

        if (!has_meth) {
            free(msg);
            continue;
        }
        char *method = jlsp_json_unescape(meth_s, meth_e, NULL);
        if (!method) {
            free(msg);
            continue;
        }

        if (strcmp(method, "initialize") == 0) {
            jlsp_buf_t res;
            jlsp_buf_init(&res);
            jlsp_buf_append(&res,
                "{\"capabilities\":{"
                "\"textDocumentSync\":1,"
                "\"hoverProvider\":true,"
                "\"definitionProvider\":true,"
                "\"completionProvider\":{\"triggerCharacters\":[\".\",\"_\"]},"
                "\"documentSymbolProvider\":true"
                "},\"serverInfo\":{\"name\":");
            jlsp_buf_append_json_str(&res, JLSP_SERVER_NAME);
            jlsp_buf_append(&res, ",\"version\":");
            jlsp_buf_append_json_str(&res, JLSP_SERVER_VERSION);
            jlsp_buf_append(&res, "}}");
            if (has_id) jlsp_send_result(id_s, (size_t)(id_e - id_s), res.data);
            jlsp_buf_free(&res);
        } else if (strcmp(method, "initialized") == 0) {
            /* Notification: no response required */
        } else if (strcmp(method, "shutdown") == 0) {
            st.shutdown_requested = 1;
            if (has_id) jlsp_send_result(id_s, (size_t)(id_e - id_s), "null");
        } else if (strcmp(method, "exit") == 0) {
            exit_code = st.shutdown_requested ? 0 : 1;
            free(method);
            free(msg);
            break;
        } else if (strcmp(method, "textDocument/didOpen") == 0 && has_params) {
            const char *td_s = NULL, *td_e = NULL;
            const char *uri_s = NULL, *uri_e = NULL;
            const char *txt_s = NULL, *txt_e = NULL;
            if (jlsp_obj_get(params_s, params_e, "textDocument", &td_s, &td_e) &&
                jlsp_obj_get(td_s, td_e, "uri", &uri_s, &uri_e) &&
                jlsp_obj_get(td_s, td_e, "text", &txt_s, &txt_e)) {
                size_t tlen = 0;
                char *uri = jlsp_json_unescape(uri_s, uri_e, NULL);
                char *txt = jlsp_json_unescape(txt_s, txt_e, &tlen);
                if (uri && txt) {
                    jlsp_doc_upsert(&st, uri, txt, tlen);
                    jlsp_publish_diagnostics(uri, txt, tlen);
                }
                free(uri);
                free(txt);
            }
        } else if (strcmp(method, "textDocument/didChange") == 0 && has_params) {
            const char *td_s = NULL, *td_e = NULL;
            const char *uri_s = NULL, *uri_e = NULL;
            const char *cc_s = NULL, *cc_e = NULL;
            const char *last_s = NULL, *last_e = NULL;
            const char *txt_s = NULL, *txt_e = NULL;
            if (jlsp_obj_get(params_s, params_e, "textDocument", &td_s, &td_e) &&
                jlsp_obj_get(td_s, td_e, "uri", &uri_s, &uri_e) &&
                jlsp_obj_get(params_s, params_e, "contentChanges", &cc_s, &cc_e) &&
                jlsp_arr_last(cc_s, cc_e, &last_s, &last_e) &&
                jlsp_obj_get(last_s, last_e, "text", &txt_s, &txt_e)) {
                size_t tlen = 0;
                char *uri = jlsp_json_unescape(uri_s, uri_e, NULL);
                char *txt = jlsp_json_unescape(txt_s, txt_e, &tlen);
                if (uri && txt) {
                    jlsp_doc_upsert(&st, uri, txt, tlen);
                    jlsp_publish_diagnostics(uri, txt, tlen);
                }
                free(uri);
                free(txt);
            }
        } else if (strcmp(method, "textDocument/didSave") == 0 && has_params) {
            const char *td_s = NULL, *td_e = NULL;
            const char *uri_s = NULL, *uri_e = NULL;
            const char *txt_s = NULL, *txt_e = NULL;
            if (jlsp_obj_get(params_s, params_e, "textDocument", &td_s, &td_e) &&
                jlsp_obj_get(td_s, td_e, "uri", &uri_s, &uri_e)) {
                char *uri = jlsp_json_unescape(uri_s, uri_e, NULL);
                if (uri) {
                    if (jlsp_obj_get(params_s, params_e, "text", &txt_s, &txt_e)) {
                        size_t tlen = 0;
                        char *txt = jlsp_json_unescape(txt_s, txt_e, &tlen);
                        if (txt) {
                            jlsp_doc_upsert(&st, uri, txt, tlen);
                            free(txt);
                        }
                    }
                    jlsp_doc_t *doc = jlsp_doc_find(&st, uri);
                    if (doc) jlsp_publish_diagnostics(uri, doc->text, doc->len);
                    free(uri);
                }
            }
        } else if (strcmp(method, "textDocument/didClose") == 0 && has_params) {
            const char *td_s = NULL, *td_e = NULL;
            const char *uri_s = NULL, *uri_e = NULL;
            if (jlsp_obj_get(params_s, params_e, "textDocument", &td_s, &td_e) &&
                jlsp_obj_get(td_s, td_e, "uri", &uri_s, &uri_e)) {
                char *uri = jlsp_json_unescape(uri_s, uri_e, NULL);
                if (uri) {
                    jlsp_doc_remove(&st, uri);
                    jlsp_publish_diagnostics(uri, NULL, 0);
                    free(uri);
                }
            }
        } else if (strcmp(method, "textDocument/hover") == 0 && has_id && has_params) {
            jlsp_handle_hover(&st, id_s, (size_t)(id_e - id_s), params_s, params_e);
        } else if (strcmp(method, "textDocument/definition") == 0 && has_id && has_params) {
            jlsp_handle_definition(&st, id_s, (size_t)(id_e - id_s), params_s, params_e);
        } else if (strcmp(method, "textDocument/completion") == 0 && has_id && has_params) {
            jlsp_handle_completion(&st, id_s, (size_t)(id_e - id_s), params_s, params_e);
        } else if (strcmp(method, "textDocument/documentSymbol") == 0 && has_id && has_params) {
            jlsp_handle_document_symbol(&st, id_s, (size_t)(id_e - id_s), params_s, params_e);
        } else if (has_id) {
            jlsp_send_error(id_s, (size_t)(id_e - id_s), -32601, "Method not found");
        }

        free(method);
        free(msg);
    }

    jlsp_state_free(&st);
    return exit_code;
}
