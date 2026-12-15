/* Judecca FIR Standard Library Runtime (C99)
 * Standalone runtime linked by judecca-selfhost build --with-stdlib.
 * Uses per-build SplitMix64-shuffled 16-bit FIR_HOSTCALL IDs derived by
 * compiler-self/fir_stdlib_self.jud and Speck128/128 f64 constant unmasking.
 */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE
#endif

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <math.h>
#include <errno.h>

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <io.h>
#include <fcntl.h>
#include <sys/stat.h>
#else
#include <time.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <dlfcn.h>
#endif

#ifndef FIR_STDLIB_ISA_SEED
#define FIR_STDLIB_ISA_SEED 0x4a55444543434131ULL
#endif

#ifndef FIR_HC_F64_ADD
#define FIR_HC_F64_ADD      0x1001u
#define FIR_HC_F64_SUB      0x1002u
#define FIR_HC_F64_MUL      0x1003u
#define FIR_HC_F64_DIV      0x1004u
#define FIR_HC_F64_SQRT     0x1005u
#define FIR_HC_F64_FTOI     0x1006u
#define FIR_HC_F64_ITOF     0x1007u
#define FIR_HC_F64_CMP      0x1008u
#define FIR_HC_F64_UNMASK   0x1009u
#define FIR_HC_FS_READ      0x100au
#define FIR_HC_FS_WRITE     0x100bu
#define FIR_HC_FS_EXISTS    0x100cu
#define FIR_HC_FS_SIZE      0x100du
#define FIR_HC_NET_LISTEN   0x100eu
#define FIR_HC_NET_ACCEPT   0x100fu
#define FIR_HC_NET_CONNECT  0x1010u
#define FIR_HC_NET_SEND     0x1011u
#define FIR_HC_NET_RECV     0x1012u
#define FIR_HC_NET_CLOSE    0x1013u
#define FIR_HC_GUI_OPEN     0x1014u
#define FIR_HC_GUI_PIXEL    0x1015u
#define FIR_HC_GUI_RECT     0x1016u
#define FIR_HC_GUI_SAVE_PPM 0x1017u
#define FIR_HC_GUI_CLOSE    0x1018u
#endif

/* --- Internal Speck128/128 block cipher for f64 constant unmasking --- */
static inline uint64_t fir_stdlib_rotr64(uint64_t x, unsigned r) {
    return (x >> r) | (x << (64u - r));
}
static inline uint64_t fir_stdlib_rotl64(uint64_t x, unsigned r) {
    return (x << r) | (x >> (64u - r));
}
static void fir_stdlib_speck128_enc(
    uint64_t k0, uint64_t k1, uint64_t p0, uint64_t p1, uint64_t out[2]
) {
    uint64_t y = p0, x = p1, rk = k0, l = k1;
    for (uint64_t i = 0; i < 32; i++) {
        x = (fir_stdlib_rotr64(x, 8) + y) ^ rk;
        y = fir_stdlib_rotl64(y, 3) ^ x;
        l = (fir_stdlib_rotr64(l, 8) + rk) ^ i;
        rk = fir_stdlib_rotl64(rk, 3) ^ l;
    }
    out[0] = y;
    out[1] = x;
}

/* --- IEEE-754 f64 bit-pattern helpers (memcpy-based, UB-free) --- */
static inline uint64_t fir_f64_to_bits(double v) {
    uint64_t bits = 0;
    memcpy(&bits, &v, sizeof(bits));
    return bits;
}
static inline double fir_f64_from_bits(uint64_t bits) {
    double v = 0.0;
    memcpy(&v, &bits, sizeof(v));
    return v;
}

static uint64_t fir_impl_f64_add(uint64_t a, uint64_t b) {
    return fir_f64_to_bits(fir_f64_from_bits(a) + fir_f64_from_bits(b));
}
static uint64_t fir_impl_f64_sub(uint64_t a, uint64_t b) {
    return fir_f64_to_bits(fir_f64_from_bits(a) - fir_f64_from_bits(b));
}
static uint64_t fir_impl_f64_mul(uint64_t a, uint64_t b) {
    return fir_f64_to_bits(fir_f64_from_bits(a) * fir_f64_from_bits(b));
}
static uint64_t fir_impl_f64_div(uint64_t a, uint64_t b) {
    return fir_f64_to_bits(fir_f64_from_bits(a) / fir_f64_from_bits(b));
}
static uint64_t fir_impl_f64_sqrt(uint64_t a) {
    return fir_f64_to_bits(sqrt(fir_f64_from_bits(a)));
}
static int64_t fir_impl_f64_ftoi(uint64_t a) {
    return (int64_t)fir_f64_from_bits(a);
}
static uint64_t fir_impl_f64_itof(int64_t v) {
    return fir_f64_to_bits((double)v);
}
static int64_t fir_impl_f64_cmp(uint64_t a, uint64_t b) {
    double da = fir_f64_from_bits(a);
    double db = fir_f64_from_bits(b);
    if (isnan(da) || isnan(db)) return 2;
    if (da < db) return -1;
    if (da > db) return 1;
    return 0;
}
static uint64_t fir_impl_f64_unmask(uint64_t masked_bits, uint64_t k0, uint64_t k1, uint64_t slot) {
    uint64_t pad[2];
    fir_stdlib_speck128_enc(k0, k1, slot, FIR_STDLIB_ISA_SEED, pad);
    return masked_bits ^ pad[0] ^ pad[1];
}

/* --- Cross-platform lightweight filesystem --- */
#ifdef _WIN32
static wchar_t *fir_win_path(const char *path) {
    int length = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, path, -1, NULL, 0);
    if (!length) return NULL;
    wchar_t *wide = malloc((size_t)length * sizeof(*wide));
    if (!wide) return NULL;
    if (!MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, path, -1, wide, length)) {
        free(wide);
        return NULL;
    }
    return wide;
}
#endif

static int64_t fir_impl_fs_read(const char *path, void *buf, size_t max_len) {
    if (!path || (!buf && max_len > 0)) return -1;
#ifdef _WIN32
    wchar_t *wide = fir_win_path(path);
    if (!wide) return -1;
    int fd = _wopen(wide, _O_RDONLY | _O_BINARY);
    free(wide);
    if (fd < 0) return -1;
    size_t total = 0;
    uint8_t *dst = (uint8_t *)buf;
    while (total < max_len) {
        unsigned int chunk = (max_len - total) > 0x7fffffffU
            ? 0x7fffffffU : (unsigned int)(max_len - total);
        int n = _read(fd, dst + total, chunk);
        if (n < 0) { _close(fd); return -1; }
        if (n == 0) break;
        total += (size_t)n;
    }
    _close(fd);
    return (int64_t)total;
#else
    int fd = open(path, O_RDONLY);
    if (fd < 0) return -1;
    size_t total = 0;
    uint8_t *dst = (uint8_t *)buf;
    while (total < max_len) {
        ssize_t n = read(fd, dst + total, max_len - total);
        if (n < 0) {
            if (errno == EINTR) continue;
            close(fd);
            return -1;
        }
        if (n == 0) break;
        total += (size_t)n;
    }
    close(fd);
    return (int64_t)total;
#endif
}

static int64_t fir_impl_fs_write(const char *path, const void *buf, size_t len) {
    if (!path || (!buf && len > 0)) return -1;
#ifdef _WIN32
    wchar_t *wide = fir_win_path(path);
    if (!wide) return -1;
    int fd = _wopen(wide, _O_WRONLY | _O_CREAT | _O_TRUNC | _O_BINARY, _S_IREAD | _S_IWRITE);
    free(wide);
    if (fd < 0) return -1;
    size_t total = 0;
    const uint8_t *src = (const uint8_t *)buf;
    while (total < len) {
        unsigned int chunk = (len - total) > 0x7fffffffU
            ? 0x7fffffffU : (unsigned int)(len - total);
        int n = _write(fd, src + total, chunk);
        if (n < 0) { _close(fd); return -1; }
        total += (size_t)n;
    }
    _close(fd);
    return (int64_t)total;
#else
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) return -1;
    size_t total = 0;
    const uint8_t *src = (const uint8_t *)buf;
    while (total < len) {
        ssize_t n = write(fd, src + total, len - total);
        if (n < 0) {
            if (errno == EINTR) continue;
            close(fd);
            return -1;
        }
        total += (size_t)n;
    }
    close(fd);
    return (int64_t)total;
#endif
}

static int64_t fir_impl_fs_exists(const char *path) {
    if (!path) return 0;
#ifdef _WIN32
    wchar_t *wide = fir_win_path(path);
    if (!wide) return 0;
    DWORD status = GetFileAttributesW(wide);
    free(wide);
    return status != INVALID_FILE_ATTRIBUTES;
#else
    struct stat st;
    return (stat(path, &st) == 0) ? 1 : 0;
#endif
}

static int64_t fir_impl_fs_size(const char *path) {
    if (!path) return -1;
#ifdef _WIN32
    wchar_t *wide = fir_win_path(path);
    if (!wide) return -1;
    struct _stat64 st;
    int status = _wstat64(wide, &st);
    free(wide);
    if (status != 0) return -1;
    return (int64_t)st.st_size;
#else
    struct stat st;
    if (stat(path, &st) != 0) return -1;
    return (int64_t)st.st_size;
#endif
}

static int64_t fir_impl_fs_delete(const char *path) {
    if (!path) return -1;
#ifdef _WIN32
    wchar_t *wide = fir_win_path(path);
    if (!wide) return -1;
    int status = _wunlink(wide);
    free(wide);
    return status;
#else
    return (unlink(path) == 0) ? 0 : -1;
#endif
}

/* --- Cross-platform lightweight TCP sockets --- */
#ifdef _WIN32
static BOOL CALLBACK fir_stdlib_wsa_start(PINIT_ONCE once, PVOID parameter, PVOID *context) {
    (void)once;
    (void)parameter;
    (void)context;
    WSADATA wsa;
    return WSAStartup(MAKEWORD(2, 2), &wsa) == 0;
}

static int fir_stdlib_wsa_init(void) {
    static INIT_ONCE once = INIT_ONCE_STATIC_INIT;
    return InitOnceExecuteOnce(&once, fir_stdlib_wsa_start, NULL, NULL) ? 0 : -1;
}
#endif

static int64_t fir_impl_net_listen(const char *bind_ip, uint16_t port, int backlog) {
#ifdef _WIN32
    if (fir_stdlib_wsa_init() != 0) return -1;
    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET) return -1;
    int opt = 1;
    setsockopt(s, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, (const char *)&opt, sizeof(opt));
#else
    int s = socket(AF_INET, SOCK_STREAM, 0);
    if (s < 0) return -1;
    int opt = 1;
    setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
#endif
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    if (bind_ip && bind_ip[0] != '\0') {
        if (inet_pton(AF_INET, bind_ip, &addr.sin_addr) != 1) {
#ifdef _WIN32
            closesocket(s);
#else
            close(s);
#endif
            return -1;
        }
    } else {
        addr.sin_addr.s_addr = htonl(INADDR_ANY);
    }
    if (bind(s, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
#ifdef _WIN32
        closesocket(s);
#else
        close(s);
#endif
        return -1;
    }
    if (backlog <= 0) backlog = 16;
    if (listen(s, backlog) != 0) {
#ifdef _WIN32
        closesocket(s);
#else
        close(s);
#endif
        return -1;
    }
    return (int64_t)s;
}

static int64_t fir_impl_net_accept(int64_t listen_fd) {
    if (listen_fd < 0) return -1;
#ifdef _WIN32
    SOCKET c = accept((SOCKET)listen_fd, NULL, NULL);
    return (c == INVALID_SOCKET) ? -1 : (int64_t)c;
#else
    int c = accept((int)listen_fd, NULL, NULL);
    return (c < 0) ? -1 : (int64_t)c;
#endif
}

static int64_t fir_impl_net_connect(const char *ip, uint16_t port) {
    if (!ip || ip[0] == '\0') return -1;
#ifdef _WIN32
    if (fir_stdlib_wsa_init() != 0) return -1;
    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET) return -1;
#else
    int s = socket(AF_INET, SOCK_STREAM, 0);
    if (s < 0) return -1;
#endif
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    if (inet_pton(AF_INET, ip, &addr.sin_addr) != 1) {
#ifdef _WIN32
        closesocket(s);
#else
        close(s);
#endif
        return -1;
    }
    if (connect(s, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
#ifdef _WIN32
        closesocket(s);
#else
        close(s);
#endif
        return -1;
    }
    return (int64_t)s;
}

static int64_t fir_impl_net_send(int64_t fd, const void *buf, size_t len) {
    if (fd < 0 || (!buf && len > 0)) return -1;
#ifdef _WIN32
    int n = send((SOCKET)fd, (const char *)buf, (int)len, 0);
    return (n == SOCKET_ERROR) ? -1 : (int64_t)n;
#else
    ssize_t n = send((int)fd, buf, len, 0);
    return (n < 0) ? -1 : (int64_t)n;
#endif
}

static int64_t fir_impl_net_recv(int64_t fd, void *buf, size_t max_len) {
    if (fd < 0 || (!buf && max_len > 0)) return -1;
#ifdef _WIN32
    int n = recv((SOCKET)fd, (char *)buf, (int)max_len, 0);
    return (n == SOCKET_ERROR) ? -1 : (int64_t)n;
#else
    ssize_t n = recv((int)fd, buf, max_len, 0);
    return (n < 0) ? -1 : (int64_t)n;
#endif
}

static int64_t fir_impl_net_close(int64_t fd) {
    if (fd < 0) return -1;
#ifdef _WIN32
    return (closesocket((SOCKET)fd) == 0) ? 0 : -1;
#else
    return (close((int)fd) == 0) ? 0 : -1;
#endif
}

int32_t fir_net_local_port(int64_t fd) {
    if (fd < 0) return -1;
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
#ifdef _WIN32
    int len = (int)sizeof(addr);
    if (getsockname((SOCKET)fd, (struct sockaddr *)&addr, &len) != 0) return -1;
#else
    socklen_t len = (socklen_t)sizeof(addr);
    if (getsockname((int)fd, (struct sockaddr *)&addr, &len) != 0) return -1;
#endif
    return (int32_t)ntohs(addr.sin_port);
}

/* --- Lightweight GUI canvas (software RGBA framebuffer + P6 PPM + SDL2/X11) --- */
#define FIR_GUI_MAX_CANVASES 16

typedef struct {
    int in_use;
    int32_t width;
    int32_t height;
    uint8_t *rgba;
#ifdef _WIN32
    HWND hwnd;
#else
    void *x11_lib;
    void *x11_dpy;
    unsigned long x11_win;
#endif
} FirGuiCanvas;

static FirGuiCanvas fir_gui_table[FIR_GUI_MAX_CANVASES];

static int fir_gui_is_headless(void) {
    const char *ppm = getenv("FIR_GUI_HEADLESS_PPM");
    if (ppm && ppm[0] != '\0') return 1;
    const char *env = getenv("FIR_GUI_HEADLESS");
    if (env && env[0] == '1') return 1;
#ifndef _WIN32
    const char *disp = getenv("DISPLAY");
    if (!disp || disp[0] == '\0') return 1;
#endif
    return 0;
}

static int64_t fir_impl_gui_open(int32_t width, int32_t height, const char *title) {
    if (width <= 0 || height <= 0 || width > 16384 || height > 16384) return -1;
    int slot = -1;
    for (int i = 0; i < FIR_GUI_MAX_CANVASES; i++) {
        if (!fir_gui_table[i].in_use) { slot = i; break; }
    }
    if (slot < 0) return -1;

    size_t npix = (size_t)width * (size_t)height;
    uint8_t *buf = (uint8_t *)calloc(npix, 4u);
    if (!buf) return -1;
    for (size_t i = 0; i < npix; i++) {
        buf[i * 4u + 3u] = 255u;
    }

    FirGuiCanvas *c = &fir_gui_table[slot];
    memset(c, 0, sizeof(*c));
    c->in_use = 1;
    c->width = width;
    c->height = height;
    c->rgba = buf;

    if (!fir_gui_is_headless()) {
#ifdef _WIN32
        c->hwnd = CreateWindowExA(
            0, "STATIC", title ? title : "FIR Canvas",
            WS_OVERLAPPEDWINDOW, CW_USEDEFAULT, CW_USEDEFAULT,
            width, height, NULL, NULL, GetModuleHandleA(NULL), NULL
        );
#else
        void *lib = dlopen("libX11.so.6", RTLD_LAZY);
        if (lib) {
            typedef void *(*fn_open_dpy)(const char *);
            typedef int (*fn_default_screen)(void *);
            typedef unsigned long (*fn_root_win)(void *, int);
            typedef unsigned long (*fn_create_simple)(
                void *, unsigned long, int, int, unsigned int, unsigned int,
                unsigned int, unsigned long, unsigned long
            );
            typedef int (*fn_store_name)(void *, unsigned long, const char *);
            fn_open_dpy p_open = (fn_open_dpy)dlsym(lib, "XOpenDisplay");
            fn_default_screen p_scr = (fn_default_screen)dlsym(lib, "XDefaultScreen");
            fn_root_win p_root = (fn_root_win)dlsym(lib, "XRootWindow");
            fn_create_simple p_win = (fn_create_simple)dlsym(lib, "XCreateSimpleWindow");
            fn_store_name p_name = (fn_store_name)dlsym(lib, "XStoreName");
            if (p_open && p_scr && p_root && p_win) {
                void *dpy = p_open(NULL);
                if (dpy) {
                    int scr = p_scr(dpy);
                    unsigned long root = p_root(dpy, scr);
                    unsigned long win = p_win(
                        dpy, root, 0, 0, (unsigned int)width, (unsigned int)height, 0, 0, 0
                    );
                    if (p_name && title) p_name(dpy, win, title);
                    c->x11_lib = lib;
                    c->x11_dpy = dpy;
                    c->x11_win = win;
                } else {
                    dlclose(lib);
                }
            } else {
                dlclose(lib);
            }
        }
#endif
    }
    return (int64_t)(slot + 1);
}

static FirGuiCanvas *fir_gui_get(int64_t id) {
    if (id < 1 || id > FIR_GUI_MAX_CANVASES) return NULL;
    FirGuiCanvas *c = &fir_gui_table[id - 1];
    return c->in_use ? c : NULL;
}

static int64_t fir_impl_gui_pixel(int64_t id, int32_t x, int32_t y, uint32_t rgba) {
    FirGuiCanvas *c = fir_gui_get(id);
    if (!c) return -1;
    if (x < 0 || y < 0 || x >= c->width || y >= c->height) return 0;
    size_t idx = ((size_t)y * (size_t)c->width + (size_t)x) * 4u;
    c->rgba[idx + 0u] = (uint8_t)((rgba >> 24) & 0xffu);
    c->rgba[idx + 1u] = (uint8_t)((rgba >> 16) & 0xffu);
    c->rgba[idx + 2u] = (uint8_t)((rgba >> 8) & 0xffu);
    c->rgba[idx + 3u] = (uint8_t)(rgba & 0xffu);
    return 0;
}

static int64_t fir_impl_gui_rect(
    int64_t id, int32_t x, int32_t y, int32_t w, int32_t h, uint32_t rgba
) {
    FirGuiCanvas *c = fir_gui_get(id);
    if (!c) return -1;
    if (w <= 0 || h <= 0) return 0;
    int32_t x0 = x < 0 ? 0 : x;
    int32_t y0 = y < 0 ? 0 : y;
    int32_t x1 = x + w;
    int32_t y1 = y + h;
    if (x1 > c->width) x1 = c->width;
    if (y1 > c->height) y1 = c->height;
    uint8_t r = (uint8_t)((rgba >> 24) & 0xffu);
    uint8_t g = (uint8_t)((rgba >> 16) & 0xffu);
    uint8_t b = (uint8_t)((rgba >> 8) & 0xffu);
    uint8_t a = (uint8_t)(rgba & 0xffu);
    for (int32_t py = y0; py < y1; py++) {
        size_t row = (size_t)py * (size_t)c->width;
        for (int32_t px = x0; px < x1; px++) {
            size_t idx = (row + (size_t)px) * 4u;
            c->rgba[idx + 0u] = r;
            c->rgba[idx + 1u] = g;
            c->rgba[idx + 2u] = b;
            c->rgba[idx + 3u] = a;
        }
    }
    return 0;
}

static int64_t fir_impl_gui_save_ppm(int64_t id, const char *path) {
    FirGuiCanvas *c = fir_gui_get(id);
    if (!c || !path) return -1;
    FILE *fp = fopen(path, "wb");
    if (!fp) return -1;
    fprintf(fp, "P6\n%d %d\n255\n", c->width, c->height);
    size_t npix = (size_t)c->width * (size_t)c->height;
    uint8_t *rgb = (uint8_t *)malloc(npix * 3u);
    if (!rgb) { fclose(fp); return -1; }
    for (size_t i = 0; i < npix; i++) {
        rgb[i * 3u + 0u] = c->rgba[i * 4u + 0u];
        rgb[i * 3u + 1u] = c->rgba[i * 4u + 1u];
        rgb[i * 3u + 2u] = c->rgba[i * 4u + 2u];
    }
    size_t written = fwrite(rgb, 1, npix * 3u, fp);
    free(rgb);
    fclose(fp);
    return (written == npix * 3u) ? 0 : -1;
}

static int64_t fir_impl_gui_close(int64_t id) {
    FirGuiCanvas *c = fir_gui_get(id);
    if (!c) return -1;
#ifdef _WIN32
    if (c->hwnd) {
        DestroyWindow(c->hwnd);
        c->hwnd = NULL;
    }
#else
    if (c->x11_lib && c->x11_dpy) {
        typedef int (*fn_destroy_win)(void *, unsigned long);
        typedef int (*fn_close_dpy)(void *);
        fn_destroy_win p_destroy = (fn_destroy_win)dlsym(c->x11_lib, "XDestroyWindow");
        fn_close_dpy p_close = (fn_close_dpy)dlsym(c->x11_lib, "XCloseDisplay");
        if (p_destroy && c->x11_win) p_destroy(c->x11_dpy, c->x11_win);
        if (p_close) p_close(c->x11_dpy);
        dlclose(c->x11_lib);
    }
#endif
    free(c->rgba);
    memset(c, 0, sizeof(*c));
    return 0;
}

/* --- Single SplitMix64-shuffled 24-hostcall dispatcher --- */
uint64_t fir_hostcall(
    uint16_t hc_id,
    uint64_t a0, uint64_t a1, uint64_t a2,
    uint64_t a3, uint64_t a4, uint64_t a5
) {
    switch (hc_id) {
        case FIR_HC_F64_ADD:      return fir_impl_f64_add(a0, a1);
        case FIR_HC_F64_SUB:      return fir_impl_f64_sub(a0, a1);
        case FIR_HC_F64_MUL:      return fir_impl_f64_mul(a0, a1);
        case FIR_HC_F64_DIV:      return fir_impl_f64_div(a0, a1);
        case FIR_HC_F64_SQRT:     return fir_impl_f64_sqrt(a0);
        case FIR_HC_F64_FTOI:     return (uint64_t)fir_impl_f64_ftoi(a0);
        case FIR_HC_F64_ITOF:     return fir_impl_f64_itof((int64_t)a0);
        case FIR_HC_F64_CMP:      return (uint64_t)fir_impl_f64_cmp(a0, a1);
        case FIR_HC_F64_UNMASK:   return fir_impl_f64_unmask(a0, a1, a2, a3);
        case FIR_HC_FS_READ:      return (uint64_t)fir_impl_fs_read((const char *)(uintptr_t)a0, (void *)(uintptr_t)a1, (size_t)a2);
        case FIR_HC_FS_WRITE:     return (uint64_t)fir_impl_fs_write((const char *)(uintptr_t)a0, (const void *)(uintptr_t)a1, (size_t)a2);
        case FIR_HC_FS_EXISTS:    return (uint64_t)fir_impl_fs_exists((const char *)(uintptr_t)a0);
        case FIR_HC_FS_SIZE:      return (uint64_t)fir_impl_fs_size((const char *)(uintptr_t)a0);
        case FIR_HC_NET_LISTEN:   return (uint64_t)fir_impl_net_listen((const char *)(uintptr_t)a0, (uint16_t)a1, (int)a2);
        case FIR_HC_NET_ACCEPT:   return (uint64_t)fir_impl_net_accept((int64_t)a0);
        case FIR_HC_NET_CONNECT:  return (uint64_t)fir_impl_net_connect((const char *)(uintptr_t)a0, (uint16_t)a1);
        case FIR_HC_NET_SEND:     return (uint64_t)fir_impl_net_send((int64_t)a0, (const void *)(uintptr_t)a1, (size_t)a2);
        case FIR_HC_NET_RECV:     return (uint64_t)fir_impl_net_recv((int64_t)a0, (void *)(uintptr_t)a1, (size_t)a2);
        case FIR_HC_NET_CLOSE:    return (uint64_t)fir_impl_net_close((int64_t)a0);
        case FIR_HC_GUI_OPEN:     return (uint64_t)fir_impl_gui_open((int32_t)a0, (int32_t)a1, (const char *)(uintptr_t)a2);
        case FIR_HC_GUI_PIXEL:    return (uint64_t)fir_impl_gui_pixel((int64_t)a0, (int32_t)a1, (int32_t)a2, (uint32_t)a3);
        case FIR_HC_GUI_RECT:     return (uint64_t)fir_impl_gui_rect((int64_t)a0, (int32_t)a1, (int32_t)a2, (int32_t)a3, (int32_t)a4, (uint32_t)a5);
        case FIR_HC_GUI_SAVE_PPM: return (uint64_t)fir_impl_gui_save_ppm((int64_t)a0, (const char *)(uintptr_t)a1);
        case FIR_HC_GUI_CLOSE:    return (uint64_t)fir_impl_gui_close((int64_t)a0);
        default:                  return (uint64_t)(int64_t)-1;
    }
}

/* --- Convenience C wrappers routed through fir_hostcall --- */
uint64_t fir_f64_add(uint64_t a, uint64_t b) { return fir_hostcall(FIR_HC_F64_ADD, a, b, 0, 0, 0, 0); }
uint64_t fir_f64_sub(uint64_t a, uint64_t b) { return fir_hostcall(FIR_HC_F64_SUB, a, b, 0, 0, 0, 0); }
uint64_t fir_f64_mul(uint64_t a, uint64_t b) { return fir_hostcall(FIR_HC_F64_MUL, a, b, 0, 0, 0, 0); }
uint64_t fir_f64_div(uint64_t a, uint64_t b) { return fir_hostcall(FIR_HC_F64_DIV, a, b, 0, 0, 0, 0); }
uint64_t fir_f64_sqrt(uint64_t a)            { return fir_hostcall(FIR_HC_F64_SQRT, a, 0, 0, 0, 0, 0); }
int64_t  fir_f64_ftoi(uint64_t a)            { return (int64_t)fir_hostcall(FIR_HC_F64_FTOI, a, 0, 0, 0, 0, 0); }
uint64_t fir_f64_itof(int64_t v)             { return fir_hostcall(FIR_HC_F64_ITOF, (uint64_t)v, 0, 0, 0, 0, 0); }
int64_t  fir_f64_cmp(uint64_t a, uint64_t b) { return (int64_t)fir_hostcall(FIR_HC_F64_CMP, a, b, 0, 0, 0, 0); }
uint64_t fir_f64_unmask(uint64_t masked_bits, uint64_t k0, uint64_t k1, uint64_t slot) {
    return fir_hostcall(FIR_HC_F64_UNMASK, masked_bits, k0, k1, slot, 0, 0);
}

int64_t fir_fs_read(const char *path, void *buf, size_t max_len) {
    return (int64_t)fir_hostcall(FIR_HC_FS_READ, (uint64_t)(uintptr_t)path, (uint64_t)(uintptr_t)buf, (uint64_t)max_len, 0, 0, 0);
}
int64_t fir_fs_write(const char *path, const void *buf, size_t len) {
    return (int64_t)fir_hostcall(FIR_HC_FS_WRITE, (uint64_t)(uintptr_t)path, (uint64_t)(uintptr_t)buf, (uint64_t)len, 0, 0, 0);
}
int64_t fir_fs_exists(const char *path) {
    return (int64_t)fir_hostcall(FIR_HC_FS_EXISTS, (uint64_t)(uintptr_t)path, 0, 0, 0, 0, 0);
}
int64_t fir_fs_size(const char *path) {
    return (int64_t)fir_hostcall(FIR_HC_FS_SIZE, (uint64_t)(uintptr_t)path, 0, 0, 0, 0, 0);
}
int64_t fir_fs_delete(const char *path) {
    return fir_impl_fs_delete(path);
}

int64_t fir_net_listen(const char *bind_ip, uint16_t port, int backlog) {
    return (int64_t)fir_hostcall(FIR_HC_NET_LISTEN, (uint64_t)(uintptr_t)bind_ip, (uint64_t)port, (uint64_t)(int64_t)backlog, 0, 0, 0);
}
int64_t fir_net_accept(int64_t listen_fd) {
    return (int64_t)fir_hostcall(FIR_HC_NET_ACCEPT, (uint64_t)listen_fd, 0, 0, 0, 0, 0);
}
int64_t fir_net_connect(const char *ip, uint16_t port) {
    return (int64_t)fir_hostcall(FIR_HC_NET_CONNECT, (uint64_t)(uintptr_t)ip, (uint64_t)port, 0, 0, 0, 0);
}
int64_t fir_net_send(int64_t fd, const void *buf, size_t len) {
    return (int64_t)fir_hostcall(FIR_HC_NET_SEND, (uint64_t)fd, (uint64_t)(uintptr_t)buf, (uint64_t)len, 0, 0, 0);
}
int64_t fir_net_recv(int64_t fd, void *buf, size_t max_len) {
    return (int64_t)fir_hostcall(FIR_HC_NET_RECV, (uint64_t)fd, (uint64_t)(uintptr_t)buf, (uint64_t)max_len, 0, 0, 0);
}
int64_t fir_net_close(int64_t fd) {
    return (int64_t)fir_hostcall(FIR_HC_NET_CLOSE, (uint64_t)fd, 0, 0, 0, 0, 0);
}

int64_t fir_gui_open(int32_t width, int32_t height, const char *title) {
    return (int64_t)fir_hostcall(FIR_HC_GUI_OPEN, (uint64_t)(uint32_t)width, (uint64_t)(uint32_t)height, (uint64_t)(uintptr_t)title, 0, 0, 0);
}
int64_t fir_gui_pixel(int64_t id, int32_t x, int32_t y, uint32_t rgba) {
    return (int64_t)fir_hostcall(FIR_HC_GUI_PIXEL, (uint64_t)id, (uint64_t)(uint32_t)x, (uint64_t)(uint32_t)y, (uint64_t)rgba, 0, 0);
}
int64_t fir_gui_rect(int64_t id, int32_t x, int32_t y, int32_t w, int32_t h, uint32_t rgba) {
    return (int64_t)fir_hostcall(FIR_HC_GUI_RECT, (uint64_t)id, (uint64_t)(uint32_t)x, (uint64_t)(uint32_t)y, (uint64_t)(uint32_t)w, (uint64_t)(uint32_t)h, (uint64_t)rgba);
}
int64_t fir_gui_save_ppm(int64_t id, const char *path) {
    return (int64_t)fir_hostcall(FIR_HC_GUI_SAVE_PPM, (uint64_t)id, (uint64_t)(uintptr_t)path, 0, 0, 0, 0);
}
int64_t fir_gui_close(int64_t id) {
    return (int64_t)fir_hostcall(FIR_HC_GUI_CLOSE, (uint64_t)id, 0, 0, 0, 0, 0);
}

/* --- VM/Native HostCall Bridge (SDL2 dynamic load + headless PPM + 5x7 font + f64/FS/TCP) --- */
static int64_t fir_vm_gui_canvas = 0;
static int32_t fir_vm_gui_w = 0;
static int32_t fir_vm_gui_h = 0;
static int fir_vm_gui_quit = 0;
static uint64_t fir_vm_gui_frames_left;

#ifndef _WIN32
static void *fir_sdl_lib = NULL;
static void *fir_sdl_win = NULL;
static void *fir_sdl_ren = NULL;
static void *fir_sdl_tex = NULL;

typedef int (*pfn_sdl_init)(uint32_t);
typedef void (*pfn_sdl_quit)(void);
typedef void *(*pfn_sdl_create_win)(const char *, int, int, int, int, uint32_t);
typedef void *(*pfn_sdl_create_ren)(void *, int, uint32_t);
typedef void *(*pfn_sdl_create_tex)(void *, uint32_t, int, int, int);
typedef int (*pfn_sdl_update_tex)(void *, const void *, const void *, int);
typedef int (*pfn_sdl_render_clear)(void *);
typedef int (*pfn_sdl_render_copy)(void *, void *, const void *, const void *);
typedef void (*pfn_sdl_render_present)(void *);
typedef int (*pfn_sdl_poll_event)(void *);
typedef const uint8_t *(*pfn_sdl_get_kbd)(int *);
typedef void (*pfn_sdl_delay)(uint32_t);
typedef void (*pfn_sdl_destroy_tex)(void *);
typedef void (*pfn_sdl_destroy_ren)(void *);
typedef void (*pfn_sdl_destroy_win)(void *);

static pfn_sdl_quit fir_sdl_quit_fn = NULL;
static pfn_sdl_update_tex fir_sdl_update_tex_fn = NULL;
static pfn_sdl_render_clear fir_sdl_render_clear_fn = NULL;
static pfn_sdl_render_copy fir_sdl_render_copy_fn = NULL;
static pfn_sdl_render_present fir_sdl_render_present_fn = NULL;
static pfn_sdl_poll_event fir_sdl_poll_event_fn = NULL;
static pfn_sdl_get_kbd fir_sdl_get_kbd_fn = NULL;
static pfn_sdl_delay fir_sdl_delay_fn = NULL;
static pfn_sdl_destroy_tex fir_sdl_destroy_tex_fn = NULL;
static pfn_sdl_destroy_ren fir_sdl_destroy_ren_fn = NULL;
static pfn_sdl_destroy_win fir_sdl_destroy_win_fn = NULL;
#endif

static const char *fir_vm_headless_ppm_path(void) {
    const char *p = getenv("FIR_GUI_HEADLESS_PPM");
    return (p && p[0] != '\0') ? p : NULL;
}

static uint32_t fir_rgb24_to_rgba(uint64_t rgb) {
    return (uint32_t)(((rgb & 0xffffffULL) << 8) | 0xffULL);
}

static const uint8_t FIR_FONT_5X7[10][7] = {
    { 0x0E, 0x11, 0x13, 0x15, 0x19, 0x11, 0x0E }, /* 0 */
    { 0x04, 0x0C, 0x04, 0x04, 0x04, 0x04, 0x0E }, /* 1 */
    { 0x0E, 0x11, 0x01, 0x06, 0x08, 0x10, 0x1F }, /* 2 */
    { 0x0E, 0x11, 0x01, 0x06, 0x01, 0x11, 0x0E }, /* 3 */
    { 0x02, 0x06, 0x0A, 0x12, 0x1F, 0x02, 0x02 }, /* 4 */
    { 0x1F, 0x10, 0x1E, 0x01, 0x01, 0x11, 0x0E }, /* 5 */
    { 0x06, 0x08, 0x10, 0x1E, 0x11, 0x11, 0x0E }, /* 6 */
    { 0x1F, 0x01, 0x02, 0x04, 0x08, 0x08, 0x08 }, /* 7 */
    { 0x0E, 0x11, 0x11, 0x0E, 0x11, 0x11, 0x0E }, /* 8 */
    { 0x0E, 0x11, 0x11, 0x0F, 0x01, 0x02, 0x0C }, /* 9 */
};

static void fir_vm_gui_draw_digit(int32_t x, int32_t y, int d, uint32_t rgba) {
    if (d < 0 || d > 9 || fir_vm_gui_canvas <= 0) return;
    const int32_t scale = 2;
    for (int row = 0; row < 7; row++) {
        uint8_t bits = FIR_FONT_5X7[d][row];
        for (int col = 0; col < 5; col++) {
            if (bits & (1u << (4 - col))) {
                (void)fir_hostcall(
                    FIR_HC_GUI_RECT,
                    (uint64_t)fir_vm_gui_canvas,
                    (uint64_t)(uint32_t)(x + col * scale),
                    (uint64_t)(uint32_t)(y + row * scale),
                    (uint64_t)(uint32_t)scale,
                    (uint64_t)(uint32_t)scale,
                    (uint64_t)rgba
                );
            }
        }
    }
}

static void fir_vm_gui_draw_num(int32_t x, int32_t y, uint64_t val, uint64_t rgb) {
    uint32_t rgba = fir_rgb24_to_rgba(rgb);
    int digits[24];
    int count = 0;
    if (val == 0) {
        digits[count++] = 0;
    } else {
        while (val > 0 && count < 24) {
            digits[count++] = (int)(val % 10ULL);
            val /= 10ULL;
        }
    }
    int32_t cx = x;
    for (int i = count - 1; i >= 0; i--) {
        fir_vm_gui_draw_digit(cx, y, digits[i], rgba);
        cx += 12;
    }
}

static void fir_vm_gui_draw_line(int32_t x0, int32_t y0, int32_t x1, int32_t y1, uint32_t rgba) {
    if (fir_vm_gui_canvas <= 0) return;
    int32_t dx = x1 >= x0 ? (x1 - x0) : (x0 - x1);
    int32_t sx = x0 < x1 ? 1 : -1;
    int32_t dy = -(y1 >= y0 ? (y1 - y0) : (y0 - y1));
    int32_t sy = y0 < y1 ? 1 : -1;
    int32_t err = dx + dy;
    for (;;) {
        (void)fir_hostcall(
            FIR_HC_GUI_PIXEL,
            (uint64_t)fir_vm_gui_canvas,
            (uint64_t)(uint32_t)x0,
            (uint64_t)(uint32_t)y0,
            (uint64_t)rgba,
            0ULL, 0ULL
        );
        if (x0 == x1 && y0 == y1) break;
        int32_t e2 = 2 * err;
        if (e2 >= dy) { err += dy; x0 += sx; }
        if (e2 <= dx) { err += dx; y0 += sy; }
    }
}

static uint64_t fir_vm_gui_ticks_ms(void) {
#ifdef _WIN32
    return (uint64_t)GetTickCount64();
#else
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
#endif
}

static uint64_t fir_vm_gui_open(int32_t w, int32_t h) {
    if (fir_vm_gui_canvas > 0) {
        (void)fir_hostcall(FIR_HC_GUI_CLOSE, (uint64_t)fir_vm_gui_canvas, 0, 0, 0, 0, 0);
        fir_vm_gui_canvas = 0;
    }
    fir_vm_gui_quit = 0;
    fir_vm_gui_frames_left = 0;
    if (fir_gui_is_headless()) {
        const char *limit = getenv("JUDECCA_GUI_MAX_FRAMES");
        if (limit && limit[0] >= '0' && limit[0] <= '9') {
            char *end;
            errno = 0;
            uint64_t frames = strtoull(limit, &end, 10);
            if (!errno && !*end) fir_vm_gui_frames_left = frames;
        }
    }
    fir_vm_gui_w = w;
    fir_vm_gui_h = h;
    int64_t cid = (int64_t)fir_hostcall(
        FIR_HC_GUI_OPEN,
        (uint64_t)(uint32_t)w,
        (uint64_t)(uint32_t)h,
        (uint64_t)(uintptr_t)"JUDECCA FIR",
        0, 0, 0
    );
    if (cid <= 0) return 0;
    fir_vm_gui_canvas = cid;

#ifndef _WIN32
    if (!fir_vm_headless_ppm_path() && !fir_gui_is_headless()) {
        void *lib = dlopen("libSDL2-2.0.so.0", RTLD_LAZY);
        if (lib) {
            pfn_sdl_init p_init = (pfn_sdl_init)dlsym(lib, "SDL_Init");
            pfn_sdl_create_win p_cwin = (pfn_sdl_create_win)dlsym(lib, "SDL_CreateWindow");
            pfn_sdl_create_ren p_cren = (pfn_sdl_create_ren)dlsym(lib, "SDL_CreateRenderer");
            pfn_sdl_create_tex p_ctex = (pfn_sdl_create_tex)dlsym(lib, "SDL_CreateTexture");
            fir_sdl_quit_fn = (pfn_sdl_quit)dlsym(lib, "SDL_Quit");
            fir_sdl_update_tex_fn = (pfn_sdl_update_tex)dlsym(lib, "SDL_UpdateTexture");
            fir_sdl_render_clear_fn = (pfn_sdl_render_clear)dlsym(lib, "SDL_RenderClear");
            fir_sdl_render_copy_fn = (pfn_sdl_render_copy)dlsym(lib, "SDL_RenderCopy");
            fir_sdl_render_present_fn = (pfn_sdl_render_present)dlsym(lib, "SDL_RenderPresent");
            fir_sdl_poll_event_fn = (pfn_sdl_poll_event)dlsym(lib, "SDL_PollEvent");
            fir_sdl_get_kbd_fn = (pfn_sdl_get_kbd)dlsym(lib, "SDL_GetKeyboardState");
            fir_sdl_delay_fn = (pfn_sdl_delay)dlsym(lib, "SDL_Delay");
            fir_sdl_destroy_tex_fn = (pfn_sdl_destroy_tex)dlsym(lib, "SDL_DestroyTexture");
            fir_sdl_destroy_ren_fn = (pfn_sdl_destroy_ren)dlsym(lib, "SDL_DestroyRenderer");
            fir_sdl_destroy_win_fn = (pfn_sdl_destroy_win)dlsym(lib, "SDL_DestroyWindow");
            if (p_init && p_cwin && p_cren && p_ctex && p_init(0x00000020u) == 0) {
                fir_sdl_win = p_cwin("JUDECCA FIR", 0x2FFF0000, 0x2FFF0000, w, h, 0x00000004u);
                if (fir_sdl_win) {
                    fir_sdl_ren = p_cren(fir_sdl_win, -1, 0x00000002u | 0x00000004u);
                    if (!fir_sdl_ren) fir_sdl_ren = p_cren(fir_sdl_win, -1, 0u);
                }
                if (fir_sdl_ren) {
                    fir_sdl_tex = p_ctex(fir_sdl_ren, 0x16762004u, 1, w, h);
                }
                if (fir_sdl_tex) {
                    fir_sdl_lib = lib;
                } else {
                    if (fir_sdl_ren && fir_sdl_destroy_ren_fn) fir_sdl_destroy_ren_fn(fir_sdl_ren);
                    if (fir_sdl_win && fir_sdl_destroy_win_fn) fir_sdl_destroy_win_fn(fir_sdl_win);
                    if (fir_sdl_quit_fn) fir_sdl_quit_fn();
                    fir_sdl_ren = NULL; fir_sdl_win = NULL;
                    dlclose(lib);
                }
            } else {
                dlclose(lib);
            }
        }
    }
#endif
    return (uint64_t)cid;
}

static uint64_t fir_vm_gui_present(void) {
    if (fir_vm_gui_canvas <= 0) return 1;
    if (fir_vm_gui_frames_left && --fir_vm_gui_frames_left == 0) fir_vm_gui_quit = 1;
    const char *ppm = fir_vm_headless_ppm_path();
    if (ppm) {
        (void)fir_hostcall(
            FIR_HC_GUI_SAVE_PPM,
            (uint64_t)fir_vm_gui_canvas,
            (uint64_t)(uintptr_t)ppm,
            0, 0, 0, 0
        );
        return (uint64_t)fir_vm_gui_quit;
    }
#ifndef _WIN32
    if (fir_sdl_lib && fir_sdl_tex && fir_sdl_ren) {
        uint8_t ev[64];
        while (fir_sdl_poll_event_fn && fir_sdl_poll_event_fn(ev)) {
            uint32_t ev_type = 0;
            memcpy(&ev_type, ev, sizeof(ev_type));
            if (ev_type == 0x100u) fir_vm_gui_quit = 1;
        }
        FirGuiCanvas *c = fir_gui_get(fir_vm_gui_canvas);
        if (c && c->rgba && fir_sdl_update_tex_fn) {
            fir_sdl_update_tex_fn(fir_sdl_tex, NULL, c->rgba, c->width * 4);
            if (fir_sdl_render_clear_fn) fir_sdl_render_clear_fn(fir_sdl_ren);
            if (fir_sdl_render_copy_fn) fir_sdl_render_copy_fn(fir_sdl_ren, fir_sdl_tex, NULL, NULL);
            if (fir_sdl_render_present_fn) fir_sdl_render_present_fn(fir_sdl_ren);
        }
    }
#endif
    return (uint64_t)fir_vm_gui_quit;
}

static uint64_t fir_vm_gui_key(uint64_t scancode) {
    if (scancode == 255ULL) return (uint64_t)(fir_vm_gui_quit ? 1ULL : 0ULL);
    if (scancode == 254ULL) return fir_gui_is_headless() ? 1ULL : 0ULL;
#ifndef _WIN32
    if (fir_sdl_lib && fir_sdl_get_kbd_fn) {
        int numkeys = 0;
        const uint8_t *st = fir_sdl_get_kbd_fn(&numkeys);
        if (st && scancode < (uint64_t)numkeys) {
            return st[scancode] ? 1ULL : 0ULL;
        }
    }
#endif
    return 0ULL;
}

static uint64_t fir_vm_gui_sleep(uint64_t ms) {
    if (fir_gui_is_headless()) return 0ULL;
#ifdef _WIN32
    Sleep((DWORD)ms);
#else
    if (fir_sdl_lib && fir_sdl_delay_fn) {
        fir_sdl_delay_fn((uint32_t)ms);
    } else {
        struct timespec ts;
        ts.tv_sec = (time_t)(ms / 1000ULL);
        ts.tv_nsec = (long)((ms % 1000ULL) * 1000000ULL);
        nanosleep(&ts, NULL);
    }
#endif
    return 0ULL;
}

static uint64_t fir_vm_gui_close(void) {
    const char *ppm = fir_vm_headless_ppm_path();
    if (ppm && fir_vm_gui_canvas > 0) {
        (void)fir_hostcall(
            FIR_HC_GUI_SAVE_PPM,
            (uint64_t)fir_vm_gui_canvas,
            (uint64_t)(uintptr_t)ppm,
            0, 0, 0, 0
        );
    }
#ifndef _WIN32
    if (fir_sdl_lib) {
        if (fir_sdl_tex && fir_sdl_destroy_tex_fn) fir_sdl_destroy_tex_fn(fir_sdl_tex);
        if (fir_sdl_ren && fir_sdl_destroy_ren_fn) fir_sdl_destroy_ren_fn(fir_sdl_ren);
        if (fir_sdl_win && fir_sdl_destroy_win_fn) fir_sdl_destroy_win_fn(fir_sdl_win);
        if (fir_sdl_quit_fn) fir_sdl_quit_fn();
        dlclose(fir_sdl_lib);
        fir_sdl_tex = NULL; fir_sdl_ren = NULL; fir_sdl_win = NULL; fir_sdl_lib = NULL;
    }
#endif
    if (fir_vm_gui_canvas > 0) {
        (void)fir_hostcall(FIR_HC_GUI_CLOSE, (uint64_t)fir_vm_gui_canvas, 0, 0, 0, 0, 0);
        fir_vm_gui_canvas = 0;
    }
    return 0ULL;
}

static const char *fir_vm_slot_path(uint64_t slot, char *buf, size_t cap) {
    if (slot >= 4096ULL) {
        return (const char *)(uintptr_t)slot;
    }
#ifdef _WIN32
    snprintf(buf, cap, "judecca_fs_%llu_%llu.bin",
             (unsigned long long)GetCurrentProcessId(), (unsigned long long)slot);
#else
    snprintf(buf, cap, "/tmp/judecca_fs_%llu_%llu.bin",
             (unsigned long long)getpid(), (unsigned long long)slot);
#endif
    return buf;
}

#include "fir_net_json_rt.c"

uint64_t fir_hostcall_vm(
    uint8_t id,
    uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4
) {
    char pbuf[256];
    switch (id) {
        /* GUI hostcalls (1..12) */
        case 1: return fir_vm_gui_open((int32_t)a0, (int32_t)a1);
        case 2:
            if (fir_vm_gui_canvas <= 0) return 0ULL;
            return fir_hostcall(FIR_HC_GUI_RECT, (uint64_t)fir_vm_gui_canvas,
                0ULL, 0ULL, (uint64_t)(uint32_t)fir_vm_gui_w, (uint64_t)(uint32_t)fir_vm_gui_h,
                (uint64_t)fir_rgb24_to_rgba(a0));
        case 3:
            if (fir_vm_gui_canvas <= 0) return 0ULL;
            return fir_hostcall(FIR_HC_GUI_RECT, (uint64_t)fir_vm_gui_canvas,
                a0, a1, a2, a3, (uint64_t)fir_rgb24_to_rgba(a4));
        case 4:
            if (fir_vm_gui_canvas <= 0) return 0ULL;
            return fir_hostcall(FIR_HC_GUI_PIXEL, (uint64_t)fir_vm_gui_canvas,
                a0, a1, (uint64_t)fir_rgb24_to_rgba(a2), 0ULL, 0ULL);
        case 5:
            fir_vm_gui_draw_num((int32_t)a0, (int32_t)a1, a2, a3);
            return 0ULL;
        case 6: return fir_vm_gui_present();
        case 7: return fir_vm_gui_key(a0);
        case 8: return fir_vm_gui_sleep(a0);
        case 9: return fir_vm_gui_close();
        case 10:
            fir_vm_gui_draw_line((int32_t)a0, (int32_t)a1, (int32_t)a2, (int32_t)a3, fir_rgb24_to_rgba(a4));
            return 0ULL;
        case 11: return fir_vm_gui_ticks_ms();
        case 12: {
            if (fir_vm_gui_canvas <= 0) return (uint64_t)(int64_t)-1;
            const char *path = fir_vm_headless_ppm_path();
            if (!path) path = fir_vm_slot_path(a0, pbuf, sizeof(pbuf));
            return fir_hostcall(FIR_HC_GUI_SAVE_PPM, (uint64_t)fir_vm_gui_canvas,
                (uint64_t)(uintptr_t)path, 0ULL, 0ULL, 0ULL, 0ULL);
        }

        /* IEEE-754 f64 hostcalls (20..28) routed through shuffled FIR_HC_F64_* */
        case 20: return fir_hostcall(FIR_HC_F64_ADD, a0, a1, 0, 0, 0, 0);
        case 21: return fir_hostcall(FIR_HC_F64_SUB, a0, a1, 0, 0, 0, 0);
        case 22: return fir_hostcall(FIR_HC_F64_MUL, a0, a1, 0, 0, 0, 0);
        case 23: return fir_hostcall(FIR_HC_F64_DIV, a0, a1, 0, 0, 0, 0);
        case 24: return fir_hostcall(FIR_HC_F64_SQRT, a0, 0, 0, 0, 0, 0);
        case 25: return fir_hostcall(FIR_HC_F64_FTOI, a0, 0, 0, 0, 0, 0);
        case 26: return fir_hostcall(FIR_HC_F64_ITOF, a0, 0, 0, 0, 0, 0);
        case 27: return fir_hostcall(FIR_HC_F64_CMP, a0, a1, 0, 0, 0, 0);
        case 28: return fir_hostcall(FIR_HC_F64_UNMASK, a0, a1, a2, a3, 0, 0);

        /* Filesystem hostcalls (30..34) routed through shuffled FIR_HC_FS_* */
        case 30: { /* fs_write(slot, u64_val) -> bytes written (8) */
            const char *path = fir_vm_slot_path(a0, pbuf, sizeof(pbuf));
            uint8_t le[8];
            for (int i = 0; i < 8; i++) le[i] = (uint8_t)((a1 >> (i * 8)) & 0xffULL);
            return fir_hostcall(FIR_HC_FS_WRITE, (uint64_t)(uintptr_t)path,
                (uint64_t)(uintptr_t)le, 8ULL, 0, 0, 0);
        }
        case 31: { /* fs_read(slot) -> u64_val */
            const char *path = fir_vm_slot_path(a0, pbuf, sizeof(pbuf));
            uint8_t le[8] = {0};
            int64_t n = (int64_t)fir_hostcall(FIR_HC_FS_READ, (uint64_t)(uintptr_t)path,
                (uint64_t)(uintptr_t)le, 8ULL, 0, 0, 0);
            if (n != 8) return (uint64_t)(int64_t)-1;
            uint64_t val = 0;
            for (int i = 0; i < 8; i++) val |= ((uint64_t)le[i]) << (i * 8);
            return val;
        }
        case 32: { /* fs_exists(slot) -> 0/1 */
            const char *path = fir_vm_slot_path(a0, pbuf, sizeof(pbuf));
            return fir_hostcall(FIR_HC_FS_EXISTS, (uint64_t)(uintptr_t)path, 0, 0, 0, 0, 0);
        }
        case 33: { /* fs_size(slot) -> size or -1 */
            const char *path = fir_vm_slot_path(a0, pbuf, sizeof(pbuf));
            return fir_hostcall(FIR_HC_FS_SIZE, (uint64_t)(uintptr_t)path, 0, 0, 0, 0, 0);
        }
        case 34: { /* fs_delete(slot) -> 0 or -1 */
            const char *path = fir_vm_slot_path(a0, pbuf, sizeof(pbuf));
            return (uint64_t)fir_impl_fs_delete(path);
        }

        /* TCP socket hostcalls (40..46) routed through shuffled FIR_HC_NET_* */
        case 40: /* net_listen(port) -> listen_fd on 127.0.0.1 */
            return fir_hostcall(FIR_HC_NET_LISTEN, (uint64_t)(uintptr_t)"127.0.0.1", a0, 16ULL, 0, 0, 0);
        case 41: /* net_local_port(listen_fd) -> bound port */
            return (uint64_t)(int64_t)fir_net_local_port((int64_t)a0);
        case 42: /* net_connect(port) -> client_fd to 127.0.0.1 */
            return fir_hostcall(FIR_HC_NET_CONNECT, (uint64_t)(uintptr_t)"127.0.0.1", a0, 0, 0, 0, 0);
        case 43: /* net_accept(listen_fd) -> peer_fd */
            return fir_hostcall(FIR_HC_NET_ACCEPT, a0, 0, 0, 0, 0, 0);
        case 44: { /* net_send(fd, u64_val) -> bytes sent */
            uint8_t le[8];
            for (int i = 0; i < 8; i++) le[i] = (uint8_t)((a1 >> (i * 8)) & 0xffULL);
            return fir_hostcall(FIR_HC_NET_SEND, a0, (uint64_t)(uintptr_t)le, 8ULL, 0, 0, 0);
        }
        case 45: { /* net_recv(fd) -> u64_val */
            uint8_t le[8] = {0};
            size_t got = 0;
            while (got < 8) {
                int64_t n = (int64_t)fir_hostcall(FIR_HC_NET_RECV, a0,
                    (uint64_t)(uintptr_t)(le + got), (uint64_t)(8 - got), 0, 0, 0);
                if (n <= 0) return (uint64_t)(int64_t)-1;
                got += (size_t)n;
            }
            uint64_t val = 0;
            for (int i = 0; i < 8; i++) val |= ((uint64_t)le[i]) << (i * 8);
            return val;
        }
        case 46: /* net_close(fd) -> 0 or -1 */
            return fir_hostcall(FIR_HC_NET_CLOSE, a0, 0, 0, 0, 0, 0);

        /* JSON hostcalls (50..56) */
        case 50: return fir_json_new_obj();
        case 51: return fir_json_set_int(a0, a1, (int64_t)a2);
        case 52: return fir_json_parse(a0);
        case 53: return fir_json_get_int(a0, a1);
        case 54: return fir_json_has_key(a0, a1);
        case 55: return fir_json_stringify(a0);
        case 56: return fir_json_free(a0);

        /* HTTP/1.1 & HTTPS(TLS) hostcalls (60..67) */
        case 60: return fir_http_listen(a0);
        case 61: return fir_http_server_port(a0);
        case 62: return fir_http_accept_reply(a0, a1, a2);
        case 63: return fir_http_get(a0);
        case 64: return fir_http_post(a0, a1);
        case 65: return fir_http_resp_status(a0);
        case 66: return fir_http_resp_body(a0);
        case 67: return fir_http_close(a0);

        default:
            return 0ULL;
    }
}

#include "fir_sync_rt.c"
#include "fir_ffi_gl3d_rt.c"
#include "fir_vulkan_rt.c"
