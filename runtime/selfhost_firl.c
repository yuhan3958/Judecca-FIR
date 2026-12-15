/*
 * JUDECCA self-hosted FIR2 Shield, PE32+ (.exe) emitter, and FIRL 2-of-2
 * lease server/client driver module.
 *
 * Included by runtime/selfhost_driver.c when JUDECCA_RUNTIME_ONLY is not set.
 * All cryptographic primitives (Speck128, CTR, MAC64, 4-share key splitting)
 * and PE32+ binary emission execute inside pure JUDECCA modules
 * (compiler-self/fir_shield_self.jud and compiler-self/fir_pe_self.jud).
 */

#include <fcntl.h>
#ifndef _WIN32
#include <arpa/inet.h>
#include <netdb.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/time.h>
#endif
#include <time.h>

#ifdef _WIN32
typedef SOCKET HostSocket;
#define HOST_BAD_SOCKET INVALID_SOCKET
#define host_socket_close closesocket
#define HOST_SOCKET_OPTION (const char *)
#define HOST_SOCKET_INTERRUPTED (WSAGetLastError() == WSAEINTR)
#else
typedef int HostSocket;
#define HOST_BAD_SOCKET (-1)
#define host_socket_close close
#define HOST_SOCKET_OPTION
#define HOST_SOCKET_INTERRUPTED (errno == EINTR)
#endif

static void host_socket_timeout(HostSocket socket_fd, unsigned seconds) {
#ifdef _WIN32
    DWORD timeout = seconds * 1000;
#else
    struct timeval timeout = {seconds, 0};
#endif
    setsockopt(socket_fd, SOL_SOCKET, SO_RCVTIMEO, HOST_SOCKET_OPTION &timeout, sizeof(timeout));
    setsockopt(socket_fd, SOL_SOCKET, SO_SNDTIMEO, HOST_SOCKET_OPTION &timeout, sizeof(timeout));
}

/* Pure JUDECCA entrypoints linked from compiler.o and ext.o. */
extern void judecca_fn_compile_program_native(void) __attribute__((weak));
extern void judecca_fn_speck128_encrypt_block(void) __attribute__((weak));
extern void judecca_fn_speck128_ctr_xor(void) __attribute__((weak));
extern void judecca_fn_speck128_mac64(void) __attribute__((weak));
extern void judecca_fn_fir_split_key_4shares(void) __attribute__((weak));
extern void judecca_fn_fir_pack_fir2_container(void) __attribute__((weak));
extern void judecca_fn_fir_emit_pe64_exe(void) __attribute__((weak));
extern void judecca_fn_arm64_emit_elf64_fir2(void) __attribute__((weak));
extern void judecca_fn_arm64_emit_macho_fir2(void) __attribute__((weak));

static JudeccaRet firl_call_judecca_3(
    void *fn,
    NativeMemoryContext *ctx,
    uint64_t arg0,
    uint64_t arg1,
    uint64_t arg2
) {
#ifdef _WIN32
    return call_judecca_4(fn, ctx, arg0, arg1, arg2, 0);
#else
    JudeccaRet ret;
    register uint64_t r_fn __asm__("r10") = (uint64_t)(uintptr_t)fn;
    register uint64_t r_ctx __asm__("r11") = (uint64_t)(uintptr_t)ctx;
    uint64_t rdx_io = arg2;
    __asm__ volatile(
        "mov %%r11, %%r12\n\t"
        "call *%%r10\n\t"
        : "=a"(ret.rax), "+d"(rdx_io), "+D"(arg0), "+S"(arg1), "+r"(r_fn), "+r"(r_ctx)
        :
        : "rcx", "r8", "r9", "r12", "memory", "cc"
    );
    ret.rdx = rdx_io;
    return ret;
#endif
}

static uint64_t firl_rd64_le(const uint8_t *p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; i++) {
        v |= ((uint64_t)p[i]) << (i * 8);
    }
    return v;
}

static void firl_wr16_le(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v & 0xffu);
    p[1] = (uint8_t)((v >> 8) & 0xffu);
}

static void firl_wr32_le(uint8_t *p, uint32_t v) {
    for (int i = 0; i < 4; i++) {
        p[i] = (uint8_t)((v >> (i * 8)) & 0xffu);
    }
}

static void firl_wr64_le(uint8_t *p, uint64_t v) {
    for (int i = 0; i < 8; i++) {
        p[i] = (uint8_t)((v >> (i * 8)) & 0xffu);
    }
}

static void firl_fill_random(uint8_t *buf, size_t n) {
#ifdef _WIN32
    if (!win_random(buf, n)) {
        fprintf(stderr, "Windows system random generator failed\n");
        exit(1);
    }
#else
    int fd = open("/dev/urandom", O_RDONLY);
    size_t got = 0;
    if (fd >= 0) {
        while (got < n) {
            ssize_t r = read(fd, buf + got, n - got);
            if (r <= 0) break;
            got += (size_t)r;
        }
        close(fd);
    }
    if (got < n) {
        uint64_t st = (uint64_t)time(NULL) ^ ((uint64_t)getpid() << 32) ^ 0x9e3779b97f4a7c15ULL;
        while (got < n) {
            st ^= st >> 12;
            st ^= st << 25;
            st ^= st >> 27;
            uint64_t v = st * 0x2545f4914f6cdd1dULL;
            buf[got++] = (uint8_t)(v >> 24);
        }
    }
#endif
}

static uint64_t firl_rand_u64(void) {
    uint8_t b[8];
    firl_fill_random(b, sizeof(b));
    return firl_rd64_le(b);
}

/* Pure JUDECCA Speck128/128 single-block encryption wrapper. */
static int firl_jud_speck_block(
    const uint64_t k[2],
    uint64_t pt0,
    uint64_t pt1,
    uint64_t out[2]
) {
    if (judecca_fn_speck128_encrypt_block == NULL) return -1;
    NativeMemoryContext ctx;
    ctx_init(&ctx);
    JudeccaRet r = call_judecca_4(
        (void *)judecca_fn_speck128_encrypt_block,
        &ctx,
        k[0],
        k[1],
        pt0,
        pt1
    );
    if (r.rdx != 0) {
        ctx_destroy(&ctx);
        return -1;
    }
    MemSlot *slot = ctx_resolve(&ctx, r.rax);
    if (!slot || slot->len != 16) {
        ctx_destroy(&ctx);
        return -1;
    }
    out[0] = firl_rd64_le(slot->data);
    out[1] = firl_rd64_le(slot->data + 8);
    ctx_destroy(&ctx);
    return 0;
}

/* Pure JUDECCA Speck128-CTR encryption/decryption wrapper. */
static int firl_jud_speck_ctr(
    const uint64_t k[2],
    uint64_t nonce,
    const uint8_t *in_buf,
    size_t in_len,
    uint8_t **out_buf,
    size_t *out_len
) {
    if (judecca_fn_speck128_ctr_xor == NULL) return -1;
    NativeMemoryContext ctx;
    ctx_init(&ctx);
    uint64_t h = ctx_alloc_bytes(&ctx, in_buf, in_len);
    if (h == UINT64_MAX) {
        ctx_destroy(&ctx);
        return -1;
    }
    JudeccaRet r = call_judecca_4(
        (void *)judecca_fn_speck128_ctr_xor,
        &ctx,
        k[0],
        k[1],
        nonce,
        h
    );
    if (r.rdx != 0) {
        ctx_destroy(&ctx);
        return -1;
    }
    MemSlot *slot = ctx_resolve(&ctx, r.rax);
    if (!slot || slot->len != in_len) {
        ctx_destroy(&ctx);
        return -1;
    }
    uint8_t *copy = (uint8_t *)malloc(slot->len > 0 ? slot->len : 1);
    if (!copy) {
        ctx_destroy(&ctx);
        return -1;
    }
    if (slot->len > 0) memcpy(copy, slot->data, slot->len);
    *out_buf = copy;
    *out_len = slot->len;
    ctx_destroy(&ctx);
    return 0;
}

/* Pure JUDECCA Speck128 MAC64 wrapper. */
static int firl_jud_speck_mac64(
    const uint64_t k[2],
    uint16_t fn_id,
    const uint8_t *data,
    size_t len,
    uint64_t *out_tag
) {
    if (judecca_fn_speck128_mac64 == NULL) return -1;
    NativeMemoryContext ctx;
    ctx_init(&ctx);
    uint64_t h = ctx_alloc_bytes(&ctx, data, len);
    if (h == UINT64_MAX) {
        ctx_destroy(&ctx);
        return -1;
    }
    JudeccaRet r = call_judecca_4(
        (void *)judecca_fn_speck128_mac64,
        &ctx,
        k[0],
        k[1],
        (uint64_t)fn_id,
        h
    );
    if (r.rdx != 0) {
        ctx_destroy(&ctx);
        return -1;
    }
    *out_tag = r.rax;
    ctx_destroy(&ctx);
    return 0;
}

/* Pure JUDECCA 4-share key splitting wrapper (returns 72 bytes). */
static int firl_jud_split_4shares(
    const uint64_t k[2],
    uint64_t seed,
    uint8_t out_shares[72]
) {
    if (judecca_fn_fir_split_key_4shares == NULL) return -1;
    NativeMemoryContext ctx;
    ctx_init(&ctx);
    JudeccaRet r = firl_call_judecca_3(
        (void *)judecca_fn_fir_split_key_4shares,
        &ctx,
        k[0],
        k[1],
        seed
    );
    if (r.rdx != 0) {
        ctx_destroy(&ctx);
        return -1;
    }
    MemSlot *slot = ctx_resolve(&ctx, r.rax);
    if (!slot || slot->len != 72) {
        ctx_destroy(&ctx);
        return -1;
    }
    memcpy(out_shares, slot->data, 72);
    ctx_destroy(&ctx);
    return 0;
}

/* Deterministically derive (server_share, mask_k, auth_k) from a 32-byte key. */
static int firl_derive_lease_keys(
    const uint8_t key32[32],
    uint64_t server_share[2],
    uint64_t mask_k[2],
    uint64_t auth_k[2]
) {
    uint64_t k_base[2] = { firl_rd64_le(key32), firl_rd64_le(key32 + 8) };
    uint64_t s0 = firl_rd64_le(key32 + 16);
    uint64_t s1 = firl_rd64_le(key32 + 24);
    if (firl_jud_speck_block(k_base, s0 ^ 0x53525631ULL, s1 ^ 1ULL, server_share) != 0) return -1;
    if (firl_jud_speck_block(k_base, s0 ^ 0x4d534b32ULL, s1 ^ 2ULL, mask_k) != 0) return -1;
    if (firl_jud_speck_block(k_base, s0 ^ 0x41555433ULL, s1 ^ 3ULL, auth_k) != 0) return -1;
    return 0;
}

/* Issue a 93-char "FIRL:<88-hex>" token matching src/fir_shield.rs bit-for-bit. */
static int firl_issue_token(
    const uint64_t server_share[2],
    const uint64_t mask_k[2],
    const uint64_t auth_k[2],
    uint64_t expires_at,
    char out_token[95]
) {
    uint64_t nonce = firl_rand_u64();
    uint64_t pad[2];
    if (firl_jud_speck_block(mask_k, nonce, expires_at, pad) != 0) return -1;

    uint8_t raw[44];
    raw[0] = 'F';
    raw[1] = 'I';
    raw[2] = 'R';
    raw[3] = 'L';
    firl_wr64_le(raw + 4, expires_at);
    firl_wr64_le(raw + 12, nonce);
    firl_wr64_le(raw + 20, server_share[0] ^ pad[0]);
    firl_wr64_le(raw + 28, server_share[1] ^ pad[1]);

    uint64_t tag = 0;
    if (firl_jud_speck_mac64(auth_k, 0x4c31u, raw, 36, &tag) != 0) return -1;
    firl_wr64_le(raw + 36, tag);

    static const char HEX[] = "0123456789abcdef";
    memcpy(out_token, "FIRL:", 5);
    for (int i = 0; i < 44; i++) {
        out_token[5 + i * 2] = HEX[(raw[i] >> 4) & 0x0f];
        out_token[5 + i * 2 + 1] = HEX[raw[i] & 0x0f];
    }
    out_token[93] = '\n';
    out_token[94] = '\0';
    return 0;
}

static int firl_parse_host_port(
    const char *spec,
    char *host_out,
    size_t host_cap,
    uint16_t *port_out
) {
    if (!spec || !spec[0]) return -1;
    const char *colon = strrchr(spec, ':');
    if (!colon) return -1;
    size_t hlen = (size_t)(colon - spec);
    if (hlen >= host_cap) return -1;
    if (hlen == 0) {
        snprintf(host_out, host_cap, "127.0.0.1");
    } else {
        memcpy(host_out, spec, hlen);
        host_out[hlen] = '\0';
    }
    char *endp = NULL;
    long p = strtol(colon + 1, &endp, 10);
    if (!endp || *endp != '\0' || p < 0 || p > 65535) return -1;
    *port_out = (uint16_t)p;
    return 0;
}

static int cmd_firl_serve(int argc, char **argv) {
    if (judecca_fn_speck128_encrypt_block == NULL || judecca_fn_speck128_mac64 == NULL) {
        fprintf(stderr, "firl-serve requires fir_shield_self linked in this binary\n");
        return 1;
    }
    const char *bind_spec = NULL;
    const char *key_hex = NULL;
    long max_requests = 0;
    uint64_t ttl_secs = 300;

    for (int i = 2; i < argc; i++) {
        if (strcmp(argv[i], "--bind") == 0 && i + 1 < argc) {
            bind_spec = argv[++i];
        } else if (strcmp(argv[i], "--key-hex") == 0 && i + 1 < argc) {
            key_hex = argv[++i];
        } else if (strcmp(argv[i], "--max-requests") == 0 && i + 1 < argc) {
            max_requests = strtol(argv[++i], NULL, 10);
        } else if (strcmp(argv[i], "--ttl") == 0 && i + 1 < argc) {
            ttl_secs = (uint64_t)strtoull(argv[++i], NULL, 10);
        } else {
            fprintf(stderr, "unknown firl-serve option: %s\n", argv[i]);
            return 2;
        }
    }
    if (!bind_spec || !key_hex) {
        fprintf(stderr, "Usage: %s firl-serve --bind <addr:port> --key-hex <64-hex> [--max-requests N] [--ttl S]\n", argv[0]);
        return 2;
    }

    uint8_t key32[32];
    if (parse_seed32_hex(key_hex, key32) != 0) return 2;

    uint64_t server_share[2], mask_k[2], auth_k[2];
    if (firl_derive_lease_keys(key32, server_share, mask_k, auth_k) != 0) {
        fprintf(stderr, "failed to derive FIRL lease keys\n");
        return 1;
    }

    char host[256];
    uint16_t port = 0;
    if (firl_parse_host_port(bind_spec, host, sizeof(host), &port) != 0) {
        fprintf(stderr, "invalid --bind address: %s\n", bind_spec);
        return 2;
    }

    HostSocket srv = socket(AF_INET, SOCK_STREAM, 0);
    if (srv == HOST_BAD_SOCKET) {
        perror("socket");
        return 1;
    }
    int one = 1;
#ifdef _WIN32
    setsockopt(srv, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, HOST_SOCKET_OPTION &one, sizeof(one));
#else
    setsockopt(srv, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
#endif

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    if (strcmp(host, "localhost") == 0) {
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    } else if (inet_pton(AF_INET, host, &addr.sin_addr) != 1) {
        fprintf(stderr, "invalid IPv4 bind host: %s\n", host);
        host_socket_close(srv);
        return 2;
    }

    if (bind(srv, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        perror("bind");
        host_socket_close(srv);
        return 1;
    }
    if (listen(srv, 16) != 0) {
        perror("listen");
        host_socket_close(srv);
        return 1;
    }

    struct sockaddr_in bound;
    socklen_t blen = sizeof(bound);
    if (getsockname(srv, (struct sockaddr *)&bound, &blen) == 0) {
        char ipbuf[INET_ADDRSTRLEN];
        inet_ntop(AF_INET, &bound.sin_addr, ipbuf, sizeof(ipbuf));
        printf("firl-serve listening on %s:%u\n", ipbuf, (unsigned)ntohs(bound.sin_port));
        fflush(stdout);
    }

    long served = 0;
    for (;;) {
        HostSocket cli = accept(srv, NULL, NULL);
        if (cli == HOST_BAD_SOCKET) {
            if (HOST_SOCKET_INTERRUPTED) continue;
            break;
        }
        host_socket_timeout(cli, 2);

        char req[64];
        ssize_t nread = recv(cli, req, sizeof(req) - 1, 0);
        (void)nread;

        uint64_t exp_at = (ttl_secs == 0) ? 0ULL : ((uint64_t)time(NULL) + ttl_secs);
        char tok[95];
        if (firl_issue_token(server_share, mask_k, auth_k, exp_at, tok) == 0) {
            size_t sent = 0;
            while (sent < 94) {
                ssize_t w = send(cli, tok + sent, 94 - sent, 0);
                if (w <= 0) break;
                sent += (size_t)w;
            }
        }
        host_socket_close(cli);
        served++;
        if (max_requests > 0 && served >= max_requests) {
            break;
        }
    }

    host_socket_close(srv);
    return 0;
}

static int firl_write_linux_runner_c(
    const char *c_path,
    const uint8_t *fir2_blob,
    size_t fir2_len,
    int lease_required,
    const char *lease_host,
    uint16_t lease_port,
    const uint64_t mask_k[2],
    const uint64_t auth_k[2]
) {
    FILE *f = fopen(c_path, "wb");
    if (!f) {
        fprintf(stderr, "failed to create runner source %s: %s\n", c_path, strerror(errno));
        return -1;
    }

    fprintf(f,
        "#define _POSIX_C_SOURCE 200809L\n"
        "#include <stdint.h>\n"
        "#include <stddef.h>\n"
        "#include <stdio.h>\n"
        "#include <stdlib.h>\n"
        "#include <string.h>\n"
        "#include <time.h>\n"
        "#include <unistd.h>\n"
        "#include <sys/mman.h>\n"
    );
    if (lease_required) {
        fprintf(f,
            "#include <arpa/inet.h>\n"
            "#include <netdb.h>\n"
            "#include <netinet/in.h>\n"
            "#include <sys/socket.h>\n"
            "#include <sys/time.h>\n"
        );
    }

    fprintf(f, "\nstatic const uint8_t FIR2_BLOB[%zu] = {\n", fir2_len);
    for (size_t i = 0; i < fir2_len; i++) {
        if ((i % 16) == 0) fprintf(f, "    ");
        fprintf(f, "0x%02x%s", fir2_blob[i], (i + 1 < fir2_len) ? "," : "");
        if ((i % 16) == 15 || i + 1 == fir2_len) fprintf(f, "\n");
    }
    fprintf(f, "};\n\n");

    fprintf(f,
        "static void fir_wipe(void *p, size_t n) {\n"
        "    volatile uint8_t *v = (volatile uint8_t *)p;\n"
        "    for (size_t i = 0; i < n; i++) v[i] = 0;\n"
        "}\n"
        "static inline uint64_t ror64(uint64_t x, int r) { return (x >> r) | (x << (64 - r)); }\n"
        "static inline uint64_t rol64(uint64_t x, int r) { return (x << r) | (x >> (64 - r)); }\n"
        "static uint32_t rd32(const uint8_t *p) {\n"
        "    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);\n"
        "}\n"
        "static uint64_t rd64(const uint8_t *p) {\n"
        "    return (uint64_t)rd32(p) | ((uint64_t)rd32(p + 4) << 32);\n"
        "}\n"
        "static void speck128_enc(const uint64_t k[2], uint64_t in0, uint64_t in1, uint64_t out[2]) {\n"
        "    uint64_t y = in0, x = in1, b = k[0], a = k[1];\n"
        "    for (uint64_t r = 0; r < 32; r++) {\n"
        "        x = (ror64(x, 8) + y) ^ b;\n"
        "        y = rol64(y, 3) ^ x;\n"
        "        a = (ror64(a, 8) + b) ^ r;\n"
        "        b = rol64(b, 3) ^ a;\n"
        "    }\n"
        "    out[0] = y; out[1] = x;\n"
        "}\n"
        "static void speck_ctr(const uint64_t k[2], uint64_t nonce, uint8_t *d, size_t n) {\n"
        "    uint64_t ctr = 0; size_t pos = 0;\n"
        "    while (pos < n) {\n"
        "        uint64_t blk[2]; speck128_enc(k, nonce, ctr, blk);\n"
        "        uint8_t ks[16];\n"
        "        for (int i = 0; i < 8; i++) {\n"
        "            ks[i] = (uint8_t)(blk[0] >> (i * 8));\n"
        "            ks[8 + i] = (uint8_t)(blk[1] >> (i * 8));\n"
        "        }\n"
        "        size_t take = (n - pos < 16) ? (n - pos) : 16;\n"
        "        for (size_t i = 0; i < take; i++) d[pos + i] ^= ks[i];\n"
        "        pos += take; ctr++;\n"
        "    }\n"
        "}\n"
        "static uint64_t speck_mac(const uint64_t k[2], uint16_t fid, const uint8_t *d, size_t n) {\n"
        "    uint64_t h0 = (uint64_t)fid ^ ((uint64_t)n * 0x9e3779b9ULL);\n"
        "    uint64_t h1 = 0x517cc1b727220a95ULL ^ rol64((uint64_t)fid, 17);\n"
        "    size_t pos = 0;\n"
        "    while (pos < n) {\n"
        "        uint64_t b0 = 0, b1 = 0;\n"
        "        for (int i = 0; i < 8; i++) {\n"
        "            if (pos + (size_t)i < n) b0 |= ((uint64_t)d[pos + i]) << (i * 8);\n"
        "            if (pos + 8 + (size_t)i < n) b1 |= ((uint64_t)d[pos + 8 + i]) << (i * 8);\n"
        "        }\n"
        "        uint64_t blk[2]; speck128_enc(k, h0 ^ b0, h1 ^ b1, blk);\n"
        "        h0 = blk[0]; h1 = blk[1]; pos += 16;\n"
        "    }\n"
        "    uint64_t fin[2]; speck128_enc(k, h0 ^ 0xdeadbeefULL, h1 ^ (uint64_t)n, fin);\n"
        "    return fin[0] ^ fin[1];\n"
        "}\n"
    );

    if (lease_required) {
        uint64_t m1[2] = { firl_rand_u64() | 1ULL, firl_rand_u64() | 1ULL };
        uint64_t a1[2] = { firl_rand_u64() | 1ULL, firl_rand_u64() | 1ULL };
        fprintf(f,
            "static const uint64_t FIR_MK1[2] = { 0x%016llxULL, 0x%016llxULL };\n"
            "static const uint64_t FIR_MK2[2] = { 0x%016llxULL, 0x%016llxULL };\n"
            "static const uint64_t FIR_AK1[2] = { 0x%016llxULL, 0x%016llxULL };\n"
            "static const uint64_t FIR_AK2[2] = { 0x%016llxULL, 0x%016llxULL };\n"
            "static const char FIR_LEASE_HOST[] = \"%s\";\n"
            "static const uint16_t FIR_LEASE_PORT = %uu;\n",
            (unsigned long long)(mask_k[0] ^ m1[0]), (unsigned long long)(mask_k[1] ^ m1[1]),
            (unsigned long long)m1[0], (unsigned long long)m1[1],
            (unsigned long long)(auth_k[0] ^ a1[0]), (unsigned long long)(auth_k[1] ^ a1[1]),
            (unsigned long long)a1[0], (unsigned long long)a1[1],
            lease_host, (unsigned)lease_port
        );
        fprintf(f,
            "static int fir_hex_val(char ch) {\n"
            "    if (ch >= '0' && ch <= '9') return ch - '0';\n"
            "    if (ch >= 'a' && ch <= 'f') return ch - 'a' + 10;\n"
            "    if (ch >= 'A' && ch <= 'F') return ch - 'A' + 10;\n"
            "    return -1;\n"
            "}\n"
            "static int fir_fetch_lease_tcp(char out_tok[94]) {\n"
            "    int fd = socket(AF_INET, SOCK_STREAM, 0);\n"
            "    if (fd < 0) return 0;\n"
            "    struct timeval tv; tv.tv_sec = 2; tv.tv_usec = 0;\n"
            "    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));\n"
            "    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));\n"
            "    struct sockaddr_in sa; memset(&sa, 0, sizeof(sa));\n"
            "    sa.sin_family = AF_INET; sa.sin_port = htons(FIR_LEASE_PORT);\n"
            "    if (strcmp(FIR_LEASE_HOST, \"localhost\") == 0) {\n"
            "        sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);\n"
            "    } else if (inet_pton(AF_INET, FIR_LEASE_HOST, &sa.sin_addr) != 1) {\n"
            "        close(fd); return 0;\n"
            "    }\n"
            "    if (connect(fd, (struct sockaddr *)&sa, sizeof(sa)) != 0) { close(fd); return 0; }\n"
            "    const char *req = \"LEASE\\n\";\n"
            "    if (send(fd, req, 6, 0) != 6) { close(fd); return 0; }\n"
            "    size_t got = 0;\n"
            "    while (got < 93) {\n"
            "        ssize_t r = recv(fd, out_tok + got, 93 - got, 0);\n"
            "        if (r <= 0) break;\n"
            "        got += (size_t)r;\n"
            "    }\n"
            "    close(fd);\n"
            "    if (got != 93) return 0;\n"
            "    out_tok[93] = '\\0';\n"
            "    return 1;\n"
            "}\n"
            "static int fir_apply_lease(uint64_t mk[2]) {\n"
            "    char buf[94];\n"
            "    const char *tok = getenv(\"FIR_LEASE\");\n"
            "    if (!tok || strlen(tok) != 93) {\n"
            "        if (!fir_fetch_lease_tcp(buf)) return 0;\n"
            "        tok = buf;\n"
            "    }\n"
            "    if (strncmp(tok, \"FIRL:\", 5) != 0) return 0;\n"
            "    uint8_t raw[44];\n"
            "    for (int i = 0; i < 44; i++) {\n"
            "        int hi = fir_hex_val(tok[5 + i * 2]), lo = fir_hex_val(tok[6 + i * 2]);\n"
            "        if (hi < 0 || lo < 0) return 0;\n"
            "        raw[i] = (uint8_t)((hi << 4) | lo);\n"
            "    }\n"
            "    if (rd32(raw) != 0x4c524946u) { fir_wipe(raw, sizeof(raw)); return 0; }\n"
            "    uint64_t ak[2] = { FIR_AK1[0] ^ FIR_AK2[0], FIR_AK1[1] ^ FIR_AK2[1] };\n"
            "    uint64_t exp_tag = speck_mac(ak, 0x4c31u, raw, 36);\n"
            "    fir_wipe(ak, sizeof(ak));\n"
            "    if (exp_tag != rd64(raw + 36)) { fir_wipe(raw, sizeof(raw)); return 0; }\n"
            "    uint64_t exp_at = rd64(raw + 4);\n"
            "    if (exp_at != 0 && (uint64_t)time(NULL) > exp_at) { fir_wipe(raw, sizeof(raw)); return 0; }\n"
            "    uint64_t nonce = rd64(raw + 12);\n"
            "    uint64_t mask_k[2] = { FIR_MK1[0] ^ FIR_MK2[0], FIR_MK1[1] ^ FIR_MK2[1] };\n"
            "    uint64_t pad[2];\n"
            "    speck128_enc(mask_k, nonce, exp_at, pad);\n"
            "    fir_wipe(mask_k, sizeof(mask_k));\n"
            "    mk[0] ^= rd64(raw + 20) ^ pad[0];\n"
            "    mk[1] ^= rd64(raw + 28) ^ pad[1];\n"
            "    fir_wipe(pad, sizeof(pad));\n"
            "    fir_wipe(raw, sizeof(raw));\n"
            "    return 1;\n"
            "}\n"
        );
    }

    fprintf(f,
        "int main(void) {\n"
        "    if (sizeof(FIR2_BLOB) < 104 || memcmp(FIR2_BLOB, \"FIR2\", 4) != 0) return 3;\n"
        "    uint64_t nonce = rd64(FIR2_BLOB + 8);\n"
        "    uint64_t exp_mac = rd64(FIR2_BLOB + 16);\n"
        "    uint32_t plen = rd32(FIR2_BLOB + 24);\n"
        "    if ((size_t)plen + 104u != sizeof(FIR2_BLOB)) return 3;\n"
        "    const uint8_t *sh = FIR2_BLOB + 32;\n"
        "    uint64_t om = rd64(sh + 64);\n"
        "    uint64_t mk[2];\n"
        "    mk[0] = (rd64(sh + 0) + rd64(sh + 16)) ^ (rd64(sh + 32) * om) ^ rd64(sh + 48);\n"
        "    mk[1] = (rd64(sh + 8) + rd64(sh + 24)) ^ (rd64(sh + 40) * om) ^ rd64(sh + 56);\n"
    );
    if (lease_required) {
        fprintf(f, "    if (!fir_apply_lease(mk)) { fir_wipe(mk, sizeof(mk)); return 5; }\n");
    }
    fprintf(f,
        "    uint64_t fk[2];\n"
        "    speck128_enc(mk, 0ULL, 0x46495232ULL, fk);\n"
        "    fir_wipe(mk, sizeof(mk));\n"
        "    size_t page_sz = (size_t)sysconf(_SC_PAGESIZE);\n"
        "    size_t map_len = ((size_t)plen + page_sz - 1u) / page_sz * page_sz;\n"
        "    if (map_len == 0) map_len = page_sz;\n"
        "    uint8_t *code = (uint8_t *)mmap(NULL, map_len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);\n"
        "    if (code == MAP_FAILED) { fir_wipe(fk, sizeof(fk)); return 1; }\n"
        "    memcpy(code, FIR2_BLOB + 104, plen);\n"
        "    speck_ctr(fk, nonce, code, plen);\n"
        "    uint64_t got_mac = speck_mac(fk, 0x4632u, code, plen);\n"
        "    fir_wipe(fk, sizeof(fk));\n"
        "    if (got_mac != exp_mac) {\n"
        "        fir_wipe(code, plen);\n"
        "        munmap(code, map_len);\n"
        "        return 4;\n"
        "    }\n"
        "    if (mprotect(code, map_len, PROT_READ | PROT_EXEC) != 0) {\n"
        "        munmap(code, map_len);\n"
        "        return 1;\n"
        "    }\n"
        "    uint64_t ret_rax = 0, ret_rdx = 0;\n"
        "    uint64_t dummy_ctx[8] = {0};\n"
        "    __asm__ volatile(\n"
        "        \"mov %%[ctx], %%%%r12\\n\\t\"\n"
        "        \"call *%%[fn]\\n\\t\"\n"
        "        : \"=a\"(ret_rax), \"=d\"(ret_rdx)\n"
        "        : [fn] \"r\"(code), [ctx] \"r\"(dummy_ctx)\n"
        "        : \"rcx\", \"rsi\", \"rdi\", \"r8\", \"r9\", \"r10\", \"r11\", \"r12\", \"memory\", \"cc\"\n"
        "    );\n"
        "    munmap(code, map_len);\n"
        "    if (ret_rdx != 0) return 6;\n"
        "    return (int)(ret_rax & 0xffULL);\n"
        "}\n"
    );

    fclose(f);
    return 0;
}

static int cmd_build_fir(int argc, char **argv) {
    const char *in_path = NULL;
    const char *out_path = NULL;
#ifdef _WIN32
    const char *target = "windows-x86_64";
#else
    const char *target = "linux-x86_64";
#endif
    const char *lease_spec = NULL;
    const char *key_hex = NULL;
    const char *web_out_dir = NULL;
    int fir_mode = 0;

    for (int i = 2; i < argc; i++) {
        if (strcmp(argv[i], "--fir") == 0) {
            fir_mode = 1;
        } else if (strcmp(argv[i], "-o") == 0 && i + 1 < argc) {
            out_path = argv[++i];
        } else if (strcmp(argv[i], "--target") == 0 && i + 1 < argc) {
            target = argv[++i];
        } else if (strcmp(argv[i], "--fir-lease") == 0 && i + 1 < argc) {
            lease_spec = argv[++i];
        } else if (strcmp(argv[i], "--fir-key-hex") == 0 && i + 1 < argc) {
            key_hex = argv[++i];
        } else if (strcmp(argv[i], "--web-out") == 0 && i + 1 < argc) {
            web_out_dir = argv[++i];
        } else if (argv[i][0] == '-') {
            fprintf(stderr, "unknown build option: %s\n", argv[i]);
            return 2;
        } else if (!in_path) {
            in_path = argv[i];
        } else if (!out_path) {
            out_path = argv[i];
        } else {
            fprintf(stderr, "unexpected build argument: %s\n", argv[i]);
            return 2;
        }
    }

    int is_wasm_target = (strcmp(target, "wasm32") == 0 ||
                          strcmp(target, "wasm32-unknown-unknown") == 0 ||
                          strcmp(target, "wasm") == 0);
    if (is_wasm_target) {
        if (!in_path || (!out_path && !web_out_dir)) {
            fprintf(stderr,
                "Usage: %s build <in.jds|in.jjs> --target wasm32 [-o <out.wasm>] [--web-out <dir>]\n",
                argv[0]);
            return 2;
        }
        return fir_build_wasm(in_path, out_path, web_out_dir);
    }

    if (!in_path || !out_path) {
        fprintf(stderr,
            "Usage: %s build <in> -o <out> [--fir] [--target linux-x86_64|windows-x86_64|aarch64-linux|aarch64-macos|wasm32] [--web-out <dir>] [--fir-lease <host:port> --fir-key-hex <64-hex>]\n",
            argv[0]);
        return 2;
    }

    enum {
        TARGET_LINUX_X86_64 = 0,
        TARGET_WINDOWS_X86_64 = 1,
        TARGET_AARCH64_LINUX = 2,
        TARGET_AARCH64_MACOS = 3
    };
    int target_kind = TARGET_LINUX_X86_64;
    if (strcmp(target, "windows-x86_64") == 0) {
        target_kind = TARGET_WINDOWS_X86_64;
    } else if (strcmp(target, "aarch64-linux") == 0 || strcmp(target, "linux-arm64") == 0) {
        target_kind = TARGET_AARCH64_LINUX;
    } else if (strcmp(target, "aarch64-macos") == 0 || strcmp(target, "macos-arm64") == 0) {
        target_kind = TARGET_AARCH64_MACOS;
    } else if (strcmp(target, "linux-x86_64") != 0) {
        fprintf(stderr, "unsupported target: %s (expected linux-x86_64, windows-x86_64, aarch64-linux, or aarch64-macos)\n", target);
        return 2;
    }

#ifdef _WIN32
    if (target_kind == TARGET_WINDOWS_X86_64) {
        if (fir_mode || lease_spec || key_hex) {
            fprintf(stderr, "FIR2 execution is unavailable for the Windows x86-64 target\n");
            return 2;
        }
        return cmd_build_or_run(0, in_path, out_path, 0, NULL, 0, 0, 0);
    }
    if (target_kind == TARGET_LINUX_X86_64) {
        fprintf(stderr, "Linux x86-64 output requires the Linux host\n");
        return 2;
    }
#endif
    if (!fir_mode && target_kind == TARGET_LINUX_X86_64) {
        return cmd_compile_single((void *)judecca_fn_compile_program_symbol_object, in_path, out_path, 1);
    }

    if (judecca_fn_compile_program_native == NULL ||
        judecca_fn_speck128_encrypt_block == NULL ||
        judecca_fn_speck128_ctr_xor == NULL ||
        judecca_fn_speck128_mac64 == NULL ||
        judecca_fn_fir_split_key_4shares == NULL ||
        judecca_fn_fir_pack_fir2_container == NULL) {
        fprintf(stderr, "FIR build modules are not linked in this binary\n");
        return 1;
    }

    /* 1. Read and normalize input source to canonical .jud */
    size_t src_len = 0;
    uint8_t *src = read_entire_file(in_path, &src_len);
    if (!src) return 1;
    if (judecca_fn_surface_normalize_to_jud != NULL && src_len > 0 && src_len < 65535) {
        uint8_t *norm = NULL;
        size_t norm_len = 0;
        if (compile_source_bytes((void *)judecca_fn_surface_normalize_to_jud, src, src_len, &norm, &norm_len) == 0) {
            free(src);
            src = norm;
            src_len = norm_len;
        }
    }

    /* 2. Compile to x86_64 native machine code via pure JUDECCA compiler */
    uint8_t *plain_code = NULL;
    size_t plain_len = 0;
    if (compile_source_bytes((void *)judecca_fn_compile_program_native, src, src_len, &plain_code, &plain_len) != 0) {
        fprintf(stderr, "failed to compile native payload for %s\n", in_path);
        free(src);
        return 1;
    }
    free(src);

    /* 3. Key material and optional FIRL 2-of-2 lease split */
    uint64_t master_k[2] = { firl_rand_u64() | 1ULL, firl_rand_u64() | 1ULL };
    uint64_t embedded_k[2] = { master_k[0], master_k[1] };
    uint64_t mask_k[2] = { 0, 0 };
    uint64_t auth_k[2] = { 0, 0 };
    char lease_host[256] = { 0 };
    uint16_t lease_port = 0;
    int lease_required = 0;

    if (lease_spec != NULL) {
        if (firl_parse_host_port(lease_spec, lease_host, sizeof(lease_host), &lease_port) != 0 || lease_port == 0) {
            fprintf(stderr, "invalid --fir-lease endpoint: %s\n", lease_spec);
            free(plain_code);
            return 2;
        }
        const char *kh = key_hex ? key_hex : getenv("FIR_KEY_HEX");
        if (!kh) {
            fprintf(stderr, "--fir-lease requires --fir-key-hex <64-hex> (or FIR_KEY_HEX env)\n");
            free(plain_code);
            return 2;
        }
        uint8_t key32[32];
        if (parse_seed32_hex(kh, key32) != 0) {
            free(plain_code);
            return 2;
        }
        uint64_t server_share[2];
        if (firl_derive_lease_keys(key32, server_share, mask_k, auth_k) != 0) {
            fprintf(stderr, "failed to derive FIRL lease keys\n");
            free(plain_code);
            return 1;
        }
        embedded_k[0] = master_k[0] ^ server_share[0];
        embedded_k[1] = master_k[1] ^ server_share[1];
        lease_required = 1;
    }

    /* 4. Encrypt payload + compute MAC64 + 4-share split in pure JUDECCA */
    uint64_t fn_key[2];
    if (firl_jud_speck_block(master_k, 0ULL, 0x46495232ULL, fn_key) != 0) {
        fprintf(stderr, "speck128_encrypt_block failed\n");
        free(plain_code);
        return 1;
    }
    uint64_t nonce = firl_rand_u64();
    uint64_t mac64 = 0;
    if (firl_jud_speck_mac64(fn_key, 0x4632u, plain_code, plain_len, &mac64) != 0) {
        fprintf(stderr, "speck128_mac64 failed\n");
        free(plain_code);
        return 1;
    }
    uint8_t *enc_code = NULL;
    size_t enc_len = 0;
    if (firl_jud_speck_ctr(fn_key, nonce, plain_code, plain_len, &enc_code, &enc_len) != 0) {
        fprintf(stderr, "speck128_ctr_xor failed\n");
        free(plain_code);
        return 1;
    }
    free(plain_code);

    uint8_t shares[72];
    if (firl_jud_split_4shares(embedded_k, firl_rand_u64(), shares) != 0) {
        fprintf(stderr, "fir_split_key_4shares failed\n");
        free(enc_code);
        return 1;
    }

    /* 5. Pack FIR2 container in pure JUDECCA (fir_pe_self.jud) */
    uint8_t meta[32];
    memset(meta, 0, sizeof(meta));
    firl_wr16_le(meta + 0, 2u);
    firl_wr16_le(meta + 2, lease_required ? 1u : 0u);
    firl_wr64_le(meta + 4, nonce);
    firl_wr64_le(meta + 12, mac64);
    firl_wr32_le(meta + 20, 0u);

    uint8_t *fir2_blob = NULL;
    size_t fir2_len = 0;
    {
        NativeMemoryContext ctx;
        ctx_init(&ctx);
        uint64_t hm = ctx_alloc_bytes(&ctx, meta, sizeof(meta));
        uint64_t hs = ctx_alloc_bytes(&ctx, shares, sizeof(shares));
        uint64_t he = ctx_alloc_bytes(&ctx, enc_code, enc_len);
        free(enc_code);
        if (hm == UINT64_MAX || hs == UINT64_MAX || he == UINT64_MAX) {
            ctx_destroy(&ctx);
            return 1;
        }
        JudeccaRet r = firl_call_judecca_3(
            (void *)judecca_fn_fir_pack_fir2_container,
            &ctx,
            hm,
            hs,
            he
        );
        if (r.rdx != 0) {
            fprintf(stderr, "fir_pack_fir2_container trapped: rdx=0x%llx\n", (unsigned long long)r.rdx);
            ctx_destroy(&ctx);
            return 1;
        }
        MemSlot *slot = ctx_resolve(&ctx, r.rax);
        if (!slot || slot->len == 0) {
            fprintf(stderr, "fir_pack_fir2_container returned empty output\n");
            ctx_destroy(&ctx);
            return 1;
        }
        fir2_blob = (uint8_t *)malloc(slot->len);
        if (!fir2_blob) {
            ctx_destroy(&ctx);
            return 1;
        }
        memcpy(fir2_blob, slot->data, slot->len);
        fir2_len = slot->len;
        ctx_destroy(&ctx);
    }

    /* 6. Emit target executable */
    if (target_kind == TARGET_AARCH64_LINUX || target_kind == TARGET_AARCH64_MACOS) {
        void *emit_fn = (target_kind == TARGET_AARCH64_LINUX)
            ? (void *)judecca_fn_arm64_emit_elf64_fir2
            : (void *)judecca_fn_arm64_emit_macho_fir2;
        const char *emit_name = (target_kind == TARGET_AARCH64_LINUX)
            ? "arm64_emit_elf64_fir2"
            : "arm64_emit_macho_fir2";
        if (emit_fn == NULL) {
            fprintf(stderr, "%s is not linked in this binary\n", emit_name);
            free(fir2_blob);
            return 1;
        }
        NativeMemoryContext ctx;
        ctx_init(&ctx);
        uint64_t hf = ctx_alloc_bytes(&ctx, fir2_blob, fir2_len);
        free(fir2_blob);
        if (hf == UINT64_MAX) {
            ctx_destroy(&ctx);
            return 1;
        }
        JudeccaRet r = call_judecca_1(emit_fn, &ctx, hf);
        if (r.rdx != 0) {
            fprintf(stderr, "%s trapped: rdx=0x%llx\n", emit_name, (unsigned long long)r.rdx);
            ctx_destroy(&ctx);
            return 1;
        }
        MemSlot *slot = ctx_resolve(&ctx, r.rax);
        if (!slot || slot->len == 0) {
            fprintf(stderr, "%s returned empty executable image\n", emit_name);
            ctx_destroy(&ctx);
            return 1;
        }
        int wr = write_entire_file(out_path, slot->data, slot->len);
        ctx_destroy(&ctx);
        if (wr != 0) return 1;
        chmod(out_path, 0755);
        return 0;
    }

    if (target_kind == TARGET_WINDOWS_X86_64) {
        if (judecca_fn_fir_emit_pe64_exe == NULL) {
            fprintf(stderr, "fir_emit_pe64_exe is not linked in this binary\n");
            free(fir2_blob);
            return 1;
        }
        /* Compact Win64 x86-64 entry stub (.text): sub rsp, 0x28; xor eax, eax; add rsp, 0x28; ret */
        static const uint8_t WIN64_STUB[] = {
            0x48, 0x83, 0xec, 0x28,
            0x31, 0xc0,
            0x48, 0x83, 0xc4, 0x28,
            0xc3
        };
        NativeMemoryContext ctx;
        ctx_init(&ctx);
        uint64_t ht = ctx_alloc_bytes(&ctx, WIN64_STUB, sizeof(WIN64_STUB));
        uint64_t hr = ctx_alloc_bytes(&ctx, fir2_blob, fir2_len);
        free(fir2_blob);
        if (ht == UINT64_MAX || hr == UINT64_MAX) {
            ctx_destroy(&ctx);
            return 1;
        }
        JudeccaRet r = call_judecca_2((void *)judecca_fn_fir_emit_pe64_exe, &ctx, ht, hr);
        if (r.rdx != 0) {
            fprintf(stderr, "fir_emit_pe64_exe trapped: rdx=0x%llx\n", (unsigned long long)r.rdx);
            ctx_destroy(&ctx);
            return 1;
        }
        MemSlot *slot = ctx_resolve(&ctx, r.rax);
        if (!slot || slot->len == 0) {
            fprintf(stderr, "fir_emit_pe64_exe returned empty PE image\n");
            ctx_destroy(&ctx);
            return 1;
        }
        int wr = write_entire_file(out_path, slot->data, slot->len);
        ctx_destroy(&ctx);
        return wr == 0 ? 0 : 1;
    }

    /* Linux ELF64 shielded executable */
    char tmp_c[4096];
    const char *temp_root = HOST_TEMP_ROOT();
    if (!temp_root) {
        free(fir2_blob);
        return 1;
    }
    snprintf(tmp_c, sizeof(tmp_c), "%s/judecca_fir_runner_%ld_%lu.c", temp_root,
             (long)getpid(), (unsigned long)(firl_rand_u64() & 0xffffffffULL));
    if (firl_write_linux_runner_c(
            tmp_c,
            fir2_blob,
            fir2_len,
            lease_required,
            lease_host,
            lease_port,
            mask_k,
            auth_k
        ) != 0) {
        free(fir2_blob);
        return 1;
    }
    free(fir2_blob);

    char *cc_argv[10];
    cc_argv[0] = "cc";
    cc_argv[1] = "-O2";
    cc_argv[2] = "-g0";
    cc_argv[3] = "-s";
    cc_argv[4] = "-fPIE";
    cc_argv[5] = "-pie";
    cc_argv[6] = "-o";
    cc_argv[7] = (char *)out_path;
    cc_argv[8] = tmp_c;
    cc_argv[9] = NULL;
    int rc = run_process(cc_argv);
    unlink(tmp_c);
    return rc == 0 ? 0 : 1;
}
