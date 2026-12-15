#include "../runtime/fir_stdlib_rt.c"

int main(void) {
    char path[128];
    snprintf(path, sizeof(path), "out/windows-components/file \xED\x95\x9C\xEA\xB8\x80-%lu.bin",
             (unsigned long)GetCurrentProcessId());
    char bytes[3] = {0, '\r', '\n'};
    char actual[sizeof(bytes)];
    if (fir_impl_fs_write(path, bytes, sizeof(bytes)) != sizeof(bytes) ||
        !fir_impl_fs_exists(path) || fir_impl_fs_size(path) != sizeof(bytes) ||
        fir_impl_fs_read(path, actual, sizeof(actual)) != sizeof(actual) ||
        memcmp(bytes, actual, sizeof(bytes)) || fir_impl_fs_delete(path) != 0) return 1;

    int64_t server = fir_impl_net_listen("127.0.0.1", 0, 1);
    int port = fir_net_local_port(server);
    if (port <= 0) return 1;
    int64_t client = fir_impl_net_connect("127.0.0.1", (uint16_t)port);
    if (client < 0) return 1;
    int64_t accepted = fir_impl_net_accept(server);
    if (accepted < 0 || fir_impl_net_send(client, bytes, 1) != 1 ||
        fir_impl_net_recv(accepted, actual, 1) != 1 || actual[0] != bytes[0]) return 1;
    return fir_impl_net_close(accepted) || fir_impl_net_close(client) ||
           fir_impl_net_close(server);
}
