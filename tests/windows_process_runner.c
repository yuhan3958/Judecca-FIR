#include <stdio.h>
#include <wchar.h>
#include "../runtime/selfhost_win_process.c"

int wmain(int argc, wchar_t **argv) {
    if (argc > 1) {
        if (argc != 5 || wcscmp(argv[1], L"") || wcscmp(argv[2], L"a b\\") ||
            wcscmp(argv[3], L"quote\\\"here") || wcscmp(argv[4], L"\xD55C\xAE00"))
            return 1;
        return 42;
    }
    wchar_t wide[MAX_PATH];
    DWORD length = GetModuleFileNameW(NULL, wide, MAX_PATH);
    if (!length || length >= MAX_PATH) return 1;
    char exe[MAX_PATH * 4];
    if (!WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, wide, -1, exe, sizeof(exe), NULL, NULL))
        return 1;
    char *args[] = {exe, "", "a b\\", "quote\\\"here", "\xED\x95\x9C\xEA\xB8\x80", NULL};
    DWORD code;
    if (win_process_wait(exe, args, &code) != 0 || code != 42) return 1;
    if (win_process_wait(NULL, args, &code) != 0 || code != 42) return 1;
    return 0;
}
