/* Win32 process support shared by the host driver and package runner. */
#include <stdint.h>
#include <stdlib.h>
#include <windows.h>

static wchar_t *win_process_widen(const char *str) {
    int length = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, str, -1, NULL, 0);
    if (!length) return NULL;
    wchar_t *wide = malloc((size_t)length * sizeof(*wide));
    if (!wide) return NULL;
    if (!MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, str, -1, wide, length)) {
        free(wide);
        return NULL;
    }
    return wide;
}

static wchar_t *win_process_quote(wchar_t *out, const wchar_t *arg) {
    *out++ = L'"';
    while (*arg) {
        size_t slashes = 0;
        while (*arg == L'\\') {
            ++slashes;
            ++arg;
        }
        if (*arg == L'"' || !*arg) slashes *= 2;
        while (slashes--) *out++ = L'\\';
        if (*arg == L'"') *out++ = L'\\';
        if (*arg) *out++ = *arg++;
    }
    *out++ = L'"';
    return out;
}

static int win_process_wait(const char *application, char *const argv[], DWORD *exit_code) {
    /* CreateProcessW accepts at most 32,767 UTF-16 code units including NUL. */
    enum { command_capacity = 32767 };
    wchar_t *command = malloc(command_capacity * sizeof(*command));
    wchar_t *exe = application ? win_process_widen(application) : NULL;
    int result = -1;
    if (!command || (application && !exe)) goto done;
    wchar_t *cursor = command;
    for (size_t i = 0; argv[i]; ++i) {
        wchar_t *arg = win_process_widen(argv[i]);
        if (!arg) goto done;
        size_t len = wcslen(arg);
        size_t remaining = command_capacity - (size_t)(cursor - command);
        if (remaining < 4 || len > (remaining - 4) / 2) {
            free(arg);
            SetLastError(ERROR_FILENAME_EXCED_RANGE);
            goto done;
        }
        if (i) *cursor++ = L' ';
        cursor = win_process_quote(cursor, arg);
        free(arg);
    }
    *cursor = L'\0';

    STARTUPINFOW startup = {0};
    PROCESS_INFORMATION process;
    startup.cb = sizeof(startup);
    if (!CreateProcessW(exe, command, NULL, NULL, TRUE, 0, NULL, NULL, &startup, &process))
        goto done;
    CloseHandle(process.hThread);
    if (WaitForSingleObject(process.hProcess, INFINITE) == WAIT_OBJECT_0 &&
        GetExitCodeProcess(process.hProcess, exit_code)) result = 0;
    DWORD wait_error = GetLastError();
    CloseHandle(process.hProcess);
    SetLastError(wait_error);

done:;
    DWORD error = GetLastError();
    free(exe);
    free(command);
    SetLastError(error);
    return result;
}
