/* The CLI passes UTF-8 paths. Use the wide CRT entrypoints on Windows. */
#include <bcrypt.h>
#include <direct.h>
#include <dirent.h>
#include <io.h>

static char *win_path_utf8(const wchar_t *path, char *out, size_t size) {
    return WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, path, -1, out,
                               (int)size, NULL, NULL) ? out : NULL;
}

static wchar_t *win_file_path(const char *path) {
    wchar_t *wide = win_process_widen(path);
    if (!wide) errno = EINVAL;
    return wide;
}

static FILE *win_fopen(const char *path, const char *mode) {
    wchar_t *wide = win_file_path(path);
    if (!wide) return NULL;
    wchar_t wmode[8];
    FILE *file = NULL;
    if (MultiByteToWideChar(CP_UTF8, 0, mode, -1, wmode, 8)) file = _wfopen(wide, wmode);
    free(wide);
    return file;
}

static int win_stat(const char *path, struct stat *st, int nofollow) {
    wchar_t *wide = win_file_path(path);
    if (!wide) return -1;
    if (nofollow) {
        DWORD attrs = GetFileAttributesW(wide);
        if (attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_REPARSE_POINT)) {
            memset(st, 0, sizeof(*st));
            free(wide);
            return 0;
        }
    }
    struct _stat64 source;
    int rc = _wstat64(wide, &source);
    if (rc == 0) {
        memset(st, 0, sizeof(*st));
        st->st_mode = source.st_mode;
        st->st_size = source.st_size;
        st->st_mtime = source.st_mtime;
    }
    free(wide);
    return rc;
}

static int win_mkdir(const char *path) {
    wchar_t *wide = win_file_path(path);
    if (!wide) return -1;
    int rc = _wmkdir(wide);
    free(wide);
    return rc;
}

static int win_rmdir(const char *path) {
    wchar_t *wide = win_file_path(path);
    if (!wide) return -1;
    int rc = _wrmdir(wide);
    free(wide);
    return rc;
}

static int win_unlink(const char *path) {
    wchar_t *wide = win_file_path(path);
    if (!wide) return -1;
    DWORD attrs = GetFileAttributesW(wide);
    int rc = (attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_REPARSE_POINT) &&
              (attrs & FILE_ATTRIBUTE_DIRECTORY)) ? _wrmdir(wide) : _wunlink(wide);
    free(wide);
    return rc;
}

static void win_remove_tree_leaf(const char *path) {
    wchar_t *wide = win_file_path(path);
    if (!wide) return;
    DWORD attrs = GetFileAttributesW(wide);
    if (attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_READONLY) &&
        !(attrs & FILE_ATTRIBUTE_REPARSE_POINT)) {
        SetFileAttributesW(wide, attrs & ~FILE_ATTRIBUTE_READONLY);
    }
    free(wide);
    win_unlink(path);
}

static char *win_getcwd(char *out, size_t cap) {
    wchar_t *wide = _wgetcwd(NULL, 0);
    if (!wide) return NULL;
    char *rc = win_path_utf8(wide, out, cap);
    free(wide);
    return rc;
}

struct win_dirent { char d_name[1024]; };
typedef struct {
    _WDIR *wide;
    struct win_dirent entry;
} WinDir;

static WinDir *win_opendir(const char *path) {
    wchar_t *wide = win_file_path(path);
    if (!wide) return NULL;
    WinDir *dir = malloc(sizeof(*dir));
    if (dir) dir->wide = _wopendir(wide);
    free(wide);
    if (dir && !dir->wide) {
        free(dir);
        return NULL;
    }
    return dir;
}

static struct win_dirent *win_readdir(WinDir *dir) {
    struct _wdirent *entry = _wreaddir(dir->wide);
    if (!entry || !win_path_utf8(entry->d_name, dir->entry.d_name, sizeof(dir->entry.d_name)))
        return NULL;
    return &dir->entry;
}

static int win_closedir(WinDir *dir) {
    int rc = _wclosedir(dir->wide);
    free(dir);
    return rc;
}

static int win_random(uint8_t *out, size_t len) {
    return len <= UINT32_MAX &&
           BCryptGenRandom(NULL, out, (ULONG)len, BCRYPT_USE_SYSTEM_PREFERRED_RNG) == 0;
}

static char win_temp_dir[MAX_PATH * 4 + 32];

static void win_remove_temp_dir(void) {
    win_rmdir(win_temp_dir);
}

static const char *win_temp_root(void) {
    if (win_temp_dir[0]) return win_temp_dir;
    wchar_t base[MAX_PATH + 1];
    DWORD n = GetTempPathW(MAX_PATH + 1, base);
    if (!n || n > MAX_PATH) return NULL;
    uint64_t random;
    if (!win_random((uint8_t *)&random, sizeof(random))) return NULL;
    char root[4096];
    if (!win_path_utf8(base, root, sizeof(root))) return NULL;
    int len = snprintf(win_temp_dir, sizeof(win_temp_dir), "%sjudecca-%016llx", root,
                       (unsigned long long)random);
    if (len < 0 || (size_t)len >= sizeof(win_temp_dir) || win_mkdir(win_temp_dir) != 0) {
        win_temp_dir[0] = '\0';
        return NULL;
    }
    atexit(win_remove_temp_dir);
    return win_temp_dir;
}

#define fopen(path, mode) win_fopen(path, mode)
#define stat(path, st) win_stat(path, st, 0)
#define lstat(path, st) win_stat(path, st, 1)
#define mkdir(path, mode) win_mkdir(path)
#define rmdir(path) win_rmdir(path)
#define unlink(path) win_unlink(path)
#define getcwd(path, cap) win_getcwd(path, cap)
#define DIR WinDir
#define dirent win_dirent
#define opendir win_opendir
#define readdir win_readdir
#define closedir win_closedir
