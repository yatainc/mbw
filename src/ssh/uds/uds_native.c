#define _GNU_SOURCE
// mbw UDS transport stub (POSIX). All descriptors are created
#include <fcntl.h>
#include <sys/stat.h>
// nonblocking + cloexec. Errors are reported by writing the errno to
// err_out[0..4] (host byte order) and returning fd -1.
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
#include <string.h>
#include <errno.h>
#include <stdint.h>
#include <sys/types.h>

static void put_errno(uint8_t* err_out, int e) {
    int32_t v = (int32_t)e;
    memcpy(err_out, &v, sizeof(v));
}

static void put_errno_zero(uint8_t* err_out) {
    put_errno(err_out, 0);
}

int32_t mbw_uds_listen(const uint8_t* path, int32_t path_len, uint8_t* err_out) {
    put_errno_zero(err_out);
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) { put_errno(err_out, errno); return -1; }
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    if (path_len <= 0 || (size_t)path_len >= sizeof(addr.sun_path)) {
        close(fd);
        put_errno(err_out, ENAMETOOLONG);
        return -1;
    }
    memcpy(addr.sun_path, path, (size_t)path_len);
    addr.sun_path[path_len] = '\0';

    // Remove a stale socket — but only if it IS a socket (C3: unlink
    // of a regular file would destroy user data on a typo'd path).
    struct stat pre_st;
    if (lstat(addr.sun_path, &pre_st) == 0) {
        if (!S_ISSOCK(pre_st.st_mode)) {
            close(fd);
            put_errno(err_out, EADDRINUSE);
            return -1; // not a socket: refuse to delete, bind will fail
        }
        unlink(addr.sun_path);
    }

    if (bind(fd, (struct sockaddr*)&addr, sizeof(addr)) < 0) {
        int e = errno;
        close(fd);
        put_errno(err_out, e);
        return -1;
    }

    // C1: The socket must be 0600 — this is the ONLY access control
    // (the agent has no peer identification). chmod the path directly;
    // the TOCTOU window is minimal (we just created the socket, we hold
    // the fd, and the path is in a per-user directory).
    if (chmod(addr.sun_path, 0600) < 0) {
        int e = errno;
        close(fd);
        unlink(addr.sun_path);
        put_errno(err_out, e);
        return -1;
    }

    if (listen(fd, 16) < 0) {
        int e = errno;
        close(fd);
        unlink(addr.sun_path);
        put_errno(err_out, e);
        return -1;
    }
    return fd;
}

// Nonblocking accept. Returns:
//   fd >= 0 : new connection
//   -1 + err_out = 0  : EAGAIN/EWOULDBUGK — no pending connection (H5)
//   -1 + err_out = errno : real error
int32_t mbw_uds_accept(int32_t listener, uint8_t* err_out) {
    put_errno_zero(err_out);
    int c = accept4((int)listener, NULL, NULL, SOCK_NONBLOCK | SOCK_CLOEXEC);
    if (c < 0) {
        int e = errno;
        // H5: EAGAIN/EWOULDBLOCK is platform-dependent (Linux=11, macOS=35).
        // We check symbolically here and return fd=-1 with err_out=0 to signal
        // "idle" to the MoonBit side, which never sees the raw errno.
        if (e == EAGAIN || e == EWOULDBLOCK) {
            put_errno_zero(err_out);
            return -1;
        }
        // F4: transient errors that should be retried, not fatal
        if (e == EMFILE || e == ENFILE || e == ENOBUFS || e == ENOMEM ||
            e == ECONNABORTED || e == EINTR) {
            put_errno_zero(err_out);
            return -1; // treat as idle — the poll loop will retry
        }
        put_errno(err_out, e);
        return -1;
    }
    return c;
}

// Blocking connect (client side).
int32_t mbw_uds_connect(const uint8_t* path, int32_t path_len, uint8_t* err_out) {
    put_errno_zero(err_out);
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) { put_errno(err_out, errno); return -1; }
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    if (path_len <= 0 || (size_t)path_len >= sizeof(addr.sun_path)) {
        close(fd);
        put_errno(err_out, ENAMETOOLONG);
        return -1;
    }
    memcpy(addr.sun_path, path, (size_t)path_len);
    addr.sun_path[path_len] = '\0';
    if (connect(fd, (struct sockaddr*)&addr, sizeof(addr)) < 0) {
        int e = errno;
        close(fd);
        put_errno(err_out, e);
        return -1;
    }
    // make it nonblocking for the async stream wrapper
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags >= 0) {
        if (fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0) {
            // F_SETFL failure: close and report rather than pass a
            // blocking fd to the event loop (F11)
            int e = errno;
            close(fd);
            put_errno(err_out, e);
            return -1;
        }
    }
    return fd;
}

int32_t mbw_uds_unlink(const uint8_t* path, int32_t path_len, uint8_t* err_out) {
    put_errno_zero(err_out);
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    if (path_len <= 0 || (size_t)path_len >= sizeof(addr.sun_path)) {
        put_errno(err_out, ENAMETOOLONG);
        return -1;
    }
    memcpy(addr.sun_path, path, (size_t)path_len);
    addr.sun_path[path_len] = '\0';
    // Only unlink if it's actually a socket (C3 safety)
    struct stat st;
    if (lstat(addr.sun_path, &st) == 0 && !S_ISSOCK(st.st_mode)) {
        put_errno(err_out, EADDRINUSE);
        return -1;
    }
    if (unlink(addr.sun_path) < 0) {
        put_errno(err_out, errno);
        return -1;
    }
    return 0;
}

int32_t mbw_uds_close(int32_t fd) {
    if (close(fd) < 0) return -errno;
    return 0;
}

// 8-byte err_out variant: bytes 0-3 = errno, byte 4 = idle flag (1 = no
// pending connection or transient error, 0 = real result)
int32_t mbw_uds_accept5(int32_t listener, uint8_t* err_out) {
    // clear all 8 bytes
    memset(err_out, 0, 8);
    int c = accept4((int)listener, NULL, NULL, SOCK_NONBLOCK | SOCK_CLOEXEC);
    if (c < 0) {
        int e = errno;
        if (e == EAGAIN || e == EWOULDBLOCK ||
            e == EMFILE || e == ENFILE || e == ENOBUFS || e == ENOMEM ||
            e == ECONNABORTED || e == EINTR) {
            err_out[4] = 1; // idle / transient — retry
            return -1;
        }
        put_errno(err_out, e);
        return -1;
    }
    return c; // valid fd, errno = 0, idle = 0
}
