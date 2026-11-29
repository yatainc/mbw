#define _GNU_SOURCE
// mbw UDS transport stub (POSIX). All descriptors are created
#include <fcntl.h>
// nonblocking + cloexec. Errors are reported by writing the errno to
// err_out[0..4] (host byte order) and returning fd -1.
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
#include <string.h>
#include <errno.h>
#include <stdint.h>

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
    // Remove a stale socket from a previous run (agents routinely do this).
    unlink(addr.sun_path);
    if (bind(fd, (struct sockaddr*)&addr, sizeof(addr)) < 0) {
        int e = errno;
        close(fd);
        put_errno(err_out, e);
        return -1;
    }
    if (listen(fd, 16) < 0) {
        int e = errno;
        close(fd);
        put_errno(err_out, e);
        return -1;
    }
    return fd;
}

// Nonblocking accept. On no pending connection: err_out = EAGAIN, fd = -1.
int32_t mbw_uds_accept(int32_t listener, uint8_t* err_out) {
    put_errno_zero(err_out);
    int c = accept4((int)listener, NULL, NULL, SOCK_NONBLOCK | SOCK_CLOEXEC);
    if (c < 0) {
        put_errno(err_out, errno);
        return -1;
    }
    return c;
}

// Blocking connect (client side; acceptable for one-shot clients).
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
        fcntl(fd, F_SETFL, flags | O_NONBLOCK);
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
