#define _GNU_SOURCE
#include <fcntl.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
#include <string.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/types.h>
#if defined(__APPLE__)
#include <sys/acl.h>
#endif

static void put_errno(uint8_t* err_out, int e) {
    int32_t v = (int32_t)e;
    memcpy(err_out, &v, sizeof(v));
}

#if defined(__APPLE__)
static int set_nonblocking(int fd) {
    int flags = fcntl(fd, F_GETFL, 0);
    return flags < 0 ? -1 : fcntl(fd, F_SETFL, flags | O_NONBLOCK);
}

static int configure_socket(int fd) {
    int no_sigpipe = 1;
    if (fd < 0) return -1;
    if (fcntl(fd, F_SETFD, FD_CLOEXEC) < 0 ||
        set_nonblocking(fd) < 0 ||
        setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &no_sigpipe, sizeof(no_sigpipe)) < 0) {
        int e = errno;
        close(fd);
        errno = e;
        return -1;
    }
    return fd;
}
#endif

static int open_socket(void) {
#if defined(__APPLE__)
    return configure_socket(socket(AF_UNIX, SOCK_STREAM, 0));
#else
    return socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
#endif
}

static int unix_address(struct sockaddr_un* addr, const uint8_t* path, int32_t path_len,
                        uint8_t* err_out) {
    put_errno(err_out, 0);
    if (path_len <= 0 || path[0] != '/' || memchr(path, 0, (size_t)path_len)) {
        put_errno(err_out, EINVAL);
        return -1;
    }
    const char* prefix = "";
#if defined(__APPLE__)
    // Darwin exposes these system directories through root-managed aliases.
    if (path_len >= 5 && (!memcmp(path, "/tmp/", 5) || !memcmp(path, "/var/", 5)))
        prefix = "/private";
#endif
    size_t n = strlen(prefix);
    if ((size_t)path_len + n >= sizeof(addr->sun_path)) {
        put_errno(err_out, ENAMETOOLONG);
        return -1;
    }
    memset(addr, 0, sizeof(*addr));
    addr->sun_family = AF_UNIX;
    memcpy(addr->sun_path, prefix, n);
    memcpy(addr->sun_path + n, path, (size_t)path_len);
    return 0;
}

static int safe_component(const char* name) {
    return *name && strcmp(name, ".") && strcmp(name, "..");
}

static int check_acl(const char* path) {
#if defined(__APPLE__)
    // A Darwin allow ACE can grant rights even when the mode bits are private.
    acl_t acl = acl_get_link_np(path, ACL_TYPE_EXTENDED);
    if (!acl) return errno == ENOENT || errno == ENOTSUP ? 0 : errno;
    int result = 0;
    acl_entry_t entry;
    for (int next = ACL_FIRST_ENTRY; acl_get_entry(acl, next, &entry) == 0; next = ACL_NEXT_ENTRY) {
        acl_tag_t tag;
        if (acl_get_tag_type(entry, &tag) < 0 || tag != ACL_EXTENDED_DENY) {
            result = EACCES;
            break;
        }
    }
    acl_free(acl);
    return result;
#else
    (void)path;
    return 0;
#endif
}

static int check_directory(const char* path) {
    char directory[sizeof(((struct sockaddr_un*)0)->sun_path)];
    strcpy(directory, path);
    if (!strchr(directory + 1, '/')) return EACCES;
    uid_t uid = geteuid();
    for (char* part = directory + 1;;) {
        char* slash = strchr(part, '/');
        if (!slash) return safe_component(part) ? 0 : EINVAL;
        *slash = '\0';
        if (!safe_component(part)) return EINVAL;
        struct stat st;
        if (lstat(directory, &st) < 0) return errno;
        if (!S_ISDIR(st.st_mode) || (st.st_uid != uid && st.st_uid != 0)) return EACCES;
        int e = check_acl(directory);
        if (e) return e;
        if (!strchr(slash + 1, '/')) {
            if (st.st_uid != uid || (st.st_mode & 07777) != 0700) return EACCES;
        } else if ((st.st_mode & 0022) && !(st.st_mode & S_ISVTX)) {
            return EACCES;
        }
        *slash = '/';
        part = slash + 1;
    }
}

static int private_socket(const struct stat* st) {
    return S_ISSOCK(st->st_mode) && st->st_uid == geteuid() && (st->st_mode & 07777) == 0600;
}

static int same_socket(const char* path, uint64_t device, uint64_t inode) {
    struct stat st;
    return lstat(path, &st) == 0 && private_socket(&st) &&
           (uint64_t)st.st_dev == device && (uint64_t)st.st_ino == inode;
}

static int check_peer(int fd) {
    uid_t uid;
#if defined(__APPLE__)
    gid_t gid;
    if (getpeereid(fd, &uid, &gid) < 0) return errno;
#else
    struct ucred cred;
    socklen_t len = sizeof(cred);
    if (getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &cred, &len) < 0) return errno;
    if (len != sizeof(cred)) return EACCES;
    uid = cred.uid;
#endif
    return uid == geteuid() ? 0 : EACCES;
}

static int remove_stale(const struct sockaddr_un* addr) {
    struct stat st;
    if (lstat(addr->sun_path, &st) < 0) return errno == ENOENT ? 0 : errno;
    if (!private_socket(&st)) return EADDRINUSE;
    int probe = open_socket();
    if (probe < 0) return errno;
    int result = connect(probe, (const struct sockaddr*)addr, sizeof(*addr));
    int e = errno;
    close(probe);
    if (result == 0 || e != ECONNREFUSED || !same_socket(addr->sun_path, st.st_dev, st.st_ino))
        return EADDRINUSE;
    return unlink(addr->sun_path) < 0 ? errno : 0;
}

int32_t mbw_uds_listen(const uint8_t* path, int32_t path_len, uint8_t* err_out, uint8_t* binding) {
    struct sockaddr_un addr;
    if (unix_address(&addr, path, path_len, err_out) < 0) return -1;
    int e = check_directory(addr.sun_path);
    if (e) { put_errno(err_out, e); return -1; }
    char lock_path[sizeof(addr.sun_path) + sizeof(".lock")];
    snprintf(lock_path, sizeof(lock_path), "%s.lock", addr.sun_path);
    int lock_fd = open(lock_path, O_CREAT | O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK, 0600);
    if (lock_fd < 0) { put_errno(err_out, errno); return -1; }
    struct stat st;
    int fd = -1;
    if (fstat(lock_fd, &st) < 0) { e = errno; goto fail; }
    if (!S_ISREG(st.st_mode) || st.st_uid != geteuid() || st.st_nlink != 1 ||
        (st.st_mode & 07777) != 0600) { e = EACCES; goto fail; }
    // Keep the lock inode in place so all agent starts contend on the same inode.
    if (flock(lock_fd, LOCK_EX | LOCK_NB) < 0) { e = errno; goto fail; }
    e = remove_stale(&addr);
    if (e) goto fail;
    fd = open_socket();
    if (fd < 0 || bind(fd, (struct sockaddr*)&addr, sizeof(addr)) < 0) { e = errno; goto fail; }
    if (chmod(addr.sun_path, 0600) < 0 || lstat(addr.sun_path, &st) < 0 ||
        listen(fd, 16) < 0) {
        e = errno;
        unlink(addr.sun_path);
        goto fail;
    }
    uint64_t identity[] = { (uint64_t)lock_fd, (uint64_t)st.st_dev, (uint64_t)st.st_ino };
    memcpy(binding, identity, sizeof(identity));
    return fd;
fail:
    if (fd >= 0) close(fd);
    close(lock_fd);
    put_errno(err_out, e);
    return -1;
}

int32_t mbw_uds_close_listener(int32_t fd, const uint8_t* path, int32_t path_len, const uint8_t* binding) {
    struct sockaddr_un addr;
    uint8_t err_out[4];
    uint64_t identity[3];
    memcpy(identity, binding, sizeof(identity));
    if (unix_address(&addr, path, path_len, err_out) == 0 && !check_directory(addr.sun_path) &&
        same_socket(addr.sun_path, identity[1], identity[2]))
        unlink(addr.sun_path);
    close(fd);
    return close((int)identity[0]);
}

int32_t mbw_uds_connect(const uint8_t* path, int32_t path_len, uint8_t* err_out) {
    struct sockaddr_un addr;
    if (unix_address(&addr, path, path_len, err_out) < 0) return -1;
    int e = check_directory(addr.sun_path);
    struct stat st;
    if (!e && lstat(addr.sun_path, &st) < 0) e = errno;
    if (!e && !private_socket(&st)) e = EACCES;
    if (e) { put_errno(err_out, e); return -1; }
    int fd = open_socket();
    if (fd < 0) { put_errno(err_out, errno); return -1; }
    if (connect(fd, (struct sockaddr*)&addr, sizeof(addr)) < 0) e = errno;
    else e = check_peer(fd);
    if (e) {
        close(fd);
        put_errno(err_out, e);
        return -1;
    }
    return fd;
}

int32_t mbw_uds_close(int32_t fd) {
    if (close(fd) < 0) return -errno;
    return 0;
}

// 8-byte err_out variant: bytes 0-3 = errno, byte 4 = idle flag (1 = no
// pending connection or transient error, 0 = real result)
int32_t mbw_uds_accept5(int32_t listener, uint8_t* err_out) {
    memset(err_out, 0, 8);
#if defined(__APPLE__)
    int c = configure_socket(accept(listener, NULL, NULL));
#else
    int c = accept4(listener, NULL, NULL, SOCK_NONBLOCK | SOCK_CLOEXEC);
#endif
    if (c >= 0 && check_peer(c)) {
        close(c);
        err_out[4] = 1;
        return -1;
    }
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
    return c;
}
