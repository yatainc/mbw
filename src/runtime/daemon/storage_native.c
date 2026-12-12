// The listener owns the private parent directory for the agent lifetime.
#ifdef __linux__
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#endif
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <moonbit.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#define MAX_CACHE (128 * 1024 * 1024)
static int safe(struct stat *s) {
  return S_ISREG(s->st_mode) && s->st_uid == geteuid() &&
         (s->st_mode & 07777) == 0600 && s->st_nlink == 1 &&
         s->st_size <= MAX_CACHE;
}
// The listener serializes storage operations for this enrollment. Reserve only
// its exact .stage sibling; legacy random .cache-* files have no attributable
// owner profile and must not be guessed at or swept.
static int directory(const uint8_t *path, int n, char *buf, char **name,
                     char *stage) {
  if (n <= 0 || n >= PATH_MAX || memchr(path, 0, n))
    return -1;
  memcpy(buf, path, n);
  buf[n] = 0;
  char *p = strrchr(buf, '/');
  if (!p || p == buf || !p[1])
    return -1;
  *p = 0;
  *name = p + 1;
  int d = open(buf, O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC | O_RDONLY);
  struct stat s;
  if (d < 0)
    return -1;
  if (fstat(d, &s) || s.st_uid != geteuid() || (s.st_mode & 0777) != 0700 ||
      snprintf(stage, NAME_MAX + 1, "%s.stage", *name) > NAME_MAX)
    goto fail;
  if (fstatat(d, stage, &s, AT_SYMLINK_NOFOLLOW) == 0) {
    if (!safe(&s) || unlinkat(d, stage, 0) || fsync(d))
      goto fail;
  } else if (errno != ENOENT)
    goto fail;
  return d;
fail:
  close(d);
  return -1;
}
// Empty bytes: absent. One zero byte: unsafe or unreadable.
MOONBIT_FFI_EXPORT moonbit_bytes_t mbw_cache_read(const uint8_t *path, int n) {
  char buf[PATH_MAX], stage[NAME_MAX + 1], *name;
  int d = directory(path, n, buf, &name, stage);
  if (d < 0)
    return moonbit_make_bytes(1, 0);
  int fd = openat(d, name, O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK | O_RDONLY);
  int e = errno;
  close(d);
  if (fd < 0)
    return moonbit_make_bytes(e == ENOENT ? 0 : 1, 0);
  struct stat s;
  moonbit_bytes_t b = NULL;
  if (!fstat(fd, &s) && safe(&s) && s.st_size > 0) {
    b = moonbit_make_bytes((int)s.st_size, 0);
    off_t i = 0;
    while (i < s.st_size) {
      ssize_t r = read(fd, b + i, s.st_size - i);
      if (r < 0 && errno == EINTR)
        continue;
      if (r <= 0)
        break;
      i += r;
    }
    if (i != s.st_size) {
      moonbit_decref(b);
      b = NULL;
    }
  }
  close(fd);
  return b ? b : moonbit_make_bytes(1, 0);
}
// mode: 0=create, 1=replace, 2=unlink. Result: 1=durable, 0=not published,
// -1=name changed but directory sync failed; inspect again on restart.
MOONBIT_FFI_EXPORT int mbw_cache_change(const uint8_t *path, int n,
                                        const uint8_t *data, int size, int mode) {
  char buf[PATH_MAX], temp[NAME_MAX + 1], *name;
  if (size > MAX_CACHE || (mode != 2 && size <= 0))
    return 0;
  int d = directory(path, n, buf, &name, temp);
  if (d < 0)
    return 0;
  struct stat s;
  int ok = 0;
  int exists = fstatat(d, name, &s, AT_SYMLINK_NOFOLLOW) == 0;
  if ((!exists && errno != ENOENT) || (exists && (!safe(&s) || !s.st_size)))
    goto done;
  if (mode == 2) {
    ok = !exists || unlinkat(d, name, 0) == 0;
    goto sync_dir;
  }
  if ((mode == 1) != exists)
    goto done;
  int fd = openat(d, temp, O_CREAT | O_EXCL | O_NOFOLLOW | O_WRONLY | O_CLOEXEC,
                  0600);
  if (fd < 0)
    goto done;
  int i = 0;
  while (i < size) {
    ssize_t w = write(fd, data + i, size - i);
    if (w < 0 && errno == EINTR)
      continue;
    if (w <= 0)
      break;
    i += w;
  }
  ok = i == size && fsync(fd) == 0;
  if (close(fd))
    ok = 0;
  // Publish in one step. A link()+unlink() pair can leave two links after a
  // crash, which our hardlink rejection would (correctly) refuse to open at
  // next start.
  if (ok && exists)
    ok = renameat(d, temp, d, name) == 0;
  else if (ok) {
#ifdef __APPLE__
    ok = renameatx_np(d, temp, d, name, RENAME_EXCL) == 0;
#else
    ok = renameat2(d, temp, d, name, RENAME_NOREPLACE) == 0;
#endif
  }
  if (!ok)
    unlinkat(d, temp, 0);
sync_dir:
  if (ok && fsync(d))
    ok = -1;
done:
  close(d);
  return ok;
}
