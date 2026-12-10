#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <string.h>
#include <sys/select.h>
#include <termios.h>
#include <unistd.h>

static int open_terminal(void) {
    if (!isatty(STDIN_FILENO)) return -1;
    int fd = open("/dev/tty", O_RDWR | O_CLOEXEC);
    if (fd >= 0 && tcgetpgrp(fd) != getpgrp()) {
        close(fd);
        return -1;
    }
    return fd;
}

int32_t mbw_stdin_is_tty(void) {
    return isatty(STDIN_FILENO) != 0;
}

int32_t mbw_has_terminal(void) {
    int fd = open_terminal();
    if (fd < 0) return 0;
    close(fd);
    return 1;
}

static volatile sig_atomic_t interrupted;

static void interrupt_prompt(int sig) {
    interrupted = sig;
}

enum prompt_mode { MASTER_PASSWORD, ITEM_LINE, ITEM_NOTES };

static int32_t read_hidden(uint8_t* out, int32_t capacity,
                           const uint8_t* prompt, size_t prompt_len, enum prompt_mode mode) {
    int fd = open_terminal();
    if (fd < 0) return -1;
    struct termios original;
    if (tcgetattr(fd, &original) < 0) {
        close(fd);
        return -1;
    }
    struct termios hidden = original;
    hidden.c_lflag = (hidden.c_lflag | ICANON | ISIG) & ~(ECHO | ECHONL);
    // Canonical input can silently truncate a pasted line before read() sees it.
    if (mode != MASTER_PASSWORD) {
        hidden.c_lflag &= ~ICANON;
        hidden.c_cc[VMIN] = 1;
        hidden.c_cc[VTIME] = 0;
    }
    const int signals[] = { SIGINT, SIGQUIT, SIGTERM, SIGHUP, SIGTSTP, SIGTTIN, SIGTTOU };
    struct sigaction old[sizeof(signals) / sizeof(*signals)];
    struct sigaction action = { .sa_handler = interrupt_prompt };
    sigemptyset(&action.sa_mask);
    interrupted = 0;
    size_t count = 0;
    int32_t len = -1;
    for (; count < sizeof(signals) / sizeof(*signals); count++) {
        if (sigaction(signals[count], &action, &old[count]) < 0) goto done;
    }
    if (interrupted || tcsetattr(fd, TCSAFLUSH, &hidden) < 0) goto done;
    if (!interrupted && write(fd, prompt, prompt_len) == (ssize_t)prompt_len) {
        size_t used = 0, start = 0;
        while (!interrupted && fd < FD_SETSIZE) {
            fd_set readable;
            FD_ZERO(&readable);
            FD_SET(fd, &readable);
            const struct timespec poll = { .tv_nsec = 200000000 };
            int ready = pselect(fd + 1, &readable, NULL, NULL, &poll, NULL);
            if (ready < 0) break;
            if (!ready) continue;
            if (mode == MASTER_PASSWORD) {
                ssize_t n = read(fd, out, (size_t)capacity);
                if (n > 0 && out[n - 1] == '\n' && !memchr(out, 0, (size_t)n)) len = (int32_t)n - 1;
                break;
            }
            uint8_t ch;
            if (read(fd, &ch, 1) != 1 || ch == 0 || ch == original.c_cc[VEOF]) break;
            if (ch == original.c_cc[VERASE] || ch == '\b') {
                if (used > start) {
                    do { used--; } while (used > start && (out[used] & 0xc0) == 0x80);
                }
                continue;
            }
            if (ch == original.c_cc[VKILL]) { used = start; continue; }
            if (ch == '\n') {
                if (mode == ITEM_LINE) { len = (int32_t)used; break; }
                if (used == start + 1 && out[start] == '.') {
                    len = start ? (int32_t)start - 1 : 0;
                    break;
                }
                if (used >= start + 2 && out[start] == '.' && out[start + 1] == '.') {
                    memmove(out + start, out + start + 1, used - start - 1);
                    used--;
                }
            }
            if (used >= (size_t)capacity) break;
            out[used++] = ch;
            if (ch == '\n') start = used;
        }
    }
    while (tcsetattr(fd, TCSAFLUSH, &original) < 0 && errno == EINTR) {}
    ssize_t newline = write(fd, "\n", 1);
    (void)newline;
done:
    while (count > 0) {
        count--;
        sigaction(signals[count], &old[count], NULL);
    }
    close(fd);
    return interrupted ? -1 : len;
}

// Stop as soon as capacity is reached, even if the input never reaches EOF.
int32_t mbw_read_note_stdin(uint8_t* out, int32_t capacity) {
    int32_t used = 0;
    while (used < capacity) {
        ssize_t n = read(STDIN_FILENO, out + used, (size_t)(capacity - used));
        if (n < 0 && errno == EINTR) continue;
        if (n < 0) return -1;
        if (!n) break;
        used += (int32_t)n;
    }
    return used;
}

int32_t mbw_read_password(uint8_t* out, int32_t capacity) {
    static const uint8_t prompt[] = "Master password: ";
    return read_hidden(out, capacity, prompt, sizeof(prompt) - 1, MASTER_PASSWORD);
}

int32_t mbw_write_prompt(uint8_t* out, int32_t capacity, const uint8_t* prompt,
                         int32_t prompt_len, int32_t multiline) {
    return read_hidden(out, capacity, prompt, (size_t)prompt_len, multiline ? ITEM_NOTES : ITEM_LINE);
}
