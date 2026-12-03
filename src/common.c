/* smail — small shared helpers. */
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/stat.h>
#include <openssl/rand.h>
#include <openssl/ssl.h>
#include "smail.h"

static void to_hex(const uint8_t *b, size_t n, char *out)
{
    static const char hx[] = "0123456789ABCDEF";
    for (size_t i = 0; i < n; i++) {
        out[2 * i] = hx[b[i] >> 4];
        out[2 * i + 1] = hx[b[i] & 15];
    }
    out[2 * n] = '\0';
}

static int from_hex(const char *s, uint8_t *b, size_t n)
{
    if (strlen(s) != 2 * n)
        return -1;
    for (size_t i = 0; i < 2 * n; i++) {
        int c = s[i], v;
        if (c >= '0' && c <= '9') v = c - '0';
        else if (c >= 'a' && c <= 'f') v = c - 'a' + 10;
        else if (c >= 'A' && c <= 'F') v = c - 'A' + 10;
        else return -1;
        if (i % 2 == 0) b[i / 2] = (uint8_t)(v << 4);
        else b[i / 2] |= (uint8_t)v;
    }
    return 0;
}

void fp_hex(const uint8_t fp[FP_LEN], char out[FP_HEX_LEN + 1]) { to_hex(fp, FP_LEN, out); }
int  hex_fp(const char *hex, uint8_t fp[FP_LEN])                { return from_hex(hex, fp, FP_LEN); }
void id_hex(const uint8_t id[ID_LEN], char out[2 * ID_LEN + 1]) { to_hex(id, ID_LEN, out); }
int  hex_id(const char *hex, uint8_t id[ID_LEN])                { return from_hex(hex, id, ID_LEN); }

int tls_exporter(SSL *ssl, uint8_t out[EXPORTER_LEN])
{
    return SSL_export_keying_material(ssl, out, EXPORTER_LEN, EXPORTER_LABEL,
                                      strlen(EXPORTER_LABEL), NULL, 0, 0) == 1 ? 0 : -1;
}

int random_bytes(uint8_t *buf, size_t len)
{
    return RAND_bytes(buf, (int)len) == 1 ? 0 : -1;
}

/* Durable replace: write tmp, fsync, rename over target, fsync directory. */
int write_file_atomic(const char *dir, const char *name, const uint8_t *data, size_t len)
{
    char tmp[4096], dst[4096];
    int fd, dfd, r = -1;

    if (snprintf(tmp, sizeof tmp, "%s/.%s.tmp", dir, name) >= (int)sizeof tmp
        || snprintf(dst, sizeof dst, "%s/%s", dir, name) >= (int)sizeof dst)
        return -1;
    if ((fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600)) < 0)
        return -1;
    for (size_t off = 0; off < len;) {
        ssize_t n = write(fd, data + off, len - off);
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0)
            goto fail;
        off += (size_t)n;
    }
    if (fsync(fd) || close(fd)) {
        fd = -1;
        goto fail;
    }
    fd = -1;
    if (rename(tmp, dst))
        goto fail;
    if ((dfd = open(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC)) >= 0) {
        r = fsync(dfd);
        close(dfd);
    }
    return r;
fail:
    if (fd >= 0)
        close(fd);
    unlink(tmp);
    return -1;
}

int read_file(const char *path, size_t max, uint8_t **out, size_t *outlen)
{
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    struct stat st;
    uint8_t *buf;
    size_t off = 0;

    if (fd < 0)
        return -1;
    if (fstat(fd, &st) || !S_ISREG(st.st_mode) || (size_t)st.st_size > max
        || !(buf = malloc(st.st_size ? (size_t)st.st_size : 1))) {
        close(fd);
        return -1;
    }
    while (off < (size_t)st.st_size) {
        ssize_t n = read(fd, buf + off, (size_t)st.st_size - off);
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0) {
            free(buf);
            close(fd);
            return -1;
        }
        off += (size_t)n;
    }
    close(fd);
    *out = buf;
    *outlen = off;
    return 0;
}
