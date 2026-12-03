/* smail client — see design.md. The client carries the reliability logic: it persists its
 * outbox and inbox, retransmits until the end-to-end SEND/ack arrives, and deduplicates.
 *
 * usage:
 *   smail lookup <email>              find a contact on keys.openpgp.org
 *   smail send <fingerprint> <text>   compose a SEND into the outbox
 *   smail run <host> <port> [ca.pem]  connect to the relay; deliver and receive
 *   smail ui <host> <port> [ca.pem]   terminal menu: run, send, mailbox
 *
 * State lives in $SMAIL_HOME (default ~/.smail). The identity (identity, pubring.gpg,
 * secring.gpg) is created by the user with their own OpenPGP tool; see README.md.
 * The passphrase is read from the terminal,
 * or from $SMAIL_PASSPHRASE if set (intended for testing).
 */
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>
#include <curl/curl.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <rnp/rnp.h>
#include "smail.h"

#define VKS          "https://keys.openpgp.org/vks/v1/"
#define MAX_DL       (256 * 1024)
#define RETRY_SECS   60
#define MAX_BACKOFF  60

static char    home[4096];
static pgp_t   ffi;
static uint8_t me[FP_LEN];

static void die(const char *msg)
{
    fprintf(stderr, "smail: %s\n", msg);
    exit(1);
}

static void path(char *out, size_t n, const char *sub, const char *name)
{
    if (snprintf(out, n, "%s/%s%s%s", home, sub, name ? "/" : "", name ? name : "") >= (int)n)
        die("path too long");
}

static void setup_home(void)
{
    const char *h = getenv("SMAIL_HOME"), *u = getenv("HOME");
    const char *subs[] = { "", "contacts", "outbox", "inbox", "sent", "composed" };
    char p[4200];

    if (h)
        snprintf(home, sizeof home, "%s", h);
    else if (u)
        snprintf(home, sizeof home, "%s/.smail", u);
    else
        die("set SMAIL_HOME or HOME");
    for (size_t i = 0; i < sizeof subs / sizeof *subs; i++) {
        path(p, sizeof p, subs[i], NULL);
        if (mkdir(p, 0700) && errno != EEXIST)
            die("cannot create state directory");
    }
}

/* Print untrusted text without terminal control sequences (C0, DEL, C1). */
static void print_safe(const uint8_t *s, size_t n)
{
    for (size_t i = 0; i < n; i++) {
        uint8_t c = s[i];
        if (c == 0xC2 && i + 1 < n && s[i + 1] >= 0x80 && s[i + 1] <= 0x9F) {
            putchar('?');
            i++;
        } else if ((c < 0x20 && c != '\n' && c != '\t') || c == 0x7F) {
            putchar('?');
        } else {
            putchar(c);
        }
    }
}

static char *get_pass(const char *prompt)
{
    const char *env = getenv("SMAIL_PASSPHRASE");
    struct termios old, quiet;
    char buf[1024];
    FILE *tty;
    size_t n;

    if (env)
        return strdup(env);
    if (!(tty = fopen("/dev/tty", "r+")))
        die("no terminal for passphrase (set SMAIL_PASSPHRASE)");
    fputs(prompt, tty);
    fflush(tty);
    tcgetattr(fileno(tty), &old);
    quiet = old;
    quiet.c_lflag &= ~(tcflag_t)ECHO;
    tcsetattr(fileno(tty), TCSAFLUSH, &quiet);
    if (!fgets(buf, sizeof buf, tty))
        buf[0] = '\0';
    tcsetattr(fileno(tty), TCSAFLUSH, &old);
    fputc('\n', tty);
    fclose(tty);
    n = strcspn(buf, "\r\n");
    buf[n] = '\0';
    char *p = strdup(buf);
    OPENSSL_cleanse(buf, sizeof buf);
    return p;
}

static void free_pass(char *p)
{
    if (p) {
        OPENSSL_cleanse(p, strlen(p));
        free(p);
    }
}

/* ---- identity and contacts -------------------------------------------------- */

static void load_ring(const char *name, int secret)
{
    char p[4200];
    uint8_t *d;
    size_t n;

    path(p, sizeof p, name, NULL);
    if (read_file(p, 16 * 1024 * 1024, &d, &n) || pgp_load(ffi, secret, d, n))
        die("cannot load keyring (see README.md: identity)");
    free(d);
}

static void load_identity(int unlock)
{
    char p[4200], hex[FP_HEX_LEN + 2];
    FILE *f;

    path(p, sizeof p, "identity", NULL);
    if (!(f = fopen(p, "r")) || !fgets(hex, sizeof hex, f))
        die("no identity (see README.md: identity)");
    fclose(f);
    hex[strcspn(hex, "\r\n")] = '\0';
    if (hex_fp(hex, me))
        die("corrupt identity file");
    load_ring("pubring.gpg", 0);
    load_ring("secring.gpg", 1);
    if (unlock && pgp_unlock(ffi, me, "")) {    /* no prompt for an unencrypted key */
        char *pass = get_pass("Passphrase: ");
        int r = pgp_unlock(ffi, me, pass);
        free_pass(pass);
        if (r)
            die("wrong passphrase or unusable key");
    }
}

struct dl { uint8_t *p; size_t n; };

static size_t dl_write(char *d, size_t sz, size_t nm, void *u)
{
    struct dl *b = u;
    size_t k = sz * nm;
    uint8_t *q;

    if (b->n + k > MAX_DL || !(q = realloc(b->p, b->n + k)))
        return 0;
    memcpy(q + b->n, d, k);
    b->p = q;
    b->n += k;
    return k;
}

/* HTTPS GET from keys.openpgp.org (certificate verification on, no redirects). */
static int vks_get(const char *rel, uint8_t **out, size_t *len)
{
    char url[512];
    struct dl b = { 0 };
    long code = 0;
    CURL *c = curl_easy_init();
    CURLcode e;
    int r = -1;

    if (!c || snprintf(url, sizeof url, "%s%s", VKS, rel) >= (int)sizeof url)
        goto out;
    curl_easy_setopt(c, CURLOPT_URL, url);
    curl_easy_setopt(c, CURLOPT_PROTOCOLS_STR, "https");
    curl_easy_setopt(c, CURLOPT_WRITEFUNCTION, dl_write);
    curl_easy_setopt(c, CURLOPT_WRITEDATA, &b);
    curl_easy_setopt(c, CURLOPT_TIMEOUT, 20L);
    curl_easy_setopt(c, CURLOPT_USERAGENT, "smail");
    fprintf(stderr, "smail: looking up %s on keys.openpgp.org\n", rel);
    if ((e = curl_easy_perform(c)) != CURLE_OK)
        fprintf(stderr, "smail: keys.openpgp.org unreachable: %s\n", curl_easy_strerror(e));
    else if (curl_easy_getinfo(c, CURLINFO_RESPONSE_CODE, &code) != CURLE_OK || code != 200)
        fprintf(stderr, "smail: not found on keys.openpgp.org (HTTP %ld)\n", code);
    else {
        fprintf(stderr, "smail: found on keys.openpgp.org\n");
        *out = b.p;
        *len = b.n;
        b.p = NULL;
        r = 0;
    }
out:
    free(b.p);
    if (c)
        curl_easy_cleanup(c);
    return r;
}

/* Keep only the vetted key: export it from our keyring into contacts/<FP>. */
static int save_contact(const uint8_t fp[FP_LEN])
{
    char dir[4200], hex[FP_HEX_LEN + 1];
    uint8_t *d;
    size_t n;
    int r;

    fp_hex(fp, hex);
    path(dir, sizeof dir, "contacts", NULL);
    if (pgp_export(ffi, fp, &d, &n))
        return -1;
    r = write_file_atomic(dir, hex, d, n);
    free(d);
    return r;
}

/* Make a contact's certificate available: keyring, then contacts/, then keys.openpgp.org.
 * Lookup by fingerprint is self-authenticating: pgp_import checks the fingerprint. */
static int ensure_contact(const uint8_t fp[FP_LEN])
{
    char p[4200], hex[FP_HEX_LEN + 1], rel[64];
    uint8_t *d;
    size_t n;
    int r;

    if (pgp_have(ffi, fp))
        return 0;
    fp_hex(fp, hex);
    path(p, sizeof p, "contacts", hex);
    if (read_file(p, MAX_DL, &d, &n) == 0) {
        r = pgp_import(ffi, d, n, fp, NULL);
        free(d);
        if (r == 0)
            return 0;
        fprintf(stderr, "smail: contacts/%s rejected (wrong fingerprint, or fails algorithm policy)\n", hex);
    }
    snprintf(rel, sizeof rel, "by-fingerprint/%s", hex);
    if (vks_get(rel, &d, &n))
        return -1;
    r = pgp_import(ffi, d, n, fp, NULL);
    free(d);
    if (r)
        fprintf(stderr, "smail: certificate from keys.openpgp.org rejected (wrong fingerprint, or fails algorithm policy)\n");
    return r ? -1 : save_contact(fp);
}

static void print_who(const uint8_t fp[FP_LEN])
{
    char hex[FP_HEX_LEN + 1], *uid = pgp_userid(ffi, fp);

    fp_hex(fp, hex);
    if (uid) {
        print_safe((const uint8_t *)uid, strlen(uid));
        printf(" (%.16s)", hex);
        free(uid);
    } else {
        printf("%s", hex);
    }
}

/* ---- commands --------------------------------------------------------------- */

/* Fetch the certificate for an e-mail address from keys.openpgp.org into contacts/. */
static const char *lookup_email(const char *email, uint8_t fp[FP_LEN])
{
    char rel[512], *e = NULL;
    uint8_t *d;
    size_t n;
    CURL *c = curl_easy_init();
    int bad = !c || !(e = curl_easy_escape(c, email, 0))
              || snprintf(rel, sizeof rel, "by-email/%s", e) >= (int)sizeof rel;

    curl_free(e);
    curl_easy_cleanup(c);
    if (bad)
        return "bad address";
    if (vks_get(rel, &d, &n))
        return "not found on keys.openpgp.org";
    bad = pgp_import(ffi, d, n, NULL, fp) || save_contact(fp);
    free(d);
    return bad ? "certificate rejected (fails algorithm policy)" : NULL;
}

static int cmd_lookup(const char *email)
{
    uint8_t fp[FP_LEN];
    const char *err;

    load_identity(0);
    if ((err = lookup_email(email, fp)))
        die(err);
    {
        char hex[FP_HEX_LEN + 1];
        fp_hex(fp, hex);
        printf("%s ", hex);
        print_who(fp);
        printf("\n");
    }
    return 0;
}

/* §7.2 steps 1-7 on the sender side: build -> sign -> encrypt -> frame -> persist.
 * The body is also kept in composed/<TO>-<ID> (the sender cannot decrypt its own SEND).
 * Returns NULL on success, else the reason. */
static const char *compose(const uint8_t to[FP_LEN], const char *text, char idhex[2 * ID_LEN + 1])
{
    struct header h = { .mtype = MT_SEND, .has_from = 1, .has_to = 1 };
    uint8_t *tbs = NULL, *ct = NULL, *pkt = NULL;
    size_t tbslen, ctlen, pktlen;
    char dir[4200], name[FP_HEX_LEN + 2 * ID_LEN + 2], fh[FP_HEX_LEN + 1];
    const char *err = NULL;

    memcpy(h.to, to, FP_LEN);
    memcpy(h.from, me, FP_LEN);
    if (ensure_contact(h.to))
        return "recipient certificate not available";
    if (random_bytes(h.id, ID_LEN)
        || tbs_send(h.id, h.to, (const uint8_t *)text, strlen(text), &tbs, &tbslen)
        || pgp_seal(ffi, me, h.to, tbs, tbslen, &ct, &ctlen)
        || pkt_encode(&h, ct, ctlen, &pkt, &pktlen))
        err = "could not build SEND";
    else if (pktlen > MAX_PACKET)
        err = "SEND too large";
    if (!err) {
        id_hex(h.id, idhex);
        fp_hex(h.to, fh);
        snprintf(name, sizeof name, "%s-%s", fh, idhex);
        path(dir, sizeof dir, "composed", NULL);
        if (write_file_atomic(dir, name, (const uint8_t *)text, strlen(text)))
            err = "cannot write composed";
    }
    if (!err) {
        path(dir, sizeof dir, "outbox", NULL);
        if (write_file_atomic(dir, idhex, pkt, pktlen))
            err = "cannot write outbox";
    }
    free(tbs);
    free(ct);
    free(pkt);
    return err;
}

static int cmd_send(const char *fphex, const char *text)
{
    uint8_t to[FP_LEN];
    char idhex[2 * ID_LEN + 1];
    const char *err;

    load_identity(1);
    if (hex_fp(fphex, to))
        die("fingerprint must be 40 hex digits");
    if ((err = compose(to, text, idhex)))
        die(err);
    printf("queued SEND %s\n", idhex);
    return 0;
}

/* ---- run: connection to the relay -------------------------------------------- */

struct sent { uint8_t id[ID_LEN]; time_t retry_at; };   /* retry_at 0 = sent, waiting */
static struct sent *sent;
static size_t nsent;

static struct sent *sent_find(const uint8_t id[ID_LEN])
{
    for (size_t i = 0; i < nsent; i++)
        if (!memcmp(sent[i].id, id, ID_LEN))
            return &sent[i];
    return NULL;
}

static int ssl_write_all(SSL *ssl, const uint8_t *d, size_t n)
{
    while (n) {
        int k;

        ERR_clear_error();
        k = SSL_write(ssl, d, (int)n);
        if (k <= 0)
            return -1;
        d += k;
        n -= (size_t)k;
    }
    return 0;
}

/* Send every outbox packet not yet sent on this connection (or due for retry). */
static int flush_outbox(SSL *ssl)
{
    char dir[4200], p[8400];
    struct dirent *de;
    time_t now = time(NULL);
    DIR *d;
    int r = 0;

    path(dir, sizeof dir, "outbox", NULL);
    if (!(d = opendir(dir)))
        return -1;
    while (r == 0 && (de = readdir(d))) {
        uint8_t id[ID_LEN], *pkt;
        size_t len;
        struct sent *s;

        if (hex_id(de->d_name, id))
            continue;
        s = sent_find(id);
        if (s && (s->retry_at == 0 || now < s->retry_at))
            continue;
        snprintf(p, sizeof p, "%s/%s", dir, de->d_name);
        if (read_file(p, MAX_PACKET, &pkt, &len))
            continue;
        r = ssl_write_all(ssl, pkt, len);
        free(pkt);
        if (r == 0) {
            fprintf(stderr, "smail: %s SEND %s to relay\n", s ? "resent" : "sent", de->d_name);
            if (!s) {
                struct sent *q = realloc(sent, (nsent + 1) * sizeof *sent);
                if (!q)
                    break;
                sent = q;
                s = &sent[nsent++];
                memcpy(s->id, id, ID_LEN);
            }
            s->retry_at = 0;
        }
    }
    closedir(d);
    return r;
}

static int send_ack(SSL *ssl, const uint8_t id[ID_LEN], const uint8_t sender[FP_LEN])
{
    struct header h = { .mtype = MT_SEND, .has_from = 1, .has_to = 1, .flags = FLAG_ACK };
    uint8_t *tbs = NULL, *sig = NULL, *pkt = NULL;
    size_t tbslen, siglen, pktlen;
    int r = -1;

    memcpy(h.id, id, ID_LEN);
    memcpy(h.from, me, FP_LEN);
    memcpy(h.to, sender, FP_LEN);
    if (!tbs_send_ack(id, sender, &tbs, &tbslen) && !pgp_sign(ffi, me, tbs, tbslen, &sig, &siglen)
        && !pkt_encode(&h, sig, siglen, &pkt, &pktlen))
        r = ssl_write_all(ssl, pkt, pktlen);
    if (r == 0) {
        char ih[2 * ID_LEN + 1];
        id_hex(id, ih);
        fprintf(stderr, "smail: sent SEND/ack %s to relay\n", ih);
    }
    free(tbs);
    free(sig);
    free(pkt);
    return r;
}

/* §7.2 recipient side. Returns -1 only on connection failure. */
static int on_send(SSL *ssl, const struct header *h, const uint8_t *pl, size_t plen)
{
    uint8_t *tbs = NULL, *body = NULL, id[ID_LEN], to[FP_LEN];
    size_t tbslen, bodylen;
    char dir[4200], p[8400], name[FP_HEX_LEN + 2 * ID_LEN + 2], fh[FP_HEX_LEN + 1], ih[2 * ID_LEN + 1];
    struct stat st;
    int r = 0;

    if (!h->has_from || !h->has_to || memcmp(h->to, me, FP_LEN))
        return 0;
    id_hex(h->id, ih);
    if (ensure_contact(h->from) || pgp_unseal(ffi, h->from, me, pl, plen, &tbs, &tbslen)
        || tbs_send_decode(tbs, tbslen, id, to, &body, &bodylen)
        || memcmp(id, h->id, ID_LEN) || memcmp(to, me, FP_LEN)) {
        fprintf(stderr, "smail: dropped SEND %s, failed verification\n", ih);
        goto out;
    }
    fp_hex(h->from, fh);
    printf("received SEND %s from ", ih);
    print_who(h->from);
    printf("\n");
    snprintf(name, sizeof name, "%s-%s", fh, ih);
    path(dir, sizeof dir, "inbox", NULL);
    snprintf(p, sizeof p, "%s/%s", dir, name);
    if (stat(p, &st) != 0) {                    /* new: persist before acknowledging */
        if (write_file_atomic(dir, name, body, bodylen))
            goto out;                           /* no SEND/ack: the relay will redeliver */
        printf("[");
        print_who(h->from);
        printf("] ");
        print_safe(body, bodylen);
        printf("\n");
    } else {
        printf("SEND %s already in inbox (duplicate)\n", ih);
    }
    fflush(stdout);
    r = send_ack(ssl, h->id, h->from);
out:
    free(tbs);
    free(body);
    return r;
}

/* §7.3 sender side: verify the signed SEND/ack, then move outbox -> sent. */
static void on_send_ack(const struct header *h, const uint8_t *sig, size_t siglen)
{
    char ih[2 * ID_LEN + 1], from[8400], to[8400], odir[4200], sdir[4200];
    uint8_t *pkt = NULL, *pl = NULL, *tbs = NULL;
    size_t len, plen, tbslen;
    struct header oh;

    if (!h->has_from || !h->has_to || memcmp(h->to, me, FP_LEN))
        return;
    id_hex(h->id, ih);
    path(odir, sizeof odir, "outbox", NULL);
    path(sdir, sizeof sdir, "sent", NULL);
    snprintf(from, sizeof from, "%s/%s", odir, ih);
    snprintf(to, sizeof to, "%s/%s", sdir, ih);
    if (read_file(from, MAX_PACKET, &pkt, &len))
        return;                                 /* unknown or already delivered */
    if (pkt_decode(pkt, len, &oh, &pl, &plen) || memcmp(oh.to, h->from, FP_LEN)
        || ensure_contact(h->from) || tbs_send_ack(h->id, me, &tbs, &tbslen)
        || pgp_verify(ffi, h->from, tbs, tbslen, sig, siglen)) {
        fprintf(stderr, "smail: ignored a SEND/ack that failed verification\n");
        goto out;
    }
    if (rename(from, to) == 0) {
        int dfd = open(sdir, O_RDONLY | O_DIRECTORY);
        if (dfd >= 0) {
            fsync(dfd);
            close(dfd);
        }
        printf("received SEND/ack %s from ", ih);
        print_who(h->from);
        printf("\n");
        fflush(stdout);
    }
out:
    free(pkt);
    free(pl);
    free(tbs);
}

static SSL *connect_relay(SSL_CTX *ctx, const char *host, const char *port)
{
    struct addrinfo hints = { .ai_socktype = SOCK_STREAM }, *res, *ai;
    SSL *ssl;
    int fd = -1, one = 1;

    if (getaddrinfo(host, port, &hints, &res))
        return NULL;
    for (ai = res; ai; ai = ai->ai_next) {
        if ((fd = socket(ai->ai_family, ai->ai_socktype | SOCK_CLOEXEC, ai->ai_protocol)) < 0)
            continue;
        if (connect(fd, ai->ai_addr, ai->ai_addrlen) == 0)
            break;
        close(fd);
        fd = -1;
    }
    freeaddrinfo(res);
    if (fd < 0)
        return NULL;
    setsockopt(fd, SOL_SOCKET, SO_KEEPALIVE, &one, sizeof one);
    if (!(ssl = SSL_new(ctx)) || !SSL_set1_host(ssl, host)
        || !SSL_set_tlsext_host_name(ssl, host) || !SSL_set_fd(ssl, fd)
        || SSL_connect(ssl) != 1) {
        ERR_print_errors_fp(stderr);
        if (ssl)
            SSL_free(ssl);
        close(fd);
        return NULL;
    }
    return ssl;
}

/* §7.1 client side. */
static int send_register(SSL *ssl)
{
    struct header h = { .mtype = MT_REGISTER, .has_from = 1 };
    uint8_t x[EXPORTER_LEN], *tbs = NULL, *sig = NULL, *cert = NULL, *reg = NULL, *pkt = NULL;
    size_t tbslen, siglen, certlen, reglen, pktlen;
    int r = -1;

    memcpy(h.from, me, FP_LEN);
    if (!random_bytes(h.id, ID_LEN) && !tls_exporter(ssl, x) && !tbs_register(x, &tbs, &tbslen)
        && !pgp_sign(ffi, me, tbs, tbslen, &sig, &siglen) && !pgp_export(ffi, me, &cert, &certlen)
        && !reg_encode(cert, certlen, sig, siglen, &reg, &reglen)
        && !pkt_encode(&h, reg, reglen, &pkt, &pktlen))
        r = ssl_write_all(ssl, pkt, pktlen);
    free(tbs);
    free(sig);
    free(cert);
    free(reg);
    free(pkt);
    return r;
}

/* One connection's lifetime. Returns when the connection ends. */
static void session(SSL *ssl)
{
    static uint8_t in[MAX_PACKET];
    size_t inlen = 0;
    int registered = 0, fd = SSL_get_fd(ssl);

    nsent = 0;                                  /* everything unacked is resent on this connection */
    if (send_register(ssl))
        return;
    for (;;) {
        long fl;
        int n;

        if (!SSL_pending(ssl)) {
            struct pollfd p = { .fd = fd, .events = POLLIN };
            int k = poll(&p, 1, 1000);
            if (k < 0 && errno != EINTR)
                return;
            if (k <= 0) {
                if (registered && flush_outbox(ssl))
                    return;
                continue;
            }
        }
        ERR_clear_error();
        if ((n = SSL_read(ssl, in + inlen, sizeof in - inlen)) <= 0)
            return;
        inlen += (size_t)n;
        while ((fl = frame_len(in, inlen)) != 0) {
            struct header h;
            uint8_t *pl;
            size_t plen;

            if (fl < 0 || pkt_decode(in, (size_t)fl, &h, &pl, &plen))
                return;                         /* malformed stream from relay: reconnect */
            if (h.mtype == MT_REGISTER) {
                if (h.rcode != RC_SUCCESS)
                    die("relay rejected registration");
                registered = 1;
                fprintf(stderr, "smail: connected\n");
                if (flush_outbox(ssl)) {
                    free(pl);
                    return;
                }
            } else if (h.rcode == RC_FAILURE) {
                struct sent *s = sent_find(h.id);
                if (s)
                    s->retry_at = time(NULL) + RETRY_SECS;
                fprintf(stderr, "smail: relay refused a SEND (mailbox full), will retry\n");
            } else if (h.flags & FLAG_ACK) {
                on_send_ack(&h, pl, plen);
            } else if (on_send(ssl, &h, pl, plen)) {
                free(pl);
                return;
            }
            free(pl);
            memmove(in, in + fl, inlen - (size_t)fl);
            inlen -= (size_t)fl;
        }
    }
}

/* The identity must be loaded and unlocked. */
static _Noreturn void run(const char *host, const char *port, const char *ca)
{
    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    int backoff = 1;

    if (!ctx || !SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION)
        || !SSL_CTX_set_max_proto_version(ctx, TLS1_3_VERSION)
        || (ca ? SSL_CTX_load_verify_locations(ctx, ca, NULL) : SSL_CTX_set_default_verify_paths(ctx)) != 1)
        die("TLS setup failed");
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
    SSL_CTX_set_options(ctx, SSL_OP_NO_TICKET);
    for (;;) {
        SSL *ssl = connect_relay(ctx, host, port);
        if (ssl) {
            backoff = 1;
            session(ssl);
            close(SSL_get_fd(ssl));
            SSL_free(ssl);
            fprintf(stderr, "smail: disconnected\n");
        }
        sleep((unsigned)backoff);
        if (backoff < MAX_BACKOFF)
            backoff *= 2;
    }
}

/* ---- ui: terminal menu over run, send and the mailbox ------------------------ */

static pid_t runner;                            /* background run(), 0 if not running */

/* Read one line from stdin. Returns -1 on EOF or an over-long line. */
static int ui_line(const char *prompt, char *buf, size_t n)
{
    printf("%s", prompt);
    fflush(stdout);
    if (!fgets(buf, (int)n, stdin))
        return -1;
    if (!strchr(buf, '\n') && !feof(stdin)) {
        int c;
        while ((c = getchar()) != '\n' && c != EOF)
            ;
        printf("line too long\n");
        return -1;
    }
    buf[strcspn(buf, "\n")] = '\0';
    return 0;
}

static void ui_wait(void)
{
    char b[8];
    ui_line("[Enter]", b, sizeof b);
}

/* E-mail address in fp's User ID ("Name <addr>" or "addr"), from the keyring or contacts/
 * only: no network. */
static int contact_email(const uint8_t fp[FP_LEN], char *out, size_t n)
{
    char p[4200], hex[FP_HEX_LEN + 1], *uid, *a, *b;
    uint8_t *d;
    size_t len;

    if (!pgp_have(ffi, fp)) {
        fp_hex(fp, hex);
        path(p, sizeof p, "contacts", hex);
        if (read_file(p, MAX_DL, &d, &len))
            return -1;
        pgp_import(ffi, d, len, fp, NULL);
        free(d);
    }
    if (!(uid = pgp_userid(ffi, fp)))
        return -1;
    a = strrchr(uid, '<');
    if (a && (b = strchr(a, '>'))) {
        *b = '\0';
        a++;
    } else {
        a = uid;
    }
    snprintf(out, n, "%s", a);
    free(uid);
    for (char *c = out; *c; c++)
        *c = (char)tolower((unsigned char)*c);
    return strchr(out, '@') ? 0 : -1;
}

/* e-mail address -> fingerprint: contacts/ first, then keys.openpgp.org. */
static const char *resolve(const char *email, uint8_t fp[FP_LEN])
{
    char dir[4200], addr[256];
    struct dirent *de;
    uint8_t f[FP_LEN];
    int found = 0;
    DIR *d;

    path(dir, sizeof dir, "contacts", NULL);
    if ((d = opendir(dir))) {
        while ((de = readdir(d)))
            if (!hex_fp(de->d_name, f) && !contact_email(f, addr, sizeof addr)
                && !strcasecmp(addr, email)) {
                if (found && memcmp(fp, f, FP_LEN)) {
                    closedir(d);
                    return "several keys for this address; use 'smail send <fingerprint>'";
                }
                memcpy(fp, f, FP_LEN);
                found = 1;
            }
        closedir(d);
    }
    return found ? NULL : lookup_email(email, fp);
}

/* One SEND in the mailbox: inbox/<FROM>-<ID> (in) or composed/<TO>-<ID> (out). */
struct item {
    uint8_t fp[FP_LEN];
    char    id[2 * ID_LEN + 1], key[256];       /* key: e-mail, or fingerprint if none */
    int     out;
    time_t  t;
};

static int item_cmp(const void *a, const void *b)
{
    const struct item *x = a, *y = b;
    return (x->t > y->t) - (x->t < y->t);
}

/* All SENDs, oldest first. */
static size_t mailbox(struct item **items)
{
    const char *dirs[] = { "inbox", "composed" };
    struct item *v = NULL;
    size_t n = 0;

    for (int out = 0; out < 2; out++) {
        char dir[4200], p[8400];
        struct dirent *de;
        struct stat st;
        DIR *d;

        path(dir, sizeof dir, dirs[out], NULL);
        if (!(d = opendir(dir)))
            continue;
        while ((de = readdir(d))) {
            struct item it = { .out = out };
            char fh[FP_HEX_LEN + 1];
            uint8_t id[ID_LEN];
            struct item *q;

            if (strlen(de->d_name) != FP_HEX_LEN + 1 + 2 * ID_LEN || de->d_name[FP_HEX_LEN] != '-')
                continue;
            memcpy(fh, de->d_name, FP_HEX_LEN);
            fh[FP_HEX_LEN] = '\0';
            snprintf(it.id, sizeof it.id, "%s", de->d_name + FP_HEX_LEN + 1);
            snprintf(p, sizeof p, "%s/%s", dir, de->d_name);
            if (hex_fp(fh, it.fp) || hex_id(it.id, id) || stat(p, &st)
                || !(q = realloc(v, (n + 1) * sizeof *v)))
                continue;
            it.t = st.st_mtime;
            if (contact_email(it.fp, it.key, sizeof it.key))
                snprintf(it.key, sizeof it.key, "%s", fh);
            v = q;
            v[n++] = it;
        }
        closedir(d);
    }
    if (n)
        qsort(v, n, sizeof *v, item_cmp);
    *items = v;
    return n;
}

/* Print the name of a conversation: its e-mail address (from a certificate, so untrusted);
 * fingerprints stay hidden. */
static void print_label(const char *key)
{
    if (strchr(key, '@'))
        print_safe((const uint8_t *)key, strlen(key));
    else
        printf("(no e-mail address)");
}

/* Print text wrapped to width columns, every line indented. */
static void print_wrapped(const uint8_t *s, size_t n, int indent, int width)
{
    size_t i = 0;

    while (i < n) {
        size_t j = i;
        int cols = 0;

        size_t sp = 0;                          /* end of the last word that fits */

        while (j < n && s[j] != '\n' && cols < width) {
            j++;
            while (j < n && (s[j] & 0xC0) == 0x80)     /* keep UTF-8 sequences whole */
                j++;
            cols++;
            if (j < n && s[j] == ' ')
                sp = j;
        }
        if (j < n && s[j] != '\n' && s[j] != ' ' && sp)
            j = sp;                             /* break between words */
        printf("%*s", indent, "");
        print_safe(s + i, j - i);
        printf("\n");
        i = j < n && (s[j] == '\n' || s[j] == ' ') ? j + 1 : j;
    }
}

/* One conversation, messenger style: received on the left, sent on the right. */
static void conversation(const struct item *v, size_t n, const char *key, int cols)
{
    int width = cols * 2 / 3, indent = cols - width;

    for (size_t i = 0; i < n; i++) {
        char p[8400], fh[FP_HEX_LEN + 1], when[32];
        uint8_t *body;
        size_t len;
        struct stat st;

        if (strcmp(v[i].key, key))
            continue;
        fp_hex(v[i].fp, fh);
        snprintf(p, sizeof p, "%s/%s/%s-%s", home, v[i].out ? "composed" : "inbox", fh, v[i].id);
        if (read_file(p, MAX_PACKET, &body, &len))
            continue;
        strftime(when, sizeof when, "%d %b %H:%M", localtime(&v[i].t));
        if (v[i].out) {
            path(p, sizeof p, "sent", v[i].id);
            printf("%*s%s  %s\n", indent, "", when, stat(p, &st) == 0 ? "delivered" : "pending");
        } else {
            printf("%s\n", when);
        }
        print_wrapped(body, len, v[i].out ? indent : 0, width);
        printf("\n");
        free(body);
    }
}

static int term_cols(void)
{
    struct winsize w;
    return ioctl(STDOUT_FILENO, TIOCGWINSZ, &w) == 0 && w.ws_col >= 20 ? w.ws_col : 80;
}

static int runner_alive(void)
{
    if (runner && waitpid(runner, NULL, WNOHANG) == runner)
        runner = 0;
    return runner != 0;
}

/* Start run() in a child process (the identity is already unlocked), logging to run.log. */
static void runner_start(const char *host, const char *port, const char *ca)
{
    char p[4200];
    int fd;

    path(p, sizeof p, "run.log", NULL);
    fflush(NULL);
    if ((runner = fork()) != 0) {
        if (runner < 0)
            runner = 0;
        return;
    }
    if ((fd = open(p, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600)) < 0
        || dup2(fd, STDOUT_FILENO) < 0 || dup2(fd, STDERR_FILENO) < 0)
        _exit(1);
    setvbuf(stdout, NULL, _IOLBF, 0);
    run(host, port, ca);
}

static void runner_stop(void)
{
    if (runner_alive()) {
        kill(runner, SIGTERM);
        waitpid(runner, NULL, 0);
        runner = 0;
    }
}

/* Header line: is run() going, and its last log line. */
static void print_run_status(void)
{
    char p[4200], last[256] = "", line[256];
    FILE *f;

    if (!runner_alive()) {
        printf("run: stopped\n");
        return;
    }
    path(p, sizeof p, "run.log", NULL);
    if ((f = fopen(p, "r"))) {
        while (fgets(line, sizeof line, f))
            memcpy(last, line, sizeof line);
        fclose(f);
    }
    last[strcspn(last, "\n")] = '\0';
    printf("run: started, last: ");
    print_safe((const uint8_t *)last, strlen(last));
    printf("\n");
}

static void ui_send_to(const uint8_t to[FP_LEN])
{
    char text[4096], idhex[2 * ID_LEN + 1];
    const char *err;

    if (ui_line("text: ", text, sizeof text) || !*text)
        return;
    if ((err = compose(to, text, idhex)))
        printf("not sent: %s\n", err);
    else
        printf("queued SEND %s%s\n", idhex, runner_alive() ? "" : " (start run to deliver)");
}

static void ui_send(void)
{
    char to[256];
    uint8_t fp[FP_LEN];
    const char *err;

    printf("\033[H\033[2J── send ──\n\n");
    if (ui_line("to (e-mail): ", to, sizeof to) || !*to)
        return;
    if ((err = resolve(to, fp)))
        printf("%s\n", err);
    else
        ui_send_to(fp);
    ui_wait();
}

/* List conversations (newest first); open one; reply from it. */
static void ui_mailbox(void)
{
    for (;;) {
        char in[16], key[256];
        struct item *v;
        size_t n = mailbox(&v), nk = 0;
        const char **keys = calloc(n + 1, sizeof *keys);
        long sel;

        printf("\033[H\033[2J── mailbox ──\n\n");
        for (size_t i = n; keys && i-- > 0;) {
            size_t k = 0;
            while (k < nk && strcmp(keys[k], v[i].key))
                k++;
            if (k == nk) {
                keys[nk++] = v[i].key;
                printf(" %zu) ", nk);
                print_label(v[i].key);
                printf("\n");
            }
        }
        if (!nk)
            printf(" (empty)\n");
        sel = ui_line("\nconversation (empty = back): ", in, sizeof in) || !*in ? 0 : strtol(in, NULL, 10);
        if (sel >= 1 && (size_t)sel <= nk)
            snprintf(key, sizeof key, "%s", keys[sel - 1]);
        free(keys);
        free(v);
        if (sel < 1 || (size_t)sel > nk)
            return;

        for (;;) {
            const struct item *to = NULL;

            n = mailbox(&v);
            printf("\033[H\033[2J── ");
            print_label(key);
            printf(" ──\n\n");
            conversation(v, n, key, term_cols());
            for (size_t i = 0; i < n; i++)      /* reply to the latest key that wrote to us */
                if (!strcmp(v[i].key, key) && (!to || !v[i].out || to->out))
                    to = &v[i];
            if (ui_line("r = reply, Enter = refresh, b = back: ", in, sizeof in) || !strcmp(in, "b")) {
                free(v);
                break;
            }
            if (!strcmp(in, "r") && to)
                ui_send_to(to->fp);
            free(v);
        }
    }
}

static int cmd_ui(const char *host, const char *port, const char *ca)
{
    char in[16], addr[256];

    load_identity(1);
    if (contact_email(me, addr, sizeof addr))
        addr[0] = '\0';
    for (;;) {
        printf("\033[H\033[2Jsmail — ");
        print_label(addr);
        printf("\n");
        print_run_status();
        printf("\n 1) run      %s\n 2) send\n 3) mailbox\n q) quit\n\n",
               runner_alive() ? "stop" : "start");
        if (ui_line("> ", in, sizeof in) || !strcmp(in, "q"))
            break;
        if (!strcmp(in, "1")) {
            if (runner_alive())
                runner_stop();
            else
                runner_start(host, port, ca);
        } else if (!strcmp(in, "2")) {
            ui_send();
        } else if (!strcmp(in, "3")) {
            ui_mailbox();
        }
    }
    runner_stop();
    return 0;
}

int main(int argc, char **argv)
{
    const char *cmd = argc > 1 ? argv[1] : "";

    signal(SIGPIPE, SIG_IGN);
    setup_home();
    if (wire_init() || pgp_ffi(&ffi) || curl_global_init(CURL_GLOBAL_DEFAULT))
        die("init failed");
    if (!strcmp(cmd, "lookup") && argc == 3)
        return cmd_lookup(argv[2]);
    if (!strcmp(cmd, "send") && argc == 4)
        return cmd_send(argv[2], argv[3]);
    if (!strcmp(cmd, "run") && (argc == 4 || argc == 5)) {
        load_identity(1);
        run(argv[2], argv[3], argc == 5 ? argv[4] : NULL);
    }
    if (!strcmp(cmd, "ui") && (argc == 4 || argc == 5))
        return cmd_ui(argv[2], argv[3], argc == 5 ? argv[4] : NULL);
    fprintf(stderr,
            "usage: smail lookup <email>\n"
            "       smail send <fingerprint> <text>\n"
            "       smail run <host> <port> [ca.pem]\n"
            "       smail ui <host> <port> [ca.pem]\n");
    return 2;
}
