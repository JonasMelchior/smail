/* smail relay — see design.md §7–§9.
 *
 * Single-threaded poll() loop, non-blocking TLS 1.3. Holds each SEND in memory only, until
 * the matching end-to-end SEND/ack passes through. Never sees plaintext.
 *
 * usage: smail-relay <port> <cert.pem> <key.pem> [global-cap-MiB]
 */
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include "smail.h"

#define MAX_CONNS       1024
#define FD_RESERVE      16                      /* stdio, listener, OpenSSL, slack */
#define MAILBOX_MAX     (3u * 1024 * 1024)      /* 3 MiB per mailbox */
#define OUTBUF_MAX      (MAILBOX_MAX + 2 * MAX_PACKET)
#define REGISTER_WINDOW 30                      /* seconds to complete TLS + REGISTER */

struct conn {
    int      fd;
    SSL     *ssl;
    int      tls_up, registered, dead, close_after_flush;
    time_t   deadline;                          /* for unregistered connections */
    uint8_t  fp[FP_LEN];
    uint8_t *in;  size_t inlen;                 /* in: MAX_PACKET bytes */
    uint8_t *out; size_t outlen, outcap;
};

struct entry {
    struct entry *next;
    uint8_t  from[FP_LEN], id[ID_LEN];
    int      ack;
    size_t   len;
    uint8_t  data[];                            /* the DER Packet, forwarded verbatim */
};

struct mailbox {
    struct mailbox *next;
    uint8_t  fp[FP_LEN];
    struct entry *head;
    size_t   bytes;
};

static struct conn    conns[MAX_CONNS];
static struct pollfd  pfds[MAX_CONNS + 1];
static int            slot[MAX_CONNS + 1];  /* pfds[j] -> conns index, -1 = listener */
static int            max_conns;
static struct mailbox *mailboxes;
static size_t global_bytes, global_max;
static SSL_CTX *ctx;

static void logf_fp(const char *what, const uint8_t fp[FP_LEN])
{
    char hex[FP_HEX_LEN + 1];
    fp_hex(fp, hex);
    fprintf(stderr, "relay: %s %s\n", what, hex);
}

static void log_pkt(const char *what, const struct header *h)
{
    char id[2 * ID_LEN + 1], from[FP_HEX_LEN + 1], to[FP_HEX_LEN + 1];
    id_hex(h->id, id);
    fp_hex(h->from, from);
    fp_hex(h->to, to);
    fprintf(stderr, "relay: %s %s %s -> %s\n", what, id, from, to);
}

/* ---- mailboxes -------------------------------------------------------------- */

static struct mailbox *mb_get(const uint8_t fp[FP_LEN], int create)
{
    struct mailbox *m;

    for (m = mailboxes; m; m = m->next)
        if (!memcmp(m->fp, fp, FP_LEN))
            return m;
    if (!create || !(m = calloc(1, sizeof *m)))
        return NULL;
    memcpy(m->fp, fp, FP_LEN);
    m->next = mailboxes;
    mailboxes = m;
    return m;
}

static void mb_drop_if_empty(struct mailbox *m)
{
    struct mailbox **pp;

    if (m->head)
        return;
    for (pp = &mailboxes; *pp; pp = &(*pp)->next)
        if (*pp == m) {
            *pp = m->next;
            free(m);
            return;
        }
}

static void entry_unlink(struct mailbox *m, struct entry **pp)
{
    struct entry *e = *pp;
    *pp = e->next;
    m->bytes -= e->len;
    global_bytes -= e->len;
    free(e);
}

/* Find a stored SEND (not SEND/ack) by (from, id). */
static struct entry **mb_find(struct mailbox *m, const uint8_t from[FP_LEN],
                              const uint8_t id[ID_LEN])
{
    for (struct entry **pp = &m->head; *pp; pp = &(*pp)->next)
        if (!(*pp)->ack && !memcmp((*pp)->from, from, FP_LEN) && !memcmp((*pp)->id, id, ID_LEN))
            return pp;
    return NULL;
}

/* Append to a mailbox. A SEND replaces an earlier copy with the same (from, id) and is
 * subject to the mailbox quota; SEND/acks are bounded by the SENDs they clear. */
static struct entry *mb_put(struct mailbox *m, const struct header *h, const uint8_t *pkt,
                            size_t len)
{
    struct entry *e, **pp;
    int ack = (h->flags & FLAG_ACK) != 0;

    if (!ack && (pp = mb_find(m, h->from, h->id)))
        entry_unlink(m, pp);
    if ((!ack && m->bytes + len > MAILBOX_MAX) || global_bytes + len > global_max)
        return NULL;
    if (!(e = malloc(sizeof *e + len)))
        return NULL;
    memcpy(e->from, h->from, FP_LEN);
    memcpy(e->id, h->id, ID_LEN);
    e->ack = ack;
    e->len = len;
    memcpy(e->data, pkt, len);
    e->next = NULL;
    for (pp = &m->head; *pp; pp = &(*pp)->next)
        ;
    *pp = e;
    m->bytes += len;
    global_bytes += len;
    return e;
}

/* ---- connections ------------------------------------------------------------ */

static struct conn *conn_by_fp(const uint8_t fp[FP_LEN])
{
    for (int i = 0; i < MAX_CONNS; i++)
        if (conns[i].fd >= 0 && conns[i].registered && !conns[i].dead
            && !memcmp(conns[i].fp, fp, FP_LEN))
            return &conns[i];
    return NULL;
}

static int queue_out(struct conn *c, const uint8_t *data, size_t len)
{
    if (c->outlen + len > OUTBUF_MAX) {
        c->dead = 1;                            /* peer is not reading; drop it */
        return -1;
    }
    if (c->outlen + len > c->outcap) {
        size_t cap = c->outcap ? c->outcap : 4096;
        uint8_t *p;
        while (cap < c->outlen + len)
            cap *= 2;
        if (!(p = realloc(c->out, cap))) {
            c->dead = 1;
            return -1;
        }
        c->out = p;
        c->outcap = cap;
    }
    memcpy(c->out + c->outlen, data, len);
    c->outlen += len;
    return 0;
}

static void reply(struct conn *c, int mtype, const uint8_t id[ID_LEN], int rcode)
{
    struct header h = { .mtype = mtype, .rcode = rcode };
    uint8_t *pkt;
    size_t len;

    memcpy(h.id, id, ID_LEN);
    if (pkt_encode(&h, NULL, 0, &pkt, &len) == 0) {
        queue_out(c, pkt, len);
        free(pkt);
    }
}

/* Write everything in m to c. A SEND stays until its SEND/ack passes; SEND/acks go now. */
static void deliver(struct mailbox *m, struct conn *c)
{
    struct entry **pp = &m->head;
    size_t n = 0;

    for (struct entry *e = m->head; e; e = e->next)
        n++;
    fprintf(stderr, "relay: delivering %zu waiting packet(s)\n", n);
    while (*pp) {
        if (queue_out(c, (*pp)->data, (*pp)->len))
            return;
        if ((*pp)->ack)
            entry_unlink(m, pp);
        else
            pp = &(*pp)->next;
    }
    mb_drop_if_empty(m);
}

static void conn_free(struct conn *c)
{
    if (c->ssl)
        SSL_free(c->ssl);
    if (c->fd >= 0)
        close(c->fd);
    free(c->in);
    free(c->out);
    memset(c, 0, sizeof *c);
    c->fd = -1;
}

/* ---- protocol --------------------------------------------------------------- */

/* §7.1: cert's primary fingerprint == header.from, policy, signature over
 * DER(Tbs{register: exporter}). */
static int check_register(struct conn *c, const struct header *h, const uint8_t *pl, size_t plen)
{
    uint8_t *cert = NULL, *sig = NULL, *tbs = NULL, x[EXPORTER_LEN];
    size_t certlen, siglen, tbslen;
    pgp_t ffi = NULL;
    int r = -1;

    if (!h->has_from || h->has_to || h->flags || h->rcode
        || reg_decode(pl, plen, &cert, &certlen, &sig, &siglen))
        return -1;
    if (tls_exporter(c->ssl, x) || tbs_register(x, &tbs, &tbslen) || pgp_ffi(&ffi)
        || pgp_import(ffi, cert, certlen, h->from, NULL)    /* fp(cert) must equal from */
        || pgp_verify(ffi, h->from, tbs, tbslen, sig, siglen))
        goto out;
    r = 0;
out:
    pgp_free(ffi);
    free(cert);
    free(sig);
    free(tbs);
    return r;
}

static void on_register(struct conn *c, const struct header *h, const uint8_t *pl, size_t plen)
{
    struct conn *old;
    struct mailbox *m;

    if (c->registered || check_register(c, h, pl, plen)) {
        fprintf(stderr, "relay: registration rejected\n");
        reply(c, MT_REGISTER, h->id, RC_FAILURE);
        c->close_after_flush = 1;
        return;
    }
    if ((old = conn_by_fp(h->from)))            /* one connection per identity (v1) */
        old->dead = 1;
    memcpy(c->fp, h->from, FP_LEN);
    c->registered = 1;
    logf_fp("registered", c->fp);
    reply(c, MT_REGISTER, h->id, RC_SUCCESS);
    if ((m = mb_get(c->fp, 0)))
        deliver(m, c);
}

static void on_send(struct conn *c, const struct header *h, const uint8_t *pkt, size_t len)
{
    struct mailbox *dst, *mine;
    struct entry **pp, *e;
    struct conn *peer;

    if (!c->registered || !h->has_from || !h->has_to || h->rcode
        || memcmp(h->from, c->fp, FP_LEN)) {
        if (c->registered)
            logf_fp("protocol violation, closing", c->fp);
        else
            fprintf(stderr, "relay: protocol violation, closing\n");
        c->dead = 1;                            /* protocol violation */
        return;
    }
    if (h->flags & FLAG_ACK) {
        /* SEND/ack from c (B) for a SEND (from=h->to, id) in B's mailbox. Only SEND/acks
         * that clear a stored SEND are forwarded. */
        if (!(mine = mb_get(c->fp, 0)) || !(pp = mb_find(mine, h->to, h->id))) {
            log_pkt("SEND/ack ignored (no such SEND)", h);
            return;
        }
        entry_unlink(mine, pp);
        mb_drop_if_empty(mine);
    }
    if (!(dst = mb_get(h->to, 1)) || !(e = mb_put(dst, h, pkt, len))) {
        if (dst)
            mb_drop_if_empty(dst);
        if (!(h->flags & FLAG_ACK))
            reply(c, MT_SEND, h->id, RC_FAILURE);   /* mailbox full: sender retries later */
        log_pkt(h->flags & FLAG_ACK ? "SEND/ack dropped (relay full)"
                                    : "SEND refused (mailbox full)", h);
        return;
    }
    if ((peer = conn_by_fp(h->to)) && queue_out(peer, pkt, len) == 0) {
        log_pkt(e->ack ? "SEND/ack forwarded, SEND cleared" : "SEND stored, forwarded", h);
        if (e->ack) {
            for (pp = &dst->head; *pp != e; pp = &(*pp)->next)
                ;
            entry_unlink(dst, pp);              /* SEND/acks are not kept once written */
        }
    } else {
        log_pkt(e->ack ? "SEND/ack stored, SEND cleared" : "SEND stored, recipient offline", h);
    }
    mb_drop_if_empty(dst);
}

static void on_frame(struct conn *c, const uint8_t *pkt, size_t len)
{
    struct header h;
    uint8_t *pl = NULL;
    size_t plen;

    if (pkt_decode(pkt, len, &h, &pl, &plen)) {
        c->dead = 1;
        return;
    }
    if (h.mtype == MT_REGISTER)
        on_register(c, &h, pl, plen);
    else
        on_send(c, &h, pkt, len);
    free(pl);
}

/* ---- I/O -------------------------------------------------------------------- */

static void do_read(struct conn *c)
{
    for (;;) {
        long fl;
        int n;

        if (c->inlen == MAX_PACKET) {           /* cannot happen: frames are <= MAX_PACKET */
            c->dead = 1;
            return;
        }
        ERR_clear_error();                      /* SSL_get_error reads the thread's queue */
        n = SSL_read(c->ssl, c->in + c->inlen, MAX_PACKET - c->inlen);
        if (n <= 0) {
            int e = SSL_get_error(c->ssl, n);
            if (e != SSL_ERROR_WANT_READ && e != SSL_ERROR_WANT_WRITE)
                c->dead = 1;
            return;
        }
        c->inlen += (size_t)n;
        while (!c->dead && !c->close_after_flush && (fl = frame_len(c->in, c->inlen)) != 0) {
            if (fl < 0) {
                c->dead = 1;
                return;
            }
            on_frame(c, c->in, (size_t)fl);
            memmove(c->in, c->in + fl, c->inlen - (size_t)fl);
            c->inlen -= (size_t)fl;
        }
        if (c->dead || c->close_after_flush)
            return;
    }
}

static void do_write(struct conn *c)
{
    while (c->outlen) {
        int n;

        ERR_clear_error();
        n = SSL_write(c->ssl, c->out, c->outlen > INT32_MAX ? INT32_MAX : (int)c->outlen);
        if (n <= 0) {
            int e = SSL_get_error(c->ssl, n);
            if (e != SSL_ERROR_WANT_READ && e != SSL_ERROR_WANT_WRITE)
                c->dead = 1;
            return;
        }
        memmove(c->out, c->out + n, c->outlen - (size_t)n);
        c->outlen -= (size_t)n;
    }
    if (c->close_after_flush)
        c->dead = 1;
}

static void do_io(struct conn *c)
{
    if (!c->tls_up) {
        int n;

        ERR_clear_error();
        n = SSL_accept(c->ssl);
        if (n != 1) {
            int e = SSL_get_error(c->ssl, n);
            if (e != SSL_ERROR_WANT_READ && e != SSL_ERROR_WANT_WRITE)
                c->dead = 1;
            return;
        }
        c->tls_up = 1;
    }
    do_read(c);
    if (!c->dead)
        do_write(c);
}

static void accept_one(int lfd)
{
    struct conn *c = NULL;
    int fd, one = 1;

    if ((fd = accept4(lfd, NULL, NULL, SOCK_NONBLOCK | SOCK_CLOEXEC)) < 0)
        return;
    for (int i = 0; i < MAX_CONNS; i++)
        if (conns[i].fd < 0) {
            c = &conns[i];
            break;
        }
    if (!c) {
        close(fd);
        return;
    }
    setsockopt(fd, SOL_SOCKET, SO_KEEPALIVE, &one, sizeof one);
    c->fd = fd;
    c->deadline = time(NULL) + REGISTER_WINDOW;
    if (!(c->in = malloc(MAX_PACKET)) || !(c->ssl = SSL_new(ctx)) || !SSL_set_fd(c->ssl, fd)) {
        conn_free(c);
        return;
    }
    SSL_set_accept_state(c->ssl);
}

static int listen_on(int port)
{
    struct sockaddr_in6 a = { .sin6_family = AF_INET6, .sin6_port = htons((uint16_t)port),
                              .sin6_addr = IN6ADDR_ANY_INIT };
    int fd = socket(AF_INET6, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0), on = 1, off = 0;

    if (fd < 0 || setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &on, sizeof on)
        || setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &off, sizeof off)
        || bind(fd, (struct sockaddr *)&a, sizeof a) || listen(fd, 64))
        return -1;
    return fd;
}

/* Fit the connection cap to the descriptor limit: raise the soft limit as far as needed and
 * allowed, then never hold more connections than descriptors remain. */
static int fit_fd_limit(void)
{
    struct rlimit rl;
    rlim_t want = MAX_CONNS + FD_RESERVE;

    if (getrlimit(RLIMIT_NOFILE, &rl))
        return -1;
    if (rl.rlim_cur < want) {
        rl.rlim_cur = rl.rlim_max < want ? rl.rlim_max : want;
        if (setrlimit(RLIMIT_NOFILE, &rl))
            return -1;
    }
    max_conns = rl.rlim_cur < want ? (int)rl.rlim_cur - FD_RESERVE : MAX_CONNS;
    return max_conns > 0 ? 0 : -1;
}

static SSL_CTX *make_ctx(const char *cert, const char *key)
{
    SSL_CTX *x = SSL_CTX_new(TLS_server_method());

    if (!x || !SSL_CTX_set_min_proto_version(x, TLS1_3_VERSION)
        || !SSL_CTX_set_max_proto_version(x, TLS1_3_VERSION)
        || SSL_CTX_use_certificate_chain_file(x, cert) != 1
        || SSL_CTX_use_PrivateKey_file(x, key, SSL_FILETYPE_PEM) != 1
        || SSL_CTX_check_private_key(x) != 1)
        return NULL;
    SSL_CTX_set_options(x, SSL_OP_NO_TICKET);
    SSL_CTX_set_num_tickets(x, 0);
    SSL_CTX_set_max_early_data(x, 0);
    SSL_CTX_set_session_cache_mode(x, SSL_SESS_CACHE_OFF);
    SSL_CTX_set_mode(x, SSL_MODE_ENABLE_PARTIAL_WRITE | SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER);
    return x;
}

int main(int argc, char **argv)
{
    int lfd, port;

    if (argc < 4 || argc > 5 || (port = atoi(argv[1])) <= 0 || port > 65535) {
        fprintf(stderr, "usage: %s <port> <cert.pem> <key.pem> [global-cap-MiB]\n", argv[0]);
        return 2;
    }
    global_max = (size_t)(argc == 5 ? atol(argv[4]) : 256) * 1024 * 1024;
    signal(SIGPIPE, SIG_IGN);
    if (wire_init() || !(ctx = make_ctx(argv[2], argv[3]))) {
        ERR_print_errors_fp(stderr);
        fprintf(stderr, "relay: init failed\n");
        return 1;
    }
    if (fit_fd_limit()) {
        fprintf(stderr, "relay: open-file limit too low\n");
        return 1;
    }
    if ((lfd = listen_on(port)) < 0) {
        perror("relay: listen");
        return 1;
    }
    for (int i = 0; i < MAX_CONNS; i++)
        conns[i].fd = -1;
    fprintf(stderr, "relay: listening on port %d (max %d connections)\n", port, max_conns);

    for (;;) {
        time_t now = time(NULL);

        int n = 0;

        /* Poll only open descriptors; poll() rejects nfds above the descriptor limit. */
        for (int i = 0; i < MAX_CONNS; i++) {
            struct conn *c = &conns[i];
            if (c->fd < 0)
                continue;
            pfds[n] = (struct pollfd){ .fd = c->fd, .events = POLLIN };
            if (c->outlen || (c->ssl && SSL_want_write(c->ssl)))
                pfds[n].events |= POLLOUT;
            slot[n++] = i;
        }
        if (n < max_conns) {                    /* when full, leave new clients in the backlog */
            pfds[n] = (struct pollfd){ .fd = lfd, .events = POLLIN };
            slot[n++] = -1;
        }
        if (poll(pfds, (nfds_t)n, 1000) < 0) {
            if (errno == EINTR)
                continue;
            perror("relay: poll");
            return 1;
        }
        for (int j = 0; j < n; j++) {
            if (slot[j] < 0) {
                if (pfds[j].revents & POLLIN)
                    accept_one(lfd);
            } else if (pfds[j].revents && !conns[slot[j]].dead) {
                do_io(&conns[slot[j]]);
            }
        }
        for (int i = 0; i < MAX_CONNS; i++)
            if (conns[i].fd >= 0 && !conns[i].registered && now > conns[i].deadline)
                conns[i].dead = 1;
        /* Flush anything queued for other connections during this pass, then reap. */
        for (int i = 0; i < MAX_CONNS; i++) {
            struct conn *c = &conns[i];
            if (c->fd >= 0 && c->tls_up && !c->dead && c->outlen)
                do_write(c);
            if (c->fd >= 0 && c->dead) {
                if (c->registered)
                    logf_fp("disconnected", c->fp);
                conn_free(c);
            }
        }
    }
}
