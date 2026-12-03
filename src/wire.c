/* smail — wire format: ASN.1 DER (libtasn1) and stream framing. See design.md §4, §6. */
#include <limits.h>
#include <stdlib.h>
#include <string.h>
#include <libtasn1.h>
#include "smail.h"

extern const asn1_static_node smail_asn1_tab[];   /* generated from smail.asn */
static asn1_node defs;

int wire_init(void)
{
    char err[ASN1_MAX_ERROR_DESCRIPTION_SIZE];
    return asn1_array2tree(smail_asn1_tab, &defs, err) == ASN1_SUCCESS ? 0 : -1;
}

/* A frame is one DER SEQUENCE. Only definite, minimally encoded lengths are accepted. */
long frame_len(const uint8_t *b, size_t n)
{
    size_t len, hl;

    if (n < 2)
        return 0;
    if (b[0] != 0x30)
        return -1;
    if (b[1] < 0x80) {
        len = b[1];
        hl = 2;
    } else {
        size_t k = b[1] & 0x7f;
        if (k < 1 || k > 3)
            return -1;
        if (n < 2 + k)
            return 0;
        if (b[2] == 0)
            return -1;                      /* leading zero: not minimal */
        len = 0;
        for (size_t i = 0; i < k; i++)
            len = (len << 8) | b[2 + i];
        if (len < 0x80)
            return -1;                      /* should have used short form */
        hl = 2 + k;
    }
    if (hl + len > MAX_PACKET)
        return -1;
    return (long)(hl + len);
}

/* ---- libtasn1 helpers ---------------------------------------------------- */

static asn1_node create(const char *type)
{
    asn1_node el = NULL;
    if (asn1_create_element(defs, type, &el) != ASN1_SUCCESS)
        return NULL;
    return el;
}

static int encode(asn1_node el, uint8_t **out, size_t *outlen)
{
    int len = 0;
    uint8_t *buf;

    if (asn1_der_coding(el, "", NULL, &len, NULL) != ASN1_MEM_ERROR || len <= 0)
        return -1;
    if (!(buf = malloc(len)))
        return -1;
    if (asn1_der_coding(el, "", buf, &len, NULL) != ASN1_SUCCESS) {
        free(buf);
        return -1;
    }
    *out = buf;
    *outlen = (size_t)len;
    return 0;
}

/* Strict DER decode; the input must be consumed exactly (no trailing bytes). */
static asn1_node decode(const char *type, const uint8_t *der, size_t len)
{
    asn1_node el;
    int n;

    if (len == 0 || len > MAX_PACKET || !(el = create(type)))
        return NULL;
    n = (int)len;
    if (asn1_der_decoding2(&el, der, &n, ASN1_DECODE_FLAG_STRICT_DER, NULL) != ASN1_SUCCESS
        || (size_t)n != len) {
        asn1_delete_structure(&el);
        return NULL;
    }
    return el;
}

static int put(asn1_node el, const char *name, const void *v, size_t len)
{
    return asn1_write_value(el, name, v, (int)len) == ASN1_SUCCESS ? 0 : -1;
}

static int get_fixed(asn1_node el, const char *name, uint8_t *buf, int want)
{
    int len = want;
    if (asn1_read_value(el, name, buf, &len) != ASN1_SUCCESS || len != want)
        return -1;
    return 0;
}

static int get_alloc(asn1_node el, const char *name, uint8_t **out, size_t *outlen)
{
    int len = 0, r;
    uint8_t *buf;

    r = asn1_read_value(el, name, NULL, &len);
    if (r != ASN1_MEM_ERROR && !(r == ASN1_SUCCESS && len == 0))
        return -1;
    if (!(buf = malloc(len ? len : 1)))
        return -1;
    if (len && asn1_read_value(el, name, buf, &len) != ASN1_SUCCESS) {
        free(buf);
        return -1;
    }
    *out = buf;
    *outlen = (size_t)len;
    return 0;
}

/* Small non-negative INTEGER / ENUMERATED. Returns -1 if absent or out of range. */
static long get_uint(asn1_node el, const char *name)
{
    uint8_t b[4];
    int len = sizeof b;
    long v = 0;

    if (asn1_read_value(el, name, b, &len) != ASN1_SUCCESS || len < 1 || (b[0] & 0x80))
        return -1;
    for (int i = 0; i < len; i++)
        v = (v << 8) | b[i];
    return v;
}

/* ---- Packet --------------------------------------------------------------- */

int pkt_encode(const struct header *h, const uint8_t *payload, size_t plen,
               uint8_t **out, size_t *outlen)
{
    asn1_node el = create("Smail.Packet");
    uint8_t flags = (h->flags & FLAG_ACK) ? 0x80 : 0x00;   /* bit 0 = MSB */
    const char *rc = h->rcode == RC_SUCCESS ? "1" : h->rcode == RC_FAILURE ? "3" : NULL;
    int r = -1;

    if (!el)
        return -1;
    if (put(el, "header.version", "1", 0) || put(el, "header.id", h->id, ID_LEN)
        || put(el, "header.mtype", h->mtype == MT_REGISTER ? "0" : "1", 0)
        || put(el, "header.from", h->has_from ? h->from : NULL, h->has_from ? FP_LEN : 0)
        || put(el, "header.to", h->has_to ? h->to : NULL, h->has_to ? FP_LEN : 0)
        || put(el, "header.flags", &flags, flags ? 1 : 0)   /* length in bits (DER: no trailing 0s) */
        || put(el, "header.rcode", rc, 0)
        || put(el, "payload", payload ? payload : (const uint8_t *)"", plen))
        goto out;
    r = encode(el, out, outlen);
out:
    asn1_delete_structure(&el);
    return r;
}

int pkt_decode(const uint8_t *der, size_t len, struct header *h,
               uint8_t **payload, size_t *plen)
{
    asn1_node el = decode("Smail.Packet", der, len);
    uint8_t flags[4];
    int flen = sizeof flags;
    long v;
    int r = -1;

    if (!el)
        return -1;
    memset(h, 0, sizeof *h);
    if (get_uint(el, "header.version") != SMAIL_VERSION
        || get_fixed(el, "header.id", h->id, ID_LEN))
        goto out;
    v = get_uint(el, "header.mtype");
    if (v != MT_REGISTER && v != MT_SEND)
        goto out;
    h->mtype = (int)v;

    h->has_from = get_fixed(el, "header.from", h->from, FP_LEN) == 0;
    h->has_to = get_fixed(el, "header.to", h->to, FP_LEN) == 0;
    /* An optional field that is present but of the wrong size must not pass as absent. */
    {
        uint8_t tmp[FP_LEN + 1];
        int l = sizeof tmp;
        if (!h->has_from && asn1_read_value(el, "header.from", tmp, &l) != ASN1_ELEMENT_NOT_FOUND)
            goto out;
        l = sizeof tmp;
        if (!h->has_to && asn1_read_value(el, "header.to", tmp, &l) != ASN1_ELEMENT_NOT_FOUND)
            goto out;
    }

    /* BIT STRING: len returns the number of bits. Only bit 0 (ack) is defined in v1. */
    if (asn1_read_value(el, "header.flags", flags, &flen) != ASN1_SUCCESS)
        goto out;
    if (flen > 1 || (flen == 1 && flags[0] != 0x80))
        goto out;
    h->flags = flen == 1 ? FLAG_ACK : 0;

    {
        uint8_t tmp[4];
        int l = sizeof tmp;
        if (asn1_read_value(el, "header.rcode", tmp, &l) == ASN1_ELEMENT_NOT_FOUND) {
            h->rcode = RC_NONE;
        } else {
            v = get_uint(el, "header.rcode");
            if (v != RC_SUCCESS && v != RC_FAILURE)
                goto out;
            h->rcode = (int)v;
        }
    }
    r = get_alloc(el, "payload", payload, plen);
out:
    asn1_delete_structure(&el);
    return r;
}

/* ---- Register ------------------------------------------------------------- */

int reg_encode(const uint8_t *cert, size_t certlen, const uint8_t *sig, size_t siglen,
               uint8_t **out, size_t *outlen)
{
    asn1_node el = create("Smail.Register");
    int r = -1;

    if (!el)
        return -1;
    if (!put(el, "publicKey", cert, certlen) && !put(el, "signature", sig, siglen))
        r = encode(el, out, outlen);
    asn1_delete_structure(&el);
    return r;
}

int reg_decode(const uint8_t *der, size_t len, uint8_t **cert, size_t *certlen,
               uint8_t **sig, size_t *siglen)
{
    asn1_node el = decode("Smail.Register", der, len);
    int r = -1;

    if (!el)
        return -1;
    if (!get_alloc(el, "publicKey", cert, certlen)) {
        if (!get_alloc(el, "signature", sig, siglen))
            r = 0;
        else
            free(*cert);
    }
    asn1_delete_structure(&el);
    return r;
}

/* ---- Tbs: the only thing smail ever signs ------------------------------------ */

int tbs_register(const uint8_t x[EXPORTER_LEN], uint8_t **out, size_t *outlen)
{
    asn1_node el = create("Smail.Tbs");
    int r = -1;

    if (!el)
        return -1;
    if (!put(el, "", "register", 1) && !put(el, "register", x, EXPORTER_LEN))
        r = encode(el, out, outlen);
    asn1_delete_structure(&el);
    return r;
}

int tbs_send(const uint8_t id[ID_LEN], const uint8_t to[FP_LEN],
                const uint8_t *body, size_t bodylen, uint8_t **out, size_t *outlen)
{
    asn1_node el = create("Smail.Tbs");
    int r = -1;

    if (!el)
        return -1;
    if (!put(el, "", "send", 1) && !put(el, "send.id", id, ID_LEN)
        && !put(el, "send.to", to, FP_LEN)
        && !put(el, "send.body", bodylen ? body : (const uint8_t *)"", bodylen))
        r = encode(el, out, outlen);
    asn1_delete_structure(&el);
    return r;
}

int tbs_send_decode(const uint8_t *der, size_t len, uint8_t id[ID_LEN],
                       uint8_t to[FP_LEN], uint8_t **body, size_t *bodylen)
{
    asn1_node el = decode("Smail.Tbs", der, len);
    char choice[16];
    int clen = sizeof choice - 1;
    int r = -1;

    if (!el)
        return -1;
    if (asn1_read_value(el, "", choice, &clen) != ASN1_SUCCESS)
        goto out;
    choice[clen] = '\0';
    if (strcmp(choice, "send") || get_fixed(el, "send.id", id, ID_LEN)
        || get_fixed(el, "send.to", to, FP_LEN))
        goto out;
    r = get_alloc(el, "send.body", body, bodylen);
out:
    asn1_delete_structure(&el);
    return r;
}

int tbs_send_ack(const uint8_t id[ID_LEN], const uint8_t sender[FP_LEN],
                uint8_t **out, size_t *outlen)
{
    asn1_node el = create("Smail.Tbs");
    int r = -1;

    if (!el)
        return -1;
    if (!put(el, "", "sendAck", 1) && !put(el, "sendAck.id", id, ID_LEN)
        && !put(el, "sendAck.sender", sender, FP_LEN))
        r = encode(el, out, outlen);
    asn1_delete_structure(&el);
    return r;
}
