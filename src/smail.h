/* smail — shared definitions. See design.md. */
#ifndef SMAIL_H
#define SMAIL_H

#include <stddef.h>
#include <stdint.h>

/* Opaque library handles; this header deliberately includes neither OpenSSL nor librnp
 * (libtasn1's compatibility macros clash with OpenSSL's ASN1_TYPE). */
struct ssl_st;
struct rnp_ffi_st;
typedef struct rnp_ffi_st *pgp_t;

#define SMAIL_VERSION   1
#define FP_LEN          20          /* v4 OpenPGP fingerprint (160 bit) */
#define FP_HEX_LEN      (2 * FP_LEN)
#define ID_LEN          16          /* 128-bit message id */
#define EXPORTER_LEN    32
#define EXPORTER_LABEL  "EXPORTER-smail-register"
#define MAX_PACKET      65536       /* max DER Packet on the wire (64 KiB) */

enum mtype { MT_REGISTER = 0, MT_SEND = 1 };
enum rcode { RC_NONE = 0, RC_SUCCESS = 1, RC_FAILURE = 3 };
#define FLAG_ACK 0x01u              /* bit 0 of Header.flags */

struct header {
    uint8_t  id[ID_LEN];
    int      mtype;
    int      has_from, has_to;
    uint8_t  from[FP_LEN], to[FP_LEN];
    unsigned flags;
    int      rcode;
};

/* wire.c — ASN.1 DER coding (libtasn1, strict DER) and framing. All encoders return a
 * malloc'd buffer; all functions return 0 on success, -1 on failure. */
int  wire_init(void);
long frame_len(const uint8_t *buf, size_t n);  /* >0 frame size, 0 need more, -1 invalid */
int  pkt_encode(const struct header *h, const uint8_t *payload, size_t plen,
                uint8_t **out, size_t *outlen);
int  pkt_decode(const uint8_t *der, size_t len, struct header *h,
                uint8_t **payload, size_t *plen);
int  reg_encode(const uint8_t *cert, size_t certlen, const uint8_t *sig, size_t siglen,
                uint8_t **out, size_t *outlen);
int  reg_decode(const uint8_t *der, size_t len, uint8_t **cert, size_t *certlen,
                uint8_t **sig, size_t *siglen);
int  tbs_register(const uint8_t x[EXPORTER_LEN], uint8_t **out, size_t *outlen);
int  tbs_send(const uint8_t id[ID_LEN], const uint8_t to[FP_LEN],
              const uint8_t *body, size_t bodylen, uint8_t **out, size_t *outlen);
int  tbs_send_decode(const uint8_t *der, size_t len, uint8_t id[ID_LEN],
                     uint8_t to[FP_LEN], uint8_t **body, size_t *bodylen);
int  tbs_send_ack(const uint8_t id[ID_LEN], const uint8_t sender[FP_LEN],
                  uint8_t **out, size_t *outlen);

/* pgp.c — OpenPGP via librnp. Keys are always addressed by primary fingerprint. */
int  pgp_ffi(pgp_t *ffi);
void pgp_free(pgp_t ffi);
int  pgp_import(pgp_t ffi, const uint8_t *data, size_t len,
                const uint8_t *expect_fp, uint8_t fp_out[FP_LEN]);
int  pgp_have(pgp_t ffi, const uint8_t fp[FP_LEN]);
int  pgp_sign(pgp_t ffi, const uint8_t signer[FP_LEN], const uint8_t *data, size_t len,
              uint8_t **sig, size_t *siglen);
int  pgp_verify(pgp_t ffi, const uint8_t signer[FP_LEN], const uint8_t *data, size_t len,
                const uint8_t *sig, size_t siglen);
int  pgp_seal(pgp_t ffi, const uint8_t from[FP_LEN], const uint8_t to[FP_LEN],
              const uint8_t *data, size_t len, uint8_t **out, size_t *outlen);
int  pgp_unseal(pgp_t ffi, const uint8_t from[FP_LEN], const uint8_t me[FP_LEN],
                const uint8_t *in, size_t inlen, uint8_t **out, size_t *outlen);
int  pgp_unlock(pgp_t ffi, const uint8_t fp[FP_LEN], const char *pass);
int  pgp_export(pgp_t ffi, const uint8_t fp[FP_LEN], uint8_t **out, size_t *outlen);
int  pgp_load(pgp_t ffi, int secret, const uint8_t *data, size_t len);
char *pgp_userid(pgp_t ffi, const uint8_t fp[FP_LEN]);   /* malloc'd or NULL */

/* common.c */
void fp_hex(const uint8_t fp[FP_LEN], char out[FP_HEX_LEN + 1]);
int  hex_fp(const char *hex, uint8_t fp[FP_LEN]);
void id_hex(const uint8_t id[ID_LEN], char out[2 * ID_LEN + 1]);
int  hex_id(const char *hex, uint8_t id[ID_LEN]);
int  tls_exporter(struct ssl_st *ssl, uint8_t out[EXPORTER_LEN]);
int  random_bytes(uint8_t *buf, size_t len);
int  write_file_atomic(const char *dir, const char *name, const uint8_t *data, size_t len);
int  read_file(const char *path, size_t max, uint8_t **out, size_t *outlen);

#endif
