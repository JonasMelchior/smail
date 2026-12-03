/* smail — OpenPGP operations (librnp). See design.md §5 and §7.
 *
 * Every key is addressed by its primary fingerprint. A key is only usable if it passes
 * policy(): Ed25519 primary that can sign, plus a valid X25519 (Curve25519) encryption
 * subkey; not revoked, not expired, self-signatures valid. */
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>
#include <rnp/rnp.h>
#include <rnp/rnp_err.h>
#include "smail.h"

#define MAX_CERT (256 * 1024)

static void bufcopy(uint8_t **out, size_t *outlen, const uint8_t *b, size_t n, int *r)
{
    if ((*out = malloc(n ? n : 1))) {
        memcpy(*out, b, n);
        *outlen = n;
        *r = 0;
    }
}

/* Take the bytes written to a memory output. */
static int take(rnp_output_t o, uint8_t **out, size_t *outlen)
{
    uint8_t *b;
    size_t n;
    int r = -1;

    if (rnp_output_memory_get_buf(o, &b, &n, false) == RNP_SUCCESS)
        bufcopy(out, outlen, b, n, &r);
    return r;
}

static rnp_key_handle_t locate(pgp_t ffi, const uint8_t fp[FP_LEN])
{
    char hex[FP_HEX_LEN + 1];
    rnp_key_handle_t k = NULL;

    fp_hex(fp, hex);
    if (rnp_locate_key(ffi, "fingerprint", hex, &k) != RNP_SUCCESS)
        return NULL;
    return k;
}

/* Call a librnp string getter and compare the result. */
static int str_is(rnp_result_t (*get)(rnp_key_handle_t, char **), rnp_key_handle_t k,
                  const char *want)
{
    char *s = NULL;
    int ok = get(k, &s) == RNP_SUCCESS && s && !strcmp(s, want);
    rnp_buffer_destroy(s);
    return ok;
}

static int key_ok(rnp_key_handle_t k, const char *alg, const char *curve, const char *usage)
{
    bool valid = false, revoked = true, allows = false;

    if (!str_is(rnp_key_get_alg, k, alg) || !str_is(rnp_key_get_curve, k, curve))
        return 0;
    if (rnp_key_is_valid(k, &valid) || !valid || rnp_key_is_revoked(k, &revoked) || revoked)
        return 0;
    return rnp_key_allows_usage(k, usage, &allows) == RNP_SUCCESS && allows;
}

/* The newest valid X25519 encryption subkey of primary key k, or NULL. Other subkeys are
 * never used, so a certificate may carry them without weakening encryption. */
static rnp_key_handle_t enc_subkey(rnp_key_handle_t k)
{
    rnp_key_handle_t best = NULL;
    uint32_t best_t = 0;
    size_t n = 0;

    if (rnp_key_get_subkey_count(k, &n))
        return NULL;
    for (size_t i = 0; i < n; i++) {
        rnp_key_handle_t sk = NULL;
        uint32_t t = 0;

        if (rnp_key_get_subkey_at(k, i, &sk) == RNP_SUCCESS
            && key_ok(sk, "ECDH", "Curve25519", "encrypt")
            && rnp_key_get_creation(sk, &t) == RNP_SUCCESS && (!best || t > best_t)) {
            rnp_key_handle_destroy(best);
            best = sk;
            best_t = t;
        } else {
            rnp_key_handle_destroy(sk);
        }
    }
    return best;
}

/* Algorithm policy (§5.4). k must be a primary key. */
static int policy(rnp_key_handle_t k)
{
    rnp_key_handle_t sk;
    bool primary = false;

    if (rnp_key_is_primary(k, &primary) || !primary || !key_ok(k, "EDDSA", "Ed25519", "sign")
        || !(sk = enc_subkey(k)))
        return 0;
    rnp_key_handle_destroy(sk);
    return 1;
}

/* The primary fingerprint of key k (which may be a subkey). */
static int primary_fp(rnp_key_handle_t k, uint8_t fp[FP_LEN], bool *is_primary)
{
    char *hex = NULL;
    int r;

    if (rnp_key_is_primary(k, is_primary))
        return -1;
    if ((*is_primary ? rnp_key_get_fprint(k, &hex) : rnp_key_get_primary_fprint(k, &hex)))
        return -1;
    r = hex_fp(hex, fp);
    rnp_buffer_destroy(hex);
    return r;
}

static int hash_ok(rnp_op_verify_signature_t s)
{
    rnp_signature_handle_t h = NULL;
    char *alg = NULL;
    int ok;

    if (rnp_op_verify_signature_get_handle(s, &h))
        return 0;
    ok = rnp_signature_get_hash_alg(h, &alg) == RNP_SUCCESS && alg
         && (!strcmp(alg, "SHA256") || !strcmp(alg, "SHA512"));
    rnp_buffer_destroy(alg);
    rnp_signature_handle_destroy(h);
    return ok;
}

/* After a verify op: exactly one signature, valid, made by the primary key `signer`
 * itself, with an accepted hash. */
static int one_good_sig(rnp_op_verify_t op, const uint8_t signer[FP_LEN])
{
    rnp_op_verify_signature_t s;
    rnp_key_handle_t k = NULL;
    uint8_t fp[FP_LEN];
    bool primary = false;
    size_t n = 0;
    int ok;

    if (rnp_op_verify_get_signature_count(op, &n) || n != 1
        || rnp_op_verify_get_signature_at(op, 0, &s)
        || rnp_op_verify_signature_get_status(s) != RNP_SUCCESS || !hash_ok(s)
        || rnp_op_verify_signature_get_key(s, &k) || !k)
        return 0;
    ok = primary_fp(k, fp, &primary) == 0 && primary && !memcmp(fp, signer, FP_LEN)
         && policy(k);
    rnp_key_handle_destroy(k);
    return ok;
}

/* ---- public API ------------------------------------------------------------- */

int pgp_ffi(pgp_t *ffi)
{
    return rnp_ffi_create(ffi, "GPG", "GPG") == RNP_SUCCESS ? 0 : -1;
}

/* Import a certificate. It must contain exactly one primary key, which must pass policy
 * and (if expect_fp is given) have that fingerprint. Only that key is copied into ffi. */
int pgp_import(pgp_t ffi, const uint8_t *data, size_t len, const uint8_t *expect_fp,
               uint8_t fp_out[FP_LEN])
{
    pgp_t tmp = NULL;
    rnp_input_t in = NULL, in2 = NULL;
    rnp_output_t o = NULL;
    rnp_identifier_iterator_t it = NULL;
    rnp_key_handle_t k = NULL;
    const char *hex;
    uint8_t fp[FP_LEN], *buf;
    size_t primaries = 0, n;
    int r = -1;

    if (len == 0 || len > MAX_CERT || pgp_ffi(&tmp)
        || rnp_input_from_memory(&in, data, len, false)
        || rnp_import_keys(tmp, in, RNP_LOAD_SAVE_PUBLIC_KEYS, NULL))
        goto out;

    /* Count primary keys in what was imported. */
    if (rnp_identifier_iterator_create(tmp, &it, "fingerprint"))
        goto out;
    while (rnp_identifier_iterator_next(it, &hex) == RNP_SUCCESS && hex) {
        rnp_key_handle_t h = NULL;
        bool p = false;
        if (rnp_locate_key(tmp, "fingerprint", hex, &h) || !h || rnp_key_is_primary(h, &p)) {
            rnp_key_handle_destroy(h);
            goto out;
        }
        if (p && ++primaries == 1 && hex_fp(hex, fp)) {
            rnp_key_handle_destroy(h);
            goto out;
        }
        rnp_key_handle_destroy(h);
    }
    if (primaries != 1 || (expect_fp && memcmp(fp, expect_fp, FP_LEN))
        || !(k = locate(tmp, fp)) || !policy(k))
        goto out;

    /* Copy exactly that key (with its subkeys) into the target keyring. */
    if (rnp_output_to_memory(&o, 0)
        || rnp_key_export(k, o, RNP_KEY_EXPORT_PUBLIC | RNP_KEY_EXPORT_SUBKEYS)
        || rnp_output_memory_get_buf(o, &buf, &n, false)
        || rnp_input_from_memory(&in2, buf, n, false)
        || rnp_import_keys(ffi, in2, RNP_LOAD_SAVE_PUBLIC_KEYS, NULL))
        goto out;
    if (fp_out)
        memcpy(fp_out, fp, FP_LEN);
    r = 0;
out:
    rnp_key_handle_destroy(k);
    rnp_identifier_iterator_destroy(it);
    rnp_input_destroy(in);
    rnp_input_destroy(in2);
    rnp_output_destroy(o);
    rnp_ffi_destroy(tmp);
    return r;
}

int pgp_have(pgp_t ffi, const uint8_t fp[FP_LEN])
{
    rnp_key_handle_t k = locate(ffi, fp);
    int ok = k && policy(k);
    rnp_key_handle_destroy(k);
    return ok;
}

/* Detached binary signature (type 0x00) over data, made by the primary key itself. */
int pgp_sign(pgp_t ffi, const uint8_t signer[FP_LEN], const uint8_t *data, size_t len,
             uint8_t **sig, size_t *siglen)
{
    rnp_key_handle_t k = locate(ffi, signer);
    rnp_input_t in = NULL;
    rnp_output_t o = NULL;
    rnp_op_sign_t op = NULL;
    int r = -1;

    if (!k || !policy(k) || rnp_input_from_memory(&in, data, len, false)
        || rnp_output_to_memory(&o, 0) || rnp_op_sign_detached_create(&op, ffi, in, o)
        || rnp_op_sign_add_signature(op, k, NULL) || rnp_op_sign_set_hash(op, "SHA256")
        || rnp_op_sign_set_armor(op, false) || rnp_op_sign_execute(op))
        goto out;
    r = take(o, sig, siglen);
out:
    rnp_op_sign_destroy(op);
    rnp_input_destroy(in);
    rnp_output_destroy(o);
    rnp_key_handle_destroy(k);
    return r;
}

int pgp_verify(pgp_t ffi, const uint8_t signer[FP_LEN], const uint8_t *data, size_t len,
               const uint8_t *sig, size_t siglen)
{
    rnp_input_t in = NULL, sin = NULL;
    rnp_op_verify_t op = NULL;
    int r = -1;

    if (rnp_input_from_memory(&in, data, len, false)
        || rnp_input_from_memory(&sin, sig, siglen, false)
        || rnp_op_verify_detached_create(&op, ffi, in, sin) || rnp_op_verify_execute(op))
        goto out;
    if (one_good_sig(op, signer))
        r = 0;
out:
    rnp_op_verify_destroy(op);
    rnp_input_destroy(in);
    rnp_input_destroy(sin);
    return r;
}

/* Sign with `from`'s primary key, then encrypt to `to`'s X25519 subkey (§7.2). */
int pgp_seal(pgp_t ffi, const uint8_t from[FP_LEN], const uint8_t to[FP_LEN],
             const uint8_t *data, size_t len, uint8_t **out, size_t *outlen)
{
    rnp_key_handle_t ks = locate(ffi, from), kr = locate(ffi, to), sk = NULL;
    rnp_input_t in = NULL;
    rnp_output_t o = NULL;
    rnp_op_encrypt_t op = NULL;
    int r = -1;

    if (!ks || !kr || !policy(ks) || !policy(kr) || !(sk = enc_subkey(kr))
        || rnp_input_from_memory(&in, data, len, false) || rnp_output_to_memory(&o, 0)
        || rnp_op_encrypt_create(&op, ffi, in, o) || rnp_op_encrypt_add_recipient(op, sk)
        || rnp_op_encrypt_add_signature(op, ks, NULL) || rnp_op_encrypt_set_hash(op, "SHA256")
        || rnp_op_encrypt_set_cipher(op, "AES256") || rnp_op_encrypt_set_aead(op, "None")
        || rnp_op_encrypt_set_compression(op, "Uncompressed", 0)
        || rnp_op_encrypt_set_file_mtime(op, 0) || rnp_op_encrypt_set_armor(op, false)
        || rnp_op_encrypt_execute(op))
        goto out;
    r = take(o, out, outlen);
out:
    rnp_op_encrypt_destroy(op);
    rnp_input_destroy(in);
    rnp_output_destroy(o);
    rnp_key_handle_destroy(ks);
    rnp_key_handle_destroy(kr);
    rnp_key_handle_destroy(sk);
    return r;
}

/* Decrypt with my X25519 subkey, require integrity protection with AES-256, and exactly
 * one valid signature by `from`'s primary key (§7.2, steps 2-4). */
int pgp_unseal(pgp_t ffi, const uint8_t from[FP_LEN], const uint8_t me[FP_LEN],
               const uint8_t *in_buf, size_t inlen, uint8_t **out, size_t *outlen)
{
    rnp_input_t in = NULL;
    rnp_output_t o = NULL;
    rnp_op_verify_t op = NULL;
    rnp_recipient_handle_t rcp = NULL;
    rnp_symenc_handle_t se = NULL;
    char *mode = NULL, *cipher = NULL, *kid = NULL;
    bool valid = false, primary = true;
    rnp_key_handle_t mine = NULL;
    uint8_t fp[FP_LEN];
    int r = -1;

    if (rnp_input_from_memory(&in, in_buf, inlen, false) || rnp_output_to_memory(&o, MAX_PACKET)
        || rnp_op_verify_create(&op, ffi, in, o) || rnp_op_verify_execute(op))
        goto out;
    if (rnp_op_verify_get_protection_info(op, &mode, &cipher, &valid) || !valid || !mode
        || !cipher || strcmp(cipher, "AES256")
        || (strcmp(mode, "cfb-mdc") && strncmp(mode, "aead-", 5)))
        goto out;
    /* Public-key encrypted to my X25519 subkey, not password-encrypted. */
    if (rnp_op_verify_get_used_symenc(op, &se) || se
        || rnp_op_verify_get_used_recipient(op, &rcp) || !rcp
        || rnp_recipient_get_keyid(rcp, &kid)
        || rnp_locate_key(ffi, "keyid", kid, &mine) || !mine
        || primary_fp(mine, fp, &primary) || primary || memcmp(fp, me, FP_LEN)
        || !str_is(rnp_key_get_alg, mine, "ECDH") || !str_is(rnp_key_get_curve, mine, "Curve25519"))
        goto out;
    if (!one_good_sig(op, from))
        goto out;
    r = take(o, out, outlen);
out:
    rnp_buffer_destroy(mode);
    rnp_buffer_destroy(cipher);
    rnp_buffer_destroy(kid);
    rnp_key_handle_destroy(mine);
    rnp_op_verify_destroy(op);
    rnp_input_destroy(in);
    rnp_output_destroy(o);
    return r;
}

/* Unlock a key if it is protected; an unprotected key is usable as is. */
static int unlock_one(rnp_key_handle_t k, const char *pass)
{
    bool prot = true;

    return rnp_key_is_protected(k, &prot) || (prot && rnp_key_unlock(k, pass)) ? -1 : 0;
}

/* Unlock the primary key and all its subkeys for the lifetime of the process. */
int pgp_unlock(pgp_t ffi, const uint8_t fp[FP_LEN], const char *pass)
{
    rnp_key_handle_t k = locate(ffi, fp);
    size_t n = 0;
    int r = -1;

    if (!k || !policy(k) || unlock_one(k, pass) || rnp_key_get_subkey_count(k, &n))
        goto out;
    for (size_t i = 0; i < n; i++) {
        rnp_key_handle_t sk = NULL;
        bool secret = false;
        int bad = rnp_key_get_subkey_at(k, i, &sk) || rnp_key_have_secret(sk, &secret)
                  || (secret && unlock_one(sk, pass));
        rnp_key_handle_destroy(sk);
        if (bad)
            goto out;
    }
    r = 0;
out:
    rnp_key_handle_destroy(k);
    return r;
}

int pgp_export(pgp_t ffi, const uint8_t fp[FP_LEN], uint8_t **out, size_t *outlen)
{
    rnp_key_handle_t k = locate(ffi, fp);
    rnp_output_t o = NULL;
    int r = -1;

    if (k && !rnp_output_to_memory(&o, 0)
        && !rnp_key_export(k, o, RNP_KEY_EXPORT_PUBLIC | RNP_KEY_EXPORT_SUBKEYS))
        r = take(o, out, outlen);
    rnp_output_destroy(o);
    rnp_key_handle_destroy(k);
    return r;
}

int pgp_load(pgp_t ffi, int secret, const uint8_t *data, size_t len)
{
    rnp_input_t in = NULL;
    int r = -1;

    if (!rnp_input_from_memory(&in, data, len, false)
        && !rnp_load_keys(ffi, "GPG", in, secret ? RNP_LOAD_SAVE_SECRET_KEYS : RNP_LOAD_SAVE_PUBLIC_KEYS))
        r = 0;
    rnp_input_destroy(in);
    return r;
}

char *pgp_userid(pgp_t ffi, const uint8_t fp[FP_LEN])
{
    rnp_key_handle_t k = locate(ffi, fp);
    char *uid = NULL, *copy = NULL;

    if (k && rnp_key_get_primary_uid(k, &uid) == RNP_SUCCESS && uid)
        copy = strdup(uid);
    rnp_buffer_destroy(uid);
    rnp_key_handle_destroy(k);
    return copy;
}

void pgp_free(pgp_t ffi)
{
    if (ffi)
        rnp_ffi_destroy(ffi);
}
