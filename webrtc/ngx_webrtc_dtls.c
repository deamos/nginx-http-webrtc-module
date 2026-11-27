/*
 * Copyright (C) nginx-http-webrtc-module contributors
 * OpenSSL DTLS-SRTP (RFC 5764) state machine over memory BIOs
 */

#include <ngx_config.h>
#include <ngx_core.h>
#include <openssl/bn.h>
#include <openssl/crypto.h>
#include <openssl/ec.h>
#include <openssl/pem.h>
#include <openssl/rand.h>
#include "ngx_webrtc_dtls.h"

#define NGX_WEBRTC_DTLS_MAX_PACKET   16384
#define NGX_WEBRTC_DTLS_MAX_RBIO     65536


static int
ngx_webrtc_dtls_verify_cb(int preverify_ok, X509_STORE_CTX *ctx)
{
    /* Peer certificate is validated via SDP a=fingerprint */
    return 1;
}


static ngx_int_t
ngx_webrtc_dtls_compute_fingerprint(X509 *cert, u_char *out, size_t out_size,
    size_t *out_len)
{
    u_char        md[EVP_MAX_MD_SIZE];
    unsigned int  md_len = 0, i;
    u_char       *p, *end;
    static const u_char hex[] = "0123456789ABCDEF";

    if (!X509_digest(cert, EVP_sha256(), md, &md_len) || md_len == 0) {
        return NGX_ERROR;
    }

    p = out;
    end = out + out_size - 1;

    for (i = 0; i < md_len && p + 3 <= end; i++) {
        if (i > 0) {
            *p++ = ':';
        }
        *p++ = hex[(md[i] >> 4) & 0x0f];
        *p++ = hex[md[i] & 0x0f];
    }

    *p = '\0';
    *out_len = (size_t) (p - out);

    return NGX_OK;
}


static ngx_int_t
ngx_webrtc_dtls_generate_self_signed(ngx_webrtc_dtls_ctx_t *dctx,
    ngx_log_t *log)
{
    EVP_PKEY      *pkey = NULL;
    EVP_PKEY_CTX  *pctx = NULL;
    X509          *cert = NULL;
    X509_NAME     *name = NULL;
    uint32_t       serial = 0;

    pctx = EVP_PKEY_CTX_new_id(EVP_PKEY_EC, NULL);
    if (pctx == NULL ||
        EVP_PKEY_keygen_init(pctx) <= 0 ||
        EVP_PKEY_CTX_set_ec_paramgen_curve_nid(pctx, NID_X9_62_prime256v1) <= 0 ||
        EVP_PKEY_keygen(pctx, &pkey) <= 0)
    {
        ngx_log_error(NGX_LOG_ERR, log, 0,
            "webrtc dtls: failed to generate ECDSA P-256 key");
        if (pctx) {
            EVP_PKEY_CTX_free(pctx);
        }
        return NGX_ERROR;
    }
    EVP_PKEY_CTX_free(pctx);

    cert = X509_new();
    if (cert == NULL) {
        EVP_PKEY_free(pkey);
        return NGX_ERROR;
    }

    X509_set_version(cert, 2);
    if (RAND_bytes((unsigned char *) &serial, sizeof(serial)) != 1) {
        X509_free(cert);
        EVP_PKEY_free(pkey);
        return NGX_ERROR;
    }
    ASN1_INTEGER_set(X509_get_serialNumber(cert), (long) (serial & 0x7fffffff));
    X509_gmtime_adj(X509_get_notBefore(cert), -86400);
    X509_gmtime_adj(X509_get_notAfter(cert), 365L * 86400L);
    X509_set_pubkey(cert, pkey);

    name = X509_get_subject_name(cert);
    X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC,
        (const unsigned char *) "nginx-http-webrtc-module", -1, -1, 0);
    X509_set_issuer_name(cert, name);

    if (X509_sign(cert, pkey, EVP_sha256()) <= 0) {
        ngx_log_error(NGX_LOG_ERR, log, 0,
            "webrtc dtls: failed to sign ephemeral certificate");
        X509_free(cert);
        EVP_PKEY_free(pkey);
        return NGX_ERROR;
    }

    dctx->cert = cert;
    dctx->pkey = pkey;
    return NGX_OK;
}


ngx_int_t
ngx_webrtc_dtls_ctx_init(ngx_webrtc_dtls_ctx_t *dctx,
    ngx_str_t *cert_path, ngx_str_t *key_path, ngx_log_t *log)
{
    const char  *srtp_profiles;

    ngx_memzero(dctx, sizeof(ngx_webrtc_dtls_ctx_t));

    dctx->ctx = SSL_CTX_new(DTLS_method());
    if (dctx->ctx == NULL) {
        ngx_log_error(NGX_LOG_ERR, log, 0,
            "webrtc dtls: SSL_CTX_new(DTLS_method) failed");
        return NGX_ERROR;
    }

    SSL_CTX_set_min_proto_version(dctx->ctx, DTLS1_2_VERSION);
    SSL_CTX_set_options(dctx->ctx, SSL_OP_NO_QUERY_MTU);
    SSL_CTX_set_read_ahead(dctx->ctx, 1);

    if (cert_path && cert_path->len > 0 && key_path && key_path->len > 0) {
        FILE  *fp;

        fp = fopen((const char *) cert_path->data, "r");
        if (fp == NULL) {
            ngx_log_error(NGX_LOG_ERR, log, ngx_errno,
                "webrtc dtls: failed to open cert \"%V\"", cert_path);
            goto failed;
        }
        dctx->cert = PEM_read_X509(fp, NULL, NULL, NULL);
        fclose(fp);

        fp = fopen((const char *) key_path->data, "r");
        if (fp == NULL) {
            ngx_log_error(NGX_LOG_ERR, log, ngx_errno,
                "webrtc dtls: failed to open key \"%V\"", key_path);
            goto failed;
        }
        dctx->pkey = PEM_read_PrivateKey(fp, NULL, NULL, NULL);
        fclose(fp);

        if (dctx->cert == NULL || dctx->pkey == NULL) {
            ngx_log_error(NGX_LOG_ERR, log, 0,
                "webrtc dtls: failed to parse configured cert/key");
            goto failed;
        }
    } else {
        if (ngx_webrtc_dtls_generate_self_signed(dctx, log) != NGX_OK) {
            goto failed;
        }
    }

    if (SSL_CTX_use_certificate(dctx->ctx, dctx->cert) != 1 ||
        SSL_CTX_use_PrivateKey(dctx->ctx, dctx->pkey) != 1 ||
        SSL_CTX_check_private_key(dctx->ctx) != 1)
    {
        ngx_log_error(NGX_LOG_ERR, log, 0,
            "webrtc dtls: failed to load certificate/key into SSL_CTX");
        goto failed;
    }

    if (ngx_webrtc_dtls_compute_fingerprint(dctx->cert, dctx->fingerprint,
            sizeof(dctx->fingerprint), &dctx->fingerprint_len) != NGX_OK)
    {
        goto failed;
    }

    SSL_CTX_set_verify(dctx->ctx,
        SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT,
        ngx_webrtc_dtls_verify_cb);

#if (NGX_WEBRTC_HAVE_LIBSRTP2)
    srtp_profiles = "SRTP_AEAD_AES_128_GCM:SRTP_AES128_CM_SHA1_80";
#else
    srtp_profiles = "SRTP_AES128_CM_SHA1_80";
#endif

    if (SSL_CTX_set_tlsext_use_srtp(dctx->ctx, srtp_profiles) != 0) {
        ngx_log_error(NGX_LOG_ERR, log, 0,
            "webrtc dtls: SSL_CTX_set_tlsext_use_srtp failed");
        goto failed;
    }

    ngx_log_error(NGX_LOG_NOTICE, log, 0,
        "webrtc dtls: initialized worker cert fingerprint sha-256 %s",
        dctx->fingerprint);

    return NGX_OK;

failed:
    ngx_webrtc_dtls_ctx_destroy(dctx);
    return NGX_ERROR;
}


void
ngx_webrtc_dtls_ctx_destroy(ngx_webrtc_dtls_ctx_t *dctx)
{
    if (dctx->ctx) {
        SSL_CTX_free(dctx->ctx);
        dctx->ctx = NULL;
    }
    if (dctx->cert) {
        X509_free(dctx->cert);
        dctx->cert = NULL;
    }
    if (dctx->pkey) {
        EVP_PKEY_free(dctx->pkey);
        dctx->pkey = NULL;
    }
}


static ngx_int_t
ngx_webrtc_dtls_flush_wbio(ngx_webrtc_dtls_t *dtls,
    ngx_webrtc_dtls_send_pt send_cb, void *send_data)
{
    u_char  out[2048];
    int     n;

    if (dtls->wbio == NULL || send_cb == NULL) {
        return NGX_OK;
    }

    while (BIO_ctrl_pending(dtls->wbio) > 0) {
        n = BIO_read(dtls->wbio, out, sizeof(out));
        if (n <= 0) {
            break;
        }
        if (send_cb(send_data, out, (size_t) n) != NGX_OK) {
            return NGX_ERROR;
        }
    }

    return NGX_OK;
}


static ngx_int_t
ngx_webrtc_dtls_export_keys(ngx_webrtc_dtls_t *dtls, ngx_log_t *log)
{
    SRTP_PROTECTION_PROFILE  *prof;
    size_t                    key_len, salt_len, total;
    u_char                    mat[128];
    u_char                   *c_key, *s_key, *c_salt, *s_salt;

    prof = SSL_get_selected_srtp_profile(dtls->ssl);
    if (prof == NULL) {
        ngx_log_error(NGX_LOG_ERR, log, 0,
            "webrtc dtls: no SRTP profile negotiated");
        return NGX_ERROR;
    }

    switch (prof->id) {
    case SRTP_AES128_CM_SHA1_80:
        dtls->srtp_profile = NGX_WEBRTC_SRTP_PROFILE_AES128_CM_SHA1_80;
        key_len = 16;
        salt_len = 14;
        break;
#ifdef SRTP_AEAD_AES_128_GCM
    case SRTP_AEAD_AES_128_GCM:
        dtls->srtp_profile = NGX_WEBRTC_SRTP_PROFILE_AEAD_AES_128_GCM;
        key_len = 16;
        salt_len = 12;
        break;
#endif
    default:
        ngx_log_error(NGX_LOG_ERR, log, 0,
            "webrtc dtls: unsupported SRTP profile %lu", prof->id);
        return NGX_ERROR;
    }

    total = 2 * (key_len + salt_len);
    if (SSL_export_keying_material(dtls->ssl, mat, total,
            "EXTRACTOR-dtls_srtp", 19, NULL, 0, 0) != 1)
    {
        ngx_log_error(NGX_LOG_ERR, log, 0,
            "webrtc dtls: SSL_export_keying_material failed");
        return NGX_ERROR;
    }

    c_key  = mat;
    s_key  = c_key + key_len;
    c_salt = s_key + key_len;
    s_salt = c_salt + salt_len;

    if (dtls->is_client) {
        ngx_memcpy(dtls->local_key, c_key, key_len);
        ngx_memcpy(dtls->local_key + key_len, c_salt, salt_len);
        dtls->local_key_len = key_len + salt_len;

        ngx_memcpy(dtls->remote_key, s_key, key_len);
        ngx_memcpy(dtls->remote_key + key_len, s_salt, salt_len);
        dtls->remote_key_len = key_len + salt_len;
    } else {
        ngx_memcpy(dtls->local_key, s_key, key_len);
        ngx_memcpy(dtls->local_key + key_len, s_salt, salt_len);
        dtls->local_key_len = key_len + salt_len;

        ngx_memcpy(dtls->remote_key, c_key, key_len);
        ngx_memcpy(dtls->remote_key + key_len, c_salt, salt_len);
        dtls->remote_key_len = key_len + salt_len;
    }

    ngx_log_error(NGX_LOG_INFO, log, 0,
        "webrtc dtls: handshake complete, SRTP profile=%s", prof->name);

    return NGX_OK;
}


static ngx_int_t
ngx_webrtc_dtls_verify_peer_fingerprint(ngx_webrtc_dtls_t *dtls, ngx_log_t *log)
{
    X509    *peer_cert;
    u_char   actual_fp[NGX_WEBRTC_DTLS_FINGERPRINT_LEN];
    size_t   actual_len = 0;

    if (dtls->expected_fp_len != 95) {
        ngx_log_error(NGX_LOG_ERR, log, 0,
            "webrtc dtls: missing or invalid expected SHA-256 fingerprint");
        return NGX_ERROR;
    }

#if OPENSSL_VERSION_NUMBER >= 0x30000000L
    peer_cert = SSL_get1_peer_certificate(dtls->ssl);
#else
    peer_cert = SSL_get_peer_certificate(dtls->ssl);
#endif
    if (peer_cert == NULL) {
        ngx_log_error(NGX_LOG_ERR, log, 0,
            "webrtc dtls: peer did not present a certificate");
        return NGX_ERROR;
    }

    if (ngx_webrtc_dtls_compute_fingerprint(peer_cert, actual_fp,
            sizeof(actual_fp), &actual_len) != NGX_OK)
    {
        X509_free(peer_cert);
        return NGX_ERROR;
    }
    X509_free(peer_cert);

    if (actual_len != dtls->expected_fp_len ||
        CRYPTO_memcmp(actual_fp, dtls->expected_fp, actual_len) != 0)
    {
        ngx_log_error(NGX_LOG_ERR, log, 0,
            "webrtc dtls: peer certificate fingerprint mismatch "
            "(got %*s, expected %*s)",
            actual_len, actual_fp, dtls->expected_fp_len, dtls->expected_fp);
        return NGX_ERROR;
    }

    return NGX_OK;
}


ngx_int_t
ngx_webrtc_dtls_init(ngx_webrtc_dtls_t *dtls,
    ngx_webrtc_dtls_ctx_t *dctx, ngx_flag_t is_client,
    const u_char *expected_fp, size_t expected_fp_len, ngx_log_t *log)
{
    ngx_memzero(dtls, sizeof(ngx_webrtc_dtls_t));
    dtls->is_client = is_client;

    if (expected_fp == NULL || expected_fp_len == 0 ||
        expected_fp_len >= sizeof(dtls->expected_fp))
    {
        ngx_log_error(NGX_LOG_ERR, log, 0,
            "webrtc dtls: invalid expected peer fingerprint length %uz",
            expected_fp_len);
        return NGX_ERROR;
    }
    ngx_memcpy(dtls->expected_fp, expected_fp, expected_fp_len);
    dtls->expected_fp[expected_fp_len] = '\0';
    dtls->expected_fp_len = expected_fp_len;

    dtls->ssl = SSL_new(dctx->ctx);
    if (dtls->ssl == NULL) {
        ngx_log_error(NGX_LOG_ERR, log, 0, "webrtc dtls: SSL_new failed");
        return NGX_ERROR;
    }

    dtls->rbio = BIO_new(BIO_s_mem());
    dtls->wbio = BIO_new(BIO_s_mem());
    if (dtls->rbio == NULL || dtls->wbio == NULL) {
        if (dtls->rbio) {
            BIO_free(dtls->rbio);
        }
        if (dtls->wbio) {
            BIO_free(dtls->wbio);
        }
        SSL_free(dtls->ssl);
        dtls->ssl = NULL;
        return NGX_ERROR;
    }

    BIO_set_mem_eof_return(dtls->rbio, -1);
    BIO_set_mem_eof_return(dtls->wbio, -1);

    /* SSL_set_bio takes ownership of rbio and wbio */
    SSL_set_bio(dtls->ssl, dtls->rbio, dtls->wbio);
    SSL_set_mtu(dtls->ssl, 1200);

    if (is_client) {
        SSL_set_connect_state(dtls->ssl);
    } else {
        SSL_set_accept_state(dtls->ssl);
    }

    return NGX_OK;
}


void
ngx_webrtc_dtls_destroy(ngx_webrtc_dtls_t *dtls)
{
    if (dtls->ssl) {
        SSL_free(dtls->ssl);
        dtls->ssl = NULL;
        dtls->rbio = NULL;
        dtls->wbio = NULL;
    }
    ngx_explicit_memzero(dtls->local_key, sizeof(dtls->local_key));
    ngx_explicit_memzero(dtls->remote_key, sizeof(dtls->remote_key));
}


ngx_int_t
ngx_webrtc_dtls_start(ngx_webrtc_dtls_t *dtls,
    ngx_webrtc_dtls_send_pt send_cb, void *send_data, ngx_log_t *log)
{
    int  rc, err;

    if (dtls->ssl == NULL || !dtls->is_client || dtls->handshake_done) {
        return NGX_OK;
    }

    rc = SSL_do_handshake(dtls->ssl);
    ngx_webrtc_dtls_flush_wbio(dtls, send_cb, send_data);

    if (rc <= 0) {
        err = SSL_get_error(dtls->ssl, rc);
        if (err != SSL_ERROR_WANT_READ && err != SSL_ERROR_WANT_WRITE) {
            ngx_log_error(NGX_LOG_ERR, log, 0,
                "webrtc dtls: client start error=%d", err);
            return NGX_ERROR;
        }
    }

    return NGX_OK;
}


ngx_int_t
ngx_webrtc_dtls_on_packet(ngx_webrtc_dtls_t *dtls,
    const u_char *buf, size_t len,
    ngx_webrtc_dtls_send_pt send_cb, void *send_data, ngx_log_t *log)
{
    int     rc, err;
    u_char  app_buf[2048];

    if (dtls->ssl == NULL) {
        return NGX_ERROR;
    }

    if (len == 0 || len > NGX_WEBRTC_DTLS_MAX_PACKET ||
        (size_t) BIO_ctrl_pending(dtls->rbio) + len > NGX_WEBRTC_DTLS_MAX_RBIO)
    {
        ngx_log_error(NGX_LOG_WARN, log, 0,
            "webrtc dtls: packet or rbio buffer limit exceeded (len=%uz)", len);
        return NGX_ERROR;
    }

    if (BIO_write(dtls->rbio, buf, (int) len) <= 0) {
        return NGX_ERROR;
    }

    if (!dtls->handshake_done) {
        rc = SSL_do_handshake(dtls->ssl);
        ngx_webrtc_dtls_flush_wbio(dtls, send_cb, send_data);

        if (rc == 1 || SSL_is_init_finished(dtls->ssl)) {
            if (ngx_webrtc_dtls_verify_peer_fingerprint(dtls, log) != NGX_OK) {
                return NGX_ERROR;
            }
            dtls->handshake_done = 1;
            if (ngx_webrtc_dtls_export_keys(dtls, log) != NGX_OK) {
                return NGX_ERROR;
            }
            return NGX_DONE; /* signals SRTP keys are ready */
        }

        err = SSL_get_error(dtls->ssl, rc);
        if (err != SSL_ERROR_WANT_READ && err != SSL_ERROR_WANT_WRITE) {
            unsigned long  e = ERR_get_error();
            char           ebuf[256];
            ERR_error_string_n(e, ebuf, sizeof(ebuf));
            ngx_log_error(NGX_LOG_ERR, log, 0,
                "webrtc dtls: handshake error=%d (%s)", err, ebuf);
            return NGX_ERROR;
        }

        return NGX_OK;
    }

    /* Post-handshake DTLS record (e.g. close_notify alert or retransmit) */
    rc = SSL_read(dtls->ssl, app_buf, sizeof(app_buf));
    ngx_webrtc_dtls_flush_wbio(dtls, send_cb, send_data);

    if (rc <= 0) {
        err = SSL_get_error(dtls->ssl, rc);
        if (err == SSL_ERROR_ZERO_RETURN) {
            return NGX_ABORT; /* peer sent DTLS close_notify */
        }
    }

    return NGX_OK;
}


ngx_int_t
ngx_webrtc_dtls_handle_timeout(ngx_webrtc_dtls_t *dtls,
    ngx_webrtc_dtls_send_pt send_cb, void *send_data, ngx_log_t *log)
{
    if (dtls->ssl == NULL || dtls->handshake_done) {
        return NGX_OK;
    }

    DTLSv1_handle_timeout(dtls->ssl);
    return ngx_webrtc_dtls_flush_wbio(dtls, send_cb, send_data);
}
