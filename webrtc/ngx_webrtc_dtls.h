/*
 * Copyright (C) nginx-http-webrtc-module contributors
 * OpenSSL DTLS-SRTP (RFC 5764) state machine over memory BIOs
 */

#ifndef _NGX_WEBRTC_DTLS_H_INCLUDED_
#define _NGX_WEBRTC_DTLS_H_INCLUDED_

#include <ngx_config.h>
#include <ngx_core.h>
#include <openssl/ssl.h>
#include <openssl/err.h>
#include <openssl/x509.h>
#include <openssl/evp.h>

#define NGX_WEBRTC_DTLS_FINGERPRINT_LEN  128
#define NGX_WEBRTC_SRTP_MAX_KEY_LEN      64

typedef enum {
    NGX_WEBRTC_SRTP_PROFILE_NONE = 0,
    NGX_WEBRTC_SRTP_PROFILE_AES128_CM_SHA1_80,
    NGX_WEBRTC_SRTP_PROFILE_AEAD_AES_128_GCM
} ngx_webrtc_srtp_profile_e;

typedef struct {
    SSL_CTX    *ctx;
    X509       *cert;
    EVP_PKEY   *pkey;
    u_char      fingerprint[NGX_WEBRTC_DTLS_FINGERPRINT_LEN];
    size_t      fingerprint_len;
} ngx_webrtc_dtls_ctx_t;

typedef struct {
    SSL                       *ssl;
    BIO                       *rbio;
    BIO                       *wbio;
    ngx_flag_t                 is_client; /* 0 = DTLS server (passive), 1 = DTLS client (active) */
    ngx_flag_t                 handshake_done;

    u_char                     expected_fp[NGX_WEBRTC_DTLS_FINGERPRINT_LEN];
    size_t                     expected_fp_len;

    ngx_webrtc_srtp_profile_e  srtp_profile;
    u_char                     local_key[NGX_WEBRTC_SRTP_MAX_KEY_LEN];
    size_t                     local_key_len;
    u_char                     remote_key[NGX_WEBRTC_SRTP_MAX_KEY_LEN];
    size_t                     remote_key_len;
} ngx_webrtc_dtls_t;

typedef ngx_int_t (*ngx_webrtc_dtls_send_pt)(void *data, const u_char *buf,
    size_t len);

ngx_int_t ngx_webrtc_dtls_ctx_init(ngx_webrtc_dtls_ctx_t *dctx,
    ngx_str_t *cert_path, ngx_str_t *key_path, ngx_log_t *log);
void ngx_webrtc_dtls_ctx_destroy(ngx_webrtc_dtls_ctx_t *dctx);

ngx_int_t ngx_webrtc_dtls_init(ngx_webrtc_dtls_t *dtls,
    ngx_webrtc_dtls_ctx_t *dctx, ngx_flag_t is_client,
    const u_char *expected_fp, size_t expected_fp_len, ngx_log_t *log);
void ngx_webrtc_dtls_destroy(ngx_webrtc_dtls_t *dtls);

ngx_int_t ngx_webrtc_dtls_start(ngx_webrtc_dtls_t *dtls,
    ngx_webrtc_dtls_send_pt send_cb, void *send_data, ngx_log_t *log);

ngx_int_t ngx_webrtc_dtls_on_packet(ngx_webrtc_dtls_t *dtls,
    const u_char *buf, size_t len,
    ngx_webrtc_dtls_send_pt send_cb, void *send_data, ngx_log_t *log);

ngx_int_t ngx_webrtc_dtls_handle_timeout(ngx_webrtc_dtls_t *dtls,
    ngx_webrtc_dtls_send_pt send_cb, void *send_data, ngx_log_t *log);

#endif /* _NGX_WEBRTC_DTLS_H_INCLUDED_ */
