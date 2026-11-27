/*
 * Copyright (C) nginx-http-webrtc-module contributors
 * Dual-backend SRTP/SRTCP wrapper: libsrtp2 (when installed) or OpenSSL EVP (RFC 3711)
 */

#ifndef _NGX_WEBRTC_SRTP_H_INCLUDED_
#define _NGX_WEBRTC_SRTP_H_INCLUDED_

#include <ngx_config.h>
#include <ngx_core.h>
#include "ngx_webrtc_dtls.h"

#if (NGX_WEBRTC_HAVE_LIBSRTP2)
#include <srtp2/srtp.h>
#endif

typedef struct {
    ngx_flag_t                 initialized;
    ngx_flag_t                 is_inbound;
    ngx_webrtc_srtp_profile_e  profile;

#if (NGX_WEBRTC_HAVE_LIBSRTP2)
    srtp_t                     session;
#else
    /* Pure OpenSSL EVP RFC 3711 (AES_CM_128_HMAC_SHA1_80) state */
    u_char                     rtp_key[16];
    u_char                     rtp_salt[14];
    u_char                     rtp_auth_key[20];

    u_char                     rtcp_key[16];
    u_char                     rtcp_salt[14];
    u_char                     rtcp_auth_key[20];

    struct {
        uint32_t               ssrc;
        uint32_t               roc;
        uint16_t               s_l;
        ngx_flag_t             used;
    } ssrc_states[8];

    uint32_t                   srtcp_index;
#endif
} ngx_webrtc_srtp_t;

ngx_int_t ngx_webrtc_srtp_global_init(ngx_log_t *log);
void ngx_webrtc_srtp_global_shutdown(void);

ngx_int_t ngx_webrtc_srtp_init(ngx_webrtc_srtp_t *srtp,
    ngx_webrtc_srtp_profile_e profile,
    const u_char *key_salt, size_t key_salt_len,
    ngx_flag_t is_inbound, ngx_log_t *log);

void ngx_webrtc_srtp_destroy(ngx_webrtc_srtp_t *srtp);

/* In-place protect/unprotect; buf must have at least 16 bytes tailroom for protect */
ngx_int_t ngx_webrtc_srtp_protect(ngx_webrtc_srtp_t *srtp,
    u_char *buf, size_t *len);
ngx_int_t ngx_webrtc_srtp_unprotect(ngx_webrtc_srtp_t *srtp,
    u_char *buf, size_t *len);

ngx_int_t ngx_webrtc_srtp_protect_rtcp(ngx_webrtc_srtp_t *srtp,
    u_char *buf, size_t *len);
ngx_int_t ngx_webrtc_srtp_unprotect_rtcp(ngx_webrtc_srtp_t *srtp,
    u_char *buf, size_t *len);

#endif /* _NGX_WEBRTC_SRTP_H_INCLUDED_ */
