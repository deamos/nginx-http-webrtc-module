/*
 * Copyright (C) nginx-http-webrtc-module contributors
 * Dual-backend SRTP/SRTCP wrapper: libsrtp2 (when installed) or OpenSSL EVP (RFC 3711)
 */

#include <ngx_config.h>
#include <ngx_core.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/crypto.h>
#include "ngx_webrtc_srtp.h"


#if (NGX_WEBRTC_HAVE_LIBSRTP2)

ngx_int_t
ngx_webrtc_srtp_global_init(ngx_log_t *log)
{
    srtp_err_status_t  err;

    err = srtp_init();
    if (err != srtp_err_status_ok) {
        ngx_log_error(NGX_LOG_ERR, log, 0,
            "webrtc srtp: srtp_init() failed (%d)", (int) err);
        return NGX_ERROR;
    }

    return NGX_OK;
}


void
ngx_webrtc_srtp_global_shutdown(void)
{
    srtp_shutdown();
}


ngx_int_t
ngx_webrtc_srtp_init(ngx_webrtc_srtp_t *srtp,
    ngx_webrtc_srtp_profile_e profile,
    const u_char *key_salt, size_t key_salt_len,
    ngx_flag_t is_inbound, ngx_log_t *log)
{
    srtp_policy_t      policy;
    srtp_err_status_t  err;

    ngx_memzero(srtp, sizeof(ngx_webrtc_srtp_t));
    ngx_memzero(&policy, sizeof(policy));

    switch (profile) {
    case NGX_WEBRTC_SRTP_PROFILE_AES128_CM_SHA1_80:
        srtp_crypto_policy_set_aes_cm_128_hmac_sha1_80(&policy.rtp);
        srtp_crypto_policy_set_aes_cm_128_hmac_sha1_80(&policy.rtcp);
        break;
    case NGX_WEBRTC_SRTP_PROFILE_AEAD_AES_128_GCM:
        srtp_crypto_policy_set_aes_gcm_128_16_auth(&policy.rtp);
        srtp_crypto_policy_set_aes_gcm_128_16_auth(&policy.rtcp);
        break;
    default:
        return NGX_ERROR;
    }

    policy.ssrc.type = is_inbound ? ssrc_any_inbound : ssrc_any_outbound;
    policy.ssrc.value = 0;
    policy.key = (uint8_t *) key_salt;
    policy.window_size = 1024;
    policy.allow_repeat_tx = 1;
    policy.next = NULL;

    err = srtp_create(&srtp->session, &policy);
    if (err != srtp_err_status_ok) {
        ngx_log_error(NGX_LOG_ERR, log, 0,
            "webrtc srtp: srtp_create() failed (%d)", (int) err);
        return NGX_ERROR;
    }

    srtp->profile = profile;
    srtp->is_inbound = is_inbound;
    srtp->initialized = 1;

    return NGX_OK;
}


void
ngx_webrtc_srtp_destroy(ngx_webrtc_srtp_t *srtp)
{
    if (srtp->initialized && srtp->session) {
        srtp_dealloc(srtp->session);
        srtp->session = NULL;
    }
    srtp->initialized = 0;
}


ngx_int_t
ngx_webrtc_srtp_protect(ngx_webrtc_srtp_t *srtp, u_char *buf, size_t *len)
{
    int                ilen = (int) *len;
    srtp_err_status_t  err;

    if (!srtp->initialized) {
        return NGX_ERROR;
    }

    err = srtp_protect(srtp->session, buf, &ilen);
    if (err != srtp_err_status_ok) {
        return NGX_ERROR;
    }

    *len = (size_t) ilen;
    return NGX_OK;
}


ngx_int_t
ngx_webrtc_srtp_unprotect(ngx_webrtc_srtp_t *srtp, u_char *buf, size_t *len)
{
    int                ilen = (int) *len;
    srtp_err_status_t  err;

    if (!srtp->initialized) {
        return NGX_ERROR;
    }

    err = srtp_unprotect(srtp->session, buf, &ilen);
    if (err != srtp_err_status_ok) {
        return NGX_ERROR;
    }

    *len = (size_t) ilen;
    return NGX_OK;
}


ngx_int_t
ngx_webrtc_srtp_protect_rtcp(ngx_webrtc_srtp_t *srtp, u_char *buf, size_t *len)
{
    int                ilen = (int) *len;
    srtp_err_status_t  err;

    if (!srtp->initialized) {
        return NGX_ERROR;
    }

    err = srtp_protect_rtcp(srtp->session, buf, &ilen);
    if (err != srtp_err_status_ok) {
        return NGX_ERROR;
    }

    *len = (size_t) ilen;
    return NGX_OK;
}


ngx_int_t
ngx_webrtc_srtp_unprotect_rtcp(ngx_webrtc_srtp_t *srtp, u_char *buf, size_t *len)
{
    int                ilen = (int) *len;
    srtp_err_status_t  err;

    if (!srtp->initialized) {
        return NGX_ERROR;
    }

    err = srtp_unprotect_rtcp(srtp->session, buf, &ilen);
    if (err != srtp_err_status_ok) {
        return NGX_ERROR;
    }

    *len = (size_t) ilen;
    return NGX_OK;
}

#else /* Pure OpenSSL EVP RFC 3711 AES_CM_128_HMAC_SHA1_80 fallback */

static uint16_t
ngx_srtp_be16(const u_char *p)
{
    return (uint16_t) (((uint16_t) p[0] << 8) | p[1]);
}


static uint32_t
ngx_srtp_be32(const u_char *p)
{
    return ((uint32_t) p[0] << 24) |
           ((uint32_t) p[1] << 16) |
           ((uint32_t) p[2] << 8)  |
            (uint32_t) p[3];
}


static void
ngx_srtp_put_be32(u_char *p, uint32_t v)
{
    p[0] = (u_char) (v >> 24);
    p[1] = (u_char) ((v >> 16) & 0xff);
    p[2] = (u_char) ((v >> 8) & 0xff);
    p[3] = (u_char) (v & 0xff);
}


static ngx_int_t
ngx_srtp_aes_ctr_crypt(const u_char key[16], const u_char iv[16],
    const u_char *in, u_char *out, size_t len)
{
    EVP_CIPHER_CTX  *ctx;
    int              outl = 0, finl = 0;

    if (len == 0) {
        return NGX_OK;
    }

    ctx = EVP_CIPHER_CTX_new();
    if (ctx == NULL) {
        return NGX_ERROR;
    }

    if (EVP_EncryptInit_ex(ctx, EVP_aes_128_ctr(), NULL, key, iv) != 1 ||
        EVP_EncryptUpdate(ctx, out, &outl, in, (int) len) != 1 ||
        EVP_EncryptFinal_ex(ctx, out + outl, &finl) != 1)
    {
        EVP_CIPHER_CTX_free(ctx);
        return NGX_ERROR;
    }

    EVP_CIPHER_CTX_free(ctx);
    return NGX_OK;
}


/* RFC 3711 §4.3.1 key derivation with key_derivation_rate = 0 */
static ngx_int_t
ngx_srtp_kdf(const u_char master_key[16], const u_char master_salt[14],
    uint8_t label, u_char *out, size_t out_len)
{
    u_char  iv[16];
    u_char  zeros[32];

    if (out_len > sizeof(zeros)) {
        return NGX_ERROR;
    }

    ngx_memzero(zeros, out_len);
    ngx_memcpy(iv, master_salt, 14);
    iv[7] ^= label;
    iv[14] = 0;
    iv[15] = 0;

    return ngx_srtp_aes_ctr_crypt(master_key, iv, zeros, out, out_len);
}


/* RFC 3711 Appendix A per-SSRC ROC estimation (required for BUNDLE video+audio) */
static uint32_t
ngx_srtp_estimate_roc(ngx_webrtc_srtp_t *srtp, uint32_t ssrc, uint16_t seq,
    ngx_flag_t update)
{
    uint32_t    v;
    int32_t     diff;
    ngx_uint_t  i;
    int         slot = -1;

    for (i = 0; i < 8; i++) {
        if (srtp->ssrc_states[i].used && srtp->ssrc_states[i].ssrc == ssrc) {
            slot = (int) i;
            break;
        }
        if (!srtp->ssrc_states[i].used && slot < 0) {
            slot = (int) i;
        }
    }

    if (slot < 0) {
        return 0;
    }

    if (!srtp->ssrc_states[slot].used) {
        if (update) {
            srtp->ssrc_states[slot].used = 1;
            srtp->ssrc_states[slot].ssrc = ssrc;
            srtp->ssrc_states[slot].roc = 0;
            srtp->ssrc_states[slot].s_l = seq;
        }
        return 0;
    }

    v = srtp->ssrc_states[slot].roc;
    diff = (int32_t) seq - (int32_t) srtp->ssrc_states[slot].s_l;

    if (srtp->ssrc_states[slot].s_l < 32768) {
        if (diff > 32768) {
            v = (v > 0) ? (v - 1) : 0;
        } else if (update && seq > srtp->ssrc_states[slot].s_l) {
            srtp->ssrc_states[slot].s_l = seq;
        }
    } else {
        if (diff < -32768) {
            v = v + 1;
            if (update) {
                srtp->ssrc_states[slot].roc = v;
                srtp->ssrc_states[slot].s_l = seq;
            }
        } else if (update && seq > srtp->ssrc_states[slot].s_l) {
            srtp->ssrc_states[slot].s_l = seq;
        }
    }

    return v;
}


static size_t
ngx_srtp_rtp_header_len(const u_char *buf, size_t len)
{
    size_t    hlen;
    uint8_t   cc, has_ext;
    uint16_t  ext_words;

    if (len < 12) {
        return 0;
    }

    cc = buf[0] & 0x0f;
    has_ext = (buf[0] >> 4) & 0x01;
    hlen = 12 + (size_t) cc * 4;
    if (hlen > len) {
        return 0;
    }

    if (has_ext) {
        if (hlen + 4 > len) {
            return 0;
        }
        ext_words = ngx_srtp_be16(buf + hlen + 2);
        hlen += 4 + (size_t) ext_words * 4;
        if (hlen > len) {
            return 0;
        }
    }

    return hlen;
}


static void
ngx_srtp_build_rtp_iv(const u_char salt[14], uint32_t ssrc, uint32_t roc,
    uint16_t seq, u_char iv[16])
{
    ngx_memcpy(iv, salt, 14);
    iv[14] = 0;
    iv[15] = 0;

    iv[4]  ^= (u_char) (ssrc >> 24);
    iv[5]  ^= (u_char) ((ssrc >> 16) & 0xff);
    iv[6]  ^= (u_char) ((ssrc >> 8) & 0xff);
    iv[7]  ^= (u_char) (ssrc & 0xff);

    iv[8]  ^= (u_char) (roc >> 24);
    iv[9]  ^= (u_char) ((roc >> 16) & 0xff);
    iv[10] ^= (u_char) ((roc >> 8) & 0xff);
    iv[11] ^= (u_char) (roc & 0xff);

    iv[12] ^= (u_char) (seq >> 8);
    iv[13] ^= (u_char) (seq & 0xff);
}


static ngx_int_t
ngx_srtp_hmac_sha1_80(const u_char auth_key[20], const u_char *data,
    size_t data_len, const u_char *extra4, u_char tag[10])
{
    u_char         tmp[2048];
    u_char         md[EVP_MAX_MD_SIZE];
    unsigned int   md_len = 0;
    const u_char  *src = data;
    size_t         src_len = data_len;

    if (extra4 != NULL) {
        if (data_len + 4 > sizeof(tmp)) {
            return NGX_ERROR;
        }
        ngx_memcpy(tmp, data, data_len);
        ngx_memcpy(tmp + data_len, extra4, 4);
        src = tmp;
        src_len = data_len + 4;
    }

    if (HMAC(EVP_sha1(), auth_key, 20, src, src_len, md, &md_len) == NULL ||
        md_len < 10)
    {
        return NGX_ERROR;
    }

    ngx_memcpy(tag, md, 10);
    return NGX_OK;
}


ngx_int_t
ngx_webrtc_srtp_global_init(ngx_log_t *log)
{
    return NGX_OK;
}


void
ngx_webrtc_srtp_global_shutdown(void)
{
}


ngx_int_t
ngx_webrtc_srtp_init(ngx_webrtc_srtp_t *srtp,
    ngx_webrtc_srtp_profile_e profile,
    const u_char *key_salt, size_t key_salt_len,
    ngx_flag_t is_inbound, ngx_log_t *log)
{
    const u_char  *mkey, *msalt;

    ngx_memzero(srtp, sizeof(ngx_webrtc_srtp_t));

    if (profile != NGX_WEBRTC_SRTP_PROFILE_AES128_CM_SHA1_80 ||
        key_salt_len < 30)
    {
        ngx_log_error(NGX_LOG_ERR, log, 0,
            "webrtc srtp(openssl): unsupported profile or key length %uz",
            key_salt_len);
        return NGX_ERROR;
    }

    mkey = key_salt;
    msalt = key_salt + 16;

    if (ngx_srtp_kdf(mkey, msalt, 0x00, srtp->rtp_key, 16) != NGX_OK ||
        ngx_srtp_kdf(mkey, msalt, 0x01, srtp->rtp_auth_key, 20) != NGX_OK ||
        ngx_srtp_kdf(mkey, msalt, 0x02, srtp->rtp_salt, 14) != NGX_OK ||
        ngx_srtp_kdf(mkey, msalt, 0x03, srtp->rtcp_key, 16) != NGX_OK ||
        ngx_srtp_kdf(mkey, msalt, 0x04, srtp->rtcp_auth_key, 20) != NGX_OK ||
        ngx_srtp_kdf(mkey, msalt, 0x05, srtp->rtcp_salt, 14) != NGX_OK)
    {
        return NGX_ERROR;
    }

    srtp->profile = profile;
    srtp->is_inbound = is_inbound;
    srtp->initialized = 1;

    return NGX_OK;
}


void
ngx_webrtc_srtp_destroy(ngx_webrtc_srtp_t *srtp)
{
    ngx_explicit_memzero(srtp, sizeof(ngx_webrtc_srtp_t));
}


ngx_int_t
ngx_webrtc_srtp_protect(ngx_webrtc_srtp_t *srtp, u_char *buf, size_t *len)
{
    size_t    hlen, plen;
    uint16_t  seq;
    uint32_t  ssrc, roc;
    u_char    iv[16], roc_be[4], tag[10];

    if (!srtp->initialized) {
        return NGX_ERROR;
    }

    hlen = ngx_srtp_rtp_header_len(buf, *len);
    if (hlen == 0) {
        return NGX_ERROR;
    }

    seq = ngx_srtp_be16(buf + 2);
    ssrc = ngx_srtp_be32(buf + 8);
    roc = ngx_srtp_estimate_roc(srtp, ssrc, seq, 1);
    plen = *len - hlen;

    ngx_srtp_build_rtp_iv(srtp->rtp_salt, ssrc, roc, seq, iv);
    if (ngx_srtp_aes_ctr_crypt(srtp->rtp_key, iv, buf + hlen, buf + hlen,
                               plen) != NGX_OK)
    {
        return NGX_ERROR;
    }

    ngx_srtp_put_be32(roc_be, roc);
    if (ngx_srtp_hmac_sha1_80(srtp->rtp_auth_key, buf, *len, roc_be, tag)
        != NGX_OK)
    {
        return NGX_ERROR;
    }

    ngx_memcpy(buf + *len, tag, 10);
    *len += 10;

    return NGX_OK;
}


ngx_int_t
ngx_webrtc_srtp_unprotect(ngx_webrtc_srtp_t *srtp, u_char *buf, size_t *len)
{
    size_t    auth_len, hlen, plen;
    uint16_t  seq;
    uint32_t  ssrc, roc;
    u_char    iv[16], roc_be[4], tag[10];

    if (!srtp->initialized || *len < 12 + 10) {
        return NGX_ERROR;
    }

    auth_len = *len - 10;
    hlen = ngx_srtp_rtp_header_len(buf, auth_len);
    if (hlen == 0) {
        return NGX_ERROR;
    }

    seq = ngx_srtp_be16(buf + 2);
    ssrc = ngx_srtp_be32(buf + 8);
    roc = ngx_srtp_estimate_roc(srtp, ssrc, seq, 0);

    ngx_srtp_put_be32(roc_be, roc);
    if (ngx_srtp_hmac_sha1_80(srtp->rtp_auth_key, buf, auth_len, roc_be, tag)
        != NGX_OK)
    {
        return NGX_ERROR;
    }

    if (CRYPTO_memcmp(tag, buf + auth_len, 10) != 0) {
        return NGX_ERROR;
    }

    /* Update ROC state after authentication passes */
    (void) ngx_srtp_estimate_roc(srtp, ssrc, seq, 1);

    plen = auth_len - hlen;
    ngx_srtp_build_rtp_iv(srtp->rtp_salt, ssrc, roc, seq, iv);
    if (ngx_srtp_aes_ctr_crypt(srtp->rtp_key, iv, buf + hlen, buf + hlen,
                               plen) != NGX_OK)
    {
        return NGX_ERROR;
    }

    *len = auth_len;
    return NGX_OK;
}


ngx_int_t
ngx_webrtc_srtp_protect_rtcp(ngx_webrtc_srtp_t *srtp, u_char *buf, size_t *len)
{
    uint32_t  ssrc, idx, e_idx;
    u_char    iv[16], tag[10];

    if (!srtp->initialized || *len < 8) {
        return NGX_ERROR;
    }

    ssrc = ngx_srtp_be32(buf + 4);
    idx = (++srtp->srtcp_index) & 0x7fffffffU;

    ngx_srtp_build_rtp_iv(srtp->rtcp_salt, ssrc, idx >> 16,
                          (uint16_t) (idx & 0xffff), iv);
    if (ngx_srtp_aes_ctr_crypt(srtp->rtcp_key, iv, buf + 8, buf + 8, *len - 8)
        != NGX_OK)
    {
        return NGX_ERROR;
    }

    e_idx = 0x80000000U | idx;
    ngx_srtp_put_be32(buf + *len, e_idx);
    *len += 4;

    if (ngx_srtp_hmac_sha1_80(srtp->rtcp_auth_key, buf, *len, NULL, tag)
        != NGX_OK)
    {
        return NGX_ERROR;
    }

    ngx_memcpy(buf + *len, tag, 10);
    *len += 10;

    return NGX_OK;
}


ngx_int_t
ngx_webrtc_srtp_unprotect_rtcp(ngx_webrtc_srtp_t *srtp, u_char *buf, size_t *len)
{
    size_t    auth_len, rtcp_len;
    uint32_t  ssrc, e_idx, idx;
    u_char    iv[16], tag[10];

    if (!srtp->initialized || *len < 8 + 4 + 10) {
        return NGX_ERROR;
    }

    auth_len = *len - 10;
    if (ngx_srtp_hmac_sha1_80(srtp->rtcp_auth_key, buf, auth_len, NULL, tag)
        != NGX_OK)
    {
        return NGX_ERROR;
    }

    if (CRYPTO_memcmp(tag, buf + auth_len, 10) != 0) {
        return NGX_ERROR;
    }

    rtcp_len = auth_len - 4;
    e_idx = ngx_srtp_be32(buf + rtcp_len);
    idx = e_idx & 0x7fffffffU;

    if (e_idx & 0x80000000U) {
        ssrc = ngx_srtp_be32(buf + 4);
        ngx_srtp_build_rtp_iv(srtp->rtcp_salt, ssrc, idx >> 16,
                              (uint16_t) (idx & 0xffff), iv);
        if (ngx_srtp_aes_ctr_crypt(srtp->rtcp_key, iv, buf + 8, buf + 8,
                                   rtcp_len - 8) != NGX_OK)
        {
            return NGX_ERROR;
        }
    }

    *len = rtcp_len;
    return NGX_OK;
}

#endif /* NGX_WEBRTC_HAVE_LIBSRTP2 */
