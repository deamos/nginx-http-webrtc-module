/*
 * Copyright (C) nginx-http-webrtc-module contributors
 * RFC 5389 STUN / RFC 8445 ICE-Lite parser and responder
 */

#include <ngx_config.h>
#include <ngx_core.h>
#include <openssl/hmac.h>
#include <openssl/evp.h>
#include "ngx_webrtc_stun.h"


static uint16_t
ngx_stun_be16(const u_char *p)
{
    return (uint16_t) (((uint16_t) p[0] << 8) | p[1]);
}


static uint32_t
ngx_stun_be32(const u_char *p)
{
    return ((uint32_t) p[0] << 24) |
           ((uint32_t) p[1] << 16) |
           ((uint32_t) p[2] << 8)  |
            (uint32_t) p[3];
}


static void
ngx_stun_put_be16(u_char *p, uint16_t v)
{
    p[0] = (u_char) (v >> 8);
    p[1] = (u_char) (v & 0xff);
}


static void
ngx_stun_put_be32(u_char *p, uint32_t v)
{
    p[0] = (u_char) (v >> 24);
    p[1] = (u_char) ((v >> 16) & 0xff);
    p[2] = (u_char) ((v >> 8) & 0xff);
    p[3] = (u_char) (v & 0xff);
}


/* Standard IEEE 802.3 CRC-32 for STUN FINGERPRINT */
static uint32_t
ngx_stun_crc32(const u_char *data, size_t len)
{
    uint32_t  crc = 0xffffffffU;
    size_t    i;
    int       bit;

    for (i = 0; i < len; i++) {
        crc ^= data[i];
        for (bit = 0; bit < 8; bit++) {
            if (crc & 1) {
                crc = (crc >> 1) ^ 0xedb88320U;
            } else {
                crc >>= 1;
            }
        }
    }

    return crc ^ 0xffffffffU;
}


static ngx_int_t
ngx_stun_parse_mapped_addr(const u_char *val, size_t len,
    const u_char txn_id[12], ngx_flag_t is_xor,
    struct sockaddr_storage *out, socklen_t *out_len)
{
    uint8_t   family;
    uint16_t  port;

    if (len < 4) {
        return NGX_ERROR;
    }

    family = val[1];
    port = ngx_stun_be16(val + 2);
    if (is_xor) {
        port ^= (uint16_t) (NGX_STUN_MAGIC_COOKIE >> 16);
    }

    if (family == 0x01) {
        struct sockaddr_in  *sin;
        uint32_t             addr;

        if (len != 8) {
            return NGX_ERROR;
        }

        addr = ngx_stun_be32(val + 4);
        if (is_xor) {
            addr ^= NGX_STUN_MAGIC_COOKIE;
        }

        ngx_memzero(out, sizeof(*out));
        sin = (struct sockaddr_in *) out;
        sin->sin_family = AF_INET;
        sin->sin_port = htons(port);
        sin->sin_addr.s_addr = htonl(addr);
        *out_len = sizeof(struct sockaddr_in);
        return NGX_OK;
#if (NGX_HAVE_INET6)
    } else if (family == 0x02) {
        struct sockaddr_in6  *sin6;
        u_char                mask[16];
        int                   i;

        if (len != 20) {
            return NGX_ERROR;
        }

        ngx_memzero(out, sizeof(*out));
        sin6 = (struct sockaddr_in6 *) out;
        sin6->sin6_family = AF_INET6;
        sin6->sin6_port = htons(port);

        if (is_xor) {
            ngx_stun_put_be32(mask, NGX_STUN_MAGIC_COOKIE);
            ngx_memcpy(mask + 4, txn_id, 12);
            for (i = 0; i < 16; i++) {
                sin6->sin6_addr.s6_addr[i] = val[4 + i] ^ mask[i];
            }
        } else {
            ngx_memcpy(sin6->sin6_addr.s6_addr, val + 4, 16);
        }

        *out_len = sizeof(struct sockaddr_in6);
        return NGX_OK;
#endif
    }

    return NGX_ERROR;
}


ngx_int_t
ngx_webrtc_stun_parse(const u_char *buf, size_t len,
    ngx_webrtc_stun_msg_t *msg)
{
    size_t    pos, attr_padded;
    uint16_t  attr_type, attr_len;
    u_char   *colon;

    if (len < NGX_STUN_HEADER_SIZE) {
        return NGX_ERROR;
    }

    /* Top 2 bits of STUN must be 00 */
    if ((buf[0] & 0xc0) != 0) {
        return NGX_ERROR;
    }

    if (ngx_stun_be32(buf + 4) != NGX_STUN_MAGIC_COOKIE) {
        return NGX_ERROR;
    }

    ngx_memzero(msg, sizeof(ngx_webrtc_stun_msg_t));
    msg->msg_type = ngx_stun_be16(buf);
    msg->msg_len = ngx_stun_be16(buf + 2);

    if ((size_t) msg->msg_len + NGX_STUN_HEADER_SIZE > len ||
        (msg->msg_len & 3) != 0)
    {
        return NGX_ERROR;
    }

    ngx_memcpy(msg->txn_id, buf + 8, 12);

    pos = NGX_STUN_HEADER_SIZE;
    while (pos + 4 <= NGX_STUN_HEADER_SIZE + (size_t) msg->msg_len) {
        attr_type = ngx_stun_be16(buf + pos);
        attr_len = ngx_stun_be16(buf + pos + 2);
        pos += 4;

        if (pos + attr_len > NGX_STUN_HEADER_SIZE + (size_t) msg->msg_len) {
            return NGX_ERROR;
        }

        switch (attr_type) {
        case NGX_STUN_ATTR_USERNAME:
            msg->username_len = ngx_min((size_t) attr_len,
                                        sizeof(msg->username) - 1);
            ngx_memcpy(msg->username, buf + pos, msg->username_len);
            msg->username[msg->username_len] = '\0';

            colon = ngx_strlchr(msg->username,
                                msg->username + msg->username_len, ':');
            if (colon != NULL) {
                msg->local_ufrag_len = ngx_min((size_t) (colon - msg->username),
                                               sizeof(msg->local_ufrag) - 1);
                ngx_memcpy(msg->local_ufrag, msg->username,
                           msg->local_ufrag_len);
                msg->local_ufrag[msg->local_ufrag_len] = '\0';

                msg->remote_ufrag_len = ngx_min(
                    (size_t) ((msg->username + msg->username_len) - (colon + 1)),
                    sizeof(msg->remote_ufrag) - 1);
                ngx_memcpy(msg->remote_ufrag, colon + 1,
                           msg->remote_ufrag_len);
                msg->remote_ufrag[msg->remote_ufrag_len] = '\0';
            }
            break;

        case NGX_STUN_ATTR_MESSAGE_INTEGRITY:
            if (attr_len == 20) {
                msg->has_integrity = 1;
                msg->integrity_offset = pos - 4;
                ngx_memcpy(msg->integrity, buf + pos, 20);
            }
            break;

        case NGX_STUN_ATTR_FINGERPRINT:
            if (attr_len == 4) {
                uint32_t  expected = ngx_stun_crc32(buf, pos - 4) ^ 0x5354554eU;
                uint32_t  got = ngx_stun_be32(buf + pos);
                if (expected != got) {
                    return NGX_ERROR;
                }
                msg->has_fingerprint = 1;
            }
            break;

        case NGX_STUN_ATTR_USE_CANDIDATE:
            msg->use_candidate = 1;
            break;

        case NGX_STUN_ATTR_XOR_MAPPED_ADDR:
            if (ngx_stun_parse_mapped_addr(buf + pos, attr_len, msg->txn_id, 1,
                    &msg->mapped_addr, &msg->mapped_addrlen) != NGX_OK)
            {
                return NGX_ERROR;
            }
            msg->has_mapped_addr = 1;
            msg->has_xor_mapped_addr = 1;
            break;

        case NGX_STUN_ATTR_MAPPED_ADDR:
            if (!msg->has_xor_mapped_addr) {
                if (ngx_stun_parse_mapped_addr(buf + pos, attr_len,
                        msg->txn_id, 0,
                        &msg->mapped_addr, &msg->mapped_addrlen) != NGX_OK)
                {
                    return NGX_ERROR;
                }
                msg->has_mapped_addr = 1;
            }
            break;

        default:
            break;
        }

        attr_padded = (attr_len + 3) & ~(size_t) 3;
        pos += attr_padded;
    }

    return NGX_OK;
}


ngx_int_t
ngx_webrtc_stun_verify_integrity(const u_char *buf, size_t len,
    const ngx_webrtc_stun_msg_t *msg, const u_char *pwd, size_t pwd_len)
{
    u_char        tmp[2048];
    u_char        digest[EVP_MAX_MD_SIZE];
    unsigned int  dlen = 0;
    uint16_t      adj_len;

    if (!msg->has_integrity || pwd == NULL || pwd_len == 0) {
        return NGX_ERROR;
    }

    if (msg->integrity_offset < NGX_STUN_HEADER_SIZE ||
        msg->integrity_offset > sizeof(tmp) ||
        msg->integrity_offset + 24 > len)
    {
        return NGX_ERROR;
    }

    ngx_memcpy(tmp, buf, msg->integrity_offset);

    /* RFC 5389 §15.4: length field covers up to & including MESSAGE-INTEGRITY (24 bytes) */
    adj_len = (uint16_t) (msg->integrity_offset - NGX_STUN_HEADER_SIZE + 24);
    ngx_stun_put_be16(tmp + 2, adj_len);

    if (HMAC(EVP_sha1(), pwd, (int) pwd_len, tmp, msg->integrity_offset,
             digest, &dlen) == NULL || dlen != 20)
    {
        return NGX_ERROR;
    }

    if (CRYPTO_memcmp(digest, msg->integrity, 20) != 0) {
        return NGX_ERROR;
    }

    return NGX_OK;
}


ngx_int_t
ngx_webrtc_stun_build_binding_request(const u_char txn_id[12],
    u_char *out_buf, size_t *out_len)
{
    if (txn_id == NULL || out_buf == NULL || out_len == NULL) {
        return NGX_ERROR;
    }

    ngx_stun_put_be16(out_buf, NGX_STUN_BINDING_REQUEST);
    ngx_stun_put_be16(out_buf + 2, 0);
    ngx_stun_put_be32(out_buf + 4, NGX_STUN_MAGIC_COOKIE);
    ngx_memcpy(out_buf + 8, txn_id, 12);

    *out_len = NGX_STUN_HEADER_SIZE;
    return NGX_OK;
}


ngx_int_t
ngx_webrtc_stun_build_binding_response(
    const ngx_webrtc_stun_msg_t *req,
    const struct sockaddr *peer_addr,
    const u_char *local_pwd, size_t local_pwd_len,
    u_char *out_buf, size_t *out_len)
{
    u_char       *p;
    size_t        mi_offset, total_body_len;
    u_char        digest[EVP_MAX_MD_SIZE];
    unsigned int  dlen = 0;
    uint32_t      fp;

    p = out_buf;

    /* STUN Header (20 bytes) */
    ngx_stun_put_be16(p, NGX_STUN_BINDING_RESPONSE);
    ngx_stun_put_be16(p + 2, 0); /* filled below */
    ngx_stun_put_be32(p + 4, NGX_STUN_MAGIC_COOKIE);
    ngx_memcpy(p + 8, req->txn_id, 12);
    p += NGX_STUN_HEADER_SIZE;

    /* XOR-MAPPED-ADDRESS */
    if (peer_addr->sa_family == AF_INET) {
        const struct sockaddr_in  *sin = (const struct sockaddr_in *) peer_addr;
        uint16_t                   xport;
        uint32_t                   xaddr;

        ngx_stun_put_be16(p, NGX_STUN_ATTR_XOR_MAPPED_ADDR);
        ngx_stun_put_be16(p + 2, 8);
        p[4] = 0x00;
        p[5] = 0x01; /* IPv4 */

        xport = ntohs(sin->sin_port) ^ (uint16_t) (NGX_STUN_MAGIC_COOKIE >> 16);
        ngx_stun_put_be16(p + 6, xport);

        xaddr = ntohl(sin->sin_addr.s_addr) ^ NGX_STUN_MAGIC_COOKIE;
        ngx_stun_put_be32(p + 8, xaddr);
        p += 12;
#if (NGX_HAVE_INET6)
    } else if (peer_addr->sa_family == AF_INET6) {
        const struct sockaddr_in6  *sin6 =
            (const struct sockaddr_in6 *) peer_addr;
        uint16_t                    xport;
        u_char                      mask[16];
        int                         i;

        ngx_stun_put_be16(p, NGX_STUN_ATTR_XOR_MAPPED_ADDR);
        ngx_stun_put_be16(p + 2, 20);
        p[4] = 0x00;
        p[5] = 0x02; /* IPv6 */

        xport = ntohs(sin6->sin6_port) ^
                (uint16_t) (NGX_STUN_MAGIC_COOKIE >> 16);
        ngx_stun_put_be16(p + 6, xport);

        ngx_stun_put_be32(mask, NGX_STUN_MAGIC_COOKIE);
        ngx_memcpy(mask + 4, req->txn_id, 12);
        for (i = 0; i < 16; i++) {
            p[8 + i] = sin6->sin6_addr.s6_addr[i] ^ mask[i];
        }
        p += 24;
#endif
    } else {
        return NGX_ERROR;
    }

    /* MESSAGE-INTEGRITY */
    if (local_pwd != NULL && local_pwd_len > 0) {
        mi_offset = (size_t) (p - out_buf);
        /* Set length covering up to & including MESSAGE-INTEGRITY (24 bytes) */
        ngx_stun_put_be16(out_buf + 2,
            (uint16_t) (mi_offset - NGX_STUN_HEADER_SIZE + 24));

        if (HMAC(EVP_sha1(), local_pwd, (int) local_pwd_len,
                 out_buf, mi_offset, digest, &dlen) == NULL || dlen != 20)
        {
            return NGX_ERROR;
        }

        ngx_stun_put_be16(p, NGX_STUN_ATTR_MESSAGE_INTEGRITY);
        ngx_stun_put_be16(p + 2, 20);
        ngx_memcpy(p + 4, digest, 20);
        p += 24;
    }

    /* FINGERPRINT (8 bytes) */
    total_body_len = (size_t) (p - out_buf) - NGX_STUN_HEADER_SIZE + 8;
    ngx_stun_put_be16(out_buf + 2, (uint16_t) total_body_len);

    fp = ngx_stun_crc32(out_buf, (size_t) (p - out_buf)) ^ 0x5354554eU;
    ngx_stun_put_be16(p, NGX_STUN_ATTR_FINGERPRINT);
    ngx_stun_put_be16(p + 2, 4);
    ngx_stun_put_be32(p + 4, fp);
    p += 8;

    *out_len = (size_t) (p - out_buf);
    return NGX_OK;
}
