/*
 * Copyright (C) nginx-http-webrtc-module contributors
 * RFC 3550 RTP/RTCP framing & RFC 4585 NACK/PLI helpers
 */

#include <ngx_config.h>
#include <ngx_core.h>
#include "ngx_webrtc_rtp.h"


static uint16_t
ngx_rtp_be16(const u_char *p)
{
    return (uint16_t) (((uint16_t) p[0] << 8) | p[1]);
}


static uint32_t
ngx_rtp_be32(const u_char *p)
{
    return ((uint32_t) p[0] << 24) |
           ((uint32_t) p[1] << 16) |
           ((uint32_t) p[2] << 8)  |
            (uint32_t) p[3];
}


static void
ngx_rtp_put_be16(u_char *p, uint16_t v)
{
    p[0] = (u_char) (v >> 8);
    p[1] = (u_char) (v & 0xff);
}


static void
ngx_rtp_put_be32(u_char *p, uint32_t v)
{
    p[0] = (u_char) (v >> 24);
    p[1] = (u_char) ((v >> 16) & 0xff);
    p[2] = (u_char) ((v >> 8) & 0xff);
    p[3] = (u_char) (v & 0xff);
}


ngx_flag_t
ngx_webrtc_rtcp_is_rtcp(const u_char *buf, size_t len)
{
    uint8_t  pt;

    if (len < 8) {
        return 0;
    }

    pt = buf[1] & 0x7f;
    /* RFC 5761: RTCP packet types 200..211 (72..83 without marker bit) */
    return (buf[1] >= 192 && buf[1] <= 223) || (pt >= 64 && pt <= 95);
}


ngx_int_t
ngx_webrtc_rtp_parse(const u_char *buf, size_t len, ngx_webrtc_rtp_pkt_t *pkt)
{
    size_t    hlen, plen;
    uint16_t  ext_words;

    if (len < NGX_WEBRTC_RTP_HEADER_SIZE) {
        return NGX_ERROR;
    }

    pkt->version   = (buf[0] >> 6) & 0x03;
    pkt->padding   = (buf[0] >> 5) & 0x01;
    pkt->extension = (buf[0] >> 4) & 0x01;
    pkt->cc        = buf[0] & 0x0f;
    pkt->marker    = (buf[1] >> 7) & 0x01;
    pkt->pt        = buf[1] & 0x7f;
    pkt->seq       = ngx_rtp_be16(buf + 2);
    pkt->ts        = ngx_rtp_be32(buf + 4);
    pkt->ssrc      = ngx_rtp_be32(buf + 8);

    if (pkt->version != 2) {
        return NGX_ERROR;
    }

    hlen = NGX_WEBRTC_RTP_HEADER_SIZE + (size_t) pkt->cc * 4;
    if (hlen > len) {
        return NGX_ERROR;
    }

    if (pkt->extension) {
        if (hlen + 4 > len) {
            return NGX_ERROR;
        }
        ext_words = ngx_rtp_be16(buf + hlen + 2);
        hlen += 4 + (size_t) ext_words * 4;
        if (hlen > len) {
            return NGX_ERROR;
        }
    }

    plen = len - hlen;
    if (pkt->padding) {
        uint8_t  pad_len;
        if (plen == 0) {
            return NGX_ERROR;
        }
        pad_len = buf[len - 1];
        if (pad_len == 0 || pad_len > plen) {
            return NGX_ERROR;
        }
        plen -= pad_len;
    }

    pkt->payload = buf + hlen;
    pkt->payload_len = plen;

    return NGX_OK;
}


size_t
ngx_webrtc_rtp_build(u_char *out, uint8_t pt, uint8_t marker,
    uint16_t seq, uint32_t ts, uint32_t ssrc,
    const u_char *payload, size_t payload_len)
{
    out[0] = 0x80; /* V=2, P=0, X=0, CC=0 */
    out[1] = (uint8_t) ((marker ? 0x80 : 0x00) | (pt & 0x7f));
    ngx_rtp_put_be16(out + 2, seq);
    ngx_rtp_put_be32(out + 4, ts);
    ngx_rtp_put_be32(out + 8, ssrc);

    if (payload && payload_len > 0) {
        ngx_memcpy(out + 12, payload, payload_len);
    }

    return 12 + payload_len;
}


size_t
ngx_webrtc_rtcp_build_pli(u_char *out, uint32_t sender_ssrc,
    uint32_t media_ssrc)
{
    out[0] = (2 << 6) | NGX_RTCP_PSFB_FMT_PLI;
    out[1] = NGX_RTCP_PT_PSFB;
    ngx_rtp_put_be16(out + 2, 2); /* length in 32-bit words minus 1 */
    ngx_rtp_put_be32(out + 4, sender_ssrc);
    ngx_rtp_put_be32(out + 8, media_ssrc);
    return 12;
}


size_t
ngx_webrtc_rtcp_build_compound_pli(u_char *out, uint32_t sender_ssrc,
    uint32_t media_ssrc)
{
    size_t  n;

    /* RFC 3550 compound RTCP: minimal RR (8 bytes) + PSFB PLI (12 bytes) */
    n = ngx_webrtc_rtcp_build_rr(out, sender_ssrc);
    n += ngx_webrtc_rtcp_build_pli(out + n, sender_ssrc, media_ssrc);
    return n;
}


size_t
ngx_webrtc_rtcp_build_rr(u_char *out, uint32_t sender_ssrc)
{
    out[0] = (2 << 6); /* V=2, P=0, RC=0 */
    out[1] = NGX_RTCP_PT_RR;
    ngx_rtp_put_be16(out + 2, 1); /* length = 1 (8 bytes) */
    ngx_rtp_put_be32(out + 4, sender_ssrc);
    return 8;
}


ngx_uint_t
ngx_webrtc_rtcp_parse_nack(const u_char *buf, size_t len,
    uint16_t *seqs, ngx_uint_t max_seqs)
{
    size_t      pos = 0, pkt_len, fci_pos;
    uint8_t     fmt, pt;
    uint16_t    words, pid, blp;
    ngx_uint_t  count = 0, bit;

    while (pos + 4 <= len) {
        fmt = buf[pos] & 0x1f;
        pt = buf[pos + 1];
        words = ngx_rtp_be16(buf + pos + 2);
        pkt_len = ((size_t) words + 1) * 4;

        if (pos + pkt_len > len) {
            break;
        }

        if (pt == NGX_RTCP_PT_RTPFB && fmt == NGX_RTCP_RTPFB_FMT_NACK &&
            pkt_len >= 16)
        {
            for (fci_pos = pos + 12; fci_pos + 4 <= pos + pkt_len; fci_pos += 4)
            {
                pid = ngx_rtp_be16(buf + fci_pos);
                blp = ngx_rtp_be16(buf + fci_pos + 2);

                if (count < max_seqs) {
                    seqs[count++] = pid;
                }
                for (bit = 0; bit < 16 && count < max_seqs; bit++) {
                    if (blp & (1U << bit)) {
                        seqs[count++] = (uint16_t) (pid + 1 + bit);
                    }
                }
            }
        }

        pos += pkt_len;
    }

    return count;
}


ngx_flag_t
ngx_webrtc_rtcp_has_pli(const u_char *buf, size_t len)
{
    size_t    pos = 0, pkt_len;
    uint8_t   fmt, pt;
    uint16_t  words;

    while (pos + 4 <= len) {
        fmt = buf[pos] & 0x1f;
        pt = buf[pos + 1];
        words = ngx_rtp_be16(buf + pos + 2);
        pkt_len = ((size_t) words + 1) * 4;

        if (pos + pkt_len > len) {
            break;
        }

        if (pt == NGX_RTCP_PT_PSFB &&
            (fmt == NGX_RTCP_PSFB_FMT_PLI || fmt == NGX_RTCP_PSFB_FMT_FIR))
        {
            return 1;
        }

        pos += pkt_len;
    }

    return 0;
}


ngx_int_t
ngx_webrtc_nack_buf_init(ngx_webrtc_nack_buf_t *nb,
    ngx_pool_t *pool, ngx_uint_t capacity)
{
    ngx_uint_t  cap;

    if (capacity == 0) {
        nb->slots = NULL;
        nb->capacity = 0;
        nb->mask = 0;
        return NGX_OK;
    }

    if (capacity > 65536) {
        capacity = 65536;
    }

    cap = 1;
    while (cap < capacity) {
        cap <<= 1;
    }

    nb->slots = ngx_pcalloc(pool, sizeof(ngx_webrtc_nack_slot_t) * cap);
    if (nb->slots == NULL) {
        return NGX_ERROR;
    }

    nb->capacity = cap;
    nb->mask = cap - 1;
    return NGX_OK;
}


void
ngx_webrtc_nack_buf_store(ngx_webrtc_nack_buf_t *nb, uint16_t seq,
    const u_char *pkt, size_t len)
{
    ngx_webrtc_nack_slot_t  *slot;

    if (nb->slots == NULL || nb->capacity == 0 ||
        len > NGX_WEBRTC_RTP_MAX_PACKET)
    {
        return;
    }

    slot = &nb->slots[seq & nb->mask];
    slot->valid = 1;
    slot->seq = seq;
    slot->len = len;
    ngx_memcpy(slot->data, pkt, len);
}


void
ngx_webrtc_nack_buf_store_rtp(ngx_webrtc_nack_buf_t *nb, uint8_t marker,
    uint16_t seq, uint32_t rtp_ts, const u_char *payload, size_t payload_len)
{
    ngx_webrtc_nack_slot_t  *slot;

    if (nb->slots == NULL || nb->capacity == 0 ||
        payload_len + NGX_WEBRTC_RTP_HEADER_SIZE > NGX_WEBRTC_RTP_MAX_PACKET)
    {
        return;
    }

    slot = &nb->slots[seq & nb->mask];
    slot->len = ngx_webrtc_rtp_build(slot->data, 0, marker, seq, rtp_ts, 0,
                                     payload, payload_len);
    slot->seq = seq;
    slot->valid = 1;
}


ngx_webrtc_nack_slot_t *
ngx_webrtc_nack_buf_get(ngx_webrtc_nack_buf_t *nb, uint16_t seq)
{
    ngx_webrtc_nack_slot_t  *slot;

    if (nb->slots == NULL || nb->capacity == 0) {
        return NULL;
    }

    slot = &nb->slots[seq & nb->mask];
    if (!slot->valid || slot->seq != seq) {
        return NULL;
    }

    return slot;
}
