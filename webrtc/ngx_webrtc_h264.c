/*
 * Copyright (C) nginx-http-webrtc-module contributors
 * H.264 AVCC (FLV/RTMP) <-> RFC 6184 RTP packetizer & depacketizer
 */

#include <ngx_config.h>
#include <ngx_core.h>
#include "ngx_webrtc_h264.h"


static uint32_t
ngx_h264_read_nal_len(const u_char *p, uint8_t nbytes)
{
    uint32_t  v = 0;
    uint8_t   i;

    for (i = 0; i < nbytes; i++) {
        v = (v << 8) | p[i];
    }

    return v;
}


ngx_int_t
ngx_webrtc_h264_parse_avcc(const u_char *flv_body, size_t len,
    ngx_webrtc_h264_config_t *cfg)
{
    const u_char  *p, *end;
    uint8_t        num_sps, num_pps;
    uint16_t       slen, plen;

    /* FLV video tag: [0]=frame/codec, [1]=avc_pkt_type(0), [2..4]=cts, [5..]=AVCDecoderConfigurationRecord */
    if (len < 13) {
        return NGX_ERROR;
    }

    if ((flv_body[0] & 0x0f) != 7 || flv_body[1] != 0) {
        return NGX_ERROR;
    }

    p = flv_body + 5;
    end = flv_body + len;

    if (p + 6 > end) {
        return NGX_ERROR;
    }

    /* version(1) profile(1) compat(1) level(1) lenSizeMinusOne(1) numSPS(1) */
    cfg->nal_len_size = (uint8_t) ((p[4] & 0x03) + 1);
    num_sps = p[5] & 0x1f;
    p += 6;

    cfg->sps_len = 0;
    cfg->pps_len = 0;

    if (num_sps > 0 && p + 2 <= end) {
        slen = (uint16_t) (((uint16_t) p[0] << 8) | p[1]);
        p += 2;
        if (p + slen > end) {
            return NGX_ERROR;
        }
        if (slen <= NGX_WEBRTC_H264_MAX_SPS) {
            ngx_memcpy(cfg->sps, p, slen);
            cfg->sps_len = slen;
        }
        p += slen;
        /* Skip any extra SPS */
        while (--num_sps > 0 && p + 2 <= end) {
            slen = (uint16_t) (((uint16_t) p[0] << 8) | p[1]);
            p += 2;
            if (p + slen > end) {
                return NGX_ERROR;
            }
            p += slen;
        }
    }

    if (p + 1 > end) {
        return NGX_OK;
    }

    num_pps = *p++;
    if (num_pps > 0 && p + 2 <= end) {
        plen = (uint16_t) (((uint16_t) p[0] << 8) | p[1]);
        p += 2;
        if (p + plen > end) {
            return NGX_ERROR;
        }
        if (plen <= NGX_WEBRTC_H264_MAX_PPS) {
            ngx_memcpy(cfg->pps, p, plen);
            cfg->pps_len = plen;
        }
    }

    return NGX_OK;
}


static ngx_int_t
ngx_webrtc_h264_emit_nalu(const u_char *nalu, size_t nalu_len,
    uint32_t rtp_ts, uint8_t is_last_in_au,
    ngx_webrtc_rtp_emit_pt emit_cb, void *emit_ctx)
{
    u_char   fua[NGX_WEBRTC_RTP_MTU + 2];
    uint8_t  nal_hdr, nal_type, nri;
    size_t   offset, max_chunk, chunk;
    uint8_t  start_bit, end_bit;

    if (nalu_len == 0) {
        return NGX_OK;
    }

    if (nalu_len <= NGX_WEBRTC_RTP_MTU) {
        return emit_cb(emit_ctx, nalu, nalu_len, rtp_ts, is_last_in_au);
    }

    /* Fragment via RFC 6184 FU-A (type 28) */
    nal_hdr  = nalu[0];
    nri      = nal_hdr & 0xe0; /* F + NRI */
    nal_type = nal_hdr & 0x1f;
    offset   = 1;
    max_chunk = NGX_WEBRTC_RTP_MTU - 2;

    while (offset < nalu_len) {
        chunk = ngx_min(max_chunk, nalu_len - offset);
        start_bit = (offset == 1) ? 0x80 : 0x00;
        end_bit   = (offset + chunk >= nalu_len) ? 0x40 : 0x00;

        fua[0] = nri | 28; /* FU indicator */
        fua[1] = start_bit | end_bit | nal_type;
        ngx_memcpy(fua + 2, nalu + offset, chunk);

        if (emit_cb(emit_ctx, fua, chunk + 2, rtp_ts,
                    (end_bit && is_last_in_au) ? 1 : 0) != NGX_OK)
        {
            return NGX_ERROR;
        }

        offset += chunk;
    }

    return NGX_OK;
}


ngx_int_t
ngx_webrtc_h264_packetize_flv(const u_char *flv_body, size_t len,
    uint32_t dts_ms, const ngx_webrtc_h264_config_t *cfg,
    ngx_flag_t *is_bframe,
    ngx_webrtc_rtp_emit_pt emit_cb, void *emit_ctx)
{
    const u_char  *p, *end;
    uint8_t        nal_len_size;
    int32_t        cts;
    uint32_t       pts_ms, rtp_ts, nalu_len;
    uint8_t        nal_type;
    ngx_flag_t     injected_sps_pps = 0;

    if (len < 6) {
        return NGX_OK;
    }

    /* Must be H.264 (codec 7) and AVC NALU (packet type 1) */
    if ((flv_body[0] & 0x0f) != 7 || flv_body[1] != 1) {
        return NGX_OK;
    }

    /* 24-bit signed CompositionTime offset (ms) */
    cts = ((int32_t) flv_body[2] << 16) |
          ((int32_t) flv_body[3] << 8)  |
           (int32_t) flv_body[4];
    if (cts & 0x800000) {
        cts |= (int32_t) 0xff000000;
    }

    if (is_bframe) {
        *is_bframe = (cts != 0) ? 1 : 0;
    }

    pts_ms = (uint32_t) ((int64_t) dts_ms + cts);
    rtp_ts = pts_ms * 90U;

    nal_len_size = (cfg && cfg->nal_len_size >= 1 && cfg->nal_len_size <= 4)
                   ? cfg->nal_len_size : 4;

    p = flv_body + 5;
    end = flv_body + len;

    while (p + nal_len_size <= end) {
        nalu_len = ngx_h264_read_nal_len(p, nal_len_size);
        p += nal_len_size;

        if (nalu_len == 0 || p + nalu_len > end) {
            break;
        }

        nal_type = p[0] & 0x1f;

        /* Skip AUD (9) and filler (12) */
        if (nal_type == 9 || nal_type == 12) {
            p += nalu_len;
            continue;
        }

        /* Before IDR (5), inject SPS & PPS inline if available */
        if (nal_type == 5 && !injected_sps_pps && cfg != NULL) {
            if (cfg->sps_len > 0) {
                if (ngx_webrtc_h264_emit_nalu(cfg->sps, cfg->sps_len, rtp_ts, 0,
                                              emit_cb, emit_ctx) != NGX_OK)
                {
                    return NGX_ERROR;
                }
            }
            if (cfg->pps_len > 0) {
                if (ngx_webrtc_h264_emit_nalu(cfg->pps, cfg->pps_len, rtp_ts, 0,
                                              emit_cb, emit_ctx) != NGX_OK)
                {
                    return NGX_ERROR;
                }
            }
            injected_sps_pps = 1;
        }

        if (ngx_webrtc_h264_emit_nalu(p, nalu_len, rtp_ts,
                (p + nalu_len >= end) ? 1 : 0, emit_cb, emit_ctx) != NGX_OK)
        {
            return NGX_ERROR;
        }

        p += nalu_len;
    }

    return NGX_OK;
}


/* ===== Depacketizer (RFC 6184 RTP -> FLV AVCC) ===== */

static ngx_int_t
ngx_webrtc_h264_buf_grow(ngx_pool_t *pool, u_char **buf, size_t *cap,
    size_t used, size_t need)
{
    size_t   new_cap;
    u_char  *nbuf;

    if (need <= *cap) {
        return NGX_OK;
    }
    if (need > NGX_WEBRTC_H264_FRAME_BUF || pool == NULL) {
        return NGX_ERROR;
    }

    new_cap = *cap ? *cap : NGX_WEBRTC_H264_INIT_BUF;
    while (new_cap < need) {
        if (new_cap >= NGX_WEBRTC_H264_FRAME_BUF / 2) {
            new_cap = NGX_WEBRTC_H264_FRAME_BUF;
            break;
        }
        new_cap <<= 1;
    }

    nbuf = ngx_palloc(pool, new_cap);
    if (nbuf == NULL) {
        return NGX_ERROR;
    }
    if (used > 0 && *buf != NULL) {
        ngx_memcpy(nbuf, *buf, used);
    }
    if (*buf != NULL) {
        ngx_pfree(pool, *buf);
    }

    *buf = nbuf;
    *cap = new_cap;
    return NGX_OK;
}


ngx_int_t
ngx_webrtc_h264_depack_init(ngx_webrtc_h264_depacketizer_t *dp,
    ngx_pool_t *pool)
{
    ngx_memzero(dp, sizeof(ngx_webrtc_h264_depacketizer_t));
    dp->pool = pool;

    dp->au_cap = NGX_WEBRTC_H264_INIT_BUF;
    dp->au_buf = ngx_palloc(pool, dp->au_cap);
    if (dp->au_buf == NULL) {
        return NGX_ERROR;
    }

    dp->fua_cap = NGX_WEBRTC_H264_INIT_BUF;
    dp->fua_buf = ngx_palloc(pool, dp->fua_cap);
    if (dp->fua_buf == NULL) {
        return NGX_ERROR;
    }

    dp->au_len = 5; /* reserve 5-byte FLV AVC header */
    return NGX_OK;
}


static ngx_int_t
ngx_webrtc_h264_depack_emit_seq_hdr(ngx_webrtc_h264_depacketizer_t *dp,
    uint32_t dts_ms, ngx_webrtc_flv_avc_emit_pt emit_cb, void *emit_ctx)
{
    u_char   hdr[5 + 11 + NGX_WEBRTC_H264_MAX_SPS + NGX_WEBRTC_H264_MAX_PPS];
    u_char  *p = hdr;

    if (dp->sps_len < 4 || dp->pps_len == 0) {
        return NGX_OK;
    }

    /* FLV Video Tag Header: Keyframe(1) | AVC(7) = 0x17, AVCPacketType=0, CTS=0 */
    *p++ = 0x17;
    *p++ = 0x00;
    *p++ = 0x00;
    *p++ = 0x00;
    *p++ = 0x00;

    /* AVCDecoderConfigurationRecord */
    *p++ = 0x01;              /* configurationVersion */
    *p++ = dp->sps[1];        /* AVCProfileIndication */
    *p++ = dp->sps[2];        /* profile_compatibility */
    *p++ = dp->sps[3];        /* AVCLevelIndication */
    *p++ = 0xff;              /* 4-byte NAL length size */
    *p++ = 0xe1;              /* 1 SPS */
    *p++ = (u_char) (dp->sps_len >> 8);
    *p++ = (u_char) (dp->sps_len & 0xff);
    p = ngx_cpymem(p, dp->sps, dp->sps_len);
    *p++ = 0x01;              /* 1 PPS */
    *p++ = (u_char) (dp->pps_len >> 8);
    *p++ = (u_char) (dp->pps_len & 0xff);
    p = ngx_cpymem(p, dp->pps, dp->pps_len);

    dp->cfg_dirty = 0;
    dp->cfg_emitted = 1;

    return emit_cb(emit_ctx, hdr, (size_t) (p - hdr), dts_ms, 1);
}


static ngx_int_t
ngx_webrtc_h264_depack_flush_au(ngx_webrtc_h264_depacketizer_t *dp,
    ngx_webrtc_flv_avc_emit_pt emit_cb, void *emit_ctx)
{
    uint32_t  dts_ms;

    if (dp->au_len <= 5) {
        dp->au_len = 5;
        dp->au_is_idr = 0;
        return NGX_OK;
    }

    if (!dp->ts_base_set) {
        dp->ts_base = dp->au_rtp_ts;
        dp->ts_base_set = 1;
    }

    dts_ms = (uint32_t) ((uint32_t) (dp->au_rtp_ts - dp->ts_base) / 90U);

    if (dp->cfg_dirty || (!dp->cfg_emitted && dp->sps_len >= 4 && dp->pps_len > 0)) {
        if (ngx_webrtc_h264_depack_emit_seq_hdr(dp, dts_ms, emit_cb, emit_ctx)
            != NGX_OK)
        {
            return NGX_ERROR;
        }
    }

    /* Do not emit frames until AVC sequence header is available */
    if (!dp->cfg_emitted) {
        dp->au_len = 5;
        dp->au_is_idr = 0;
        return NGX_OK;
    }

    dp->au_buf[0] = dp->au_is_idr ? 0x17 : 0x27;
    dp->au_buf[1] = 0x01; /* AVC NALU */
    dp->au_buf[2] = 0x00;
    dp->au_buf[3] = 0x00;
    dp->au_buf[4] = 0x00;

    if (emit_cb(emit_ctx, dp->au_buf, dp->au_len, dts_ms, 0) != NGX_OK) {
        dp->au_len = 5;
        dp->au_is_idr = 0;
        return NGX_ERROR;
    }

    dp->au_len = 5;
    dp->au_is_idr = 0;
    return NGX_OK;
}


static void
ngx_webrtc_h264_depack_append_nalu(ngx_webrtc_h264_depacketizer_t *dp,
    const u_char *nalu, size_t nalu_len)
{
    uint8_t  nal_type;
    u_char  *p;

    if (nalu_len == 0) {
        return;
    }

    nal_type = nalu[0] & 0x1f;

    if (nal_type == 7) { /* SPS */
        if (nalu_len <= NGX_WEBRTC_H264_MAX_SPS &&
            (dp->sps_len != nalu_len ||
             ngx_memcmp(dp->sps, nalu, nalu_len) != 0))
        {
            ngx_memcpy(dp->sps, nalu, nalu_len);
            dp->sps_len = nalu_len;
            dp->cfg_dirty = 1;
        }
    } else if (nal_type == 8) { /* PPS */
        if (nalu_len <= NGX_WEBRTC_H264_MAX_PPS &&
            (dp->pps_len != nalu_len ||
             ngx_memcmp(dp->pps, nalu, nalu_len) != 0))
        {
            ngx_memcpy(dp->pps, nalu, nalu_len);
            dp->pps_len = nalu_len;
            dp->cfg_dirty = 1;
        }
    } else if (nal_type == 5) { /* IDR */
        dp->au_is_idr = 1;
    }

    if (nalu_len > NGX_WEBRTC_H264_FRAME_BUF - 4 ||
        dp->au_len > NGX_WEBRTC_H264_FRAME_BUF - 4 - nalu_len ||
        ngx_webrtc_h264_buf_grow(dp->pool, &dp->au_buf, &dp->au_cap,
                                 dp->au_len, dp->au_len + 4 + nalu_len)
            != NGX_OK)
    {
        return;
    }

    p = dp->au_buf + dp->au_len;
    p[0] = (u_char) ((nalu_len >> 24) & 0xff);
    p[1] = (u_char) ((nalu_len >> 16) & 0xff);
    p[2] = (u_char) ((nalu_len >> 8) & 0xff);
    p[3] = (u_char) (nalu_len & 0xff);
    ngx_memcpy(p + 4, nalu, nalu_len);
    dp->au_len += 4 + nalu_len;
}


ngx_int_t
ngx_webrtc_h264_depack_rtp(ngx_webrtc_h264_depacketizer_t *dp,
    const ngx_webrtc_rtp_pkt_t *pkt,
    ngx_webrtc_flv_avc_emit_pt emit_cb, void *emit_ctx)
{
    uint8_t        nal_type;
    const u_char  *pl = pkt->payload;
    size_t         plen = pkt->payload_len;

    if (plen == 0) {
        return NGX_OK;
    }

    /* Flush previous access unit if RTP timestamp changed */
    if (dp->au_has_ts && pkt->ts != dp->au_rtp_ts && dp->au_len > 5) {
        if (ngx_webrtc_h264_depack_flush_au(dp, emit_cb, emit_ctx) != NGX_OK) {
            return NGX_ERROR;
        }
        dp->fua_active = 0;
        dp->fua_len = 0;
    }

    dp->au_rtp_ts = pkt->ts;
    dp->au_has_ts = 1;

    nal_type = pl[0] & 0x1f;

    if (nal_type >= 1 && nal_type <= 23) {
        /* Single NALU */
        dp->fua_active = 0;
        ngx_webrtc_h264_depack_append_nalu(dp, pl, plen);

    } else if (nal_type == 24) {
        /* STAP-A */
        size_t  off = 1;

        dp->fua_active = 0;
        while (off + 2 <= plen) {
            uint16_t  nlen = (uint16_t) (((uint16_t) pl[off] << 8) | pl[off + 1]);
            off += 2;
            if (off + nlen > plen) {
                break;
            }
            ngx_webrtc_h264_depack_append_nalu(dp, pl + off, nlen);
            off += nlen;
        }

    } else if (nal_type == 28) {
        /* FU-A */
        uint8_t  fu_ind, fu_hdr, start, end;

        if (plen < 2) {
            return NGX_OK;
        }

        fu_ind = pl[0];
        fu_hdr = pl[1];
        start = fu_hdr & 0x80;
        end   = fu_hdr & 0x40;

        if (start) {
            dp->fua_buf[0] = (fu_ind & 0xe0) | (fu_hdr & 0x1f);
            dp->fua_len = 1;
            dp->fua_active = 1;
        }

        if (dp->fua_active) {
            size_t  frag = plen - 2;
            if (frag <= NGX_WEBRTC_H264_FRAME_BUF - dp->fua_len &&
                ngx_webrtc_h264_buf_grow(dp->pool, &dp->fua_buf, &dp->fua_cap,
                                         dp->fua_len, dp->fua_len + frag)
                    == NGX_OK)
            {
                ngx_memcpy(dp->fua_buf + dp->fua_len, pl + 2, frag);
                dp->fua_len += frag;
            } else {
                dp->fua_active = 0;
                dp->fua_len = 0;
            }

            if (end && dp->fua_active) {
                ngx_webrtc_h264_depack_append_nalu(dp, dp->fua_buf,
                                                   dp->fua_len);
                dp->fua_active = 0;
                dp->fua_len = 0;
            }
        }
    }

    if (pkt->marker && dp->au_len > 5) {
        return ngx_webrtc_h264_depack_flush_au(dp, emit_cb, emit_ctx);
    }

    return NGX_OK;
}
