/*
 * Copyright (C) nginx-http-webrtc-module contributors
 * H.265 / HEVC Enhanced FLV (hvc1) <-> RFC 7798 RTP packetizer & depacketizer
 */

#include <ngx_config.h>
#include <ngx_core.h>
#include "ngx_webrtc_h265.h"


static uint32_t
ngx_h265_read_nal_len(const u_char *p, uint8_t nbytes)
{
    uint32_t  v = 0;
    uint8_t   i;

    for (i = 0; i < nbytes; i++) {
        v = (v << 8) | p[i];
    }

    return v;
}


static ngx_flag_t
ngx_h265_is_irap(uint8_t nal_type)
{
    return (nal_type >= NGX_HEVC_NAL_BLA_W_LP &&
            nal_type <= NGX_HEVC_NAL_CRA_NUT) ? 1 : 0;
}


ngx_int_t
ngx_webrtc_h265_parse_hvcc(const u_char *flv_body, size_t len,
    ngx_webrtc_h265_config_t *cfg)
{
    const u_char  *p, *end;
    uint8_t        num_arrays, ai, nal_type;
    uint16_t       num_nalus, ni, nlen;

    /* Enhanced FLV header (5 bytes: IsExHeader|PktType=0 + "hvc1") + 23B hvcC */
    if (len < 5 + 23) {
        return NGX_ERROR;
    }

    if (!(flv_body[0] & 0x80) || (flv_body[0] & 0x0f) != 0 ||
        ngx_memcmp(flv_body + 1, "hvc1", 4) != 0)
    {
        return NGX_ERROR;
    }

    p = flv_body + 5;
    end = flv_body + len;

    cfg->nal_len_size = (uint8_t) ((p[21] & 0x03) + 1);
    num_arrays = p[22];
    p += 23;

    cfg->vps_len = 0;
    cfg->sps_len = 0;
    cfg->pps_len = 0;

    for (ai = 0; ai < num_arrays && p + 3 <= end; ai++) {
        nal_type = p[0] & 0x3f;
        num_nalus = (uint16_t) (((uint16_t) p[1] << 8) | p[2]);
        p += 3;

        for (ni = 0; ni < num_nalus && (size_t) (end - p) >= 2; ni++) {
            nlen = (uint16_t) (((uint16_t) p[0] << 8) | p[1]);
            p += 2;
            if ((size_t) (end - p) < nlen) {
                return NGX_ERROR;
            }

            if (nal_type == NGX_HEVC_NAL_VPS && cfg->vps_len == 0 &&
                nlen <= NGX_WEBRTC_H265_MAX_VPS)
            {
                ngx_memcpy(cfg->vps, p, nlen);
                cfg->vps_len = nlen;
            } else if (nal_type == NGX_HEVC_NAL_SPS && cfg->sps_len == 0 &&
                       nlen <= NGX_WEBRTC_H265_MAX_SPS)
            {
                ngx_memcpy(cfg->sps, p, nlen);
                cfg->sps_len = nlen;
            } else if (nal_type == NGX_HEVC_NAL_PPS && cfg->pps_len == 0 &&
                       nlen <= NGX_WEBRTC_H265_MAX_PPS)
            {
                ngx_memcpy(cfg->pps, p, nlen);
                cfg->pps_len = nlen;
            }

            p += nlen;
        }
    }

    return NGX_OK;
}


static ngx_int_t
ngx_webrtc_h265_emit_nalu(const u_char *nalu, size_t nalu_len,
    uint32_t rtp_ts, uint8_t is_last_in_au,
    ngx_webrtc_rtp_emit_pt emit_cb, void *emit_ctx)
{
    u_char   fu[NGX_WEBRTC_RTP_MTU + 3];
    uint8_t  nal_type, start_bit, end_bit;
    size_t   offset, max_chunk, chunk;

    if (nalu_len < 2) {
        return NGX_OK;
    }

    if (nalu_len <= NGX_WEBRTC_RTP_MTU) {
        return emit_cb(emit_ctx, nalu, nalu_len, rtp_ts, is_last_in_au);
    }

    /* RFC 7798 §4.4.3 Fragmentation Unit (FU, type 49):
     * 2-byte PayloadHdr + 1-byte FU header + payload fragment */
    nal_type = (nalu[0] >> 1) & 0x3f;
    offset = 2;
    max_chunk = NGX_WEBRTC_RTP_MTU - 3;

    while (offset < nalu_len) {
        chunk = ngx_min(max_chunk, nalu_len - offset);
        start_bit = (offset == 2) ? 0x80 : 0x00;
        end_bit   = (offset + chunk >= nalu_len) ? 0x40 : 0x00;

        fu[0] = (uint8_t) ((nalu[0] & 0x81) | (NGX_HEVC_NAL_FU << 1));
        fu[1] = nalu[1];
        fu[2] = (uint8_t) (start_bit | end_bit | nal_type);
        ngx_memcpy(fu + 3, nalu + offset, chunk);

        if (emit_cb(emit_ctx, fu, chunk + 3, rtp_ts,
                    (end_bit && is_last_in_au) ? 1 : 0) != NGX_OK)
        {
            return NGX_ERROR;
        }

        offset += chunk;
    }

    return NGX_OK;
}


ngx_int_t
ngx_webrtc_h265_packetize_flv(const u_char *flv_body, size_t len,
    uint32_t dts_ms, const ngx_webrtc_h265_config_t *cfg,
    ngx_flag_t *is_bframe,
    ngx_webrtc_rtp_emit_pt emit_cb, void *emit_ctx)
{
    const u_char  *p, *end;
    uint8_t        pkt_type, nal_len_size, nal_type;
    int32_t        cts = 0;
    uint32_t       pts_ms, rtp_ts, nalu_len;
    ngx_flag_t     injected_ps = 0;

    if (len < 6 || !(flv_body[0] & 0x80) ||
        ngx_memcmp(flv_body + 1, "hvc1", 4) != 0)
    {
        return NGX_OK;
    }

    pkt_type = flv_body[0] & 0x0f;
    if (pkt_type == 1) {
        /* PacketTypeCodedFrames: 3-byte signed CTS at bytes 5..7 */
        if (len < 9) {
            return NGX_OK;
        }
        cts = ((int32_t) flv_body[5] << 16) |
              ((int32_t) flv_body[6] << 8)  |
               (int32_t) flv_body[7];
        if (cts & 0x800000) {
            cts |= (int32_t) 0xff000000;
        }
        p = flv_body + 8;
    } else if (pkt_type == 3) {
        /* PacketTypeCodedFramesX: CTS = 0, data starts at byte 5 */
        p = flv_body + 5;
    } else {
        return NGX_OK;
    }

    if (is_bframe) {
        *is_bframe = (cts != 0) ? 1 : 0;
    }

    pts_ms = (uint32_t) ((int64_t) dts_ms + cts);
    rtp_ts = pts_ms * 90U;

    nal_len_size = (cfg && cfg->nal_len_size >= 1 && cfg->nal_len_size <= 4)
                   ? cfg->nal_len_size : 4;
    end = flv_body + len;

    while ((size_t) (end - p) >= nal_len_size) {
        nalu_len = ngx_h265_read_nal_len(p, nal_len_size);
        p += nal_len_size;

        if (nalu_len < 2 || (size_t) (end - p) < nalu_len) {
            break;
        }

        nal_type = (p[0] >> 1) & 0x3f;

        if (nal_type == NGX_HEVC_NAL_AUD || nal_type == NGX_HEVC_NAL_FD) {
            p += nalu_len;
            continue;
        }

        if (ngx_h265_is_irap(nal_type) && !injected_ps && cfg != NULL) {
            if (cfg->vps_len > 0 &&
                ngx_webrtc_h265_emit_nalu(cfg->vps, cfg->vps_len, rtp_ts, 0,
                                          emit_cb, emit_ctx) != NGX_OK)
            {
                return NGX_ERROR;
            }
            if (cfg->sps_len > 0 &&
                ngx_webrtc_h265_emit_nalu(cfg->sps, cfg->sps_len, rtp_ts, 0,
                                          emit_cb, emit_ctx) != NGX_OK)
            {
                return NGX_ERROR;
            }
            if (cfg->pps_len > 0 &&
                ngx_webrtc_h265_emit_nalu(cfg->pps, cfg->pps_len, rtp_ts, 0,
                                          emit_cb, emit_ctx) != NGX_OK)
            {
                return NGX_ERROR;
            }
            injected_ps = 1;
        }

        if (ngx_webrtc_h265_emit_nalu(p, nalu_len, rtp_ts,
                (p + nalu_len >= end) ? 1 : 0, emit_cb, emit_ctx) != NGX_OK)
        {
            return NGX_ERROR;
        }

        p += nalu_len;
    }

    return NGX_OK;
}


/* ===== Depacketizer (RFC 7798 RTP -> Enhanced FLV hvc1) ===== */

static ngx_int_t
ngx_webrtc_h265_buf_grow(ngx_pool_t *pool, u_char **buf, size_t *cap,
    size_t used, size_t need)
{
    size_t   new_cap;
    u_char  *nbuf;

    if (need <= *cap) {
        return NGX_OK;
    }
    if (need > NGX_WEBRTC_H265_FRAME_BUF || pool == NULL) {
        return NGX_ERROR;
    }

    new_cap = *cap ? *cap : NGX_WEBRTC_H265_INIT_BUF;
    while (new_cap < need) {
        if (new_cap >= NGX_WEBRTC_H265_FRAME_BUF / 2) {
            new_cap = NGX_WEBRTC_H265_FRAME_BUF;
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
ngx_webrtc_h265_depack_init(ngx_webrtc_h265_depacketizer_t *dp,
    ngx_pool_t *pool)
{
    ngx_memzero(dp, sizeof(ngx_webrtc_h265_depacketizer_t));
    dp->pool = pool;

    dp->au_cap = NGX_WEBRTC_H265_INIT_BUF;
    dp->au_buf = ngx_palloc(pool, dp->au_cap);
    if (dp->au_buf == NULL) {
        return NGX_ERROR;
    }

    dp->fu_cap = NGX_WEBRTC_H265_INIT_BUF;
    dp->fu_buf = ngx_palloc(pool, dp->fu_cap);
    if (dp->fu_buf == NULL) {
        return NGX_ERROR;
    }

    dp->au_len = 5; /* reserve 5-byte Enhanced FLV header */
    return NGX_OK;
}


static ngx_int_t
ngx_webrtc_h265_depack_emit_seq_hdr(ngx_webrtc_h265_depacketizer_t *dp,
    uint32_t dts_ms, ngx_webrtc_flv_avc_emit_pt emit_cb, void *emit_ctx)
{
    u_char   hdr[5 + 23 + 3 * 5 + NGX_WEBRTC_H265_MAX_VPS +
                 NGX_WEBRTC_H265_MAX_SPS + NGX_WEBRTC_H265_MAX_PPS];
    u_char  *p = hdr;

    if (dp->vps_len < 2 || dp->sps_len < 2 || dp->pps_len < 2) {
        return NGX_OK;
    }

    /* Enhanced FLV: IsExHeader(1) | FrameType=Keyframe(1) | PacketType=SeqStart(0) */
    *p++ = 0x90;
    *p++ = 'h';
    *p++ = 'v';
    *p++ = 'c';
    *p++ = '1';

    /* Minimal valid 23-byte HEVCDecoderConfigurationRecord (ISO/IEC 14496-15) */
    ngx_memzero(p, 23);
    p[0] = 0x01;              /* configurationVersion = 1 */
    p[1] = 0x01;              /* Main profile (general_profile_idc = 1) */
    p[2] = 0x60;              /* profile_compatibility_flags */
    p[12] = 93;               /* general_level_idc = 3.1 (93) */
    p[13] = 0xf0;             /* min_spatial_segmentation_idc reserved */
    p[15] = 0xfc;             /* parallelismType reserved */
    p[16] = 0xfd;             /* chromaFormat = 4:2:0 (1) */
    p[17] = 0xf8;             /* bitDepthLumaMinus8 = 0 */
    p[18] = 0xf8;             /* bitDepthChromaMinus8 = 0 */
    p[21] = 0x0f;             /* constantFrameRate=0, numTemporalLayers=1, lengthSizeMinusOne=3 (4B) */
    p[22] = 0x03;             /* numOfArrays = 3 (VPS, SPS, PPS) */
    p += 23;

    /* Array 0: VPS (32) */
    *p++ = (uint8_t) (0x80 | NGX_HEVC_NAL_VPS);
    *p++ = 0x00; *p++ = 0x01;
    *p++ = (u_char) (dp->vps_len >> 8);
    *p++ = (u_char) (dp->vps_len & 0xff);
    p = ngx_cpymem(p, dp->vps, dp->vps_len);

    /* Array 1: SPS (33) */
    *p++ = (uint8_t) (0x80 | NGX_HEVC_NAL_SPS);
    *p++ = 0x00; *p++ = 0x01;
    *p++ = (u_char) (dp->sps_len >> 8);
    *p++ = (u_char) (dp->sps_len & 0xff);
    p = ngx_cpymem(p, dp->sps, dp->sps_len);

    /* Array 2: PPS (34) */
    *p++ = (uint8_t) (0x80 | NGX_HEVC_NAL_PPS);
    *p++ = 0x00; *p++ = 0x01;
    *p++ = (u_char) (dp->pps_len >> 8);
    *p++ = (u_char) (dp->pps_len & 0xff);
    p = ngx_cpymem(p, dp->pps, dp->pps_len);

    dp->cfg_dirty = 0;
    dp->cfg_emitted = 1;

    return emit_cb(emit_ctx, hdr, (size_t) (p - hdr), dts_ms, 1);
}


static ngx_int_t
ngx_webrtc_h265_depack_flush_au(ngx_webrtc_h265_depacketizer_t *dp,
    ngx_webrtc_flv_avc_emit_pt emit_cb, void *emit_ctx)
{
    uint32_t  dts_ms;

    if (dp->au_len <= 5) {
        dp->au_len = 5;
        dp->au_is_irap = 0;
        return NGX_OK;
    }

    if (!dp->ts_base_set) {
        dp->ts_base = dp->au_rtp_ts;
        dp->ts_base_set = 1;
    }

    dts_ms = (uint32_t) ((uint32_t) (dp->au_rtp_ts - dp->ts_base) / 90U);

    if (dp->cfg_dirty ||
        (!dp->cfg_emitted && dp->vps_len >= 2 && dp->sps_len >= 2 && dp->pps_len >= 2))
    {
        if (ngx_webrtc_h265_depack_emit_seq_hdr(dp, dts_ms, emit_cb, emit_ctx)
            != NGX_OK)
        {
            return NGX_ERROR;
        }
    }

    if (!dp->cfg_emitted) {
        dp->au_len = 5;
        dp->au_is_irap = 0;
        return NGX_OK;
    }

    /* Enhanced FLV CodedFramesX: 0x93 (keyframe) or 0xa3 (inter) + "hvc1" */
    dp->au_buf[0] = dp->au_is_irap ? 0x93 : 0xa3;
    dp->au_buf[1] = 'h';
    dp->au_buf[2] = 'v';
    dp->au_buf[3] = 'c';
    dp->au_buf[4] = '1';

    if (emit_cb(emit_ctx, dp->au_buf, dp->au_len, dts_ms, 0) != NGX_OK) {
        dp->au_len = 5;
        dp->au_is_irap = 0;
        return NGX_ERROR;
    }

    dp->au_len = 5;
    dp->au_is_irap = 0;
    return NGX_OK;
}


static void
ngx_webrtc_h265_depack_append_nalu(ngx_webrtc_h265_depacketizer_t *dp,
    const u_char *nalu, size_t nalu_len)
{
    uint8_t  nal_type;
    u_char  *p;

    if (nalu_len < 2) {
        return;
    }

    nal_type = (nalu[0] >> 1) & 0x3f;

    if (nal_type == NGX_HEVC_NAL_VPS) {
        if (nalu_len <= NGX_WEBRTC_H265_MAX_VPS &&
            (dp->vps_len != nalu_len || ngx_memcmp(dp->vps, nalu, nalu_len) != 0))
        {
            ngx_memcpy(dp->vps, nalu, nalu_len);
            dp->vps_len = nalu_len;
            dp->cfg_dirty = 1;
        }
    } else if (nal_type == NGX_HEVC_NAL_SPS) {
        if (nalu_len <= NGX_WEBRTC_H265_MAX_SPS &&
            (dp->sps_len != nalu_len || ngx_memcmp(dp->sps, nalu, nalu_len) != 0))
        {
            ngx_memcpy(dp->sps, nalu, nalu_len);
            dp->sps_len = nalu_len;
            dp->cfg_dirty = 1;
        }
    } else if (nal_type == NGX_HEVC_NAL_PPS) {
        if (nalu_len <= NGX_WEBRTC_H265_MAX_PPS &&
            (dp->pps_len != nalu_len || ngx_memcmp(dp->pps, nalu, nalu_len) != 0))
        {
            ngx_memcpy(dp->pps, nalu, nalu_len);
            dp->pps_len = nalu_len;
            dp->cfg_dirty = 1;
        }
    } else if (ngx_h265_is_irap(nal_type)) {
        dp->au_is_irap = 1;
    }

    if (nalu_len > NGX_WEBRTC_H265_FRAME_BUF - 4 ||
        dp->au_len > NGX_WEBRTC_H265_FRAME_BUF - 4 - nalu_len ||
        ngx_webrtc_h265_buf_grow(dp->pool, &dp->au_buf, &dp->au_cap,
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
ngx_webrtc_h265_depack_rtp(ngx_webrtc_h265_depacketizer_t *dp,
    const ngx_webrtc_rtp_pkt_t *pkt,
    ngx_webrtc_flv_avc_emit_pt emit_cb, void *emit_ctx)
{
    uint8_t        nal_type;
    const u_char  *pl = pkt->payload;
    size_t         plen = pkt->payload_len;

    if (plen < 2) {
        return NGX_OK;
    }

    if (dp->au_has_ts && pkt->ts != dp->au_rtp_ts) {
        if (dp->au_len > 5) {
            if (ngx_webrtc_h265_depack_flush_au(dp, emit_cb, emit_ctx) != NGX_OK) {
                return NGX_ERROR;
            }
        }
        dp->fu_active = 0;
        dp->fu_len = 0;
    }

    dp->au_rtp_ts = pkt->ts;
    dp->au_has_ts = 1;

    nal_type = (pl[0] >> 1) & 0x3f;

    if (nal_type < NGX_HEVC_NAL_AP) {
        /* Single NAL unit */
        dp->fu_active = 0;
        ngx_webrtc_h265_depack_append_nalu(dp, pl, plen);

    } else if (nal_type == NGX_HEVC_NAL_AP) {
        /* Aggregation Packet (AP, type 48) */
        size_t  off = 2;

        dp->fu_active = 0;
        while (plen - off >= 2) {
            uint16_t  nlen = (uint16_t) (((uint16_t) pl[off] << 8) | pl[off + 1]);
            off += 2;
            if (plen - off < nlen) {
                break;
            }
            ngx_webrtc_h265_depack_append_nalu(dp, pl + off, nlen);
            off += nlen;
        }

    } else if (nal_type == NGX_HEVC_NAL_FU) {
        /* Fragmentation Unit (FU, type 49) */
        uint8_t  fu_hdr, start, end, orig_type;

        if (plen < 3) {
            return NGX_OK;
        }

        fu_hdr = pl[2];
        start = fu_hdr & 0x80;
        end   = fu_hdr & 0x40;
        orig_type = fu_hdr & 0x3f;

        /* RFC 7798 §4.4.3: S and E must not both be set; nested AP/FU forbidden */
        if ((start && end) || orig_type >= NGX_HEVC_NAL_AP) {
            dp->fu_active = 0;
            dp->fu_len = 0;
            return NGX_OK;
        }

        if (start) {
            dp->fu_buf[0] = (uint8_t) ((pl[0] & 0x81) | (orig_type << 1));
            dp->fu_buf[1] = pl[1];
            dp->fu_len = 2;
            dp->fu_active = 1;
        }

        if (dp->fu_active) {
            size_t  frag = plen - 3;
            if (frag <= NGX_WEBRTC_H265_FRAME_BUF - dp->fu_len &&
                ngx_webrtc_h265_buf_grow(dp->pool, &dp->fu_buf, &dp->fu_cap,
                                         dp->fu_len, dp->fu_len + frag)
                    == NGX_OK)
            {
                ngx_memcpy(dp->fu_buf + dp->fu_len, pl + 3, frag);
                dp->fu_len += frag;
            } else {
                dp->fu_active = 0;
                dp->fu_len = 0;
            }

            if (end && dp->fu_active) {
                ngx_webrtc_h265_depack_append_nalu(dp, dp->fu_buf, dp->fu_len);
                dp->fu_active = 0;
                dp->fu_len = 0;
            }
        }
    }

    if (pkt->marker && dp->au_len > 5) {
        return ngx_webrtc_h265_depack_flush_au(dp, emit_cb, emit_ctx);
    }

    return NGX_OK;
}
