/*
 * Copyright (C) nginx-http-webrtc-module contributors
 * AV1 Enhanced FLV (av01) <-> AOM RTP Payload Format for AV1 packetizer & depacketizer
 */

#include <ngx_config.h>
#include <ngx_core.h>
#include "ngx_webrtc_av1.h"


static ngx_int_t
ngx_av1_read_leb128(const u_char *buf, size_t len, uint64_t *val,
    size_t *consumed)
{
    uint64_t  v = 0;
    size_t    i;

    for (i = 0; i < 8 && i < len; i++) {
        v |= ((uint64_t) (buf[i] & 0x7f)) << (i * 7);
        if ((buf[i] & 0x80) == 0) {
            /* AOM AV1 spec §4.10.5: leb128 value must be < 2^32 */
            if (v > 0xffffffffULL) {
                return NGX_ERROR;
            }
            *val = v;
            *consumed = i + 1;
            return NGX_OK;
        }
    }

    return NGX_ERROR;
}


static size_t
ngx_av1_write_leb128(u_char *out, uint64_t val)
{
    size_t  n = 0;

    do {
        u_char  b = (u_char) (val & 0x7f);
        val >>= 7;
        if (val > 0) {
            b |= 0x80;
        }
        out[n++] = b;
    } while (val > 0 && n < 8);

    return n;
}


/* Strip obu_has_size_field + leb128 size from a single OBU for RTP payload */
static size_t
ngx_av1_strip_obu_size(const u_char *obu, size_t obu_len, u_char *out,
    size_t out_cap)
{
    uint8_t   hdr, has_ext, has_size;
    size_t    hdr_len, leb_len = 0, payload_off, payload_len;
    uint64_t  sz = 0;

    if (obu_len == 0) {
        return 0;
    }

    hdr = obu[0];
    has_ext = (hdr >> 2) & 1;
    has_size = (hdr >> 1) & 1;
    hdr_len = has_ext ? 2 : 1;

    if (obu_len < hdr_len) {
        return 0;
    }

    if (has_size) {
        if (ngx_av1_read_leb128(obu + hdr_len, obu_len - hdr_len, &sz, &leb_len)
            != NGX_OK)
        {
            return 0;
        }
        payload_off = hdr_len + leb_len;
        if (sz > (uint64_t) (obu_len - payload_off)) {
            return 0;
        }
        payload_len = (size_t) sz;
    } else {
        payload_off = hdr_len;
        payload_len = obu_len - hdr_len;
    }

    if (hdr_len + payload_len > out_cap) {
        return 0;
    }

    out[0] = (uint8_t) (hdr & ~0x02); /* clear obu_has_size_field */
    if (has_ext) {
        out[1] = obu[1];
    }
    if (payload_len > 0) {
        ngx_memcpy(out + hdr_len, obu + payload_off, payload_len);
    }

    return hdr_len + payload_len;
}


ngx_int_t
ngx_webrtc_av1_parse_av1c(const u_char *flv_body, size_t len,
    ngx_webrtc_av1_config_t *cfg)
{
    const u_char  *p, *end;
    size_t         off = 0;

    /* Enhanced FLV: IsExHeader|SeqStart + "av01" + 4-byte av1C header */
    if (len < 5 + 4 || !(flv_body[0] & 0x80) || (flv_body[0] & 0x0f) != 0 ||
        ngx_memcmp(flv_body + 1, "av01", 4) != 0)
    {
        return NGX_ERROR;
    }

    ngx_memcpy(cfg->av1c_hdr, flv_body + 5, 4);
    cfg->seq_hdr_len = 0;

    p = flv_body + 9;
    end = flv_body + len;

    while (p + off < end) {
        const u_char  *obu = p + off;
        size_t         rem = (size_t) (end - obu);
        uint8_t        hdr = obu[0];
        uint8_t        obu_type = (hdr >> 3) & 0x0f;
        uint8_t        has_ext = (hdr >> 2) & 1;
        uint8_t        has_size = (hdr >> 1) & 1;
        size_t         hdr_len = has_ext ? 2 : 1;
        size_t         obu_total, leb_len = 0;
        uint64_t       sz = 0;

        if (rem < hdr_len) {
            break;
        }
        if (has_size) {
            if (ngx_av1_read_leb128(obu + hdr_len, rem - hdr_len, &sz, &leb_len)
                != NGX_OK || sz > (uint64_t) (rem - hdr_len - leb_len))
            {
                break;
            }
            obu_total = hdr_len + leb_len + (size_t) sz;
        } else {
            obu_total = rem;
        }

        if (obu_type == NGX_AV1_OBU_SEQUENCE_HEADER) {
            cfg->seq_hdr_len = ngx_av1_strip_obu_size(obu, obu_total,
                cfg->seq_hdr, sizeof(cfg->seq_hdr));
            break;
        }

        off += obu_total;
    }

    return NGX_OK;
}


/* Emit a single OBU (header + payload without size field) as 1 or more AV1 RTP packets (W=1) */
static ngx_int_t
ngx_webrtc_av1_emit_obu_parts(const u_char *hdr, size_t hdr_len,
    const u_char *payload, size_t payload_len,
    uint32_t rtp_ts, uint8_t n_bit, uint8_t is_last_in_tu,
    ngx_webrtc_rtp_emit_pt emit_cb, void *emit_ctx)
{
    u_char   pkt[NGX_WEBRTC_RTP_MTU + 2];
    size_t   total = hdr_len + payload_len;
    size_t   off = 0, max_chunk = NGX_WEBRTC_RTP_MTU - 1, chunk;
    uint8_t  z, y, n, aggr;

    if (total == 0) {
        return NGX_OK;
    }

    while (off < total) {
        size_t  dst_off = 1, rem_chunk;

        chunk = ngx_min(max_chunk, total - off);
        z = (off > 0) ? 1 : 0;
        y = (off + chunk < total) ? 1 : 0;
        n = (off == 0 && n_bit) ? 1 : 0;

        /* AV1 Aggregation Header: Z(1) | Y(1) | W=1(01) | N(1) | 000 */
        aggr = (uint8_t) ((z << 7) | (y << 6) | (1 << 4) | (n << 3));
        pkt[0] = aggr;

        rem_chunk = chunk;
        if (off < hdr_len) {
            size_t  hc = ngx_min(rem_chunk, hdr_len - off);
            ngx_memcpy(pkt + dst_off, hdr + off, hc);
            dst_off += hc;
            rem_chunk -= hc;
        }
        if (rem_chunk > 0) {
            size_t  poff = (off > hdr_len) ? (off - hdr_len) : 0;
            ngx_memcpy(pkt + dst_off, payload + poff, rem_chunk);
        }

        if (emit_cb(emit_ctx, pkt, chunk + 1, rtp_ts,
                    (!y && is_last_in_tu) ? 1 : 0) != NGX_OK)
        {
            return NGX_ERROR;
        }

        off += chunk;
    }

    return NGX_OK;
}


ngx_int_t
ngx_webrtc_av1_packetize_flv(const u_char *flv_body, size_t len,
    uint32_t dts_ms, const ngx_webrtc_av1_config_t *cfg,
    ngx_flag_t *is_bframe,
    ngx_webrtc_rtp_emit_pt emit_cb, void *emit_ctx)
{
    const u_char  *p, *end;
    uint8_t        pkt_type, ftype;
    int32_t        cts = 0;
    uint32_t       pts_ms, rtp_ts;
    ngx_flag_t     is_key, n_pending;

    if (len < 6 || !(flv_body[0] & 0x80) ||
        ngx_memcmp(flv_body + 1, "av01", 4) != 0)
    {
        return NGX_OK;
    }

    ftype = (flv_body[0] & 0x70) >> 4;
    is_key = (ftype == 1) ? 1 : 0;
    pkt_type = flv_body[0] & 0x0f;

    if (pkt_type == 1 || pkt_type == 3) {
        /* Per Veovera Enhanced FLV spec, AV1 PacketTypeCodedFrames (1) has no CTS */
        p = flv_body + 5;
    } else {
        return NGX_OK;
    }

    if (is_bframe) {
        *is_bframe = (cts != 0) ? 1 : 0;
    }

    pts_ms = (uint32_t) ((int64_t) dts_ms + cts);
    rtp_ts = pts_ms * 90U;
    end = flv_body + len;
    n_pending = is_key;

    /* If keyframe and cached seq_hdr exists, check if stream already starts with seq_hdr */
    if (is_key && cfg && cfg->seq_hdr_len > 0) {
        ngx_flag_t     has_seq = 0;
        const u_char  *scan = p;
        while (scan < end) {
            uint8_t   hdr = scan[0];
            uint8_t   otype = (hdr >> 3) & 0x0f;
            uint8_t   has_ext = (hdr >> 2) & 1;
            uint8_t   has_size = (hdr >> 1) & 1;
            size_t    hlen = has_ext ? 2 : 1, llen = 0;
            size_t    srem = (size_t) (end - scan);
            uint64_t  sz = 0;
            if (otype == NGX_AV1_OBU_SEQUENCE_HEADER) {
                has_seq = 1;
                break;
            }
            if (srem < hlen) {
                break;
            }
            if (has_size) {
                if (ngx_av1_read_leb128(scan + hlen, srem - hlen, &sz, &llen)
                        != NGX_OK ||
                    sz > (uint64_t) (srem - hlen - llen))
                {
                    break;
                }
                scan += hlen + llen + (size_t) sz;
            } else {
                break;
            }
        }
        if (!has_seq) {
            if (ngx_webrtc_av1_emit_obu_parts(NULL, 0, cfg->seq_hdr,
                    cfg->seq_hdr_len, rtp_ts, 1, 0, emit_cb, emit_ctx)
                != NGX_OK)
            {
                return NGX_ERROR;
            }
            n_pending = 0;
        }
    }

    while (p < end) {
        size_t    rem = (size_t) (end - p);
        uint8_t   hdr = p[0];
        uint8_t   otype = (hdr >> 3) & 0x0f;
        uint8_t   has_ext = (hdr >> 2) & 1;
        uint8_t   has_size = (hdr >> 1) & 1;
        size_t    hlen = has_ext ? 2 : 1;
        size_t    obu_total, llen = 0, payload_off, payload_len;
        uint64_t  sz = 0;
        uint8_t   is_last;
        u_char    out_hdr[2];

        if (rem < hlen) {
            break;
        }
        if (has_size) {
            if (ngx_av1_read_leb128(p + hlen, rem - hlen, &sz, &llen) != NGX_OK
                || sz > (uint64_t) (rem - hlen - llen))
            {
                break;
            }
            payload_off = hlen + llen;
            payload_len = (size_t) sz;
            obu_total = payload_off + payload_len;
        } else {
            payload_off = hlen;
            payload_len = rem - hlen;
            obu_total = rem;
        }

        is_last = (obu_total >= rem) ? 1 : 0;

        /* Skip Temporal Delimiter (type 2) & Padding (type 15) per AOM RTP spec */
        if (otype != NGX_AV1_OBU_TEMPORAL_DELIM &&
            otype != NGX_AV1_OBU_PADDING)
        {
            out_hdr[0] = (uint8_t) (hdr & ~0x02); /* clear obu_has_size_field */
            if (has_ext) {
                out_hdr[1] = p[1];
            }
            if (ngx_webrtc_av1_emit_obu_parts(out_hdr, hlen, p + payload_off,
                    payload_len, rtp_ts, n_pending ? 1 : 0, is_last,
                    emit_cb, emit_ctx) != NGX_OK)
            {
                return NGX_ERROR;
            }
            n_pending = 0;
        }

        p += obu_total;
    }

    return NGX_OK;
}


/* ===== Depacketizer (AOM AV1 RTP -> Enhanced FLV av01) ===== */

static ngx_int_t
ngx_webrtc_av1_buf_grow(ngx_pool_t *pool, u_char **buf, size_t *cap,
    size_t used, size_t need)
{
    size_t   new_cap;
    u_char  *nbuf;

    if (need <= *cap) {
        return NGX_OK;
    }
    if (need > NGX_WEBRTC_AV1_FRAME_BUF || pool == NULL) {
        return NGX_ERROR;
    }

    new_cap = *cap ? *cap : NGX_WEBRTC_AV1_INIT_BUF;
    while (new_cap < need) {
        if (new_cap >= NGX_WEBRTC_AV1_FRAME_BUF / 2) {
            new_cap = NGX_WEBRTC_AV1_FRAME_BUF;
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
ngx_webrtc_av1_depack_init(ngx_webrtc_av1_depacketizer_t *dp,
    ngx_pool_t *pool)
{
    ngx_memzero(dp, sizeof(ngx_webrtc_av1_depacketizer_t));
    dp->pool = pool;

    dp->tu_cap = NGX_WEBRTC_AV1_INIT_BUF;
    dp->tu_buf = ngx_palloc(pool, dp->tu_cap);
    if (dp->tu_buf == NULL) {
        return NGX_ERROR;
    }

    dp->frag_cap = NGX_WEBRTC_AV1_INIT_BUF;
    dp->frag_buf = ngx_palloc(pool, dp->frag_cap);
    if (dp->frag_buf == NULL) {
        return NGX_ERROR;
    }

    dp->tu_len = 5; /* reserve 5-byte Enhanced FLV header */
    return NGX_OK;
}


static ngx_int_t
ngx_webrtc_av1_depack_emit_seq_hdr(ngx_webrtc_av1_depacketizer_t *dp,
    uint32_t dts_ms, ngx_webrtc_flv_avc_emit_pt emit_cb, void *emit_ctx)
{
    u_char   hdr[5 + 4 + NGX_WEBRTC_AV1_MAX_SEQ_HDR];
    u_char  *p = hdr;
    uint8_t  seq_profile = 0, seq_level_idx = 8;

    if (dp->seq_hdr_len < 3) {
        return NGX_OK;
    }

    /* Extract seq_profile (top 3 bits of sequence header payload) if available */
    if (dp->seq_hdr_raw_len >= 2) {
        size_t  poff = ((dp->seq_hdr_raw[0] >> 2) & 1) ? 2 : 1;
        if (dp->seq_hdr_raw_len > poff) {
            seq_profile = (dp->seq_hdr_raw[poff] >> 5) & 0x07;
        }
    }

    /* Enhanced FLV: IsExHeader|Keyframe|SeqStart = 0x90 + "av01" */
    *p++ = 0x90;
    *p++ = 'a';
    *p++ = 'v';
    *p++ = '0';
    *p++ = '1';

    /* 4-byte AV1CodecConfigurationRecord (av1C) */
    *p++ = 0x81; /* marker=1, version=1 */
    *p++ = (uint8_t) ((seq_profile << 5) | (seq_level_idx & 0x1f));
    *p++ = 0x0c; /* seq_tier_0=0, high_bitdepth=0, twelve_bit=0, monochrome=0, chroma_subsampling_x=1, y=1, sample_pos=0 */
    *p++ = 0x00;

    p = ngx_cpymem(p, dp->seq_hdr, dp->seq_hdr_len);

    dp->cfg_dirty = 0;
    dp->cfg_emitted = 1;

    return emit_cb(emit_ctx, hdr, (size_t) (p - hdr), dts_ms, 1);
}


static ngx_int_t
ngx_webrtc_av1_depack_flush_tu(ngx_webrtc_av1_depacketizer_t *dp,
    ngx_webrtc_flv_avc_emit_pt emit_cb, void *emit_ctx)
{
    uint32_t  dts_ms;

    if (dp->tu_len <= 5) {
        dp->tu_len = 5;
        dp->tu_is_key = 0;
        return NGX_OK;
    }

    if (!dp->ts_base_set) {
        dp->ts_base = dp->tu_rtp_ts;
        dp->ts_base_set = 1;
    }

    dts_ms = (uint32_t) ((uint32_t) (dp->tu_rtp_ts - dp->ts_base) / 90U);

    if (dp->cfg_dirty || (!dp->cfg_emitted && dp->seq_hdr_len >= 3)) {
        if (ngx_webrtc_av1_depack_emit_seq_hdr(dp, dts_ms, emit_cb, emit_ctx)
            != NGX_OK)
        {
            return NGX_ERROR;
        }
    }

    if (!dp->cfg_emitted) {
        dp->tu_len = 5;
        dp->tu_is_key = 0;
        return NGX_OK;
    }

    /* Enhanced FLV AV1 PacketTypeCodedFrames (1): 0x91 (keyframe) or 0xa1 (inter), no CTS */
    dp->tu_buf[0] = dp->tu_is_key ? 0x91 : 0xa1;
    dp->tu_buf[1] = 'a';
    dp->tu_buf[2] = 'v';
    dp->tu_buf[3] = '0';
    dp->tu_buf[4] = '1';

    if (emit_cb(emit_ctx, dp->tu_buf, dp->tu_len, dts_ms, 0) != NGX_OK) {
        dp->tu_len = 5;
        dp->tu_is_key = 0;
        return NGX_ERROR;
    }

    dp->tu_len = 5;
    dp->tu_is_key = 0;
    return NGX_OK;
}


/* Append a complete OBU (without or with size field) to TU with obu_has_size_field=1 */
static void
ngx_webrtc_av1_depack_append_obu(ngx_webrtc_av1_depacketizer_t *dp,
    const u_char *obu, size_t obu_len)
{
    uint8_t   hdr, otype, has_ext, has_size;
    size_t    hlen, llen = 0, payload_off, payload_len, out_leb_len, total;
    uint64_t  sz = 0;
    u_char    leb[8], *dst;

    if (obu_len == 0) {
        return;
    }

    hdr = obu[0];
    otype = (hdr >> 3) & 0x0f;
    has_ext = (hdr >> 2) & 1;
    has_size = (hdr >> 1) & 1;
    hlen = has_ext ? 2 : 1;

    if (obu_len < hlen) {
        return;
    }

    if (has_size) {
        if (ngx_av1_read_leb128(obu + hlen, obu_len - hlen, &sz, &llen)
            != NGX_OK || sz > (uint64_t) (obu_len - hlen - llen))
        {
            return;
        }
        payload_off = hlen + llen;
        payload_len = (size_t) sz;
    } else {
        payload_off = hlen;
        payload_len = obu_len - hlen;
    }

    out_leb_len = ngx_av1_write_leb128(leb, (uint64_t) payload_len);
    total = hlen + out_leb_len + payload_len;

    if (otype == NGX_AV1_OBU_SEQUENCE_HEADER) {
        dp->tu_is_key = 1;
        if (total <= NGX_WEBRTC_AV1_MAX_SEQ_HDR &&
            hlen + payload_len <= NGX_WEBRTC_AV1_MAX_SEQ_HDR)
        {
            u_char  tmp[NGX_WEBRTC_AV1_MAX_SEQ_HDR];
            tmp[0] = (uint8_t) (hdr | 0x02);
            if (has_ext) {
                tmp[1] = obu[1];
            }
            ngx_memcpy(tmp + hlen, leb, out_leb_len);
            if (payload_len > 0) {
                ngx_memcpy(tmp + hlen + out_leb_len, obu + payload_off,
                           payload_len);
            }
            if (dp->seq_hdr_len != total ||
                ngx_memcmp(dp->seq_hdr, tmp, total) != 0)
            {
                ngx_memcpy(dp->seq_hdr, tmp, total);
                dp->seq_hdr_len = total;
                dp->cfg_dirty = 1;
            }
            dp->seq_hdr_raw[0] = (uint8_t) (hdr & ~0x02);
            if (has_ext) {
                dp->seq_hdr_raw[1] = obu[1];
            }
            if (payload_len > 0) {
                ngx_memcpy(dp->seq_hdr_raw + hlen, obu + payload_off,
                           payload_len);
            }
            dp->seq_hdr_raw_len = hlen + payload_len;
        }
    }

    if (total > NGX_WEBRTC_AV1_FRAME_BUF ||
        dp->tu_len > NGX_WEBRTC_AV1_FRAME_BUF - total ||
        ngx_webrtc_av1_buf_grow(dp->pool, &dp->tu_buf, &dp->tu_cap,
                                dp->tu_len, dp->tu_len + total)
            != NGX_OK)
    {
        return;
    }

    dst = dp->tu_buf + dp->tu_len;
    dst[0] = (uint8_t) (hdr | 0x02); /* set obu_has_size_field=1 */
    if (has_ext) {
        dst[1] = obu[1];
    }
    ngx_memcpy(dst + hlen, leb, out_leb_len);
    if (payload_len > 0) {
        ngx_memcpy(dst + hlen + out_leb_len, obu + payload_off, payload_len);
    }
    dp->tu_len += total;
}


ngx_int_t
ngx_webrtc_av1_depack_rtp(ngx_webrtc_av1_depacketizer_t *dp,
    const ngx_webrtc_rtp_pkt_t *pkt,
    ngx_webrtc_flv_avc_emit_pt emit_cb, void *emit_ctx)
{
    const u_char  *pl = pkt->payload;
    size_t         plen = pkt->payload_len, off = 1;
    uint8_t        aggr, z, y, w, n;
    ngx_uint_t     elem_idx = 0;

    if (plen < 2) {
        return NGX_OK;
    }

    if (dp->tu_has_ts && pkt->ts != dp->tu_rtp_ts) {
        if (dp->tu_len > 5) {
            if (ngx_webrtc_av1_depack_flush_tu(dp, emit_cb, emit_ctx) != NGX_OK) {
                return NGX_ERROR;
            }
        }
        dp->frag_active = 0;
        dp->frag_len = 0;
    }

    dp->tu_rtp_ts = pkt->ts;
    dp->tu_has_ts = 1;

    aggr = pl[0];
    z = (aggr >> 7) & 1;
    y = (aggr >> 6) & 1;
    w = (aggr >> 4) & 3;
    n = (aggr >> 3) & 1;

    if (n) {
        dp->tu_is_key = 1;
    }

    while (off < plen) {
        size_t    elen, llen = 0;
        uint64_t  sz = 0;
        ngx_flag_t is_last_elem;

        if (w > 0 && elem_idx == (ngx_uint_t) (w - 1)) {
            elen = plen - off;
            is_last_elem = 1;
        } else {
            if (ngx_av1_read_leb128(pl + off, plen - off, &sz, &llen) != NGX_OK
                || sz > (uint64_t) (plen - off - llen))
            {
                break;
            }
            off += llen;
            elen = (size_t) sz;
            is_last_elem = (plen - off <= elen) ? 1 : 0;
        }

        if (elem_idx == 0 && z) {
            /* Continuation of fragmented OBU from previous RTP packet */
            if (dp->frag_active) {
                if (elen <= NGX_WEBRTC_AV1_FRAME_BUF - dp->frag_len &&
                    ngx_webrtc_av1_buf_grow(dp->pool, &dp->frag_buf,
                                            &dp->frag_cap, dp->frag_len,
                                            dp->frag_len + elen)
                        == NGX_OK)
                {
                    ngx_memcpy(dp->frag_buf + dp->frag_len, pl + off, elen);
                    dp->frag_len += elen;
                } else {
                    dp->frag_active = 0;
                    dp->frag_len = 0;
                }

                if (!(is_last_elem && y) && dp->frag_active) {
                    ngx_webrtc_av1_depack_append_obu(dp, dp->frag_buf,
                                                     dp->frag_len);
                    dp->frag_active = 0;
                    dp->frag_len = 0;
                }
            }
        } else if (is_last_elem && y) {
            /* Start of a new fragmented OBU that continues in next RTP packet */
            if (elen <= NGX_WEBRTC_AV1_FRAME_BUF &&
                ngx_webrtc_av1_buf_grow(dp->pool, &dp->frag_buf,
                                        &dp->frag_cap, 0, elen)
                    == NGX_OK)
            {
                ngx_memcpy(dp->frag_buf, pl + off, elen);
                dp->frag_len = elen;
                dp->frag_active = 1;
            } else {
                dp->frag_active = 0;
                dp->frag_len = 0;
            }
        } else {
            /* Complete OBU in this packet */
            dp->frag_active = 0;
            dp->frag_len = 0;
            ngx_webrtc_av1_depack_append_obu(dp, pl + off, elen);
        }

        off += elen;
        elem_idx++;
        if (w > 0 && elem_idx >= w) {
            break;
        }
    }

    if (pkt->marker && dp->tu_len > 5) {
        return ngx_webrtc_av1_depack_flush_tu(dp, emit_cb, emit_ctx);
    }

    return NGX_OK;
}
