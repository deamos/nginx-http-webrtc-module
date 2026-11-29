/*
 * Copyright (C) nginx-http-webrtc-module contributors
 * AV1 Enhanced FLV (av01) <-> AOM RTP Payload Format for AV1 packetizer & depacketizer
 */

#ifndef _NGX_WEBRTC_AV1_H_INCLUDED_
#define _NGX_WEBRTC_AV1_H_INCLUDED_

#include <ngx_config.h>
#include <ngx_core.h>
#include "ngx_webrtc_rtp.h"
#include "ngx_webrtc_h264.h"

#define NGX_WEBRTC_AV1_MAX_SEQ_HDR   512
#define NGX_WEBRTC_AV1_INIT_BUF      (64 * 1024)
#define NGX_WEBRTC_AV1_FRAME_BUF     (1024 * 1024)

/* AV1 OBU types */
#define NGX_AV1_OBU_SEQUENCE_HEADER  1
#define NGX_AV1_OBU_TEMPORAL_DELIM   2
#define NGX_AV1_OBU_FRAME_HEADER     3
#define NGX_AV1_OBU_TILE_GROUP       4
#define NGX_AV1_OBU_METADATA         5
#define NGX_AV1_OBU_FRAME            6
#define NGX_AV1_OBU_PADDING          15

typedef struct {
    u_char    av1c_hdr[4];
    u_char    seq_hdr[NGX_WEBRTC_AV1_MAX_SEQ_HDR];
    size_t    seq_hdr_len; /* raw OBU bytes WITHOUT obu_has_size_field / size */
} ngx_webrtc_av1_config_t;

typedef struct {
    ngx_pool_t *pool;
    u_char    seq_hdr[NGX_WEBRTC_AV1_MAX_SEQ_HDR];
    size_t    seq_hdr_len; /* OBU with obu_has_size_field=1 + leb128 size */
    u_char    seq_hdr_raw[NGX_WEBRTC_AV1_MAX_SEQ_HDR];
    size_t    seq_hdr_raw_len; /* OBU without size field (for RTP fast-path) */
    ngx_flag_t cfg_dirty;
    ngx_flag_t cfg_emitted;

    u_char   *tu_buf;
    size_t    tu_len;
    size_t    tu_cap;
    ngx_flag_t tu_is_key;
    uint32_t  tu_rtp_ts;
    ngx_flag_t tu_has_ts;

    u_char   *frag_buf;
    size_t    frag_len;
    size_t    frag_cap;
    ngx_flag_t frag_active;

    ngx_flag_t ts_base_set;
    uint32_t  ts_base;
} ngx_webrtc_av1_depacketizer_t;

ngx_int_t ngx_webrtc_av1_parse_av1c(const u_char *flv_body, size_t len,
    ngx_webrtc_av1_config_t *cfg);

ngx_int_t ngx_webrtc_av1_packetize_flv(const u_char *flv_body, size_t len,
    uint32_t dts_ms, const ngx_webrtc_av1_config_t *cfg,
    ngx_flag_t *is_bframe,
    ngx_webrtc_rtp_emit_pt emit_cb, void *emit_ctx);

ngx_int_t ngx_webrtc_av1_depack_init(ngx_webrtc_av1_depacketizer_t *dp,
    ngx_pool_t *pool);

ngx_int_t ngx_webrtc_av1_depack_rtp(ngx_webrtc_av1_depacketizer_t *dp,
    const ngx_webrtc_rtp_pkt_t *pkt,
    ngx_webrtc_flv_avc_emit_pt emit_cb, void *emit_ctx);

#endif /* _NGX_WEBRTC_AV1_H_INCLUDED_ */
