/*
 * Copyright (C) nginx-http-webrtc-module contributors
 * H.265 / HEVC Enhanced FLV (hvc1) <-> RFC 7798 RTP packetizer & depacketizer
 */

#ifndef _NGX_WEBRTC_H265_H_INCLUDED_
#define _NGX_WEBRTC_H265_H_INCLUDED_

#include <ngx_config.h>
#include <ngx_core.h>
#include "ngx_webrtc_rtp.h"
#include "ngx_webrtc_h264.h"

#define NGX_WEBRTC_H265_MAX_VPS      256
#define NGX_WEBRTC_H265_MAX_SPS      512
#define NGX_WEBRTC_H265_MAX_PPS      256
#define NGX_WEBRTC_H265_INIT_BUF     (64 * 1024)
#define NGX_WEBRTC_H265_FRAME_BUF    (1024 * 1024)

/* HEVC NAL unit types (ITU-T H.265 Table 7-1) */
#define NGX_HEVC_NAL_BLA_W_LP        16
#define NGX_HEVC_NAL_CRA_NUT         21
#define NGX_HEVC_NAL_VPS             32
#define NGX_HEVC_NAL_SPS             33
#define NGX_HEVC_NAL_PPS             34
#define NGX_HEVC_NAL_AUD             35
#define NGX_HEVC_NAL_FD              38
#define NGX_HEVC_NAL_AP              48
#define NGX_HEVC_NAL_FU              49

typedef struct {
    uint8_t   nal_len_size;
    u_char    vps[NGX_WEBRTC_H265_MAX_VPS];
    size_t    vps_len;
    u_char    sps[NGX_WEBRTC_H265_MAX_SPS];
    size_t    sps_len;
    u_char    pps[NGX_WEBRTC_H265_MAX_PPS];
    size_t    pps_len;
} ngx_webrtc_h265_config_t;

typedef struct {
    ngx_pool_t *pool;
    u_char    vps[NGX_WEBRTC_H265_MAX_VPS];
    size_t    vps_len;
    u_char    sps[NGX_WEBRTC_H265_MAX_SPS];
    size_t    sps_len;
    u_char    pps[NGX_WEBRTC_H265_MAX_PPS];
    size_t    pps_len;
    ngx_flag_t cfg_dirty;
    ngx_flag_t cfg_emitted;

    u_char   *au_buf;
    size_t    au_len;
    size_t    au_cap;
    ngx_flag_t au_is_irap;
    uint32_t  au_rtp_ts;
    ngx_flag_t au_has_ts;

    u_char   *fu_buf;
    size_t    fu_len;
    size_t    fu_cap;
    ngx_flag_t fu_active;

    ngx_flag_t ts_base_set;
    uint32_t  ts_base;
} ngx_webrtc_h265_depacketizer_t;

ngx_int_t ngx_webrtc_h265_parse_hvcc(const u_char *flv_body, size_t len,
    ngx_webrtc_h265_config_t *cfg);

ngx_int_t ngx_webrtc_h265_packetize_flv(const u_char *flv_body, size_t len,
    uint32_t dts_ms, const ngx_webrtc_h265_config_t *cfg,
    ngx_flag_t *is_bframe,
    ngx_webrtc_rtp_emit_pt emit_cb, void *emit_ctx);

ngx_int_t ngx_webrtc_h265_depack_init(ngx_webrtc_h265_depacketizer_t *dp,
    ngx_pool_t *pool);

ngx_int_t ngx_webrtc_h265_depack_rtp(ngx_webrtc_h265_depacketizer_t *dp,
    const ngx_webrtc_rtp_pkt_t *pkt,
    ngx_webrtc_flv_avc_emit_pt emit_cb, void *emit_ctx);

#endif /* _NGX_WEBRTC_H265_H_INCLUDED_ */
