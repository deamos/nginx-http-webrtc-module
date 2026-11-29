/*
 * Copyright (C) nginx-http-webrtc-module contributors
 * H.264 AVCC (FLV/RTMP) <-> RFC 6184 RTP packetizer & depacketizer
 */

#ifndef _NGX_WEBRTC_H264_H_INCLUDED_
#define _NGX_WEBRTC_H264_H_INCLUDED_

#include <ngx_config.h>
#include <ngx_core.h>
#include "ngx_webrtc_rtp.h"

#define NGX_WEBRTC_H264_MAX_SPS      256
#define NGX_WEBRTC_H264_MAX_PPS      256
#define NGX_WEBRTC_H264_INIT_BUF     (64 * 1024)
#define NGX_WEBRTC_H264_FRAME_BUF    (1024 * 1024)

typedef struct {
    u_char       sps[NGX_WEBRTC_H264_MAX_SPS];
    size_t       sps_len;
    u_char       pps[NGX_WEBRTC_H264_MAX_PPS];
    size_t       pps_len;
    uint8_t      nal_len_size;
} ngx_webrtc_h264_config_t;

typedef ngx_int_t (*ngx_webrtc_rtp_emit_pt)(void *ctx,
    const u_char *payload, size_t payload_len,
    uint32_t rtp_ts, uint8_t marker);

/* Parse FLV AVC sequence header (AVCDecoderConfigurationRecord) */
ngx_int_t ngx_webrtc_h264_parse_avcc(const u_char *flv_body, size_t len,
    ngx_webrtc_h264_config_t *cfg);

/* Packetize FLV AVC NALU message into RFC 6184 RTP payloads */
ngx_int_t ngx_webrtc_h264_packetize_flv(const u_char *flv_body, size_t len,
    uint32_t dts_ms, const ngx_webrtc_h264_config_t *cfg,
    ngx_flag_t *is_bframe,
    ngx_webrtc_rtp_emit_pt emit_cb, void *emit_ctx);

/* Depacketizer (RFC 6184 RTP -> FLV AVC sequence header + FLV AVC NALU frame) */
typedef ngx_int_t (*ngx_webrtc_flv_avc_emit_pt)(void *ctx,
    const u_char *flv_body, size_t flv_len,
    uint32_t dts_ms, ngx_flag_t is_seq_hdr);

typedef struct {
    ngx_pool_t  *pool;
    u_char       sps[NGX_WEBRTC_H264_MAX_SPS];
    size_t       sps_len;
    u_char       pps[NGX_WEBRTC_H264_MAX_PPS];
    size_t       pps_len;
    ngx_flag_t   cfg_dirty;
    ngx_flag_t   cfg_emitted;

    /* Current access unit AVCC assembly buffer (starts with 5-byte FLV hdr) */
    u_char      *au_buf;
    size_t       au_cap;
    size_t       au_len;
    ngx_flag_t   au_is_idr;
    ngx_flag_t   au_has_ts;
    uint32_t     au_rtp_ts;
    ngx_flag_t   ts_base_set;
    uint32_t     ts_base;

    /* FU-A reassembly state */
    u_char      *fua_buf;
    size_t       fua_cap;
    size_t       fua_len;
    ngx_flag_t   fua_active;
} ngx_webrtc_h264_depacketizer_t;

ngx_int_t ngx_webrtc_h264_depack_init(ngx_webrtc_h264_depacketizer_t *dp,
    ngx_pool_t *pool);

ngx_int_t ngx_webrtc_h264_depack_rtp(ngx_webrtc_h264_depacketizer_t *dp,
    const ngx_webrtc_rtp_pkt_t *pkt,
    ngx_webrtc_flv_avc_emit_pt emit_cb, void *emit_ctx);

#endif /* _NGX_WEBRTC_H264_H_INCLUDED_ */
