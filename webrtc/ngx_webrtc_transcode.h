/*
 * Copyright (C) nginx-http-webrtc-module contributors
 * Bidirectional audio transcoder: AAC <-> Opus (libopus + libavcodec/libswresample)
 */

#ifndef _NGX_WEBRTC_TRANSCODE_H_INCLUDED_
#define _NGX_WEBRTC_TRANSCODE_H_INCLUDED_

#include <ngx_config.h>
#include <ngx_core.h>

typedef struct ngx_webrtc_aac_to_opus_s  ngx_webrtc_aac_to_opus_t;
typedef struct ngx_webrtc_opus_to_aac_s  ngx_webrtc_opus_to_aac_t;

typedef ngx_int_t (*ngx_webrtc_opus_emit_pt)(void *ctx,
    const u_char *opus_data, size_t opus_len, uint32_t rtp_ts);

typedef ngx_int_t (*ngx_webrtc_aac_emit_pt)(void *ctx,
    const u_char *flv_body, size_t flv_len, uint32_t dts_ms,
    ngx_flag_t is_seq_hdr);

/* RTMP (AAC) -> WebRTC (Opus 48kHz stereo 20ms) */
ngx_webrtc_aac_to_opus_t *ngx_webrtc_aac_to_opus_create(
    const u_char *asc, size_t asc_len,
    ngx_uint_t opus_complexity, ngx_uint_t opus_bitrate, ngx_log_t *log);
void ngx_webrtc_aac_to_opus_destroy(ngx_webrtc_aac_to_opus_t *tc);
ngx_int_t ngx_webrtc_aac_to_opus_process(ngx_webrtc_aac_to_opus_t *tc,
    const u_char *raw_aac, size_t raw_aac_len, uint32_t dts_ms,
    ngx_webrtc_opus_emit_pt emit_cb, void *emit_ctx);

/* WebRTC (Opus 48kHz) -> RTMP/FLV/HLS/Record (AAC-LC 48kHz stereo) */
ngx_webrtc_opus_to_aac_t *ngx_webrtc_opus_to_aac_create(ngx_log_t *log);
void ngx_webrtc_opus_to_aac_destroy(ngx_webrtc_opus_to_aac_t *tc);
ngx_int_t ngx_webrtc_opus_to_aac_process(ngx_webrtc_opus_to_aac_t *tc,
    const u_char *opus_data, size_t opus_len, uint32_t rtp_ts,
    ngx_webrtc_aac_emit_pt emit_cb, void *emit_ctx);

#endif /* _NGX_WEBRTC_TRANSCODE_H_INCLUDED_ */
