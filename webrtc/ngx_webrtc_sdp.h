/*
 * Copyright (C) nginx-http-webrtc-module contributors
 * RFC 4566 / JSEP SDP parser & Answer generator for WHIP/WHEP
 */

#ifndef _NGX_WEBRTC_SDP_H_INCLUDED_
#define _NGX_WEBRTC_SDP_H_INCLUDED_

#include <ngx_config.h>
#include <ngx_core.h>

#define NGX_WEBRTC_SDP_MAX_MEDIA     8
#define NGX_WEBRTC_SDP_MAX_STR       128

typedef enum {
    NGX_WEBRTC_MEDIA_UNKNOWN = 0,
    NGX_WEBRTC_MEDIA_VIDEO,
    NGX_WEBRTC_MEDIA_AUDIO,
    NGX_WEBRTC_MEDIA_APPLICATION
} ngx_webrtc_media_type_e;

typedef enum {
    NGX_WEBRTC_DIR_INACTIVE = 0,
    NGX_WEBRTC_DIR_SENDONLY,
    NGX_WEBRTC_DIR_RECVONLY,
    NGX_WEBRTC_DIR_SENDRECV
} ngx_webrtc_dir_e;

typedef enum {
    NGX_WEBRTC_SETUP_ACTPASS = 0,
    NGX_WEBRTC_SETUP_ACTIVE,
    NGX_WEBRTC_SETUP_PASSIVE
} ngx_webrtc_setup_e;

typedef enum {
    NGX_WEBRTC_AUDIO_NONE = 0,
    NGX_WEBRTC_AUDIO_OPUS,
    NGX_WEBRTC_AUDIO_PCMU,
    NGX_WEBRTC_AUDIO_PCMA
} ngx_webrtc_audio_codec_e;

typedef enum {
    NGX_WEBRTC_VIDEO_NONE = 0,
    NGX_WEBRTC_VIDEO_H264,
    NGX_WEBRTC_VIDEO_H265,
    NGX_WEBRTC_VIDEO_AV1
} ngx_webrtc_video_codec_e;

typedef struct {
    ngx_webrtc_media_type_e   type;
    ngx_webrtc_dir_e          direction;
    ngx_webrtc_setup_e        setup;
    u_char                    mid[32];
    u_char                    ufrag[64];
    u_char                    pwd[64];
    u_char                    fingerprint[128];

    /* Selected codec payload type */
    ngx_int_t                 selected_pt;
    ngx_int_t                 rtx_pt;
    ngx_webrtc_video_codec_e  video_codec;
    ngx_webrtc_audio_codec_e  audio_codec;
    ngx_flag_t                has_nack;
    ngx_flag_t                has_pli;
    ngx_flag_t                rtcp_mux;

    /* Per-codec video candidates parsed from offer */
    ngx_int_t                 h264_best_pt;
    ngx_int_t                 h264_best_score;
    u_char                    h264_fmtp[128];

    ngx_int_t                 h265_best_pt;
    ngx_int_t                 h265_best_score;
    u_char                    h265_fmtp[128];

    ngx_int_t                 av1_best_pt;
    ngx_int_t                 av1_best_score;
    u_char                    av1_fmtp[128];

    uint32_t                  remote_ssrc;
} ngx_webrtc_sdp_media_t;

typedef struct {
    u_char                    session_ufrag[64];
    u_char                    session_pwd[64];
    u_char                    session_fingerprint[128];
    ngx_webrtc_setup_e        session_setup;

    ngx_uint_t                nmedia;
    ngx_webrtc_sdp_media_t    media[NGX_WEBRTC_SDP_MAX_MEDIA];

    ngx_int_t                 video_idx;
    ngx_int_t                 audio_idx;
} ngx_webrtc_sdp_offer_t;

typedef struct {
    ngx_str_t                 local_ufrag;
    ngx_str_t                 local_pwd;
    ngx_str_t                 local_fingerprint;
    ngx_str_t                 candidate_ip;
    in_port_t                 candidate_port;
    ngx_str_t                 srflx_ip;
    in_port_t                 srflx_port;
    ngx_flag_t                is_publisher; /* 1 = WHIP (server recvonly), 0 = WHEP (server sendonly) */
    uint32_t                  video_ssrc;
    uint32_t                  audio_ssrc;
    ngx_str_t                 stream_id;
} ngx_webrtc_sdp_answer_params_t;

ngx_int_t ngx_webrtc_sdp_parse_offer(const u_char *data, size_t len,
    ngx_webrtc_sdp_offer_t *offer, ngx_log_t *log);

ngx_int_t ngx_webrtc_sdp_select_video_codec(ngx_webrtc_sdp_offer_t *offer,
    ngx_webrtc_video_codec_e want);

ngx_int_t ngx_webrtc_sdp_build_answer(ngx_pool_t *pool,
    const ngx_webrtc_sdp_offer_t *offer,
    const ngx_webrtc_sdp_answer_params_t *params,
    ngx_str_t *out_sdp);

#endif /* _NGX_WEBRTC_SDP_H_INCLUDED_ */
