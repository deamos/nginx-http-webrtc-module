/*
 * Copyright (C) nginx-http-webrtc-module contributors
 * Core RTMP <-> WebRTC bridge module
 */

#ifndef _NGX_RTMP_WEBRTC_MODULE_H_INCLUDED_
#define _NGX_RTMP_WEBRTC_MODULE_H_INCLUDED_

#include <ngx_config.h>
#include <ngx_core.h>
#include <ngx_http.h>
#include "ngx_rtmp.h"
#include "ngx_rtmp_cmd_module.h"
#include "ngx_rtmp_live_module.h"
#include "ngx_rtmp_codec_module.h"
#include "ngx_webrtc_sdp.h"
#include "ngx_webrtc_stun.h"
#include "ngx_webrtc_dtls.h"
#include "ngx_webrtc_srtp.h"
#include "ngx_webrtc_rtp.h"
#include "ngx_webrtc_h264.h"
#include "ngx_webrtc_h265.h"
#include "ngx_webrtc_av1.h"
#include "ngx_webrtc_transcode.h"

#define NGX_WEBRTC_BFRAME_WARN       0
#define NGX_WEBRTC_BFRAME_PASS       1
#define NGX_WEBRTC_BFRAME_DROP       2

#define NGX_WEBRTC_STUN_MAX_ADDRS    8

typedef struct {
    ngx_uint_t                 udp_port;
    ngx_str_t                  candidate_ip;
    ngx_flag_t                 candidate_ip_explicit;
    ngx_str_t                  stun_server;
    struct sockaddr_in         stun_addrs[NGX_WEBRTC_STUN_MAX_ADDRS];
    ngx_uint_t                 stun_naddrs;
    ngx_msec_t                 stun_refresh;
    ngx_str_t                  dtls_cert;
    ngx_str_t                  dtls_key;
    ngx_msec_t                 timeout;
    ngx_flag_t                 nack;
    ngx_uint_t                 nack_buffer_size;
    ngx_uint_t                 max_sessions;
    ngx_flag_t                 any_enabled;
} ngx_rtmp_webrtc_main_conf_t;

typedef struct {
    ngx_flag_t                 webrtc;
    ngx_flag_t                 audio_transcode;
    ngx_uint_t                 opus_complexity;
    ngx_uint_t                 opus_bitrate;
    ngx_uint_t                 bframe_mode;
    ngx_flag_t                 wait_key;
    ngx_flag_t                 gop_cache;
    ngx_msec_t                 keyframe_interval;
} ngx_rtmp_webrtc_app_conf_t;

typedef struct ngx_webrtc_session_s  ngx_webrtc_session_t;

/* Attached as module ctx on publisher sessions (both RTMP and WebRTC) */
typedef struct {
    ngx_webrtc_session_t      *ws;          /* non-NULL if publisher is WebRTC */
    ngx_webrtc_h264_config_t   h264_cfg;
    ngx_flag_t                 h264_cfg_ok;
    ngx_webrtc_h265_config_t   h265_cfg;
    ngx_flag_t                 h265_cfg_ok;
    ngx_webrtc_av1_config_t    av1_cfg;
    ngx_flag_t                 av1_cfg_ok;
    ngx_webrtc_aac_to_opus_t  *aac_to_opus;
    ngx_flag_t                 aac_init_tried;
    uint64_t                   bframe_count;
    ngx_flag_t                 bframe_warned;
    /* Shared per-publisher NACK ring buffer (1 per stream instead of 1 per viewer) */
    ngx_webrtc_nack_buf_t      nack_buf;
    ngx_flag_t                 nack_init_tried;
    uint16_t                   video_pub_seq;
} ngx_rtmp_webrtc_ctx_t;

typedef union {
    ngx_webrtc_h264_depacketizer_t  h264;
    ngx_webrtc_h265_depacketizer_t  h265;
    ngx_webrtc_av1_depacketizer_t   av1;
} ngx_webrtc_depack_u;

struct ngx_webrtc_session_s {
    ngx_webrtc_session_t      *next;
    ngx_webrtc_session_t     **prev;

    /* O(1) intrusive hash table chains */
    ngx_webrtc_session_t      *id_next;
    ngx_webrtc_session_t     **id_prev;
    ngx_webrtc_session_t      *ufrag_next;
    ngx_webrtc_session_t     **ufrag_prev;
    ngx_webrtc_session_t      *peer_next;
    ngx_webrtc_session_t     **peer_prev;

    /* O(1) per-stream WHEP subscriber list (avoids walking RTMP/FLV peers) */
    ngx_webrtc_session_t      *sub_next;
    ngx_webrtc_session_t     **sub_prev;

    ngx_pool_t                *pool;
    ngx_connection_t          *dummy_conn;
    ngx_rtmp_session_t        *s;

    /* Pending HTTP request during async on_connect/on_publish/on_play */
    ngx_http_request_t        *pending_r;
    ngx_str_t                  pending_location_prefix;
    ngx_flag_t                 redirect_passthrough;
    ngx_flag_t                 http_cors;
    ngx_str_t                  http_cors_origin;
    ngx_flag_t                 http_replied;
    ngx_flag_t                 closing;
    ngx_flag_t                 codec_mismatch;

    ngx_flag_t                 has_auth;
    u_char                     auth_hash[32];

    ngx_flag_t                 is_publisher; /* 1 = WHIP, 0 = WHEP */
    ngx_flag_t                 active;
    ngx_flag_t                 ice_connected;
    ngx_flag_t                 dtls_connected;
    ngx_flag_t                 srtp_ready;
    ngx_flag_t                 wait_key_done;

    u_char                     id[48];
    size_t                     id_len;
    u_char                     local_ufrag[24];
    size_t                     local_ufrag_len;
    u_char                     local_pwd[40];
    size_t                     local_pwd_len;
    u_char                     remote_ufrag[64];
    size_t                     remote_ufrag_len;
    u_char                     remote_pwd[64];

    struct sockaddr_storage    peer_addr;
    socklen_t                  peer_addrlen;
    ngx_flag_t                 peer_addr_set;

    /* Transient SDP offer (allocated on HTTP r->pool; cleared once answer is sent) */
    ngx_webrtc_sdp_offer_t    *offer;
    ngx_webrtc_dtls_t          dtls;
    ngx_webrtc_srtp_t          srtp_in;
    ngx_webrtc_srtp_t          srtp_out;

    /* Negotiated media tracks */
    ngx_flag_t                 has_video;
    uint8_t                    video_pt;
    ngx_webrtc_video_codec_e   video_codec;
    uint32_t                   video_ssrc_local;
    uint32_t                   video_ssrc_remote;
    uint16_t                   video_seq;

    ngx_flag_t                 has_audio;
    uint8_t                    audio_pt;
    ngx_webrtc_audio_codec_e   audio_codec;
    uint32_t                   audio_ssrc_local;
    uint32_t                   audio_ssrc_remote;
    uint16_t                   audio_seq;

    /* WHIP ingest state (allocated lazily only for publishers) */
    ngx_webrtc_depack_u       *depack;
    ngx_webrtc_opus_to_aac_t       *opus_to_aac;
    ngx_flag_t                      opus_to_aac_tried;
    ngx_flag_t                      meta_sent;
    ngx_msec_t                      media_start_msec;
    ngx_flag_t                      media_start_set;
    uint32_t                        video_ts_offset_ms;
    ngx_flag_t                      video_ts_offset_set;
    uint32_t                        audio_ts_offset_ms;
    ngx_flag_t                      audio_ts_offset_set;
    ngx_flag_t                      audio_transcode;
    ngx_flag_t                      wait_key;
    ngx_uint_t                      bframe_mode;

    /* WHEP egress shared-NACK sequence mapping */
    uint16_t                        video_seq_offset;
    ngx_flag_t                      video_seq_synced;

    /* Timers & telemetry (idle timeouts handled by single worker sweep timer) */
    ngx_event_t                dtls_evt;
    ngx_event_t                pli_evt;
    ngx_msec_t                 keyframe_interval;
    ngx_msec_t                 last_pli_sent_msec;
    ngx_msec_t                 created_msec;
    ngx_msec_t                 last_rx_msec;

    uint64_t                   pkt_sent;
    uint64_t                   pkt_recv;
    uint64_t                   bytes_sent;
    uint64_t                   bytes_recv;
    uint64_t                   nack_count;
    uint64_t                   pli_count;
    uint64_t                   keyframe_count;
};

extern ngx_module_t  ngx_rtmp_webrtc_module;

/* Hooks called by ngx_rtmp_live_module / ngx_rtmp_init / ngx_rtmp_notify / ngx_rtmp_stat */
void ngx_rtmp_webrtc_close_session(ngx_rtmp_session_t *s);
void ngx_rtmp_webrtc_set_status(ngx_rtmp_session_t *s, unsigned active);

ngx_uint_t ngx_rtmp_webrtc_broadcast_av(ngx_rtmp_session_t *pub_s,
    ngx_rtmp_live_stream_t *stream, ngx_rtmp_header_t *h,
    ngx_chain_t *in, ngx_rtmp_codec_ctx_t *codec_ctx);

void ngx_rtmp_webrtc_on_connect_done(ngx_rtmp_session_t *s, ngx_int_t rc);
void ngx_rtmp_webrtc_on_notify_done(ngx_rtmp_session_t *s, ngx_int_t rc);
void ngx_rtmp_webrtc_request_pub_keyframe(ngx_rtmp_session_t *s);

/* Worker init/exit called from ngx_http_webrtc_module (after event module init) */
ngx_int_t ngx_rtmp_webrtc_worker_init(ngx_cycle_t *cycle);
void ngx_rtmp_webrtc_worker_exit(ngx_cycle_t *cycle);

/* APIs called by ngx_http_webrtc_module */
ngx_flag_t ngx_rtmp_webrtc_is_at_capacity(void);
ngx_int_t ngx_rtmp_webrtc_check_session_access(ngx_webrtc_session_t *ws,
    ngx_http_request_t *r);

ngx_webrtc_session_t *ngx_rtmp_webrtc_create_session(ngx_http_request_t *r,
    ngx_rtmp_addr_conf_t *addr_conf, ngx_str_t *app, ngx_str_t *stream,
    ngx_str_t *args, const ngx_webrtc_sdp_offer_t *offer,
    ngx_flag_t is_publisher, ngx_str_t *loc_prefix,
    ngx_flag_t redirect_passthrough, ngx_flag_t cors,
    ngx_str_t *cors_origin);

ngx_int_t ngx_rtmp_webrtc_start_session(ngx_webrtc_session_t *ws,
    ngx_http_request_t *r, ngx_str_t *app, ngx_str_t *stream, ngx_str_t *args);

ngx_webrtc_session_t *ngx_rtmp_webrtc_find_session_by_id(ngx_str_t *id);
void ngx_rtmp_webrtc_destroy_by_id(ngx_str_t *id);

ngx_int_t ngx_rtmp_webrtc_build_session_answer(ngx_webrtc_session_t *ws,
    ngx_pool_t *pool, ngx_str_t *out_sdp);

ngx_webrtc_session_t *ngx_rtmp_webrtc_get_session(ngx_rtmp_session_t *s);

#endif /* _NGX_RTMP_WEBRTC_MODULE_H_INCLUDED_ */
