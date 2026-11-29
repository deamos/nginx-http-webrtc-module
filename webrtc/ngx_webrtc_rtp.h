/*
 * Copyright (C) nginx-http-webrtc-module contributors
 * RFC 3550 RTP/RTCP framing & RFC 4585 NACK/PLI helpers
 */

#ifndef _NGX_WEBRTC_RTP_H_INCLUDED_
#define _NGX_WEBRTC_RTP_H_INCLUDED_

#include <ngx_config.h>
#include <ngx_core.h>

#define NGX_WEBRTC_RTP_HEADER_SIZE   12
#define NGX_WEBRTC_RTP_MTU           1180
#define NGX_WEBRTC_RTP_MAX_PACKET    1500

#define NGX_RTCP_PT_SR               200
#define NGX_RTCP_PT_RR               201
#define NGX_RTCP_PT_SDES             202
#define NGX_RTCP_PT_BYE              203
#define NGX_RTCP_PT_RTPFB            205
#define NGX_RTCP_PT_PSFB             206

#define NGX_RTCP_RTPFB_FMT_NACK      1
#define NGX_RTCP_PSFB_FMT_PLI        1
#define NGX_RTCP_PSFB_FMT_FIR        4

typedef struct {
    uint8_t        version;
    uint8_t        padding;
    uint8_t        extension;
    uint8_t        cc;
    uint8_t        marker;
    uint8_t        pt;
    uint16_t       seq;
    uint32_t       ts;
    uint32_t       ssrc;
    const u_char  *payload;
    size_t         payload_len;
} ngx_webrtc_rtp_pkt_t;

typedef struct {
    ngx_flag_t     valid;
    uint16_t       seq;
    size_t         len;
    u_char         data[NGX_WEBRTC_RTP_MAX_PACKET];
} ngx_webrtc_nack_slot_t;

typedef struct {
    ngx_webrtc_nack_slot_t  *slots;
    ngx_uint_t               capacity;
    ngx_uint_t               mask;
} ngx_webrtc_nack_buf_t;

ngx_flag_t ngx_webrtc_rtcp_is_rtcp(const u_char *buf, size_t len);

ngx_int_t ngx_webrtc_rtp_parse(const u_char *buf, size_t len,
    ngx_webrtc_rtp_pkt_t *pkt);

size_t ngx_webrtc_rtp_build(u_char *out, uint8_t pt, uint8_t marker,
    uint16_t seq, uint32_t ts, uint32_t ssrc,
    const u_char *payload, size_t payload_len);

size_t ngx_webrtc_rtcp_build_pli(u_char *out, uint32_t sender_ssrc,
    uint32_t media_ssrc);

size_t ngx_webrtc_rtcp_build_compound_pli(u_char *out, uint32_t sender_ssrc,
    uint32_t media_ssrc);

size_t ngx_webrtc_rtcp_build_rr(u_char *out, uint32_t sender_ssrc);

ngx_uint_t ngx_webrtc_rtcp_parse_nack(const u_char *buf, size_t len,
    uint16_t *seqs, ngx_uint_t max_seqs);

ngx_flag_t ngx_webrtc_rtcp_has_pli(const u_char *buf, size_t len);

ngx_int_t ngx_webrtc_nack_buf_init(ngx_webrtc_nack_buf_t *nb,
    ngx_pool_t *pool, ngx_uint_t capacity);
void ngx_webrtc_nack_buf_store(ngx_webrtc_nack_buf_t *nb, uint16_t seq,
    const u_char *pkt, size_t len);
void ngx_webrtc_nack_buf_store_rtp(ngx_webrtc_nack_buf_t *nb, uint8_t marker,
    uint16_t seq, uint32_t rtp_ts, const u_char *payload, size_t payload_len);
ngx_webrtc_nack_slot_t *ngx_webrtc_nack_buf_get(ngx_webrtc_nack_buf_t *nb,
    uint16_t seq);

#endif /* _NGX_WEBRTC_RTP_H_INCLUDED_ */
