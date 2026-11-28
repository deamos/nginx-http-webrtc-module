/*
 * Copyright (C) nginx-http-webrtc-module contributors
 * RFC 5389 STUN / RFC 8445 ICE-Lite parser and responder
 */

#ifndef _NGX_WEBRTC_STUN_H_INCLUDED_
#define _NGX_WEBRTC_STUN_H_INCLUDED_

#include <ngx_config.h>
#include <ngx_core.h>

#define NGX_STUN_HEADER_SIZE         20
#define NGX_STUN_MAGIC_COOKIE        0x2112A442U

#define NGX_STUN_BINDING_REQUEST     0x0001
#define NGX_STUN_BINDING_RESPONSE    0x0101
#define NGX_STUN_BINDING_ERROR       0x0111

#define NGX_STUN_ATTR_MAPPED_ADDR        0x0001
#define NGX_STUN_ATTR_USERNAME           0x0006
#define NGX_STUN_ATTR_MESSAGE_INTEGRITY  0x0008
#define NGX_STUN_ATTR_XOR_MAPPED_ADDR    0x0020
#define NGX_STUN_ATTR_PRIORITY           0x0024
#define NGX_STUN_ATTR_USE_CANDIDATE      0x0025
#define NGX_STUN_ATTR_FINGERPRINT        0x8028
#define NGX_STUN_ATTR_ICE_CONTROLLED     0x8029
#define NGX_STUN_ATTR_ICE_CONTROLLING    0x802A

typedef struct {
    uint16_t                 msg_type;
    uint16_t                 msg_len;
    u_char                   txn_id[12];

    u_char                   username[128];
    size_t                   username_len;

    u_char                   local_ufrag[64];
    size_t                   local_ufrag_len;
    u_char                   remote_ufrag[64];
    size_t                   remote_ufrag_len;

    ngx_flag_t               has_integrity;
    size_t                   integrity_offset;
    u_char                   integrity[20];

    ngx_flag_t               has_fingerprint;
    ngx_flag_t               use_candidate;

    ngx_flag_t               has_mapped_addr;
    ngx_flag_t               has_xor_mapped_addr;
    struct sockaddr_storage  mapped_addr;
    socklen_t                mapped_addrlen;
} ngx_webrtc_stun_msg_t;

ngx_int_t ngx_webrtc_stun_parse(const u_char *buf, size_t len,
    ngx_webrtc_stun_msg_t *msg);

ngx_int_t ngx_webrtc_stun_verify_integrity(const u_char *buf, size_t len,
    const ngx_webrtc_stun_msg_t *msg, const u_char *pwd, size_t pwd_len);

ngx_int_t ngx_webrtc_stun_build_binding_request(const u_char txn_id[12],
    u_char *out_buf, size_t *out_len);

ngx_int_t ngx_webrtc_stun_build_binding_response(
    const ngx_webrtc_stun_msg_t *req,
    const struct sockaddr *peer_addr,
    const u_char *local_pwd, size_t local_pwd_len,
    u_char *out_buf, size_t *out_len);

#endif /* _NGX_WEBRTC_STUN_H_INCLUDED_ */
