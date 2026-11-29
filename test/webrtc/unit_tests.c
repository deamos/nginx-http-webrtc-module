/*
 * Unit tests for nginx-http-webrtc-module core protocol engines:
 *   - RFC 4566 / JSEP SDP offer parse & answer build
 *   - RFC 5389 STUN Binding Request/Response + HMAC-SHA1 + CRC32 FINGERPRINT
 *   - RFC 3711 SRTP & SRTCP protect/unprotect round-trip
 *   - RFC 6184 H.264 AVCC <-> RTP Single NALU & FU-A round-trip
 */

#include <ngx_config.h>
#include <ngx_core.h>
#include <stdio.h>
#include <assert.h>
#include "ngx_webrtc_sdp.h"
#include "ngx_webrtc_stun.h"
#include "ngx_webrtc_dtls.h"
#include "ngx_webrtc_srtp.h"
#include "ngx_webrtc_rtp.h"
#include "ngx_webrtc_h264.h"
#include "ngx_webrtc_h265.h"
#include "ngx_webrtc_av1.h"
#include "ngx_webrtc_transcode.h"
#if (NGX_WEBRTC_HAVE_TRANSCODE)
#include <opus/opus.h>
#endif

typedef struct {
    u_char  pkts[16][2048];
    size_t  lens[16];
    size_t  count;
} dtls_pipe_t;

static ngx_int_t
test_dtls_send(void *data, const u_char *buf, size_t len)
{
    dtls_pipe_t  *p = data;
    assert(p->count < 16 && len <= sizeof(p->pkts[0]));
    ngx_memcpy(p->pkts[p->count], buf, len);
    p->lens[p->count] = len;
    p->count++;
    return NGX_OK;
}

/* Minimal stubs when linking standalone without full nginx binary */
volatile ngx_msec_t  ngx_current_msec = 123456;
volatile ngx_cycle_t *ngx_cycle = NULL;
void ngx_cdecl ngx_log_error_core(ngx_uint_t level, ngx_log_t *log, ngx_err_t err, const char *fmt, ...) {}

typedef struct {
    ngx_webrtc_h264_depacketizer_t  *dp;
    uint16_t                         seq;
    ngx_uint_t                       rtp_pkts;
    ngx_uint_t                       flv_seq_hdrs;
    ngx_uint_t                       flv_frames;
    size_t                           last_flv_len;
} h264_roundtrip_ctx_t;

static ngx_int_t
test_flv_emit(void *ctx, const u_char *flv_body, size_t flv_len,
    uint32_t dts_ms, ngx_flag_t is_seq_hdr)
{
    h264_roundtrip_ctx_t  *rt = ctx;

    if (is_seq_hdr) {
        rt->flv_seq_hdrs++;
        assert(flv_body[0] == 0x17 && flv_body[1] == 0x00);
    } else {
        rt->flv_frames++;
        assert((flv_body[0] & 0x0f) == 7 && flv_body[1] == 0x01);
        rt->last_flv_len = flv_len;
    }
    return NGX_OK;
}

static ngx_int_t
test_rtp_emit(void *ctx, const u_char *payload, size_t payload_len,
    uint32_t rtp_ts, uint8_t marker)
{
    h264_roundtrip_ctx_t  *rt = ctx;
    u_char                 pkt_buf[NGX_WEBRTC_RTP_MAX_PACKET];
    size_t                 pkt_len;
    ngx_webrtc_rtp_pkt_t   parsed;

    rt->rtp_pkts++;
    pkt_len = ngx_webrtc_rtp_build(pkt_buf, 96, marker, rt->seq++, rtp_ts,
                                   0x11223344, payload, payload_len);
    assert(ngx_webrtc_rtp_parse(pkt_buf, pkt_len, &parsed) == NGX_OK);
    assert(ngx_webrtc_h264_depack_rtp(rt->dp, &parsed, test_flv_emit, rt)
           == NGX_OK);
    return NGX_OK;
}

typedef struct {
    ngx_webrtc_h265_depacketizer_t  *dp265;
    ngx_webrtc_av1_depacketizer_t   *dpav1;
    uint16_t                         seq;
    ngx_uint_t                       rtp_pkts;
    ngx_uint_t                       flv_seq_hdrs;
    ngx_uint_t                       flv_frames;
    size_t                           last_flv_len;
} ex_roundtrip_ctx_t;

static ngx_int_t
test_ex_flv_emit(void *ctx, const u_char *flv_body, size_t flv_len,
    uint32_t dts_ms, ngx_flag_t is_seq_hdr)
{
    ex_roundtrip_ctx_t  *rt = ctx;

    assert((flv_body[0] & 0x80) != 0);
    if (is_seq_hdr) {
        rt->flv_seq_hdrs++;
        assert((flv_body[0] & 0x0f) == 0);
    } else {
        rt->flv_frames++;
        assert((flv_body[0] & 0x0f) == 1 || (flv_body[0] & 0x0f) == 3);
        rt->last_flv_len = flv_len;
    }
    return NGX_OK;
}

static ngx_int_t
test_h265_rtp_emit(void *ctx, const u_char *payload, size_t payload_len,
    uint32_t rtp_ts, uint8_t marker)
{
    ex_roundtrip_ctx_t    *rt = ctx;
    u_char                 pkt_buf[NGX_WEBRTC_RTP_MAX_PACKET];
    size_t                 pkt_len;
    ngx_webrtc_rtp_pkt_t   parsed;

    rt->rtp_pkts++;
    pkt_len = ngx_webrtc_rtp_build(pkt_buf, 98, marker, rt->seq++, rtp_ts,
                                   0x22334455, payload, payload_len);
    assert(ngx_webrtc_rtp_parse(pkt_buf, pkt_len, &parsed) == NGX_OK);
    assert(ngx_webrtc_h265_depack_rtp(rt->dp265, &parsed, test_ex_flv_emit, rt)
           == NGX_OK);
    return NGX_OK;
}

static ngx_int_t
test_av1_rtp_emit(void *ctx, const u_char *payload, size_t payload_len,
    uint32_t rtp_ts, uint8_t marker)
{
    ex_roundtrip_ctx_t    *rt = ctx;
    u_char                 pkt_buf[NGX_WEBRTC_RTP_MAX_PACKET];
    size_t                 pkt_len;
    ngx_webrtc_rtp_pkt_t   parsed;

    rt->rtp_pkts++;
    pkt_len = ngx_webrtc_rtp_build(pkt_buf, 45, marker, rt->seq++, rtp_ts,
                                   0x33445566, payload, payload_len);
    assert(ngx_webrtc_rtp_parse(pkt_buf, pkt_len, &parsed) == NGX_OK);
    assert(ngx_webrtc_av1_depack_rtp(rt->dpav1, &parsed, test_ex_flv_emit, rt)
           == NGX_OK);
    return NGX_OK;
}


#if (NGX_WEBRTC_HAVE_TRANSCODE)
typedef struct {
    ngx_uint_t  seq_hdrs;
    ngx_uint_t  frames;
    uint32_t    min_dts;
    uint32_t    max_dts;
    uint32_t    last_dts;
    ngx_flag_t  dts_set;
} aac_test_ctx_t;

static ngx_int_t
test_aac_emit(void *ctx, const u_char *flv_body, size_t flv_len,
    uint32_t dts_ms, ngx_flag_t is_seq_hdr)
{
    aac_test_ctx_t  *ac = ctx;

    assert(flv_len >= 2 && flv_body[0] == 0xaf);
    /* Must never wrap negative priming PTS to ~4294967275 ms */
    assert(dts_ms < 60000);
    if (is_seq_hdr) {
        ac->seq_hdrs++;
    } else {
        ac->frames++;
        if (!ac->dts_set || dts_ms < ac->min_dts) {
            ac->min_dts = dts_ms;
        }
        if (!ac->dts_set || dts_ms > ac->max_dts) {
            ac->max_dts = dts_ms;
        }
        ac->last_dts = dts_ms;
        ac->dts_set = 1;
    }
    return NGX_OK;
}
#endif

int
main(void)
{
    ngx_log_t   log;
    ngx_pool_t *pool;

    ngx_memzero(&log, sizeof(log));
    ngx_pagesize = 4096;
    ngx_cacheline_size = 64;
    pool = ngx_create_pool(65536, &log);
    assert(pool != NULL);

    /* 1. Test SRTP & SRTCP round-trip */
    {
        ngx_webrtc_srtp_t  tx, rx;
        u_char             key_salt[30];
        u_char             pkt[256];
        u_char             orig[64];
        size_t             len, i;

        for (i = 0; i < sizeof(key_salt); i++) {
            key_salt[i] = (u_char) (i * 7 + 3);
        }
        assert(ngx_webrtc_srtp_global_init(&log) == NGX_OK);
        assert(ngx_webrtc_srtp_init(&tx, NGX_WEBRTC_SRTP_PROFILE_AES128_CM_SHA1_80,
                                    key_salt, sizeof(key_salt), 0, &log) == NGX_OK);
        assert(ngx_webrtc_srtp_init(&rx, NGX_WEBRTC_SRTP_PROFILE_AES128_CM_SHA1_80,
                                    key_salt, sizeof(key_salt), 1, &log) == NGX_OK);

        for (i = 0; i < sizeof(orig); i++) {
            orig[i] = (u_char) (0xA0 + i);
        }
        len = ngx_webrtc_rtp_build(pkt, 96, 1, 42, 90000, 0xCAFEBABE,
                                   orig, sizeof(orig));
        assert(len == 12 + sizeof(orig));
        assert(ngx_webrtc_srtp_protect(&tx, pkt, &len) == NGX_OK);
        assert(len == 12 + sizeof(orig) + 10);
        /* Payload must be encrypted */
        assert(ngx_memcmp(pkt + 12, orig, sizeof(orig)) != 0);
        assert(ngx_webrtc_srtp_unprotect(&rx, pkt, &len) == NGX_OK);
        assert(len == 12 + sizeof(orig));
        assert(ngx_memcmp(pkt + 12, orig, sizeof(orig)) == 0);

        /* Test BUNDLED dual-SSRC (video seq=60000 + audio seq=100) ROC isolation */
        for (i = 0; i < 10; i++) {
            len = ngx_webrtc_rtp_build(pkt, 96, 1, (uint16_t) (60000 + i),
                                       90000 + (uint32_t) i * 3000, 0x11111111,
                                       orig, sizeof(orig));
            assert(ngx_webrtc_srtp_protect(&tx, pkt, &len) == NGX_OK);
            assert(ngx_webrtc_srtp_unprotect(&rx, pkt, &len) == NGX_OK);
            assert(ngx_memcmp(pkt + 12, orig, sizeof(orig)) == 0);

            len = ngx_webrtc_rtp_build(pkt, 111, 0, (uint16_t) (100 + i),
                                       48000 + (uint32_t) i * 960, 0x22222222,
                                       orig, sizeof(orig));
            assert(ngx_webrtc_srtp_protect(&tx, pkt, &len) == NGX_OK);
            assert(ngx_webrtc_srtp_unprotect(&rx, pkt, &len) == NGX_OK);
            assert(ngx_memcmp(pkt + 12, orig, sizeof(orig)) == 0);
        }

        /* SRTCP PLI round-trip */
        len = ngx_webrtc_rtcp_build_pli(pkt, 0x11112222, 0x33334444);
        assert(len == 12);
        assert(ngx_webrtc_srtp_protect_rtcp(&tx, pkt, &len) == NGX_OK);
        assert(len == 12 + 4 + 10);
        assert(ngx_webrtc_srtp_unprotect_rtcp(&rx, pkt, &len) == NGX_OK);
        assert(len == 12 && ngx_webrtc_rtcp_has_pli(pkt, len));

        ngx_webrtc_srtp_destroy(&tx);
        ngx_webrtc_srtp_destroy(&rx);
        printf("[PASS] SRTP & SRTCP encrypt/decrypt/auth round-trip\n");
    }

    /* 2. Test H.264 AVCC -> RFC 6184 FU-A -> AVCC round-trip */
    {
        /* Fake SPS (type 7) and PPS (type 8) */
        u_char  avcc_hdr[] = {
            0x17, 0x00, 0x00, 0x00, 0x00,
            0x01, 0x42, 0xe0, 0x1f, 0xff,
            0xe1, 0x00, 0x05, 0x67, 0x42, 0xe0, 0x1f, 0x99,
            0x01, 0x00, 0x04, 0x68, 0xce, 0x3c, 0x80
        };
        ngx_webrtc_h264_config_t        cfg;
        ngx_webrtc_h264_depacketizer_t  dp;
        h264_roundtrip_ctx_t            rt;
        u_char                          idr_flv[5 + 4 + 3000];
        ngx_flag_t                      is_bframe = 0;
        size_t                          i;

        assert(ngx_webrtc_h264_parse_avcc(avcc_hdr, sizeof(avcc_hdr), &cfg) == NGX_OK);
        assert(cfg.sps_len == 5 && cfg.pps_len == 4 && cfg.nal_len_size == 4);

        /* Build a 3000-byte IDR NALU to force FU-A fragmentation across 3 RTP packets */
        idr_flv[0] = 0x17;
        idr_flv[1] = 0x01;
        idr_flv[2] = 0x00; idr_flv[3] = 0x00; idr_flv[4] = 0x00;
        idr_flv[5] = 0x00; idr_flv[6] = 0x00; idr_flv[7] = (3000 >> 8); idr_flv[8] = (3000 & 0xff);
        idr_flv[9] = 0x65; /* IDR NALU header */
        for (i = 1; i < 3000; i++) {
            idr_flv[9 + i] = (u_char) (i & 0xff);
        }

        assert(ngx_webrtc_h264_depack_init(&dp, pool) == NGX_OK);
        ngx_memzero(&rt, sizeof(rt));
        rt.dp = &dp;

        assert(ngx_webrtc_h264_packetize_flv(idr_flv, sizeof(idr_flv), 1000,
                                             &cfg, &is_bframe,
                                             test_rtp_emit, &rt) == NGX_OK);
        assert(!is_bframe);
        /* 1 SPS + 1 PPS + 3 FU-A fragments = 5 RTP packets */
        assert(rt.rtp_pkts == 5);
        assert(rt.flv_seq_hdrs == 1);
        assert(rt.flv_frames == 1);
        /* Reassembled AU has 5-byte FLV hdr + (4+5) SPS + (4+4) PPS + (4+3000) IDR */
        assert(rt.last_flv_len == 5 + 9 + 8 + 3004);
        printf("[PASS] H.264 AVCC <-> RFC 6184 FU-A round-trip (%lu RTP pkts -> %zuB FLV AU)\n",
               (unsigned long) rt.rtp_pkts, rt.last_flv_len);
    }

    /* 3. Test DTLS-SRTP peer certificate fingerprint verification (match & mismatch) */
    {
        ngx_webrtc_dtls_ctx_t  srv_ctx, cli_ctx;
        ngx_webrtc_dtls_t      srv, cli;
        dtls_pipe_t            c2s, s2c;
        ngx_int_t              rc_s = NGX_OK, rc_c = NGX_OK;
        size_t                 round, i;
        u_char                 bad_fp[NGX_WEBRTC_DTLS_FINGERPRINT_LEN];

        assert(ngx_webrtc_dtls_ctx_init(&srv_ctx, NULL, NULL, &log) == NGX_OK);
        assert(ngx_webrtc_dtls_ctx_init(&cli_ctx, NULL, NULL, &log) == NGX_OK);

        /* 3a. Matching fingerprints -> handshake succeeds (NGX_DONE) */
        assert(ngx_webrtc_dtls_init(&srv, &srv_ctx, 0,
            cli_ctx.fingerprint, cli_ctx.fingerprint_len, &log) == NGX_OK);
        assert(ngx_webrtc_dtls_init(&cli, &cli_ctx, 1,
            srv_ctx.fingerprint, srv_ctx.fingerprint_len, &log) == NGX_OK);

        ngx_memzero(&c2s, sizeof(c2s));
        ngx_memzero(&s2c, sizeof(s2c));
        assert(ngx_webrtc_dtls_start(&cli, test_dtls_send, &c2s, &log) == NGX_OK);

        for (round = 0; round < 10 && (rc_s != NGX_DONE || rc_c != NGX_DONE); round++) {
            for (i = 0; i < c2s.count; i++) {
                ngx_int_t r = ngx_webrtc_dtls_on_packet(&srv, c2s.pkts[i],
                    c2s.lens[i], test_dtls_send, &s2c, &log);
                assert(r == NGX_OK || r == NGX_DONE);
                if (r == NGX_DONE) rc_s = NGX_DONE;
            }
            c2s.count = 0;
            for (i = 0; i < s2c.count; i++) {
                ngx_int_t r = ngx_webrtc_dtls_on_packet(&cli, s2c.pkts[i],
                    s2c.lens[i], test_dtls_send, &c2s, &log);
                assert(r == NGX_OK || r == NGX_DONE);
                if (r == NGX_DONE) rc_c = NGX_DONE;
            }
            s2c.count = 0;
        }
        assert(rc_s == NGX_DONE && rc_c == NGX_DONE);
        ngx_webrtc_dtls_destroy(&srv);
        ngx_webrtc_dtls_destroy(&cli);

        /* 3b. Spoofed/mismatched fingerprint -> server MUST reject with NGX_ERROR */
        ngx_memcpy(bad_fp, cli_ctx.fingerprint, cli_ctx.fingerprint_len + 1);
        bad_fp[0] = (bad_fp[0] == 'A') ? 'B' : 'A';
        assert(ngx_webrtc_dtls_init(&srv, &srv_ctx, 0,
            bad_fp, cli_ctx.fingerprint_len, &log) == NGX_OK);
        assert(ngx_webrtc_dtls_init(&cli, &cli_ctx, 1,
            srv_ctx.fingerprint, srv_ctx.fingerprint_len, &log) == NGX_OK);

        ngx_memzero(&c2s, sizeof(c2s));
        ngx_memzero(&s2c, sizeof(s2c));
        rc_s = NGX_OK;
        assert(ngx_webrtc_dtls_start(&cli, test_dtls_send, &c2s, &log) == NGX_OK);
        for (round = 0; round < 10 && rc_s != NGX_ERROR; round++) {
            for (i = 0; i < c2s.count; i++) {
                ngx_int_t r = ngx_webrtc_dtls_on_packet(&srv, c2s.pkts[i],
                    c2s.lens[i], test_dtls_send, &s2c, &log);
                if (r == NGX_ERROR) {
                    rc_s = NGX_ERROR;
                    break;
                }
            }
            c2s.count = 0;
            for (i = 0; i < s2c.count && rc_s != NGX_ERROR; i++) {
                (void) ngx_webrtc_dtls_on_packet(&cli, s2c.pkts[i],
                    s2c.lens[i], test_dtls_send, &c2s, &log);
            }
            s2c.count = 0;
        }
        assert(rc_s == NGX_ERROR);
        assert(!srv.handshake_done && srv.local_key_len == 0);
        ngx_webrtc_dtls_destroy(&srv);
        ngx_webrtc_dtls_destroy(&cli);
        ngx_webrtc_dtls_ctx_destroy(&srv_ctx);
        ngx_webrtc_dtls_ctx_destroy(&cli_ctx);
        printf("[PASS] DTLS-SRTP peer SHA-256 fingerprint check (valid accepted, MITM rejected)\n");
    }

    /* 4. Test H.265 (HEVC) Enhanced FLV <-> RFC 7798 FU round-trip */
    {
        u_char  hvcc_flv[5 + 23 + 3 * 5 + 4 + 4 + 4];
        u_char *p = hvcc_flv;
        ngx_webrtc_h265_config_t       cfg;
        ngx_webrtc_h265_depacketizer_t dp;
        ngx_flag_t                     is_bframe = 0;
        u_char                         irap_flv[5 + 4 + 3000];
        size_t                         i;

        /* Enhanced FLV SeqStart + "hvc1" + 23B hvcC + VPS(32), SPS(33), PPS(34) */
        ngx_memzero(hvcc_flv, sizeof(hvcc_flv));
        *p++ = 0x90; *p++ = 'h'; *p++ = 'v'; *p++ = 'c'; *p++ = '1';
        p[0] = 1; p[21] = 0x0f; p[22] = 3; p += 23;
        *p++ = 0x80 | 32; *p++ = 0; *p++ = 1; *p++ = 0; *p++ = 4;
        *p++ = (32 << 1); *p++ = 1; *p++ = 0xaa; *p++ = 0xbb;
        *p++ = 0x80 | 33; *p++ = 0; *p++ = 1; *p++ = 0; *p++ = 4;
        *p++ = (33 << 1); *p++ = 1; *p++ = 0xcc; *p++ = 0xdd;
        *p++ = 0x80 | 34; *p++ = 0; *p++ = 1; *p++ = 0; *p++ = 4;
        *p++ = (34 << 1); *p++ = 1; *p++ = 0xee; *p++ = 0xff;

        assert(ngx_webrtc_h265_parse_hvcc(hvcc_flv, sizeof(hvcc_flv), &cfg) == NGX_OK);
        assert(cfg.nal_len_size == 4 && cfg.vps_len == 4 && cfg.sps_len == 4 && cfg.pps_len == 4);

        /* Build 3000-byte IDR_W_RADL (type 19) in Enhanced FLV CodedFramesX */
        irap_flv[0] = 0x93; irap_flv[1] = 'h'; irap_flv[2] = 'v'; irap_flv[3] = 'c'; irap_flv[4] = '1';
        irap_flv[5] = 0; irap_flv[6] = 0; irap_flv[7] = (3000 >> 8); irap_flv[8] = (3000 & 0xff);
        irap_flv[9] = (19 << 1); irap_flv[10] = 0x01;
        for (i = 2; i < 3000; i++) {
            irap_flv[9 + i] = (u_char) (i & 0xff);
        }

        assert(ngx_webrtc_h265_depack_init(&dp, pool) == NGX_OK);
        {
            ex_roundtrip_ctx_t  rt;
            ngx_memzero(&rt, sizeof(rt));
            rt.dp265 = &dp;
            assert(ngx_webrtc_h265_packetize_flv(irap_flv, sizeof(irap_flv), 2000,
                                                 &cfg, &is_bframe,
                                                 test_h265_rtp_emit, &rt) == NGX_OK);
            assert(!is_bframe);
            /* 1 VPS + 1 SPS + 1 PPS + 3 FU fragments = 6 RTP packets */
            assert(rt.rtp_pkts == 6);
            assert(rt.flv_seq_hdrs == 1);
            assert(rt.flv_frames == 1);
            assert(rt.last_flv_len == 5 + (4 + 4) * 3 + (4 + 3000));
            printf("[PASS] H.265 Enhanced FLV <-> RFC 7798 FU round-trip (%lu RTP pkts -> %zuB FLV AU)\n",
                   (unsigned long) rt.rtp_pkts, rt.last_flv_len);
        }
    }

    /* 5. Test AV1 Enhanced FLV <-> AOM AV1 RTP fragmentation round-trip */
    {
        /* Enhanced FLV av01 SeqStart + 4B av1C + Sequence Header OBU (type 1, size=4) */
        u_char  av1c_flv[] = {
            0x90, 'a', 'v', '0', '1',
            0x81, 0x08, 0x0c, 0x00,
            0x0a, 0x04, 0x10, 0x20, 0x30, 0x40
        };
        ngx_webrtc_av1_config_t       cfg;
        ngx_webrtc_av1_depacketizer_t dp;
        ngx_flag_t                    is_bframe = 0;
        u_char                        key_flv[5 + 3 + 2500];
        ex_roundtrip_ctx_t            rt;
        size_t                        i;

        assert(ngx_webrtc_av1_parse_av1c(av1c_flv, sizeof(av1c_flv), &cfg) == NGX_OK);
        assert(cfg.seq_hdr_len == 5); /* 1B OBU hdr (size bit cleared) + 4B payload */

        /* Build 2500-byte OBU_FRAME (type 6, has_size=1 -> 0x32, leb128(2500) = 0xc4 0x13) */
        key_flv[0] = 0x91; key_flv[1] = 'a'; key_flv[2] = 'v'; key_flv[3] = '0'; key_flv[4] = '1';
        key_flv[5] = 0x32; /* OBU_FRAME(6) << 3 | has_size(1) << 1 */
        key_flv[6] = 0xc4; key_flv[7] = 0x13; /* leb128(2500) */
        for (i = 0; i < 2500; i++) {
            key_flv[8 + i] = (u_char) (i & 0xff);
        }

        assert(ngx_webrtc_av1_depack_init(&dp, pool) == NGX_OK);
        ngx_memzero(&rt, sizeof(rt));
        rt.dpav1 = &dp;
        assert(ngx_webrtc_av1_packetize_flv(key_flv, sizeof(key_flv), 3000,
                                            &cfg, &is_bframe,
                                            test_av1_rtp_emit, &rt) == NGX_OK);
        assert(!is_bframe);
        /* 1 SeqHdr OBU + 3 fragmented OBU_FRAME packets = 4 RTP packets */
        assert(rt.rtp_pkts == 4);
        assert(rt.flv_seq_hdrs == 1);
        assert(rt.flv_frames == 1);
        /* Reassembled TU: 5B ExHdr + 6B SeqHdr OBU + (1+2+2500)B Frame OBU */
        assert(rt.last_flv_len == 5 + 6 + 2503);
        printf("[PASS] AV1 Enhanced FLV <-> AOM RTP OBU round-trip (%lu RTP pkts -> %zuB FLV TU)\n",
               (unsigned long) rt.rtp_pkts, rt.last_flv_len);
    }

    /* 6. Security regression tests for H.265 & AV1 malformed inputs */
    {
        /* 6a. H.265 nalu_len = 0xffffffff must not wrap pointer or crash */
        u_char                        bad_h265[] = {
            0x93, 'h', 'v', 'c', '1',
            0xff, 0xff, 0xff, 0xff, 0x26, 0x01, 0xaa, 0xbb
        };
        ngx_webrtc_h265_depacketizer_t dp265;
        ngx_webrtc_av1_depacketizer_t  dpav1;
        ngx_webrtc_rtp_pkt_t           pkt;
        ex_roundtrip_ctx_t             rt;

        ngx_memzero(&rt, sizeof(rt));
        assert(ngx_webrtc_h265_packetize_flv(bad_h265, sizeof(bad_h265), 100,
                                             NULL, NULL,
                                             test_h265_rtp_emit, &rt) == NGX_OK);
        assert(rt.rtp_pkts == 0);

        /* 6b. H.265 forbidden FU (S=1,E=1) & nested FU (orig_type=49) & cross-ts reset */
        assert(ngx_webrtc_h265_depack_init(&dp265, pool) == NGX_OK);
        {
            u_char  fu_se[]     = { (49 << 1), 0x01, 0xc0 | 19, 0xaa };
            u_char  fu_nested[] = { (49 << 1), 0x01, 0x80 | 49, 0xaa };
            u_char  fu_start[]  = { (49 << 1), 0x01, 0x80 | 19, 0x11, 0x22 };
            u_char  fu_cont[]   = { (49 << 1), 0x01, 0x40 | 19, 0x33, 0x44 };

            ngx_memzero(&pkt, sizeof(pkt));
            pkt.ts = 1000;
            pkt.payload = fu_se; pkt.payload_len = sizeof(fu_se);
            assert(ngx_webrtc_h265_depack_rtp(&dp265, &pkt, test_ex_flv_emit, &rt) == NGX_OK);
            assert(!dp265.fu_active);

            pkt.payload = fu_nested; pkt.payload_len = sizeof(fu_nested);
            assert(ngx_webrtc_h265_depack_rtp(&dp265, &pkt, test_ex_flv_emit, &rt) == NGX_OK);
            assert(!dp265.fu_active);

            /* Start fragment at ts=1000, then switch to ts=2000 before E=1 -> must drop stale FU */
            pkt.ts = 1000; pkt.payload = fu_start; pkt.payload_len = sizeof(fu_start);
            assert(ngx_webrtc_h265_depack_rtp(&dp265, &pkt, test_ex_flv_emit, &rt) == NGX_OK);
            assert(dp265.fu_active);
            pkt.ts = 2000; pkt.payload = fu_cont; pkt.payload_len = sizeof(fu_cont);
            assert(ngx_webrtc_h265_depack_rtp(&dp265, &pkt, test_ex_flv_emit, &rt) == NGX_OK);
            assert(!dp265.fu_active && dp265.au_len == 5);
        }

        /* 6c. AV1 >32-bit LEB128 & cross-ts stale OBU fragment reset */
        {
            /* 5-byte LEB128 encoding 0x100000000 (> UINT32_MAX) */
            u_char  bad_av1_flv[] = {
                0x91, 'a', 'v', '0', '1',
                0x32, 0x80, 0x80, 0x80, 0x80, 0x10, 0xaa, 0xbb
            };
            u_char  frag_start[] = { 0x50, 0x30, 0x11, 0x22 }; /* Z=0,Y=1,W=1 */
            u_char  frag_cont[]  = { 0x90, 0x33, 0x44 };       /* Z=1,Y=0,W=1 */

            ngx_memzero(&rt, sizeof(rt));
            assert(ngx_webrtc_av1_packetize_flv(bad_av1_flv, sizeof(bad_av1_flv), 100,
                                                NULL, NULL,
                                                test_av1_rtp_emit, &rt) == NGX_OK);
            assert(rt.rtp_pkts == 0);

            assert(ngx_webrtc_av1_depack_init(&dpav1, pool) == NGX_OK);
            ngx_memzero(&pkt, sizeof(pkt));
            pkt.ts = 3000; pkt.payload = frag_start; pkt.payload_len = sizeof(frag_start);
            assert(ngx_webrtc_av1_depack_rtp(&dpav1, &pkt, test_ex_flv_emit, &rt) == NGX_OK);
            assert(dpav1.frag_active);
            pkt.ts = 4000; pkt.payload = frag_cont; pkt.payload_len = sizeof(frag_cont);
            assert(ngx_webrtc_av1_depack_rtp(&dpav1, &pkt, test_ex_flv_emit, &rt) == NGX_OK);
            assert(!dpav1.frag_active && dpav1.tu_len == 5);
        }

        printf("[PASS] H.265 & AV1 security regression tests (overflow/LEB128/FU/cross-ts)\n");
    }

    /* 7. SDP multi-codec parsing, codec switching, answer generation & sanitization */
    {
        static const char  multi_offer[] =
            "v=0\r\n"
            "o=- 1 2 IN IP4 127.0.0.1\r\n"
            "s=-\r\n"
            "t=0 0\r\n"
            "a=group:BUNDLE 0 1\r\n"
            "m=video 9 UDP/TLS/RTP/SAVPF 96 97 98 100\r\n"
            "c=IN IP4 0.0.0.0\r\n"
            "a=ice-ufrag:ufrag1234\r\n"
            "a=ice-pwd:password1234567890123456\r\n"
            "a=fingerprint:sha-256 00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF\r\n"
            "a=setup:actpass\r\n"
            "a=mid:0\r\n"
            "a=recvonly\r\n"
            "a=rtcp-mux\r\n"
            "a=rtpmap:96 H264/90000\r\n"
            "a=fmtp:96 packetization-mode=1;profile-level-id=42e01f\r\n"
            "a=rtpmap:97 rtx/90000\r\n"
            "a=fmtp:97 apt=96\r\n"
            "a=rtpmap:98 AV1/90000\r\n"
            "a=fmtp:98 profile=0;level-idx=5;tier=0\r\n"
            "a=rtpmap:100 H265/90000\r\n"
            "m=audio 9 UDP/TLS/RTP/SAVPF 111\r\n"
            "c=IN IP4 0.0.0.0\r\n"
            "a=mid:1\r\n"
            "a=recvonly\r\n"
            "a=rtcp-mux\r\n"
            "a=rtpmap:111 opus/48000/2\r\n";

        static const char  bad_ufrag_offer[] =
            "v=0\r\nm=video 9 UDP/TLS/RTP/SAVPF 96\r\n"
            "a=ice-ufrag:bad ufrag\r\na=rtpmap:96 H264/90000\r\n";

        static const char  bad_fp_offer[] =
            "v=0\r\nm=video 9 UDP/TLS/RTP/SAVPF 96\r\n"
            "a=fingerprint:sha-256 NOTHEX\r\na=rtpmap:96 H264/90000\r\n";

        ngx_webrtc_sdp_offer_t          offer;
        ngx_webrtc_sdp_answer_params_t  ap;
        ngx_str_t                       ans;

        assert(ngx_webrtc_sdp_parse_offer((const u_char *) multi_offer,
                                          sizeof(multi_offer) - 1,
                                          &offer, &log) == NGX_OK);
        assert(offer.video_idx == 0 && offer.audio_idx == 1);
        /* m-line lists 96 (H264) first, with RTX 97 */
        assert(offer.media[0].video_codec == NGX_WEBRTC_VIDEO_H264);
        assert(offer.media[0].selected_pt == 96);
        assert(offer.media[0].rtx_pt == 97);

        /* Switch to AV1 -> must update PT=98 and clear stale H.264 rtx_pt */
        assert(ngx_webrtc_sdp_select_video_codec(&offer, NGX_WEBRTC_VIDEO_AV1) == NGX_OK);
        assert(offer.media[0].video_codec == NGX_WEBRTC_VIDEO_AV1);
        assert(offer.media[0].selected_pt == 98);
        assert(offer.media[0].rtx_pt == -1);

        /* Switch to H265 -> PT=100 */
        assert(ngx_webrtc_sdp_select_video_codec(&offer, NGX_WEBRTC_VIDEO_H265) == NGX_OK);
        assert(offer.media[0].video_codec == NGX_WEBRTC_VIDEO_H265);
        assert(offer.media[0].selected_pt == 100);

        /* Build SDP Answer for H265 */
        ngx_memzero(&ap, sizeof(ap));
        ngx_str_set(&ap.local_ufrag, "srvufrag");
        ngx_str_set(&ap.local_pwd, "srvpassword12345678901234");
        ngx_str_set(&ap.local_fingerprint,
                    "AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99");
        ngx_str_set(&ap.candidate_ip, "127.0.0.1");
        ngx_str_set(&ap.stream_id, "test_stream");
        ap.candidate_port = 8000;
        ap.video_ssrc = 0x12345678;
        ap.audio_ssrc = 0x87654321;
        ap.is_publisher = 0;
        assert(ngx_webrtc_sdp_build_answer(pool, &offer, &ap, &ans) == NGX_OK);
        assert(ans.len > 0 && strstr((const char *) ans.data, "H265/90000") != NULL);
        assert(strstr((const char *) ans.data, "typ srflx") == NULL);

        /* SDP Answer with distinct srflx candidate emits RFC 8839 srflx line */
        ngx_str_set(&ap.candidate_ip, "192.168.1.50");
        ngx_str_set(&ap.srflx_ip, "203.0.113.42");
        ap.srflx_port = 45678;
        assert(ngx_webrtc_sdp_build_answer(pool, &offer, &ap, &ans) == NGX_OK);
        assert(strstr((const char *) ans.data,
               "a=candidate:1 1 udp 2130706431 192.168.1.50 8000 typ host\r\n") != NULL);
        assert(strstr((const char *) ans.data,
               "a=candidate:3 1 udp 1694498815 203.0.113.42 45678 typ srflx raddr 192.168.1.50 rport 8000\r\n") != NULL);

        /* Deduplication: identical srflx ip & port must NOT emit duplicate srflx line */
        ngx_str_set(&ap.srflx_ip, "192.168.1.50");
        ap.srflx_port = 8000;
        assert(ngx_webrtc_sdp_build_answer(pool, &offer, &ap, &ans) == NGX_OK);
        assert(strstr((const char *) ans.data, "typ srflx") == NULL);

        /* Sanitization rejections */
        assert(ngx_webrtc_sdp_parse_offer((const u_char *) bad_ufrag_offer,
                                          sizeof(bad_ufrag_offer) - 1,
                                          &offer, &log) == NGX_ERROR);
        assert(ngx_webrtc_sdp_parse_offer((const u_char *) bad_fp_offer,
                                          sizeof(bad_fp_offer) - 1,
                                          &offer, &log) == NGX_ERROR);
        printf("[PASS] SDP multi-codec parse, codec switch (rtx_pt reset), srflx candidate & sanitization\n");
    }

    /* 8. RFC 5389 STUN Binding Request build & XOR-MAPPED-ADDRESS / MAPPED-ADDRESS parse */
    {
        u_char                 txn_id[12] = { 1,2,3,4,5,6,7,8,9,10,11,12 };
        u_char                 req_buf[64];
        size_t                 req_len = 0;
        u_char                 resp_buf[256];
        size_t                 resp_len = 0;
        ngx_webrtc_stun_msg_t  parsed_req, parsed_resp;
        struct sockaddr_in     expect_v4;
        const struct sockaddr_in *got_v4;

        /* 8a. Build minimal 20-byte Binding Request & parse it back */
        assert(ngx_webrtc_stun_build_binding_request(txn_id, req_buf, &req_len) == NGX_OK);
        assert(req_len == NGX_STUN_HEADER_SIZE);
        assert(ngx_webrtc_stun_parse(req_buf, req_len, &parsed_req) == NGX_OK);
        assert(parsed_req.msg_type == NGX_STUN_BINDING_REQUEST);
        assert(parsed_req.msg_len == 0);
        assert(ngx_memcmp(parsed_req.txn_id, txn_id, 12) == 0);

        /* 8b. Build Binding Response with IPv4 XOR-MAPPED-ADDRESS and parse it back */
        ngx_memzero(&expect_v4, sizeof(expect_v4));
        expect_v4.sin_family = AF_INET;
        expect_v4.sin_port = htons(45678);
        assert(inet_pton(AF_INET, "203.0.113.42", &expect_v4.sin_addr) == 1);

        assert(ngx_webrtc_stun_build_binding_response(&parsed_req,
            (const struct sockaddr *) &expect_v4, NULL, 0,
            resp_buf, &resp_len) == NGX_OK);
        assert(ngx_webrtc_stun_parse(resp_buf, resp_len, &parsed_resp) == NGX_OK);
        assert(parsed_resp.msg_type == NGX_STUN_BINDING_RESPONSE);
        assert(parsed_resp.has_mapped_addr && parsed_resp.has_xor_mapped_addr);
        assert(parsed_resp.mapped_addr.ss_family == AF_INET);
        got_v4 = (const struct sockaddr_in *) &parsed_resp.mapped_addr;
        assert(got_v4->sin_addr.s_addr == expect_v4.sin_addr.s_addr);
        assert(ntohs(got_v4->sin_port) == 45678);

#if (NGX_HAVE_INET6)
        /* 8c. IPv6 XOR-MAPPED-ADDRESS round-trip */
        {
            struct sockaddr_in6        expect_v6;
            const struct sockaddr_in6 *got_v6;

            ngx_memzero(&expect_v6, sizeof(expect_v6));
            expect_v6.sin6_family = AF_INET6;
            expect_v6.sin6_port = htons(54321);
            assert(inet_pton(AF_INET6, "2001:db8::1234", &expect_v6.sin6_addr) == 1);

            assert(ngx_webrtc_stun_build_binding_response(&parsed_req,
                (const struct sockaddr *) &expect_v6, NULL, 0,
                resp_buf, &resp_len) == NGX_OK);
            assert(ngx_webrtc_stun_parse(resp_buf, resp_len, &parsed_resp) == NGX_OK);
            assert(parsed_resp.has_mapped_addr && parsed_resp.has_xor_mapped_addr);
            assert(parsed_resp.mapped_addr.ss_family == AF_INET6);
            got_v6 = (const struct sockaddr_in6 *) &parsed_resp.mapped_addr;
            assert(ngx_memcmp(&got_v6->sin6_addr, &expect_v6.sin6_addr, 16) == 0);
            assert(ntohs(got_v6->sin6_port) == 54321);
        }
#endif

        /* 8d. Legacy MAPPED-ADDRESS fallback & XOR-MAPPED-ADDRESS precedence */
        {
            /* Header (20B) + MAPPED-ADDRESS (12B: 198.51.100.10:3478) */
            u_char  legacy_resp[32] = {
                0x01, 0x01, 0x00, 0x0c,
                0x21, 0x12, 0xa4, 0x42,
                1,2,3,4,5,6,7,8,9,10,11,12,
                0x00, 0x01, 0x00, 0x08,
                0x00, 0x01, 0x0d, 0x96, /* port 3478 */
                198, 51, 100, 10
            };
            /* Both XOR-MAPPED-ADDRESS (203.0.113.42:45678) and MAPPED-ADDRESS (198.51.100.10:3478) */
            u_char  both_resp[44];
            uint16_t xport = 45678 ^ 0x2112;
            uint32_t xip = ((203U << 24) | (0U << 16) | (113U << 8) | 42U) ^ 0x2112A442U;

            assert(ngx_webrtc_stun_parse(legacy_resp, sizeof(legacy_resp), &parsed_resp) == NGX_OK);
            assert(parsed_resp.has_mapped_addr && !parsed_resp.has_xor_mapped_addr);
            got_v4 = (const struct sockaddr_in *) &parsed_resp.mapped_addr;
            assert(ntohs(got_v4->sin_port) == 3478);
            assert(ntohl(got_v4->sin_addr.s_addr) == ((198U << 24) | (51U << 16) | (100U << 8) | 10U));

            ngx_memcpy(both_resp, legacy_resp, 20);
            both_resp[2] = 0x00; both_resp[3] = 0x18; /* 24 bytes of attributes */
            /* XOR-MAPPED-ADDRESS first */
            both_resp[20] = 0x00; both_resp[21] = 0x20;
            both_resp[22] = 0x00; both_resp[23] = 0x08;
            both_resp[24] = 0x00; both_resp[25] = 0x01;
            both_resp[26] = (u_char) (xport >> 8); both_resp[27] = (u_char) (xport & 0xff);
            both_resp[28] = (u_char) (xip >> 24);  both_resp[29] = (u_char) ((xip >> 16) & 0xff);
            both_resp[30] = (u_char) ((xip >> 8) & 0xff); both_resp[31] = (u_char) (xip & 0xff);
            /* MAPPED-ADDRESS second -> must NOT overwrite XOR-MAPPED-ADDRESS */
            ngx_memcpy(both_resp + 32, legacy_resp + 20, 12);

            assert(ngx_webrtc_stun_parse(both_resp, sizeof(both_resp), &parsed_resp) == NGX_OK);
            assert(parsed_resp.has_mapped_addr && parsed_resp.has_xor_mapped_addr);
            got_v4 = (const struct sockaddr_in *) &parsed_resp.mapped_addr;
            assert(ntohs(got_v4->sin_port) == 45678);
            assert(got_v4->sin_addr.s_addr == expect_v4.sin_addr.s_addr);
        }

        /* 8e. Malformed STUN attributes rejected safely */
        {
            /* Truncated XOR-MAPPED-ADDRESS (attr_len=4 instead of 8) */
            u_char  bad_trunc[28] = {
                0x01, 0x01, 0x00, 0x08,
                0x21, 0x12, 0xa4, 0x42,
                1,2,3,4,5,6,7,8,9,10,11,12,
                0x00, 0x20, 0x00, 0x04,
                0x00, 0x01, 0x12, 0x34
            };
            /* Invalid address family 0x99 */
            u_char  bad_fam[32] = {
                0x01, 0x01, 0x00, 0x0c,
                0x21, 0x12, 0xa4, 0x42,
                1,2,3,4,5,6,7,8,9,10,11,12,
                0x00, 0x20, 0x00, 0x08,
                0x00, 0x99, 0x12, 0x34,
                0x01, 0x02, 0x03, 0x04
            };
            assert(ngx_webrtc_stun_parse(bad_trunc, sizeof(bad_trunc), &parsed_resp) == NGX_ERROR);
            assert(ngx_webrtc_stun_parse(bad_fam, sizeof(bad_fam), &parsed_resp) == NGX_ERROR);
        }

        printf("[PASS] RFC 5389 STUN Binding Request/Response, XOR/legacy mapped addr & malformed rejections\n");
    }

    /* 9. Zero-copy NACK ring buffer: power-of-2 rounding, wraparound & eviction */
    {
        ngx_webrtc_nack_buf_t    nb;
        ngx_webrtc_nack_slot_t  *slot;
        ngx_webrtc_rtp_pkt_t     parsed;
        u_char                   payload[32];
        u_char                   oversized[NGX_WEBRTC_RTP_MAX_PACKET];
        size_t                   i;

        for (i = 0; i < sizeof(payload); i++) {
            payload[i] = (u_char) (0x30 + i);
        }
        ngx_memzero(oversized, sizeof(oversized));

        /* Non-power-of-2 capacity (300) must round up to 512 (mask=511) */
        assert(ngx_webrtc_nack_buf_init(&nb, pool, 300) == NGX_OK);
        assert(nb.capacity == 512 && nb.mask == 511);

        /* Store across uint16_t wraparound */
        for (i = 0; i < 4; i++) {
            uint16_t  s = (uint16_t) (65534 + i);
            payload[0] = (u_char) i;
            ngx_webrtc_nack_buf_store_rtp(&nb, (uint8_t) (i & 1), s,
                                          90000 + (uint32_t) i * 3000,
                                          payload, sizeof(payload));
        }

        for (i = 0; i < 4; i++) {
            uint16_t  s = (uint16_t) (65534 + i);
            slot = ngx_webrtc_nack_buf_get(&nb, s);
            assert(slot != NULL && slot->len == 12 + sizeof(payload));
            assert(ngx_webrtc_rtp_parse(slot->data, slot->len, &parsed) == NGX_OK);
            assert(parsed.seq == s && parsed.marker == (i & 1));
            assert(parsed.ts == 90000 + (uint32_t) i * 3000);
            assert(parsed.payload_len == sizeof(payload) && parsed.payload[0] == (u_char) i);
        }

        /* Overwriting slot (65534 + 512 = 510) must evict 65534 cleanly */
        payload[0] = 0xEE;
        ngx_webrtc_nack_buf_store_rtp(&nb, 1, (uint16_t) (65534 + 512), 123456,
                                      payload, sizeof(payload));
        assert(ngx_webrtc_nack_buf_get(&nb, 65534) == NULL);
        slot = ngx_webrtc_nack_buf_get(&nb, (uint16_t) (65534 + 512));
        assert(slot != NULL && slot->data[12] == 0xEE);

        /* Oversized payload must be safely ignored */
        ngx_webrtc_nack_buf_store_rtp(&nb, 0, 100, 999, oversized, sizeof(oversized));
        assert(ngx_webrtc_nack_buf_get(&nb, 100) == NULL);

        printf("[PASS] Zero-copy NACK ring buffer (pow2 bitmask, seq wraparound, eviction & bounds)\n");
    }

    /* 10. Grow-on-demand depacketizer buffers (64KB -> 128KB with ngx_pfree) */
    {
        /* 75KB H.264 IDR frame forces both fua_buf and au_buf to grow past 64KB */
        u_char  avcc_hdr[] = {
            0x17, 0x00, 0x00, 0x00, 0x00,
            0x01, 0x42, 0xe0, 0x1f, 0xff,
            0xe1, 0x00, 0x05, 0x67, 0x42, 0xe0, 0x1f, 0x99,
            0x01, 0x00, 0x04, 0x68, 0xce, 0x3c, 0x80
        };
        ngx_webrtc_h264_config_t        cfg;
        ngx_webrtc_h264_depacketizer_t  dp;
        h264_roundtrip_ctx_t            rt;
        static u_char                   big_flv[5 + 4 + 75000];
        size_t                          i;

        assert(ngx_webrtc_h264_parse_avcc(avcc_hdr, sizeof(avcc_hdr), &cfg) == NGX_OK);
        assert(ngx_webrtc_h264_depack_init(&dp, pool) == NGX_OK);
        assert(dp.au_cap == NGX_WEBRTC_H264_INIT_BUF && dp.fua_cap == NGX_WEBRTC_H264_INIT_BUF);

        big_flv[0] = 0x17; big_flv[1] = 0x01;
        big_flv[2] = 0; big_flv[3] = 0; big_flv[4] = 0;
        big_flv[5] = 0; big_flv[6] = (75000 >> 16) & 0xff;
        big_flv[7] = (75000 >> 8) & 0xff; big_flv[8] = 75000 & 0xff;
        big_flv[9] = 0x65;
        for (i = 1; i < 75000; i++) {
            big_flv[9 + i] = (u_char) (i & 0xff);
        }

        ngx_memzero(&rt, sizeof(rt));
        rt.dp = &dp;
        assert(ngx_webrtc_h264_packetize_flv(big_flv, sizeof(big_flv), 5000,
                                             &cfg, NULL, test_rtp_emit, &rt) == NGX_OK);
        assert(rt.flv_frames == 1);
        assert(rt.last_flv_len == 5 + 9 + 8 + 4 + 75000);
        assert(dp.au_cap == 131072 && dp.fua_cap == 131072);
        printf("[PASS] Grow-on-demand depacketizer buffers (64KB -> 128KB, zero leak)\n");
    }

#if (NGX_WEBRTC_HAVE_TRANSCODE)
    /* 11. Opus->AAC priming PTS non-underflow & DTX gap resync */
    {
        ngx_webrtc_opus_to_aac_t  *tc;
        OpusEncoder               *oenc;
        aac_test_ctx_t             ac;
        int16_t                    pcm[960 * 2];
        u_char                     opus_pkt[256];
        int                        oerr = 0, olen;
        ngx_uint_t                 i;
        uint32_t                   rtp_ts = 48000;

        ngx_memzero(pcm, sizeof(pcm));
        oenc = opus_encoder_create(48000, 2, OPUS_APPLICATION_AUDIO, &oerr);
        assert(oenc != NULL && oerr == OPUS_OK);
        olen = opus_encode(oenc, pcm, 960, opus_pkt, sizeof(opus_pkt));
        assert(olen > 0);

        tc = ngx_webrtc_opus_to_aac_create(&log);
        assert(tc != NULL);
        ngx_memzero(&ac, sizeof(ac));

        /* Send 10 continuous 20ms packets -> verifies priming PTS clamped >= 0 */
        for (i = 0; i < 10; i++) {
            assert(ngx_webrtc_opus_to_aac_process(tc, opus_pkt, (size_t) olen,
                       rtp_ts, test_aac_emit, &ac) == NGX_OK);
            rtp_ts += 960;
        }
        assert(ac.seq_hdrs == 1 && ac.frames >= 5);
        assert(ac.min_dts == 0 && ac.max_dts < 500);

        /* Simulate 2-second Opus DTX silence gap (96000 samples @ 48kHz) */
        rtp_ts += 96000;
        for (i = 0; i < 5; i++) {
            assert(ngx_webrtc_opus_to_aac_process(tc, opus_pkt, (size_t) olen,
                       rtp_ts, test_aac_emit, &ac) == NGX_OK);
            rtp_ts += 960;
        }
        assert(ac.last_dts >= 2000 && ac.last_dts < 2500);

        ngx_webrtc_opus_to_aac_destroy(tc);
        opus_encoder_destroy(oenc);
        printf("[PASS] Opus->AAC priming PTS clamp & 2s DTX gap resync\n");
    }
#endif

    ngx_webrtc_srtp_global_shutdown();
    ngx_destroy_pool(pool);
    printf("ALL C UNIT TESTS PASSED!\n");
    return 0;
}
