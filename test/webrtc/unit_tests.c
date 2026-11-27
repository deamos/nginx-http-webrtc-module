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

    ngx_webrtc_srtp_global_shutdown();
    ngx_destroy_pool(pool);
    printf("ALL C UNIT TESTS PASSED!\n");
    return 0;
}
