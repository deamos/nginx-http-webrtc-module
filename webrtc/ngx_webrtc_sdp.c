/*
 * Copyright (C) nginx-http-webrtc-module contributors
 * RFC 4566 / JSEP SDP parser & Answer generator for WHIP/WHEP
 */

#include <ngx_config.h>
#include <ngx_core.h>
#include "ngx_webrtc_sdp.h"


static void
ngx_webrtc_sdp_copy_str(u_char *dst, size_t dst_size, const u_char *src,
    size_t src_len)
{
    size_t  n;

    if (dst_size == 0) {
        return;
    }

    n = ngx_min(src_len, dst_size - 1);
    if (n > 0) {
        ngx_memcpy(dst, src, n);
    }
    dst[n] = '\0';
}


static ngx_flag_t
ngx_webrtc_sdp_is_ice_str(const u_char *s, size_t len)
{
    size_t  i;

    if (len == 0 || len >= 64) {
        return 0;
    }

    for (i = 0; i < len; i++) {
        u_char  c = s[i];
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
              (c >= '0' && c <= '9') || c == '+' || c == '/' ||
              c == '_' || c == '-' || c == '.'))
        {
            return 0;
        }
    }

    return 1;
}


static ngx_flag_t
ngx_webrtc_sdp_is_mid_str(const u_char *s, size_t len)
{
    size_t  i;

    if (len == 0 || len >= 32) {
        return 0;
    }

    for (i = 0; i < len; i++) {
        u_char  c = s[i];
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
              (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.'))
        {
            return 0;
        }
    }

    return 1;
}


static ngx_flag_t
ngx_webrtc_sdp_is_fmtp_str(const u_char *s, size_t len)
{
    size_t  i;

    if (len == 0 || len >= 128) {
        return 0;
    }

    for (i = 0; i < len; i++) {
        u_char  c = s[i];
        if (c < 0x20 || c > 0x7e) {
            return 0;
        }
    }

    return 1;
}


/* Parse "sha-256 XX:XX:...:XX" into normalized uppercase 95-char hex string */
static ngx_int_t
ngx_webrtc_sdp_parse_sha256_fp(const u_char *val, size_t val_len,
    u_char *dst, size_t dst_size)
{
    const u_char  *p, *end;
    size_t         i;

    if (dst_size < 96 || val_len < 8 + 95) {
        return NGX_ERROR;
    }

    if (ngx_strncasecmp((u_char *) val, (u_char *) "sha-256 ", 8) != 0) {
        return NGX_DECLINED;
    }

    p = val + 8;
    end = val + val_len;
    while (p < end && *p == ' ') {
        p++;
    }
    while (end > p && (*(end - 1) == ' ' || *(end - 1) == '\t')) {
        end--;
    }

    if ((size_t) (end - p) != 95) {
        return NGX_ERROR;
    }

    for (i = 0; i < 95; i++) {
        u_char  c = p[i];
        if ((i % 3) == 2) {
            if (c != ':') {
                return NGX_ERROR;
            }
            dst[i] = ':';
        } else if (c >= '0' && c <= '9') {
            dst[i] = c;
        } else if (c >= 'a' && c <= 'f') {
            dst[i] = (u_char) (c - 'a' + 'A');
        } else if (c >= 'A' && c <= 'F') {
            dst[i] = c;
        } else {
            return NGX_ERROR;
        }
    }

    dst[95] = '\0';
    return NGX_OK;
}


static ngx_int_t
ngx_webrtc_sdp_parse_int(const u_char *p, const u_char *end,
    const u_char **next)
{
    ngx_int_t  val = 0;
    ngx_flag_t any = 0;

    while (p < end && *p >= '0' && *p <= '9') {
        if (val > 1000000) {
            return -1;
        }
        val = val * 10 + (*p - '0');
        p++;
        any = 1;
    }

    if (next) {
        *next = p;
    }

    return any ? val : -1;
}


static uint32_t
ngx_webrtc_sdp_parse_u32(const u_char *p, const u_char *end)
{
    uint64_t  val = 0;

    while (p < end && *p >= '0' && *p <= '9') {
        val = val * 10 + (uint64_t) (*p - '0');
        if (val > 0xffffffffULL) {
            return 0;
        }
        p++;
    }

    return (uint32_t) val;
}


static ngx_flag_t
ngx_webrtc_sdp_contains_ci(const u_char *hay, size_t hay_len,
    const char *needle)
{
    size_t  nlen = ngx_strlen(needle);
    size_t  i;

    if (nlen == 0 || hay_len < nlen) {
        return 0;
    }

    for (i = 0; i <= hay_len - nlen; i++) {
        if (ngx_strncasecmp((u_char *) (hay + i), (u_char *) needle, nlen) == 0) {
            return 1;
        }
    }

    return 0;
}


typedef struct {
    ngx_int_t  pt;
    ngx_int_t  is_h264;
    ngx_int_t  is_h265;
    ngx_int_t  is_av1;
    ngx_int_t  is_opus;
    ngx_int_t  is_pcmu;
    ngx_int_t  is_pcma;
    ngx_int_t  is_rtx;
    ngx_int_t  apt;
    ngx_int_t  score;
    ngx_flag_t has_nack;
    ngx_flag_t has_pli;
    u_char     fmtp[128];
} ngx_webrtc_pt_info_t;


ngx_int_t
ngx_webrtc_sdp_parse_offer(const u_char *data, size_t len,
    ngx_webrtc_sdp_offer_t *offer, ngx_log_t *log)
{
    const u_char            *p, *end, *line_start, *line_end, *val, *sp;
    size_t                   line_len, val_len;
    ngx_webrtc_sdp_media_t  *cur;
    ngx_webrtc_pt_info_t     pts[NGX_WEBRTC_SDP_MAX_MEDIA][32];
    ngx_uint_t               npts[NGX_WEBRTC_SDP_MAX_MEDIA];
    ngx_int_t                mline_pts[NGX_WEBRTC_SDP_MAX_MEDIA][32];
    ngx_uint_t               nmline_pts[NGX_WEBRTC_SDP_MAX_MEDIA];
    ngx_uint_t               mi, pi;
    ngx_int_t                cur_idx;

    ngx_memzero(offer, sizeof(ngx_webrtc_sdp_offer_t));
    ngx_memzero(pts, sizeof(pts));
    ngx_memzero(npts, sizeof(npts));
    ngx_memzero(mline_pts, sizeof(mline_pts));
    ngx_memzero(nmline_pts, sizeof(nmline_pts));

    offer->video_idx = -1;
    offer->audio_idx = -1;
    offer->session_setup = NGX_WEBRTC_SETUP_ACTPASS;

    cur = NULL;
    cur_idx = -1;

    p = data;
    end = data + len;

    while (p < end) {
        line_start = p;
        while (p < end && *p != '\n' && *p != '\r') {
            p++;
        }
        line_end = p;

        while (p < end && (*p == '\r' || *p == '\n')) {
            p++;
        }

        line_len = (size_t) (line_end - line_start);
        if (line_len < 2 || line_start[1] != '=') {
            continue;
        }

        val = line_start + 2;
        val_len = line_len - 2;

        if (line_start[0] == 'm') {
            if (offer->nmedia >= NGX_WEBRTC_SDP_MAX_MEDIA) {
                continue;
            }

            cur_idx = (ngx_int_t) offer->nmedia++;
            cur = &offer->media[cur_idx];
            cur->selected_pt = -1;
            cur->rtx_pt = -1;
            cur->h264_best_pt = -1;
            cur->h264_best_score = -1;
            cur->h265_best_pt = -1;
            cur->h265_best_score = -1;
            cur->av1_best_pt = -1;
            cur->av1_best_score = -1;
            cur->direction = NGX_WEBRTC_DIR_SENDRECV;
            cur->setup = offer->session_setup;

            if (val_len >= 6 && ngx_strncmp(val, "video ", 6) == 0) {
                cur->type = NGX_WEBRTC_MEDIA_VIDEO;
                if (offer->video_idx < 0) {
                    offer->video_idx = cur_idx;
                }
            } else if (val_len >= 6 && ngx_strncmp(val, "audio ", 6) == 0) {
                cur->type = NGX_WEBRTC_MEDIA_AUDIO;
                if (offer->audio_idx < 0) {
                    offer->audio_idx = cur_idx;
                }
            } else if (val_len >= 12 && ngx_strncmp(val, "application ", 12) == 0) {
                cur->type = NGX_WEBRTC_MEDIA_APPLICATION;
            } else {
                cur->type = NGX_WEBRTC_MEDIA_UNKNOWN;
            }

            /* Record m-line payload type preference order (after 3 space-delimited fields) */
            {
                const u_char  *mp = val;
                const u_char  *mend = val + val_len;
                ngx_uint_t     spaces = 0;

                while (mp < mend && spaces < 3) {
                    if (*mp == ' ') {
                        spaces++;
                    }
                    mp++;
                }
                while (mp < mend && nmline_pts[cur_idx] < 32) {
                    ngx_int_t  mpt;
                    while (mp < mend && *mp == ' ') {
                        mp++;
                    }
                    if (mp >= mend) {
                        break;
                    }
                    mpt = ngx_webrtc_sdp_parse_int(mp, mend, &mp);
                    if (mpt >= 0 && mpt <= 127) {
                        mline_pts[cur_idx][nmline_pts[cur_idx]++] = mpt;
                    } else {
                        while (mp < mend && *mp != ' ') {
                            mp++;
                        }
                    }
                }
            }

            continue;
        }

        if (line_start[0] != 'a') {
            continue;
        }

        /* Session-level or media-level attributes */
        if (val_len > 10 && ngx_strncmp(val, "ice-ufrag:", 10) == 0) {
            if (!ngx_webrtc_sdp_is_ice_str(val + 10, val_len - 10)) {
                ngx_log_error(NGX_LOG_ERR, log, 0,
                    "webrtc sdp: invalid characters in ice-ufrag");
                return NGX_ERROR;
            }
            if (cur == NULL) {
                ngx_webrtc_sdp_copy_str(offer->session_ufrag,
                    sizeof(offer->session_ufrag), val + 10, val_len - 10);
            } else {
                ngx_webrtc_sdp_copy_str(cur->ufrag,
                    sizeof(cur->ufrag), val + 10, val_len - 10);
            }
            continue;
        }

        if (val_len > 8 && ngx_strncmp(val, "ice-pwd:", 8) == 0) {
            if (!ngx_webrtc_sdp_is_ice_str(val + 8, val_len - 8)) {
                ngx_log_error(NGX_LOG_ERR, log, 0,
                    "webrtc sdp: invalid characters in ice-pwd");
                return NGX_ERROR;
            }
            if (cur == NULL) {
                ngx_webrtc_sdp_copy_str(offer->session_pwd,
                    sizeof(offer->session_pwd), val + 8, val_len - 8);
            } else {
                ngx_webrtc_sdp_copy_str(cur->pwd,
                    sizeof(cur->pwd), val + 8, val_len - 8);
            }
            continue;
        }

        if (val_len > 12 && ngx_strncmp(val, "fingerprint:", 12) == 0) {
            ngx_int_t  fprc;
            u_char    *fp_dst = (cur == NULL) ? offer->session_fingerprint
                                              : cur->fingerprint;
            size_t     fp_sz  = (cur == NULL) ? sizeof(offer->session_fingerprint)
                                              : sizeof(cur->fingerprint);

            fprc = ngx_webrtc_sdp_parse_sha256_fp(val + 12, val_len - 12,
                                                  fp_dst, fp_sz);
            if (fprc == NGX_ERROR) {
                ngx_log_error(NGX_LOG_ERR, log, 0,
                    "webrtc sdp: malformed sha-256 fingerprint");
                return NGX_ERROR;
            }
            continue;
        }

        if (val_len > 6 && ngx_strncmp(val, "setup:", 6) == 0) {
            ngx_webrtc_setup_e  st = NGX_WEBRTC_SETUP_ACTPASS;

            if (val_len - 6 == 6 && ngx_strncmp(val + 6, "active", 6) == 0) {
                st = NGX_WEBRTC_SETUP_ACTIVE;
            } else if (val_len - 6 == 7 &&
                       ngx_strncmp(val + 6, "passive", 7) == 0)
            {
                st = NGX_WEBRTC_SETUP_PASSIVE;
            }

            if (cur == NULL) {
                offer->session_setup = st;
            } else {
                cur->setup = st;
            }
            continue;
        }

        if (cur == NULL) {
            continue;
        }

        if (val_len > 4 && ngx_strncmp(val, "mid:", 4) == 0) {
            if (!ngx_webrtc_sdp_is_mid_str(val + 4, val_len - 4)) {
                ngx_log_error(NGX_LOG_ERR, log, 0,
                    "webrtc sdp: invalid characters in mid");
                return NGX_ERROR;
            }
            ngx_webrtc_sdp_copy_str(cur->mid, sizeof(cur->mid),
                val + 4, val_len - 4);
            continue;
        }

        if (val_len == 8 && ngx_strncmp(val, "rtcp-mux", 8) == 0) {
            cur->rtcp_mux = 1;
            continue;
        }

        if (val_len == 8 && ngx_strncmp(val, "sendonly", 8) == 0) {
            cur->direction = NGX_WEBRTC_DIR_SENDONLY;
            continue;
        }
        if (val_len == 8 && ngx_strncmp(val, "recvonly", 8) == 0) {
            cur->direction = NGX_WEBRTC_DIR_RECVONLY;
            continue;
        }
        if (val_len == 8 && ngx_strncmp(val, "sendrecv", 8) == 0) {
            cur->direction = NGX_WEBRTC_DIR_SENDRECV;
            continue;
        }
        if (val_len == 8 && ngx_strncmp(val, "inactive", 8) == 0) {
            cur->direction = NGX_WEBRTC_DIR_INACTIVE;
            continue;
        }

        if (val_len > 5 && ngx_strncmp(val, "ssrc:", 5) == 0) {
            if (cur->remote_ssrc == 0) {
                cur->remote_ssrc = ngx_webrtc_sdp_parse_u32(val + 5,
                    val + val_len);
            }
            continue;
        }

        if (val_len > 7 && ngx_strncmp(val, "rtpmap:", 7) == 0) {
            ngx_int_t  pt;

            pt = ngx_webrtc_sdp_parse_int(val + 7, val + val_len, &sp);
            if (pt >= 0 && pt <= 127 && sp < val + val_len && *sp == ' ' &&
                npts[cur_idx] < 32)
            {
                ngx_webrtc_pt_info_t  *info = &pts[cur_idx][npts[cur_idx]++];
                const u_char          *codec = sp + 1;
                size_t                 clen = (size_t) ((val + val_len) - codec);

                info->pt = pt;
                info->apt = -1;

                if (ngx_webrtc_sdp_contains_ci(codec, clen, "H264/90000")) {
                    info->is_h264 = 1;
                    info->score = 10;
                } else if (ngx_webrtc_sdp_contains_ci(codec, clen, "H265/90000") ||
                           ngx_webrtc_sdp_contains_ci(codec, clen, "HEVC/90000"))
                {
                    info->is_h265 = 1;
                    info->score = 10;
                } else if (ngx_webrtc_sdp_contains_ci(codec, clen, "AV1/90000")) {
                    info->is_av1 = 1;
                    info->score = 10;
                } else if (ngx_webrtc_sdp_contains_ci(codec, clen, "opus/48000")) {
                    info->is_opus = 1;
                    info->score = 100;
                } else if (ngx_webrtc_sdp_contains_ci(codec, clen, "PCMU/8000")) {
                    info->is_pcmu = 1;
                    info->score = 20;
                } else if (ngx_webrtc_sdp_contains_ci(codec, clen, "PCMA/8000")) {
                    info->is_pcma = 1;
                    info->score = 15;
                } else if (ngx_webrtc_sdp_contains_ci(codec, clen, "rtx/90000")) {
                    info->is_rtx = 1;
                }
            }
            continue;
        }

        if (val_len > 5 && ngx_strncmp(val, "fmtp:", 5) == 0) {
            ngx_int_t  pt;

            pt = ngx_webrtc_sdp_parse_int(val + 5, val + val_len, &sp);
            if (pt >= 0 && pt <= 127 && sp < val + val_len && *sp == ' ') {
                const u_char  *params = sp + 1;
                size_t         plen = (size_t) ((val + val_len) - params);

                for (pi = 0; pi < npts[cur_idx]; pi++) {
                    if (pts[cur_idx][pi].pt == pt) {
                        ngx_webrtc_pt_info_t  *info = &pts[cur_idx][pi];

                        if (ngx_webrtc_sdp_is_fmtp_str(params, plen)) {
                            ngx_webrtc_sdp_copy_str(info->fmtp,
                                sizeof(info->fmtp), params, plen);
                        }

                        if (info->is_h264) {
                            if (ngx_webrtc_sdp_contains_ci(params, plen,
                                    "packetization-mode=1"))
                            {
                                info->score += 50;
                            }
                            if (ngx_webrtc_sdp_contains_ci(params, plen,
                                    "profile-level-id=42e0"))
                            {
                                info->score += 40;
                            } else if (ngx_webrtc_sdp_contains_ci(params, plen,
                                    "profile-level-id=4200"))
                            {
                                info->score += 30;
                            } else if (ngx_webrtc_sdp_contains_ci(params, plen,
                                    "profile-level-id=4d00"))
                            {
                                info->score += 20;
                            } else if (ngx_webrtc_sdp_contains_ci(params, plen,
                                    "profile-level-id=6400"))
                            {
                                info->score += 15;
                            }
                        } else if (info->is_rtx) {
                            const u_char  *ap = params;
                            const u_char  *aend = params + plen;

                            while (ap + 4 < aend) {
                                if (ngx_strncasecmp((u_char *) ap,
                                        (u_char *) "apt=", 4) == 0)
                                {
                                    info->apt = ngx_webrtc_sdp_parse_int(
                                        ap + 4, aend, NULL);
                                    break;
                                }
                                ap++;
                            }
                        }
                        break;
                    }
                }
            }
            continue;
        }

        if (val_len > 8 && ngx_strncmp(val, "rtcp-fb:", 8) == 0) {
            ngx_int_t  pt;

            pt = ngx_webrtc_sdp_parse_int(val + 8, val + val_len, &sp);
            if (pt >= 0 && pt <= 127 && sp < val + val_len && *sp == ' ') {
                const u_char  *fb = sp + 1;
                size_t         fblen = (size_t) ((val + val_len) - fb);

                for (pi = 0; pi < npts[cur_idx]; pi++) {
                    if (pts[cur_idx][pi].pt == pt) {
                        if (ngx_webrtc_sdp_contains_ci(fb, fblen, "nack pli")) {
                            pts[cur_idx][pi].has_pli = 1;
                        } else if (fblen >= 4 &&
                                   ngx_strncasecmp((u_char *) fb,
                                                   (u_char *) "nack", 4) == 0)
                        {
                            pts[cur_idx][pi].has_nack = 1;
                        }
                        break;
                    }
                }
            }
            continue;
        }
    }

    if (offer->nmedia == 0) {
        ngx_log_error(NGX_LOG_ERR, log, 0, "webrtc sdp: offer has no media lines");
        return NGX_ERROR;
    }

    /* Finalize codec selection and fill session-level fallbacks */
    for (mi = 0; mi < offer->nmedia; mi++) {
        ngx_webrtc_sdp_media_t  *m = &offer->media[mi];
        ngx_int_t                best_score = -1;
        ngx_int_t                best_pi = -1;

        if (m->ufrag[0] == '\0') {
            ngx_webrtc_sdp_copy_str(m->ufrag, sizeof(m->ufrag),
                offer->session_ufrag, ngx_strlen(offer->session_ufrag));
        } else if (offer->session_ufrag[0] == '\0') {
            ngx_webrtc_sdp_copy_str(offer->session_ufrag,
                sizeof(offer->session_ufrag), m->ufrag, ngx_strlen(m->ufrag));
        }

        if (m->pwd[0] == '\0') {
            ngx_webrtc_sdp_copy_str(m->pwd, sizeof(m->pwd),
                offer->session_pwd, ngx_strlen(offer->session_pwd));
        } else if (offer->session_pwd[0] == '\0') {
            ngx_webrtc_sdp_copy_str(offer->session_pwd,
                sizeof(offer->session_pwd), m->pwd, ngx_strlen(m->pwd));
        }

        if (m->fingerprint[0] == '\0') {
            ngx_webrtc_sdp_copy_str(m->fingerprint, sizeof(m->fingerprint),
                offer->session_fingerprint,
                ngx_strlen(offer->session_fingerprint));
        } else if (offer->session_fingerprint[0] == '\0') {
            ngx_webrtc_sdp_copy_str(offer->session_fingerprint,
                sizeof(offer->session_fingerprint),
                m->fingerprint, ngx_strlen(m->fingerprint));
        }

        if (m->mid[0] == '\0') {
            ngx_snprintf(m->mid, sizeof(m->mid) - 1, "%ui%Z", mi);
        }

        if (m->type == NGX_WEBRTC_MEDIA_VIDEO) {
            ngx_int_t   h264_pi = -1, h265_pi = -1, av1_pi = -1;
            ngx_uint_t  k;

            for (pi = 0; pi < npts[mi]; pi++) {
                if (pts[mi][pi].is_h264 &&
                    pts[mi][pi].score > m->h264_best_score)
                {
                    m->h264_best_score = pts[mi][pi].score;
                    m->h264_best_pt = pts[mi][pi].pt;
                    h264_pi = (ngx_int_t) pi;
                    ngx_webrtc_sdp_copy_str(m->h264_fmtp, sizeof(m->h264_fmtp),
                        pts[mi][pi].fmtp, ngx_strlen(pts[mi][pi].fmtp));
                } else if (pts[mi][pi].is_h265 &&
                           pts[mi][pi].score > m->h265_best_score)
                {
                    m->h265_best_score = pts[mi][pi].score;
                    m->h265_best_pt = pts[mi][pi].pt;
                    h265_pi = (ngx_int_t) pi;
                    ngx_webrtc_sdp_copy_str(m->h265_fmtp, sizeof(m->h265_fmtp),
                        pts[mi][pi].fmtp, ngx_strlen(pts[mi][pi].fmtp));
                } else if (pts[mi][pi].is_av1 &&
                           pts[mi][pi].score > m->av1_best_score)
                {
                    m->av1_best_score = pts[mi][pi].score;
                    m->av1_best_pt = pts[mi][pi].pt;
                    av1_pi = (ngx_int_t) pi;
                    ngx_webrtc_sdp_copy_str(m->av1_fmtp, sizeof(m->av1_fmtp),
                        pts[mi][pi].fmtp, ngx_strlen(pts[mi][pi].fmtp));
                }
            }

            /* Pick first supported codec according to m-line order */
            for (k = 0; k < nmline_pts[mi] && best_pi < 0; k++) {
                ngx_int_t  mpt = mline_pts[mi][k];
                for (pi = 0; pi < npts[mi]; pi++) {
                    if (pts[mi][pi].pt != mpt) {
                        continue;
                    }
                    if (pts[mi][pi].is_h264 && h264_pi >= 0) {
                        best_pi = h264_pi;
                        m->video_codec = NGX_WEBRTC_VIDEO_H264;
                        m->selected_pt = m->h264_best_pt;
                        break;
                    }
                    if (pts[mi][pi].is_h265 && h265_pi >= 0) {
                        best_pi = h265_pi;
                        m->video_codec = NGX_WEBRTC_VIDEO_H265;
                        m->selected_pt = m->h265_best_pt;
                        break;
                    }
                    if (pts[mi][pi].is_av1 && av1_pi >= 0) {
                        best_pi = av1_pi;
                        m->video_codec = NGX_WEBRTC_VIDEO_AV1;
                        m->selected_pt = m->av1_best_pt;
                        break;
                    }
                }
            }

            /* Fallback if m-line had no matching PT list */
            if (best_pi < 0) {
                if (h264_pi >= 0) {
                    best_pi = h264_pi;
                    m->video_codec = NGX_WEBRTC_VIDEO_H264;
                    m->selected_pt = m->h264_best_pt;
                } else if (h265_pi >= 0) {
                    best_pi = h265_pi;
                    m->video_codec = NGX_WEBRTC_VIDEO_H265;
                    m->selected_pt = m->h265_best_pt;
                } else if (av1_pi >= 0) {
                    best_pi = av1_pi;
                    m->video_codec = NGX_WEBRTC_VIDEO_AV1;
                    m->selected_pt = m->av1_best_pt;
                }
            }

            if (best_pi >= 0) {
                m->has_nack = pts[mi][best_pi].has_nack;
                m->has_pli = pts[mi][best_pi].has_pli;

                /* Look for matching RTX payload type */
                for (pi = 0; pi < npts[mi]; pi++) {
                    if (pts[mi][pi].is_rtx &&
                        pts[mi][pi].apt == m->selected_pt)
                    {
                        m->rtx_pt = pts[mi][pi].pt;
                        break;
                    }
                }
            }
        } else if (m->type == NGX_WEBRTC_MEDIA_AUDIO) {
            for (pi = 0; pi < npts[mi]; pi++) {
                if ((pts[mi][pi].is_opus || pts[mi][pi].is_pcmu ||
                     pts[mi][pi].is_pcma) &&
                    pts[mi][pi].score > best_score)
                {
                    best_score = pts[mi][pi].score;
                    best_pi = (ngx_int_t) pi;
                }
            }
            if (best_pi >= 0) {
                m->selected_pt = pts[mi][best_pi].pt;
                if (pts[mi][best_pi].is_opus) {
                    m->audio_codec = NGX_WEBRTC_AUDIO_OPUS;
                } else if (pts[mi][best_pi].is_pcmu) {
                    m->audio_codec = NGX_WEBRTC_AUDIO_PCMU;
                } else {
                    m->audio_codec = NGX_WEBRTC_AUDIO_PCMA;
                }
            }
        }
    }

    if (offer->session_ufrag[0] == '\0' || offer->session_pwd[0] == '\0' ||
        offer->session_fingerprint[0] == '\0')
    {
        ngx_log_error(NGX_LOG_ERR, log, 0,
            "webrtc sdp: offer missing ice-ufrag, ice-pwd, or sha-256 fingerprint");
        return NGX_ERROR;
    }

    return NGX_OK;
}


ngx_int_t
ngx_webrtc_sdp_select_video_codec(ngx_webrtc_sdp_offer_t *offer,
    ngx_webrtc_video_codec_e want)
{
    ngx_webrtc_sdp_media_t  *vm;

    if (offer == NULL || offer->video_idx < 0) {
        return NGX_ERROR;
    }

    vm = &offer->media[offer->video_idx];

    switch (want) {
    case NGX_WEBRTC_VIDEO_H264:
        if (vm->h264_best_pt < 0) {
            return NGX_ERROR;
        }
        if (vm->video_codec != NGX_WEBRTC_VIDEO_H264) {
            vm->rtx_pt = -1;
        }
        vm->selected_pt = vm->h264_best_pt;
        vm->video_codec = NGX_WEBRTC_VIDEO_H264;
        return NGX_OK;

    case NGX_WEBRTC_VIDEO_H265:
        if (vm->h265_best_pt < 0) {
            return NGX_ERROR;
        }
        if (vm->video_codec != NGX_WEBRTC_VIDEO_H265) {
            vm->rtx_pt = -1;
        }
        vm->selected_pt = vm->h265_best_pt;
        vm->video_codec = NGX_WEBRTC_VIDEO_H265;
        return NGX_OK;

    case NGX_WEBRTC_VIDEO_AV1:
        if (vm->av1_best_pt < 0) {
            return NGX_ERROR;
        }
        if (vm->video_codec != NGX_WEBRTC_VIDEO_AV1) {
            vm->rtx_pt = -1;
        }
        vm->selected_pt = vm->av1_best_pt;
        vm->video_codec = NGX_WEBRTC_VIDEO_AV1;
        return NGX_OK;

    default:
        return NGX_ERROR;
    }
}


ngx_int_t
ngx_webrtc_sdp_build_answer(ngx_pool_t *pool,
    const ngx_webrtc_sdp_offer_t *offer,
    const ngx_webrtc_sdp_answer_params_t *params,
    ngx_str_t *out_sdp)
{
    u_char                   *buf, *p, *end;
    u_char                    safe_sid_buf[64];
    ngx_str_t                 safe_sid;
    size_t                    buf_size, si, sn;
    ngx_uint_t                i;
    const char               *setup_str;
    const char               *dir_str;
    const ngx_webrtc_sdp_media_t  *m;

    buf_size = 8192;
    buf = ngx_palloc(pool, buf_size);
    if (buf == NULL) {
        return NGX_ERROR;
    }

    /* Sanitize stream_id to safe SDP token characters */
    sn = 0;
    for (si = 0; si < params->stream_id.len && sn < sizeof(safe_sid_buf) - 1; si++) {
        u_char  c = params->stream_id.data[si];
        if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
            (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.')
        {
            safe_sid_buf[sn++] = c;
        } else {
            safe_sid_buf[sn++] = '_';
        }
    }
    if (sn == 0) {
        ngx_memcpy(safe_sid_buf, "stream", 6);
        sn = 6;
    }
    safe_sid_buf[sn] = '\0';
    safe_sid.data = safe_sid_buf;
    safe_sid.len = sn;

    p = buf;
    end = buf + buf_size - 1;

    p = ngx_slprintf(p, end,
        "v=0\r\n"
        "o=- %uD 2 IN IP4 127.0.0.1\r\n"
        "s=nginx-http-webrtc-module\r\n"
        "t=0 0\r\n"
        "a=ice-lite\r\n",
        (uint32_t) (ngx_current_msec & 0x7fffffff));

    /* BUNDLE group containing all accepted media sections */
    {
        ngx_flag_t  has_bundle = 0;

        for (i = 0; i < offer->nmedia; i++) {
            m = &offer->media[i];
            if ((m->type == NGX_WEBRTC_MEDIA_VIDEO ||
                 m->type == NGX_WEBRTC_MEDIA_AUDIO) &&
                m->selected_pt >= 0)
            {
                if (!has_bundle) {
                    p = ngx_slprintf(p, end, "a=group:BUNDLE");
                    has_bundle = 1;
                }
                p = ngx_slprintf(p, end, " %s", m->mid);
            }
        }
        if (has_bundle) {
            p = ngx_slprintf(p, end, "\r\n");
        }
    }

    p = ngx_slprintf(p, end, "a=msid-semantic: WMS %V\r\n", &safe_sid);

    /* Emit each m-line in exact Offer order */
    for (i = 0; i < offer->nmedia; i++) {
        m = &offer->media[i];

        if ((m->type != NGX_WEBRTC_MEDIA_VIDEO &&
             m->type != NGX_WEBRTC_MEDIA_AUDIO) ||
            m->selected_pt < 0)
        {
            /* Reject unsupported m-line cleanly with port 0 */
            const char *mname = (m->type == NGX_WEBRTC_MEDIA_VIDEO) ? "video" :
                                (m->type == NGX_WEBRTC_MEDIA_AUDIO) ? "audio" :
                                "application";
            p = ngx_slprintf(p, end,
                "m=%s 0 UDP/TLS/RTP/SAVPF 0\r\n"
                "c=IN IP4 0.0.0.0\r\n"
                "a=mid:%s\r\n"
                "a=inactive\r\n",
                mname, m->mid);
            continue;
        }

        if (m->setup == NGX_WEBRTC_SETUP_PASSIVE) {
            setup_str = "active";
        } else {
            setup_str = "passive";
        }

        dir_str = params->is_publisher ? "recvonly" : "sendonly";

        if (m->type == NGX_WEBRTC_MEDIA_VIDEO) {
            const char  *vcodec_name =
                (m->video_codec == NGX_WEBRTC_VIDEO_H265) ? "H265/90000" :
                (m->video_codec == NGX_WEBRTC_VIDEO_AV1)  ? "AV1/90000"  :
                                                            "H264/90000";

            p = ngx_slprintf(p, end,
                "m=video 9 UDP/TLS/RTP/SAVPF %i\r\n"
                "c=IN IP4 0.0.0.0\r\n"
                "a=mid:%s\r\n"
                "a=ice-ufrag:%V\r\n"
                "a=ice-pwd:%V\r\n"
                "a=ice-options:trickle\r\n"
                "a=fingerprint:sha-256 %V\r\n"
                "a=setup:%s\r\n"
                "a=rtcp-mux\r\n"
                "a=rtcp-rsize\r\n"
                "a=%s\r\n"
                "a=rtpmap:%i %s\r\n",
                m->selected_pt,
                m->mid,
                &params->local_ufrag,
                &params->local_pwd,
                &params->local_fingerprint,
                setup_str,
                dir_str,
                m->selected_pt,
                vcodec_name);

            if (m->video_codec == NGX_WEBRTC_VIDEO_H265) {
                if (m->h265_fmtp[0] != '\0') {
                    p = ngx_slprintf(p, end, "a=fmtp:%i %s\r\n",
                        m->selected_pt, m->h265_fmtp);
                }
            } else if (m->video_codec == NGX_WEBRTC_VIDEO_AV1) {
                if (m->av1_fmtp[0] != '\0') {
                    p = ngx_slprintf(p, end, "a=fmtp:%i %s\r\n",
                        m->selected_pt, m->av1_fmtp);
                }
            } else {
                if (m->h264_fmtp[0] != '\0') {
                    p = ngx_slprintf(p, end, "a=fmtp:%i %s\r\n",
                        m->selected_pt, m->h264_fmtp);
                } else {
                    p = ngx_slprintf(p, end,
                        "a=fmtp:%i level-asymmetry-allowed=1;packetization-mode=1;profile-level-id=42e01f\r\n",
                        m->selected_pt);
                }
            }

            p = ngx_slprintf(p, end,
                "a=rtcp-fb:%i nack\r\n"
                "a=rtcp-fb:%i nack pli\r\n"
                "a=rtcp-fb:%i ccm fir\r\n",
                m->selected_pt, m->selected_pt, m->selected_pt);

            if (!params->is_publisher) {
                p = ngx_slprintf(p, end,
                    "a=msid:%V video0\r\n"
                    "a=ssrc:%uD cname:nginx-webrtc\r\n"
                    "a=ssrc:%uD msid:%V video0\r\n",
                    &safe_sid,
                    params->video_ssrc,
                    params->video_ssrc,
                    &safe_sid);
            }
        } else {
            /* Audio */
            p = ngx_slprintf(p, end,
                "m=audio 9 UDP/TLS/RTP/SAVPF %i\r\n"
                "c=IN IP4 0.0.0.0\r\n"
                "a=mid:%s\r\n"
                "a=ice-ufrag:%V\r\n"
                "a=ice-pwd:%V\r\n"
                "a=ice-options:trickle\r\n"
                "a=fingerprint:sha-256 %V\r\n"
                "a=setup:%s\r\n"
                "a=rtcp-mux\r\n"
                "a=%s\r\n",
                m->selected_pt,
                m->mid,
                &params->local_ufrag,
                &params->local_pwd,
                &params->local_fingerprint,
                setup_str,
                dir_str);

            if (m->audio_codec == NGX_WEBRTC_AUDIO_OPUS) {
                p = ngx_slprintf(p, end,
                    "a=rtpmap:%i opus/48000/2\r\n"
                    "a=fmtp:%i minptime=10;useinbandfec=1\r\n",
                    m->selected_pt, m->selected_pt);
            } else if (m->audio_codec == NGX_WEBRTC_AUDIO_PCMU) {
                p = ngx_slprintf(p, end, "a=rtpmap:%i PCMU/8000\r\n",
                    m->selected_pt);
            } else {
                p = ngx_slprintf(p, end, "a=rtpmap:%i PCMA/8000\r\n",
                    m->selected_pt);
            }

            if (!params->is_publisher) {
                p = ngx_slprintf(p, end,
                    "a=msid:%V audio0\r\n"
                    "a=ssrc:%uD cname:nginx-webrtc\r\n"
                    "a=ssrc:%uD msid:%V audio0\r\n",
                    &safe_sid,
                    params->audio_ssrc,
                    params->audio_ssrc,
                    &safe_sid);
            }
        }

        /* Host ICE-Lite candidate(s) pointing to this worker's UDP port */
        p = ngx_slprintf(p, end,
            "a=candidate:1 1 udp 2130706431 %V %ui typ host\r\n",
            &params->candidate_ip, (ngx_uint_t) params->candidate_port);

        if (!(params->candidate_ip.len == sizeof("127.0.0.1") - 1 &&
              ngx_strncmp(params->candidate_ip.data, "127.0.0.1",
                          sizeof("127.0.0.1") - 1) == 0))
        {
            p = ngx_slprintf(p, end,
                "a=candidate:2 1 udp 2130706175 127.0.0.1 %ui typ host\r\n",
                (ngx_uint_t) params->candidate_port);
        }

        if (params->srflx_ip.len > 0 && params->srflx_port > 0 &&
            !(params->srflx_port == params->candidate_port &&
              params->srflx_ip.len == params->candidate_ip.len &&
              ngx_strncmp(params->srflx_ip.data, params->candidate_ip.data,
                          params->srflx_ip.len) == 0))
        {
            if (params->candidate_ip.len > 0) {
                p = ngx_slprintf(p, end,
                    "a=candidate:3 1 udp 1694498815 %V %ui typ srflx "
                    "raddr %V rport %ui\r\n",
                    &params->srflx_ip, (ngx_uint_t) params->srflx_port,
                    &params->candidate_ip, (ngx_uint_t) params->candidate_port);
            } else {
                p = ngx_slprintf(p, end,
                    "a=candidate:3 1 udp 1694498815 %V %ui typ srflx "
                    "raddr 0.0.0.0 rport 0\r\n",
                    &params->srflx_ip, (ngx_uint_t) params->srflx_port);
            }
        }

        p = ngx_slprintf(p, end, "a=end-of-candidates\r\n");
    }

    if (p >= end) {
        return NGX_ERROR;
    }

    *p = '\0';
    out_sdp->data = buf;
    out_sdp->len = (size_t) (p - buf);

    return NGX_OK;
}
