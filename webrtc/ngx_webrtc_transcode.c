/*
 * Copyright (C) nginx-http-webrtc-module contributors
 * Bidirectional audio transcoder: AAC <-> Opus (libopus + libavcodec/libswresample)
 */

#include <ngx_config.h>
#include <ngx_core.h>
#include "ngx_webrtc_transcode.h"

#if (NGX_WEBRTC_HAVE_TRANSCODE)

#include <opus/opus.h>
#include <libavcodec/avcodec.h>
#include <libswresample/swresample.h>
#include <libavutil/opt.h>
#include <libavutil/channel_layout.h>

#define NGX_WEBRTC_OPUS_SR           48000
#define NGX_WEBRTC_OPUS_CH           2
#define NGX_WEBRTC_OPUS_FRAME_SAMPLES 960  /* 20 ms at 48 kHz */
#define NGX_WEBRTC_PCM_FIFO_SAMPLES  (48000)

struct ngx_webrtc_aac_to_opus_s {
    AVCodecContext  *dec;
    SwrContext      *swr;
    AVFrame         *frame;
    AVPacket        *pkt;
    OpusEncoder     *enc;
    ngx_log_t       *log;

    int16_t          pcm_fifo[NGX_WEBRTC_PCM_FIFO_SAMPLES * NGX_WEBRTC_OPUS_CH];
    size_t           pcm_samples; /* per channel */
    uint32_t         opus_rtp_ts;
    ngx_flag_t       ts_init;
};

struct ngx_webrtc_opus_to_aac_s {
    OpusDecoder     *dec;
    AVCodecContext  *enc;
    SwrContext      *swr;
    AVFrame         *frame;
    AVPacket        *pkt;
    ngx_log_t       *log;

    int16_t          pcm_fifo[NGX_WEBRTC_PCM_FIFO_SAMPLES * NGX_WEBRTC_OPUS_CH];
    size_t           pcm_samples; /* per channel */
    int64_t          pts_samples;
    int64_t          rtp_samples;
    ngx_flag_t       ts_base_set;
    uint32_t         ts_base;
    uint32_t         last_rtp_ts;
    ngx_flag_t       asc_emitted;
    u_char           asc[16];
    size_t           asc_len;
};


ngx_webrtc_aac_to_opus_t *
ngx_webrtc_aac_to_opus_create(const u_char *asc, size_t asc_len,
    ngx_uint_t opus_complexity, ngx_uint_t opus_bitrate, ngx_log_t *log)
{
    ngx_webrtc_aac_to_opus_t  *tc;
    const AVCodec             *codec;
    int                        err;

    tc = calloc(1, sizeof(ngx_webrtc_aac_to_opus_t));
    if (tc == NULL) {
        return NULL;
    }
    tc->log = log;

    codec = avcodec_find_decoder(AV_CODEC_ID_AAC);
    if (codec == NULL) {
        ngx_log_error(NGX_LOG_ERR, log, 0,
            "webrtc transcode: AAC decoder not found");
        goto failed;
    }

    tc->dec = avcodec_alloc_context3(codec);
    if (tc->dec == NULL) {
        goto failed;
    }

    if (asc != NULL && asc_len > 0) {
        tc->dec->extradata = av_mallocz(asc_len + AV_INPUT_BUFFER_PADDING_SIZE);
        if (tc->dec->extradata == NULL) {
            goto failed;
        }
        ngx_memcpy(tc->dec->extradata, asc, asc_len);
        tc->dec->extradata_size = (int) asc_len;
    }

    if (avcodec_open2(tc->dec, codec, NULL) < 0) {
        ngx_log_error(NGX_LOG_ERR, log, 0,
            "webrtc transcode: failed to open AAC decoder");
        goto failed;
    }

    tc->frame = av_frame_alloc();
    tc->pkt = av_packet_alloc();
    if (tc->frame == NULL || tc->pkt == NULL) {
        goto failed;
    }

    tc->enc = opus_encoder_create(NGX_WEBRTC_OPUS_SR, NGX_WEBRTC_OPUS_CH,
                                  OPUS_APPLICATION_AUDIO, &err);
    if (tc->enc == NULL || err != OPUS_OK) {
        ngx_log_error(NGX_LOG_ERR, log, 0,
            "webrtc transcode: opus_encoder_create failed (%d)", err);
        goto failed;
    }

    if (opus_complexity > 10) {
        opus_complexity = 5;
    }
    if (opus_bitrate < 6000 || opus_bitrate > 510000) {
        opus_bitrate = 96000;
    }

    opus_encoder_ctl(tc->enc, OPUS_SET_BITRATE((opus_int32) opus_bitrate));
    opus_encoder_ctl(tc->enc, OPUS_SET_COMPLEXITY((opus_int32) opus_complexity));
    opus_encoder_ctl(tc->enc, OPUS_SET_INBAND_FEC(1));

    return tc;

failed:
    ngx_webrtc_aac_to_opus_destroy(tc);
    return NULL;
}


void
ngx_webrtc_aac_to_opus_destroy(ngx_webrtc_aac_to_opus_t *tc)
{
    if (tc == NULL) {
        return;
    }

    if (tc->enc) {
        opus_encoder_destroy(tc->enc);
    }
    if (tc->swr) {
        swr_free(&tc->swr);
    }
    if (tc->frame) {
        av_frame_free(&tc->frame);
    }
    if (tc->pkt) {
        av_packet_free(&tc->pkt);
    }
    if (tc->dec) {
        avcodec_free_context(&tc->dec);
    }

    free(tc);
}


ngx_int_t
ngx_webrtc_aac_to_opus_process(ngx_webrtc_aac_to_opus_t *tc,
    const u_char *raw_aac, size_t raw_aac_len, uint32_t dts_ms,
    ngx_webrtc_opus_emit_pt emit_cb, void *emit_ctx)
{
    int     ret, out_samples, enc_bytes;
    u_char  opus_out[1500];

    if (tc == NULL || raw_aac_len == 0 || raw_aac_len > 1024 * 1024) {
        return NGX_OK;
    }

    if (!tc->ts_init) {
        tc->opus_rtp_ts = dts_ms * 48U;
        tc->ts_init = 1;
    }

    av_packet_unref(tc->pkt);
    if (av_new_packet(tc->pkt, (int) raw_aac_len) < 0) {
        return NGX_ERROR;
    }
    ngx_memcpy(tc->pkt->data, raw_aac, raw_aac_len);

    ret = avcodec_send_packet(tc->dec, tc->pkt);
    av_packet_unref(tc->pkt);
    if (ret < 0) {
        return NGX_OK;
    }

    while (avcodec_receive_frame(tc->dec, tc->frame) == 0) {
        if (tc->frame->sample_rate <= 0 || tc->frame->nb_samples <= 0) {
            av_frame_unref(tc->frame);
            continue;
        }

        if (tc->swr == NULL) {
#if (LIBAVCODEC_VERSION_MAJOR >= 60)
            AVChannelLayout  out_ch = AV_CHANNEL_LAYOUT_STEREO;
            if (swr_alloc_set_opts2(&tc->swr,
                    &out_ch, AV_SAMPLE_FMT_S16, NGX_WEBRTC_OPUS_SR,
                    &tc->frame->ch_layout, (enum AVSampleFormat) tc->frame->format,
                    tc->frame->sample_rate, 0, NULL) < 0 ||
                swr_init(tc->swr) < 0)
            {
                av_frame_unref(tc->frame);
                return NGX_ERROR;
            }
#else
            int64_t  in_ch = tc->frame->channel_layout
                ? (int64_t) tc->frame->channel_layout
                : av_get_default_channel_layout(tc->frame->channels);
            tc->swr = swr_alloc_set_opts(NULL,
                AV_CH_LAYOUT_STEREO, AV_SAMPLE_FMT_S16, NGX_WEBRTC_OPUS_SR,
                in_ch, (enum AVSampleFormat) tc->frame->format,
                tc->frame->sample_rate, 0, NULL);
            if (tc->swr == NULL || swr_init(tc->swr) < 0) {
                av_frame_unref(tc->frame);
                return NGX_ERROR;
            }
#endif
        }

        {
            int64_t  delay = swr_get_delay(tc->swr, tc->frame->sample_rate);
            int64_t  max_out64;
            int      max_out;
            uint8_t *dst_ptr;

            if (delay < 0) {
                delay = 0;
            }
            max_out64 = av_rescale_rnd(delay + tc->frame->nb_samples,
                NGX_WEBRTC_OPUS_SR, tc->frame->sample_rate, AV_ROUND_UP);
            if (max_out64 <= 0 || max_out64 > NGX_WEBRTC_PCM_FIFO_SAMPLES) {
                av_frame_unref(tc->frame);
                return NGX_ERROR;
            }
            max_out = (int) max_out64;

            if (tc->pcm_samples + (size_t) max_out > NGX_WEBRTC_PCM_FIFO_SAMPLES)
            {
                tc->pcm_samples = 0;
            }

            dst_ptr = (uint8_t *) (tc->pcm_fifo +
                                   tc->pcm_samples * NGX_WEBRTC_OPUS_CH);

            out_samples = swr_convert(tc->swr, &dst_ptr, max_out,
                (const uint8_t **) tc->frame->extended_data,
                tc->frame->nb_samples);
            if (out_samples > 0) {
                tc->pcm_samples += (size_t) out_samples;
            }
        }

        av_frame_unref(tc->frame);

        while (tc->pcm_samples >= NGX_WEBRTC_OPUS_FRAME_SAMPLES) {
            enc_bytes = opus_encode(tc->enc, tc->pcm_fifo,
                NGX_WEBRTC_OPUS_FRAME_SAMPLES, opus_out, sizeof(opus_out));

            tc->pcm_samples -= NGX_WEBRTC_OPUS_FRAME_SAMPLES;
            if (tc->pcm_samples > 0) {
                ngx_memmove(tc->pcm_fifo,
                    tc->pcm_fifo +
                        NGX_WEBRTC_OPUS_FRAME_SAMPLES * NGX_WEBRTC_OPUS_CH,
                    tc->pcm_samples * NGX_WEBRTC_OPUS_CH * sizeof(int16_t));
            }

            if (enc_bytes > 0) {
                if (emit_cb(emit_ctx, opus_out, (size_t) enc_bytes,
                            tc->opus_rtp_ts) != NGX_OK)
                {
                    return NGX_ERROR;
                }
                tc->opus_rtp_ts += NGX_WEBRTC_OPUS_FRAME_SAMPLES;
            }
        }
    }

    return NGX_OK;
}


ngx_webrtc_opus_to_aac_t *
ngx_webrtc_opus_to_aac_create(ngx_log_t *log)
{
    ngx_webrtc_opus_to_aac_t  *tc;
    const AVCodec             *codec;
    int                        err;

    tc = calloc(1, sizeof(ngx_webrtc_opus_to_aac_t));
    if (tc == NULL) {
        return NULL;
    }
    tc->log = log;

    tc->dec = opus_decoder_create(NGX_WEBRTC_OPUS_SR, NGX_WEBRTC_OPUS_CH, &err);
    if (tc->dec == NULL || err != OPUS_OK) {
        ngx_log_error(NGX_LOG_ERR, log, 0,
            "webrtc transcode: opus_decoder_create failed (%d)", err);
        goto failed;
    }

    codec = avcodec_find_encoder(AV_CODEC_ID_AAC);
    if (codec == NULL) {
        ngx_log_error(NGX_LOG_ERR, log, 0,
            "webrtc transcode: AAC encoder not found");
        goto failed;
    }

    tc->enc = avcodec_alloc_context3(codec);
    if (tc->enc == NULL) {
        goto failed;
    }

    tc->enc->sample_rate = NGX_WEBRTC_OPUS_SR;
    tc->enc->sample_fmt = AV_SAMPLE_FMT_FLTP;
    tc->enc->bit_rate = 128000;
    tc->enc->flags |= AV_CODEC_FLAG_GLOBAL_HEADER;
#if (LIBAVCODEC_VERSION_MAJOR >= 60)
    av_channel_layout_default(&tc->enc->ch_layout, NGX_WEBRTC_OPUS_CH);
#else
    tc->enc->channels = NGX_WEBRTC_OPUS_CH;
    tc->enc->channel_layout = AV_CH_LAYOUT_STEREO;
#endif

    if (avcodec_open2(tc->enc, codec, NULL) < 0) {
        ngx_log_error(NGX_LOG_ERR, log, 0,
            "webrtc transcode: failed to open AAC encoder");
        goto failed;
    }

    if (tc->enc->extradata && tc->enc->extradata_size > 0 &&
        (size_t) tc->enc->extradata_size <= sizeof(tc->asc))
    {
        ngx_memcpy(tc->asc, tc->enc->extradata, tc->enc->extradata_size);
        tc->asc_len = (size_t) tc->enc->extradata_size;
    } else {
        /* Fallback AAC-LC 48kHz stereo AudioSpecificConfig: 0x11 0x90 */
        tc->asc[0] = 0x11;
        tc->asc[1] = 0x90;
        tc->asc_len = 2;
    }

#if (LIBAVCODEC_VERSION_MAJOR >= 60)
    {
        AVChannelLayout  in_ch = AV_CHANNEL_LAYOUT_STEREO;
        if (swr_alloc_set_opts2(&tc->swr,
                &tc->enc->ch_layout, tc->enc->sample_fmt, tc->enc->sample_rate,
                &in_ch, AV_SAMPLE_FMT_S16, NGX_WEBRTC_OPUS_SR, 0, NULL) < 0 ||
            swr_init(tc->swr) < 0)
        {
            goto failed;
        }
    }
#else
    tc->swr = swr_alloc_set_opts(NULL,
        tc->enc->channel_layout, tc->enc->sample_fmt, tc->enc->sample_rate,
        AV_CH_LAYOUT_STEREO, AV_SAMPLE_FMT_S16, NGX_WEBRTC_OPUS_SR, 0, NULL);
    if (tc->swr == NULL || swr_init(tc->swr) < 0) {
        goto failed;
    }
#endif

    tc->frame = av_frame_alloc();
    tc->pkt = av_packet_alloc();
    if (tc->frame == NULL || tc->pkt == NULL) {
        goto failed;
    }

    tc->frame->nb_samples = tc->enc->frame_size ? tc->enc->frame_size : 1024;
    tc->frame->format = tc->enc->sample_fmt;
    tc->frame->sample_rate = tc->enc->sample_rate;
#if (LIBAVCODEC_VERSION_MAJOR >= 60)
    av_channel_layout_copy(&tc->frame->ch_layout, &tc->enc->ch_layout);
#else
    tc->frame->channel_layout = tc->enc->channel_layout;
    tc->frame->channels = tc->enc->channels;
#endif
    if (av_frame_get_buffer(tc->frame, 0) < 0) {
        goto failed;
    }

    return tc;

failed:
    ngx_webrtc_opus_to_aac_destroy(tc);
    return NULL;
}


void
ngx_webrtc_opus_to_aac_destroy(ngx_webrtc_opus_to_aac_t *tc)
{
    if (tc == NULL) {
        return;
    }

    if (tc->dec) {
        opus_decoder_destroy(tc->dec);
    }
    if (tc->swr) {
        swr_free(&tc->swr);
    }
    if (tc->frame) {
        av_frame_free(&tc->frame);
    }
    if (tc->pkt) {
        av_packet_free(&tc->pkt);
    }
    if (tc->enc) {
        avcodec_free_context(&tc->enc);
    }

    free(tc);
}


ngx_int_t
ngx_webrtc_opus_to_aac_process(ngx_webrtc_opus_to_aac_t *tc,
    const u_char *opus_data, size_t opus_len, uint32_t rtp_ts,
    ngx_webrtc_aac_emit_pt emit_cb, void *emit_ctx)
{
    int16_t   pcm_tmp[5760 * NGX_WEBRTC_OPUS_CH];
    int       nsamp;
    size_t    need;
    uint32_t  dts_ms;

    if (tc == NULL || opus_len == 0) {
        return NGX_OK;
    }

    if (!tc->ts_base_set) {
        tc->ts_base = rtp_ts;
        tc->last_rtp_ts = rtp_ts;
        tc->rtp_samples = 0;
        tc->ts_base_set = 1;
    } else {
        int32_t  delta = (int32_t) (rtp_ts - tc->last_rtp_ts);
        if (delta > 0 && delta < NGX_WEBRTC_OPUS_SR * 60) {
            tc->rtp_samples += (int64_t) delta;
        }
        tc->last_rtp_ts = rtp_ts;
        /* Resync encoder PTS after Opus DTX silence or packet-loss gaps (>200ms) */
        if (tc->rtp_samples > tc->pts_samples + (NGX_WEBRTC_OPUS_SR / 5)) {
            tc->pts_samples = tc->rtp_samples;
        }
    }

    dts_ms = (uint32_t) ((tc->rtp_samples * 1000LL) / NGX_WEBRTC_OPUS_SR);

    if (!tc->asc_emitted) {
        u_char  hdr[2 + 16];
        hdr[0] = 0xaf; /* AAC(10), 44kHz/48kHz(3), 16bit(1), stereo(1) */
        hdr[1] = 0x00; /* AAC sequence header */
        ngx_memcpy(hdr + 2, tc->asc, tc->asc_len);
        tc->asc_emitted = 1;
        if (emit_cb(emit_ctx, hdr, 2 + tc->asc_len, dts_ms, 1) != NGX_OK) {
            return NGX_ERROR;
        }
    }

    nsamp = opus_decode(tc->dec, opus_data, (opus_int32) opus_len,
                        pcm_tmp, 5760, 0);
    if (nsamp <= 0 || (size_t) nsamp > NGX_WEBRTC_PCM_FIFO_SAMPLES) {
        return NGX_OK;
    }

    if (tc->pcm_samples + (size_t) nsamp > NGX_WEBRTC_PCM_FIFO_SAMPLES) {
        tc->pcm_samples = 0;
    }

    ngx_memcpy(tc->pcm_fifo + tc->pcm_samples * NGX_WEBRTC_OPUS_CH,
               pcm_tmp, (size_t) nsamp * NGX_WEBRTC_OPUS_CH * sizeof(int16_t));
    tc->pcm_samples += (size_t) nsamp;

    need = (size_t) tc->frame->nb_samples;
    if (need == 0 || need > NGX_WEBRTC_PCM_FIFO_SAMPLES) {
        return NGX_ERROR;
    }
    while (tc->pcm_samples >= need) {
        const uint8_t  *in_ptr = (const uint8_t *) tc->pcm_fifo;

        if (av_frame_make_writable(tc->frame) < 0) {
            return NGX_ERROR;
        }

        swr_convert(tc->swr, tc->frame->data, (int) need,
                    &in_ptr, (int) need);

        tc->pcm_samples -= need;
        if (tc->pcm_samples > 0) {
            ngx_memmove(tc->pcm_fifo,
                tc->pcm_fifo + need * NGX_WEBRTC_OPUS_CH,
                tc->pcm_samples * NGX_WEBRTC_OPUS_CH * sizeof(int16_t));
        }

        tc->frame->pts = tc->pts_samples;
        tc->pts_samples += (int64_t) need;

        if (avcodec_send_frame(tc->enc, tc->frame) < 0) {
            continue;
        }

        while (avcodec_receive_packet(tc->enc, tc->pkt) == 0) {
            u_char  flv[2 + 4096];

            if (tc->pkt->size > 0 &&
                (size_t) tc->pkt->size + 2 <= sizeof(flv))
            {
                int64_t   pts = (tc->pkt->pts != AV_NOPTS_VALUE)
                    ? tc->pkt->pts : tc->rtp_samples;
                int64_t   out_ms = (pts > 0)
                    ? ((pts * 1000LL) / NGX_WEBRTC_OPUS_SR) : 0;
                uint32_t  out_dts = (uint32_t) out_ms;
                flv[0] = 0xaf; /* AAC stereo */
                flv[1] = 0x01; /* AAC raw */
                ngx_memcpy(flv + 2, tc->pkt->data, (size_t) tc->pkt->size);

                if (emit_cb(emit_ctx, flv, (size_t) tc->pkt->size + 2,
                            out_dts, 0) != NGX_OK)
                {
                    av_packet_unref(tc->pkt);
                    return NGX_ERROR;
                }
            }
            av_packet_unref(tc->pkt);
        }
    }

    return NGX_OK;
}

#else /* Compiled without libopus / libavcodec transcoding libraries */

ngx_webrtc_aac_to_opus_t *
ngx_webrtc_aac_to_opus_create(const u_char *asc, size_t asc_len,
    ngx_uint_t opus_complexity, ngx_uint_t opus_bitrate, ngx_log_t *log)
{
    ngx_log_error(NGX_LOG_WARN, log, 0,
        "webrtc transcode: compiled without libopus/libavcodec; "
        "AAC->Opus audio transcoding disabled");
    return NULL;
}

void
ngx_webrtc_aac_to_opus_destroy(ngx_webrtc_aac_to_opus_t *tc)
{
}

ngx_int_t
ngx_webrtc_aac_to_opus_process(ngx_webrtc_aac_to_opus_t *tc,
    const u_char *raw_aac, size_t raw_aac_len, uint32_t dts_ms,
    ngx_webrtc_opus_emit_pt emit_cb, void *emit_ctx)
{
    return NGX_OK;
}

ngx_webrtc_opus_to_aac_t *
ngx_webrtc_opus_to_aac_create(ngx_log_t *log)
{
    ngx_log_error(NGX_LOG_WARN, log, 0,
        "webrtc transcode: compiled without libopus/libavcodec; "
        "Opus->AAC audio transcoding disabled");
    return NULL;
}

void
ngx_webrtc_opus_to_aac_destroy(ngx_webrtc_opus_to_aac_t *tc)
{
}

ngx_int_t
ngx_webrtc_opus_to_aac_process(ngx_webrtc_opus_to_aac_t *tc,
    const u_char *opus_data, size_t opus_len, uint32_t rtp_ts,
    ngx_webrtc_aac_emit_pt emit_cb, void *emit_ctx)
{
    return NGX_OK;
}

#endif /* NGX_WEBRTC_HAVE_TRANSCODE */
