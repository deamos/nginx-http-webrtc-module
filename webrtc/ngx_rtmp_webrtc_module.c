/*
 * Copyright (C) nginx-http-webrtc-module contributors
 * Core RTMP <-> WebRTC bridge module (UDP listener, ICE-Lite/DTLS/SRTP,
 * bidirectional RTMP <-> WebRTC media pipeline)
 */

#include <ngx_config.h>
#include <ngx_core.h>
#include <ngx_http.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <ifaddrs.h>
#include <net/if.h>
#include "ngx_rtmp_webrtc_module.h"
#include "ngx_http_webrtc_module.h"
#include "ngx_http_flv_live_module.h"
#include "ngx_rtmp_amf.h"


static void *ngx_rtmp_webrtc_create_main_conf(ngx_conf_t *cf);
static char *ngx_rtmp_webrtc_init_main_conf(ngx_conf_t *cf, void *conf);
static void *ngx_rtmp_webrtc_create_app_conf(ngx_conf_t *cf);
static char *ngx_rtmp_webrtc_merge_app_conf(ngx_conf_t *cf,
    void *parent, void *child);
static char *ngx_rtmp_webrtc_set_candidate_ip(ngx_conf_t *cf,
    ngx_command_t *cmd, void *conf);
static char *ngx_rtmp_webrtc_set_stun_server(ngx_conf_t *cf,
    ngx_command_t *cmd, void *conf);
static ngx_int_t ngx_rtmp_webrtc_postconfiguration(ngx_conf_t *cf);

static void ngx_rtmp_webrtc_udp_recv(ngx_event_t *rev);
static void ngx_rtmp_webrtc_sweep_handler(ngx_event_t *ev);
static void ngx_rtmp_webrtc_stun_timer_handler(ngx_event_t *ev);
static void ngx_rtmp_webrtc_stun_send_probe(ngx_log_t *log,
    ngx_flag_t regen_txn);
static void ngx_rtmp_webrtc_dtls_timer_handler(ngx_event_t *ev);
static void ngx_rtmp_webrtc_pli_timer_handler(ngx_event_t *ev);
static ngx_int_t ngx_rtmp_webrtc_disconnect(ngx_rtmp_session_t *s,
    ngx_rtmp_header_t *h, ngx_chain_t *in);
static ngx_int_t ngx_rtmp_webrtc_publish(ngx_rtmp_session_t *s,
    ngx_rtmp_publish_t *v);
static ngx_int_t ngx_rtmp_webrtc_play(ngx_rtmp_session_t *s,
    ngx_rtmp_play_t *v);
static ngx_int_t ngx_rtmp_webrtc_close_stream(ngx_rtmp_session_t *s,
    ngx_rtmp_close_stream_t *v);
static void ngx_rtmp_webrtc_send_pli_to_pub(ngx_webrtc_session_t *pub_ws);

/* No-op live proc handler (actual WebRTC broadcast uses ngx_rtmp_webrtc_broadcast_av) */
static ngx_int_t ngx_rtmp_webrtc_proc_send(ngx_rtmp_session_t *s,
    ngx_chain_t *out, ngx_uint_t priority);
static ngx_chain_t *ngx_rtmp_webrtc_proc_meta(ngx_rtmp_session_t *s,
    ngx_chain_t *in);
static ngx_chain_t *ngx_rtmp_webrtc_proc_append(ngx_rtmp_session_t *s,
    ngx_rtmp_header_t *h, ngx_rtmp_header_t *lh, ngx_chain_t *in);
static void ngx_rtmp_webrtc_proc_free(ngx_rtmp_session_t *s, ngx_chain_t *in);

ngx_rtmp_live_proc_handler_t  ngx_rtmp_webrtc_proc_handler = {
    NULL,
    NULL,
    NULL,
    NULL,
    ngx_rtmp_webrtc_proc_send,
    ngx_rtmp_webrtc_proc_meta,
    ngx_rtmp_webrtc_proc_append,
    ngx_rtmp_webrtc_proc_free
};

static ngx_rtmp_publish_pt         next_publish;
static ngx_rtmp_play_pt            next_play;
static ngx_rtmp_close_stream_pt    next_close_stream;

#define NGX_WEBRTC_HASH_BUCKETS     1024
#define NGX_WEBRTC_HASH_MASK        (NGX_WEBRTC_HASH_BUCKETS - 1)
#define NGX_WEBRTC_UDP_BATCH        32
#define NGX_WEBRTC_UDP_RECV_BUDGET  256
#define NGX_WEBRTC_PLI_COALESCE_MS  500
#define NGX_WEBRTC_STUN_INIT_RTO_MS 500
#define NGX_WEBRTC_STUN_MAX_RETRIES 4

/* Batched UDP send buffer (stored in worker struct to avoid 49KB stack frames on musl/Alpine) */
typedef struct {
    ngx_uint_t               count;
    u_char                   bufs[NGX_WEBRTC_UDP_BATCH][NGX_WEBRTC_RTP_MAX_PACKET + 32];
#if defined(__linux__) && defined(MSG_DONTWAIT)
    struct iovec             iovs[NGX_WEBRTC_UDP_BATCH];
    struct mmsghdr           msgs[NGX_WEBRTC_UDP_BATCH];
#else
    ngx_webrtc_session_t    *subs[NGX_WEBRTC_UDP_BATCH];
    size_t                   lens[NGX_WEBRTC_UDP_BATCH];
#endif
} ngx_webrtc_send_batch_t;

/* Per-worker runtime state */
typedef struct {
    ngx_socket_t             udp_fd;
    ngx_connection_t        *udp_conn;
    in_port_t                udp_port;
    ngx_str_t                candidate_ip;
    u_char                   candidate_ip_buf[64];
    struct sockaddr_in       stun_addrs[NGX_WEBRTC_STUN_MAX_ADDRS];
    ngx_uint_t               stun_naddrs;
    ngx_uint_t               stun_addr_idx;
    ngx_str_t                stun_server;
    ngx_msec_t               stun_refresh;
    ngx_event_t              stun_evt;
    ngx_flag_t               stun_pending;
    ngx_uint_t               stun_retries;
    u_char                   stun_txn_id[12];
    ngx_flag_t               stun_mapped_valid;
    ngx_str_t                stun_mapped_ip;
    u_char                   stun_mapped_ip_buf[64];
    in_port_t                stun_mapped_port;
    ngx_webrtc_dtls_ctx_t    dtls_ctx;
    ngx_webrtc_session_t    *sessions;
    ngx_webrtc_session_t    *id_buckets[NGX_WEBRTC_HASH_BUCKETS];
    ngx_webrtc_session_t    *ufrag_buckets[NGX_WEBRTC_HASH_BUCKETS];
    ngx_webrtc_session_t    *peer_buckets[NGX_WEBRTC_HASH_BUCKETS];
    ngx_webrtc_send_batch_t  send_batch;
    u_char                  *flat_buf;
    ngx_event_t              sweep_evt;
    ngx_uint_t               session_count;
    ngx_uint_t               max_sessions;
    ngx_msec_t               timeout;
    ngx_flag_t               nack;
    ngx_uint_t               nack_buffer_size;
    ngx_flag_t               initialized;
} ngx_webrtc_worker_t;

static ngx_webrtc_worker_t   ngx_webrtc_worker;


static ngx_conf_enum_t  ngx_rtmp_webrtc_bframe_slots[] = {
    { ngx_string("warn"), NGX_WEBRTC_BFRAME_WARN },
    { ngx_string("pass"), NGX_WEBRTC_BFRAME_PASS },
    { ngx_string("drop"), NGX_WEBRTC_BFRAME_DROP },
    { ngx_null_string, 0 }
};


static ngx_command_t  ngx_rtmp_webrtc_commands[] = {

    { ngx_string("webrtc"),
      NGX_RTMP_MAIN_CONF|NGX_RTMP_SRV_CONF|NGX_RTMP_APP_CONF|NGX_CONF_TAKE1,
      ngx_conf_set_flag_slot,
      NGX_RTMP_APP_CONF_OFFSET,
      offsetof(ngx_rtmp_webrtc_app_conf_t, webrtc),
      NULL },

    { ngx_string("webrtc_udp_port"),
      NGX_RTMP_MAIN_CONF|NGX_CONF_TAKE1,
      ngx_conf_set_num_slot,
      NGX_RTMP_MAIN_CONF_OFFSET,
      offsetof(ngx_rtmp_webrtc_main_conf_t, udp_port),
      NULL },

    { ngx_string("webrtc_candidate_ip"),
      NGX_RTMP_MAIN_CONF|NGX_CONF_TAKE1,
      ngx_rtmp_webrtc_set_candidate_ip,
      NGX_RTMP_MAIN_CONF_OFFSET,
      0,
      NULL },

    { ngx_string("webrtc_stun_server"),
      NGX_RTMP_MAIN_CONF|NGX_CONF_TAKE1,
      ngx_rtmp_webrtc_set_stun_server,
      NGX_RTMP_MAIN_CONF_OFFSET,
      0,
      NULL },

    { ngx_string("webrtc_stun_refresh"),
      NGX_RTMP_MAIN_CONF|NGX_CONF_TAKE1,
      ngx_conf_set_msec_slot,
      NGX_RTMP_MAIN_CONF_OFFSET,
      offsetof(ngx_rtmp_webrtc_main_conf_t, stun_refresh),
      NULL },

    { ngx_string("webrtc_dtls_cert"),
      NGX_RTMP_MAIN_CONF|NGX_CONF_TAKE1,
      ngx_conf_set_str_slot,
      NGX_RTMP_MAIN_CONF_OFFSET,
      offsetof(ngx_rtmp_webrtc_main_conf_t, dtls_cert),
      NULL },

    { ngx_string("webrtc_dtls_key"),
      NGX_RTMP_MAIN_CONF|NGX_CONF_TAKE1,
      ngx_conf_set_str_slot,
      NGX_RTMP_MAIN_CONF_OFFSET,
      offsetof(ngx_rtmp_webrtc_main_conf_t, dtls_key),
      NULL },

    { ngx_string("webrtc_timeout"),
      NGX_RTMP_MAIN_CONF|NGX_CONF_TAKE1,
      ngx_conf_set_msec_slot,
      NGX_RTMP_MAIN_CONF_OFFSET,
      offsetof(ngx_rtmp_webrtc_main_conf_t, timeout),
      NULL },

    { ngx_string("webrtc_nack"),
      NGX_RTMP_MAIN_CONF|NGX_CONF_TAKE1,
      ngx_conf_set_flag_slot,
      NGX_RTMP_MAIN_CONF_OFFSET,
      offsetof(ngx_rtmp_webrtc_main_conf_t, nack),
      NULL },

    { ngx_string("webrtc_nack_buffer_size"),
      NGX_RTMP_MAIN_CONF|NGX_CONF_TAKE1,
      ngx_conf_set_num_slot,
      NGX_RTMP_MAIN_CONF_OFFSET,
      offsetof(ngx_rtmp_webrtc_main_conf_t, nack_buffer_size),
      NULL },

    { ngx_string("webrtc_max_sessions"),
      NGX_RTMP_MAIN_CONF|NGX_CONF_TAKE1,
      ngx_conf_set_num_slot,
      NGX_RTMP_MAIN_CONF_OFFSET,
      offsetof(ngx_rtmp_webrtc_main_conf_t, max_sessions),
      NULL },

    { ngx_string("webrtc_audio_transcode"),
      NGX_RTMP_MAIN_CONF|NGX_RTMP_SRV_CONF|NGX_RTMP_APP_CONF|NGX_CONF_TAKE1,
      ngx_conf_set_flag_slot,
      NGX_RTMP_APP_CONF_OFFSET,
      offsetof(ngx_rtmp_webrtc_app_conf_t, audio_transcode),
      NULL },

    { ngx_string("webrtc_opus_complexity"),
      NGX_RTMP_MAIN_CONF|NGX_RTMP_SRV_CONF|NGX_RTMP_APP_CONF|NGX_CONF_TAKE1,
      ngx_conf_set_num_slot,
      NGX_RTMP_APP_CONF_OFFSET,
      offsetof(ngx_rtmp_webrtc_app_conf_t, opus_complexity),
      NULL },

    { ngx_string("webrtc_opus_bitrate"),
      NGX_RTMP_MAIN_CONF|NGX_RTMP_SRV_CONF|NGX_RTMP_APP_CONF|NGX_CONF_TAKE1,
      ngx_conf_set_num_slot,
      NGX_RTMP_APP_CONF_OFFSET,
      offsetof(ngx_rtmp_webrtc_app_conf_t, opus_bitrate),
      NULL },

    { ngx_string("webrtc_bframe_mode"),
      NGX_RTMP_MAIN_CONF|NGX_RTMP_SRV_CONF|NGX_RTMP_APP_CONF|NGX_CONF_TAKE1,
      ngx_conf_set_enum_slot,
      NGX_RTMP_APP_CONF_OFFSET,
      offsetof(ngx_rtmp_webrtc_app_conf_t, bframe_mode),
      &ngx_rtmp_webrtc_bframe_slots },

    { ngx_string("webrtc_wait_key"),
      NGX_RTMP_MAIN_CONF|NGX_RTMP_SRV_CONF|NGX_RTMP_APP_CONF|NGX_CONF_TAKE1,
      ngx_conf_set_flag_slot,
      NGX_RTMP_APP_CONF_OFFSET,
      offsetof(ngx_rtmp_webrtc_app_conf_t, wait_key),
      NULL },

    { ngx_string("webrtc_gop_cache"),
      NGX_RTMP_MAIN_CONF|NGX_RTMP_SRV_CONF|NGX_RTMP_APP_CONF|NGX_CONF_TAKE1,
      ngx_conf_set_flag_slot,
      NGX_RTMP_APP_CONF_OFFSET,
      offsetof(ngx_rtmp_webrtc_app_conf_t, gop_cache),
      NULL },

    { ngx_string("webrtc_keyframe_interval"),
      NGX_RTMP_MAIN_CONF|NGX_RTMP_SRV_CONF|NGX_RTMP_APP_CONF|NGX_CONF_TAKE1,
      ngx_conf_set_msec_slot,
      NGX_RTMP_APP_CONF_OFFSET,
      offsetof(ngx_rtmp_webrtc_app_conf_t, keyframe_interval),
      NULL },

    ngx_null_command
};


static ngx_rtmp_module_t  ngx_rtmp_webrtc_module_ctx = {
    NULL,                                   /* preconfiguration */
    ngx_rtmp_webrtc_postconfiguration,      /* postconfiguration */
    ngx_rtmp_webrtc_create_main_conf,       /* create main configuration */
    ngx_rtmp_webrtc_init_main_conf,         /* init main configuration */
    NULL,                                   /* create server configuration */
    NULL,                                   /* merge server configuration */
    ngx_rtmp_webrtc_create_app_conf,        /* create app configuration */
    ngx_rtmp_webrtc_merge_app_conf          /* merge app configuration */
};


ngx_module_t  ngx_rtmp_webrtc_module = {
    NGX_MODULE_V1,
    &ngx_rtmp_webrtc_module_ctx,
    ngx_rtmp_webrtc_commands,
    NGX_RTMP_MODULE,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL,
    NGX_MODULE_V1_PADDING
};


static ngx_int_t
ngx_rtmp_webrtc_proc_send(ngx_rtmp_session_t *s, ngx_chain_t *out,
    ngx_uint_t priority)
{
    return NGX_OK;
}


static ngx_chain_t *
ngx_rtmp_webrtc_proc_meta(ngx_rtmp_session_t *s, ngx_chain_t *in)
{
    return NULL;
}


static ngx_chain_t *
ngx_rtmp_webrtc_proc_append(ngx_rtmp_session_t *s, ngx_rtmp_header_t *h,
    ngx_rtmp_header_t *lh, ngx_chain_t *in)
{
    return NULL;
}


static void
ngx_rtmp_webrtc_proc_free(ngx_rtmp_session_t *s, ngx_chain_t *in)
{
}


static void *
ngx_rtmp_webrtc_create_main_conf(ngx_conf_t *cf)
{
    ngx_rtmp_webrtc_main_conf_t  *wmcf;

    wmcf = ngx_pcalloc(cf->pool, sizeof(ngx_rtmp_webrtc_main_conf_t));
    if (wmcf == NULL) {
        return NULL;
    }

    wmcf->udp_port = NGX_CONF_UNSET_UINT;
    wmcf->stun_refresh = NGX_CONF_UNSET_MSEC;
    wmcf->timeout = NGX_CONF_UNSET_MSEC;
    wmcf->nack = NGX_CONF_UNSET;
    wmcf->nack_buffer_size = NGX_CONF_UNSET_UINT;
    wmcf->max_sessions = NGX_CONF_UNSET_UINT;

    return wmcf;
}


static char *
ngx_rtmp_webrtc_init_main_conf(ngx_conf_t *cf, void *conf)
{
    ngx_rtmp_webrtc_main_conf_t  *wmcf = conf;

    ngx_conf_init_uint_value(wmcf->udp_port, 8000);
    ngx_conf_init_msec_value(wmcf->stun_refresh, 60000);
    if (wmcf->stun_refresh > 0 && wmcf->stun_refresh < 1000) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
            "webrtc_stun_refresh must be 0 or at least 1s");
        return NGX_CONF_ERROR;
    }
    ngx_conf_init_msec_value(wmcf->timeout, 15000);
    ngx_conf_init_value(wmcf->nack, 1);
    ngx_conf_init_uint_value(wmcf->nack_buffer_size, 512);
    ngx_conf_init_uint_value(wmcf->max_sessions, 256);

    return NGX_CONF_OK;
}


static char *
ngx_rtmp_webrtc_set_candidate_ip(ngx_conf_t *cf, ngx_command_t *cmd,
    void *conf)
{
    ngx_rtmp_webrtc_main_conf_t  *wmcf = conf;
    ngx_str_t                    *value, *val;
    struct in_addr                in4;
    ngx_url_t                     u;
    ngx_uint_t                    i;
    char                          host_buf[256];
    char                          ip_buf[64];

    if (wmcf->candidate_ip.data != NULL) {
        return "is duplicate";
    }

    value = cf->args->elts;
    val = &value[1];

    if (val->len == 0) {
        return "invalid empty value";
    }

    if (val->len == 4 &&
        ngx_strncasecmp(val->data, (u_char *) "auto", 4) == 0)
    {
        wmcf->candidate_ip = *val;
        wmcf->candidate_ip_explicit = 0;
        return NGX_CONF_OK;
    }

    if (val->len >= sizeof(host_buf)) {
        return "hostname is too long";
    }

    ngx_memcpy(host_buf, val->data, val->len);
    host_buf[val->len] = '\0';

    if (inet_pton(AF_INET, host_buf, &in4) == 1) {
        wmcf->candidate_ip = *val;
        wmcf->candidate_ip_explicit = 1;
        return NGX_CONF_OK;
    }

    if (ngx_strlchr(val->data, val->data + val->len, ':') != NULL ||
        ngx_strlchr(val->data, val->data + val->len, '/') != NULL)
    {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
            "webrtc_candidate_ip \"%V\": must be \"auto\", an IPv4 address, "
            "or a hostname without scheme or port", val);
        return NGX_CONF_ERROR;
    }

    ngx_memzero(&u, sizeof(u));
    u.url = *val;
    u.no_port = 1;
    u.no_resolve = 0;

    if (ngx_parse_url(cf->pool, &u) != NGX_OK) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
            "webrtc_candidate_ip \"%V\": %s",
            val, u.err ? u.err : "failed to resolve host");
        return NGX_CONF_ERROR;
    }

    for (i = 0; i < u.naddrs; i++) {
        if (u.addrs[i].sockaddr->sa_family == AF_INET) {
            struct sockaddr_in  *sin =
                (struct sockaddr_in *) u.addrs[i].sockaddr;
            size_t               iplen;
            u_char              *p;

            if (inet_ntop(AF_INET, &sin->sin_addr, ip_buf, sizeof(ip_buf))
                == NULL)
            {
                return NGX_CONF_ERROR;
            }

            iplen = ngx_strlen(ip_buf);
            p = ngx_pnalloc(cf->pool, iplen + 1);
            if (p == NULL) {
                return NGX_CONF_ERROR;
            }
            ngx_memcpy(p, ip_buf, iplen + 1);

            wmcf->candidate_ip.data = p;
            wmcf->candidate_ip.len = iplen;
            wmcf->candidate_ip_explicit = 1;

            ngx_conf_log_error(NGX_LOG_NOTICE, cf, 0,
                "webrtc_candidate_ip: resolved \"%V\" to %V",
                val, &wmcf->candidate_ip);
            return NGX_CONF_OK;
        }
    }

    ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
        "webrtc_candidate_ip \"%V\": no IPv4 address resolved", val);
    return NGX_CONF_ERROR;
}


static char *
ngx_rtmp_webrtc_set_stun_server(ngx_conf_t *cf, ngx_command_t *cmd,
    void *conf)
{
    ngx_rtmp_webrtc_main_conf_t  *wmcf = conf;
    ngx_str_t                    *value, *val, target;
    ngx_url_t                     u;
    ngx_uint_t                    i;

    if (wmcf->stun_server.data != NULL) {
        return "is duplicate";
    }

    value = cf->args->elts;
    val = &value[1];

    if (val->len == 0) {
        return "invalid empty value";
    }

    if (val->len == 3 &&
        ngx_strncasecmp(val->data, (u_char *) "off", 3) == 0)
    {
        wmcf->stun_server = *val;
        wmcf->stun_naddrs = 0;
        return NGX_CONF_OK;
    }

    target = *val;
    if (target.len >= 5 &&
        ngx_strncasecmp(target.data, (u_char *) "stun:", 5) == 0)
    {
        target.data += 5;
        target.len -= 5;
    } else if ((target.len >= 6 &&
                ngx_strncasecmp(target.data, (u_char *) "stuns:", 6) == 0) ||
               (target.len >= 5 &&
                ngx_strncasecmp(target.data, (u_char *) "turn:", 5) == 0) ||
               (target.len >= 6 &&
                ngx_strncasecmp(target.data, (u_char *) "turns:", 6) == 0))
    {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
            "webrtc_stun_server \"%V\": only UDP stun: servers are supported",
            val);
        return NGX_CONF_ERROR;
    }

    if (target.len == 0) {
        return "missing STUN server host";
    }

    if (ngx_strlchr(target.data, target.data + target.len, '/') != NULL) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
            "webrtc_stun_server \"%V\": must not contain a URI path", val);
        return NGX_CONF_ERROR;
    }

    ngx_memzero(&u, sizeof(u));
    u.url = target;
    u.default_port = 3478;
    u.no_resolve = 0;

    if (ngx_parse_url(cf->pool, &u) != NGX_OK) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
            "webrtc_stun_server \"%V\": %s",
            val, u.err ? u.err : "failed to parse or resolve host");
        return NGX_CONF_ERROR;
    }

    wmcf->stun_naddrs = 0;
    for (i = 0; i < u.naddrs && wmcf->stun_naddrs < NGX_WEBRTC_STUN_MAX_ADDRS;
         i++)
    {
        if (u.addrs[i].sockaddr->sa_family == AF_INET) {
            wmcf->stun_addrs[wmcf->stun_naddrs++] =
                *(struct sockaddr_in *) u.addrs[i].sockaddr;
        }
    }

    if (wmcf->stun_naddrs == 0) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
            "webrtc_stun_server \"%V\": no IPv4 address resolved", val);
        return NGX_CONF_ERROR;
    }

    wmcf->stun_server = *val;
    return NGX_CONF_OK;
}


static void *
ngx_rtmp_webrtc_create_app_conf(ngx_conf_t *cf)
{
    ngx_rtmp_webrtc_app_conf_t  *wacf;

    wacf = ngx_pcalloc(cf->pool, sizeof(ngx_rtmp_webrtc_app_conf_t));
    if (wacf == NULL) {
        return NULL;
    }

    wacf->webrtc = NGX_CONF_UNSET;
    wacf->audio_transcode = NGX_CONF_UNSET;
    wacf->opus_complexity = NGX_CONF_UNSET_UINT;
    wacf->opus_bitrate = NGX_CONF_UNSET_UINT;
    wacf->bframe_mode = NGX_CONF_UNSET_UINT;
    wacf->wait_key = NGX_CONF_UNSET;
    wacf->gop_cache = NGX_CONF_UNSET;
    wacf->keyframe_interval = NGX_CONF_UNSET_MSEC;

    return wacf;
}


static char *
ngx_rtmp_webrtc_merge_app_conf(ngx_conf_t *cf, void *parent, void *child)
{
    ngx_rtmp_webrtc_app_conf_t   *prev = parent;
    ngx_rtmp_webrtc_app_conf_t   *conf = child;
    ngx_rtmp_webrtc_main_conf_t  *wmcf;

    ngx_conf_merge_value(conf->webrtc, prev->webrtc, 0);
    ngx_conf_merge_value(conf->audio_transcode, prev->audio_transcode, 1);
    ngx_conf_merge_uint_value(conf->opus_complexity, prev->opus_complexity, 5);
    ngx_conf_merge_uint_value(conf->opus_bitrate, prev->opus_bitrate, 96000);
    ngx_conf_merge_uint_value(conf->bframe_mode, prev->bframe_mode,
                              NGX_WEBRTC_BFRAME_WARN);
    ngx_conf_merge_value(conf->wait_key, prev->wait_key, 1);
    ngx_conf_merge_value(conf->gop_cache, prev->gop_cache, 0);
    ngx_conf_merge_msec_value(conf->keyframe_interval, prev->keyframe_interval,
                              2000);

    if (conf->opus_complexity > 10) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
            "webrtc_opus_complexity must be between 0 and 10");
        return NGX_CONF_ERROR;
    }

    if (conf->opus_bitrate < 6000 || conf->opus_bitrate > 510000) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
            "webrtc_opus_bitrate must be between 6000 and 510000");
        return NGX_CONF_ERROR;
    }

    if (conf->webrtc) {
        wmcf = ngx_rtmp_conf_get_module_main_conf(cf, ngx_rtmp_webrtc_module);
        if (wmcf) {
            wmcf->any_enabled = 1;
        }
    }

    return NGX_CONF_OK;
}


static ngx_int_t
ngx_rtmp_webrtc_postconfiguration(ngx_conf_t *cf)
{
    ngx_rtmp_core_main_conf_t  *cmcf;
    ngx_rtmp_handler_pt        *h;

    cmcf = ngx_rtmp_conf_get_module_main_conf(cf, ngx_rtmp_core_module);
    if (cmcf == NULL) {
        return NGX_OK;
    }

    h = ngx_array_push(&cmcf->events[NGX_RTMP_DISCONNECT]);
    if (h == NULL) {
        return NGX_ERROR;
    }
    *h = ngx_rtmp_webrtc_disconnect;

    next_publish = ngx_rtmp_publish;
    ngx_rtmp_publish = ngx_rtmp_webrtc_publish;

    next_play = ngx_rtmp_play;
    ngx_rtmp_play = ngx_rtmp_webrtc_play;

    next_close_stream = ngx_rtmp_close_stream;
    ngx_rtmp_close_stream = ngx_rtmp_webrtc_close_stream;

    return NGX_OK;
}


static void
ngx_rtmp_webrtc_detect_ip(u_char *buf, size_t buf_size, size_t *out_len)
{
    struct ifaddrs  *ifaddr = NULL, *ifa;
    u_char          *p;

    if (getifaddrs(&ifaddr) == 0) {
        for (ifa = ifaddr; ifa != NULL; ifa = ifa->ifa_next) {
            if (ifa->ifa_addr == NULL ||
                ifa->ifa_addr->sa_family != AF_INET ||
                (ifa->ifa_flags & IFF_LOOPBACK) ||
                !(ifa->ifa_flags & IFF_UP))
            {
                continue;
            }

            {
                struct sockaddr_in  *sin = (struct sockaddr_in *) ifa->ifa_addr;
                if (inet_ntop(AF_INET, &sin->sin_addr, (char *) buf,
                              (socklen_t) buf_size) != NULL)
                {
                    *out_len = ngx_strlen(buf);
                    freeifaddrs(ifaddr);
                    return;
                }
            }
        }
        freeifaddrs(ifaddr);
    }

    p = ngx_cpymem(buf, "127.0.0.1", sizeof("127.0.0.1") - 1);
    *p = '\0';
    *out_len = (size_t) (p - buf);
}


ngx_int_t
ngx_rtmp_webrtc_worker_init(ngx_cycle_t *cycle)
{
    ngx_rtmp_webrtc_main_conf_t  *wmcf;
    struct sockaddr_in            sin;
    ngx_socket_t                  fd;
    ngx_connection_t             *c;
    int                           reuse = 1, rcvbuf = 4 * 1024 * 1024;
    in_port_t                     port;

    ngx_memzero(&ngx_webrtc_worker, sizeof(ngx_webrtc_worker));
    ngx_webrtc_worker.udp_fd = NGX_INVALID_FILE;

    if (ngx_process != NGX_PROCESS_WORKER &&
        ngx_process != NGX_PROCESS_SINGLE)
    {
        return NGX_OK;
    }

    wmcf = ngx_rtmp_cycle_get_module_main_conf(cycle, ngx_rtmp_webrtc_module);
    if (wmcf == NULL || !wmcf->any_enabled) {
        return NGX_OK;
    }

    if (ngx_webrtc_srtp_global_init(cycle->log) != NGX_OK) {
        return NGX_ERROR;
    }

    if (ngx_webrtc_dtls_ctx_init(&ngx_webrtc_worker.dtls_ctx,
            &wmcf->dtls_cert, &wmcf->dtls_key, cycle->log) != NGX_OK)
    {
        return NGX_ERROR;
    }

    port = (in_port_t) (wmcf->udp_port + ngx_worker);

    fd = ngx_socket(AF_INET, SOCK_DGRAM, 0);
    if (fd == (ngx_socket_t) -1) {
        ngx_log_error(NGX_LOG_ERR, cycle->log, ngx_socket_errno,
            "webrtc: socket(SOCK_DGRAM) failed");
        return NGX_ERROR;
    }

    (void) setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse));
    {
        static const int  buf_sizes[] = { 16 * 1024 * 1024, 8 * 1024 * 1024,
                                          4 * 1024 * 1024 };
        ngx_uint_t        bi;
        for (bi = 0; bi < 3; bi++) {
            rcvbuf = buf_sizes[bi];
            if (setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof(rcvbuf)) == 0) {
                break;
            }
        }
        for (bi = 0; bi < 3; bi++) {
            rcvbuf = buf_sizes[bi];
            if (setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &rcvbuf, sizeof(rcvbuf)) == 0) {
                break;
            }
        }
    }

    if (ngx_nonblocking(fd) == -1) {
        ngx_log_error(NGX_LOG_ERR, cycle->log, ngx_socket_errno,
            "webrtc: ngx_nonblocking() failed");
        ngx_close_socket(fd);
        return NGX_ERROR;
    }

    ngx_memzero(&sin, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = htonl(INADDR_ANY);
    sin.sin_port = htons(port);

    if (bind(fd, (struct sockaddr *) &sin, sizeof(sin)) == -1) {
        ngx_log_error(NGX_LOG_ERR, cycle->log, ngx_socket_errno,
            "webrtc: bind(UDP :%ui) failed", (ngx_uint_t) port);
        ngx_close_socket(fd);
        return NGX_ERROR;
    }

    c = ngx_get_connection(fd, cycle->log);
    if (c == NULL) {
        ngx_close_socket(fd);
        return NGX_ERROR;
    }

    c->type = SOCK_DGRAM;
    c->log = cycle->log;
    c->read->log = cycle->log;
    c->write->log = cycle->log;
    c->read->handler = ngx_rtmp_webrtc_udp_recv;

    if (ngx_add_event(c->read, NGX_READ_EVENT, 0) != NGX_OK) {
        ngx_free_connection(c);
        ngx_close_socket(fd);
        return NGX_ERROR;
    }

    ngx_webrtc_worker.udp_fd = fd;
    ngx_webrtc_worker.udp_conn = c;
    ngx_webrtc_worker.udp_port = port;
    ngx_webrtc_worker.timeout = wmcf->timeout;
    ngx_webrtc_worker.nack = wmcf->nack;
    ngx_webrtc_worker.nack_buffer_size = wmcf->nack_buffer_size;
    ngx_webrtc_worker.max_sessions = wmcf->max_sessions;

    if (wmcf->candidate_ip_explicit) {
        ngx_webrtc_worker.candidate_ip = wmcf->candidate_ip;
        if (wmcf->stun_naddrs > 0) {
            ngx_log_error(NGX_LOG_NOTICE, cycle->log, 0,
                "webrtc: explicit webrtc_candidate_ip %V overrides "
                "webrtc_stun_server \"%V\"",
                &wmcf->candidate_ip, &wmcf->stun_server);
        }
    } else {
        ngx_rtmp_webrtc_detect_ip(ngx_webrtc_worker.candidate_ip_buf,
            sizeof(ngx_webrtc_worker.candidate_ip_buf),
            &ngx_webrtc_worker.candidate_ip.len);
        ngx_webrtc_worker.candidate_ip.data = ngx_webrtc_worker.candidate_ip_buf;

        if (wmcf->stun_naddrs > 0) {
            ngx_memcpy(ngx_webrtc_worker.stun_addrs, wmcf->stun_addrs,
                       wmcf->stun_naddrs * sizeof(struct sockaddr_in));
            ngx_webrtc_worker.stun_naddrs = wmcf->stun_naddrs;
            ngx_webrtc_worker.stun_addr_idx = 0;
            ngx_webrtc_worker.stun_server = wmcf->stun_server;
            ngx_webrtc_worker.stun_refresh = wmcf->stun_refresh;
            ngx_webrtc_worker.stun_evt.log = cycle->log;
            ngx_webrtc_worker.stun_evt.handler =
                ngx_rtmp_webrtc_stun_timer_handler;
            ngx_webrtc_worker.stun_evt.cancelable = 1;
        }
    }

    ngx_webrtc_worker.sweep_evt.log = cycle->log;
    ngx_webrtc_worker.sweep_evt.handler = ngx_rtmp_webrtc_sweep_handler;
    ngx_webrtc_worker.sweep_evt.cancelable = 1;
    ngx_add_timer(&ngx_webrtc_worker.sweep_evt, 2000);

#if defined(__linux__) && defined(MSG_DONTWAIT)
    {
        ngx_uint_t  bi;
        for (bi = 0; bi < NGX_WEBRTC_UDP_BATCH; bi++) {
            ngx_webrtc_worker.send_batch.msgs[bi].msg_hdr.msg_iov =
                &ngx_webrtc_worker.send_batch.iovs[bi];
            ngx_webrtc_worker.send_batch.msgs[bi].msg_hdr.msg_iovlen = 1;
        }
    }
#endif

    ngx_webrtc_worker.initialized = 1;

    if (ngx_webrtc_worker.stun_naddrs > 0) {
        ngx_rtmp_webrtc_stun_send_probe(cycle->log, 1);
    }

    ngx_log_error(NGX_LOG_NOTICE, cycle->log, 0,
        "webrtc: worker %ui listening on UDP :%ui (candidate=%V)",
        ngx_worker, (ngx_uint_t) port, &ngx_webrtc_worker.candidate_ip);

    return NGX_OK;
}


void
ngx_rtmp_webrtc_worker_exit(ngx_cycle_t *cycle)
{
    if (!ngx_webrtc_worker.initialized) {
        return;
    }

    if (ngx_webrtc_worker.stun_evt.timer_set) {
        ngx_del_timer(&ngx_webrtc_worker.stun_evt);
    }

    if (ngx_webrtc_worker.sweep_evt.timer_set) {
        ngx_del_timer(&ngx_webrtc_worker.sweep_evt);
    }

    if (ngx_webrtc_worker.udp_conn) {
        ngx_close_connection(ngx_webrtc_worker.udp_conn);
        ngx_webrtc_worker.udp_conn = NULL;
        ngx_webrtc_worker.udp_fd = NGX_INVALID_FILE;
    }

    if (ngx_webrtc_worker.flat_buf) {
        ngx_free(ngx_webrtc_worker.flat_buf);
        ngx_webrtc_worker.flat_buf = NULL;
    }

    ngx_webrtc_dtls_ctx_destroy(&ngx_webrtc_worker.dtls_ctx);
    ngx_webrtc_srtp_global_shutdown();
    ngx_webrtc_worker.initialized = 0;
}


/* ===== Random token & auth helpers ===== */

static ngx_int_t
ngx_webrtc_gen_alnum(u_char *dst, size_t len)
{
    static const char  chars[] =
        "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    u_char             rnd[64];
    size_t             i;

    if (len == 0 || len >= sizeof(rnd)) {
        return NGX_ERROR;
    }
    if (RAND_bytes(rnd, (int) len) != 1) {
        return NGX_ERROR;
    }
    for (i = 0; i < len; i++) {
        dst[i] = (u_char) chars[rnd[i] % (sizeof(chars) - 1)];
    }
    dst[len] = '\0';
    return NGX_OK;
}


static ngx_int_t
ngx_webrtc_rand_u32(uint32_t *out)
{
    uint32_t  v = 0;

    if (RAND_bytes((unsigned char *) &v, sizeof(v)) != 1) {
        return NGX_ERROR;
    }
    *out = v ? v : 0x12345678U;
    return NGX_OK;
}


static ngx_int_t
ngx_webrtc_hash_auth(ngx_str_t *auth, u_char out[32])
{
    unsigned int  dlen = 0;

    if (EVP_Digest(auth->data, auth->len, out, &dlen, EVP_sha256(), NULL) != 1
        || dlen != 32)
    {
        return NGX_ERROR;
    }

    return NGX_OK;
}


static ngx_flag_t
ngx_webrtc_addr_ip_eq(const struct sockaddr *a, const struct sockaddr *b)
{
    if (a == NULL || b == NULL || a->sa_family != b->sa_family) {
        return 0;
    }

    if (a->sa_family == AF_INET) {
        const struct sockaddr_in *sa = (const struct sockaddr_in *) a;
        const struct sockaddr_in *sb = (const struct sockaddr_in *) b;
        return sa->sin_addr.s_addr == sb->sin_addr.s_addr;
    }
#if (NGX_HAVE_INET6)
    if (a->sa_family == AF_INET6) {
        const struct sockaddr_in6 *sa6 = (const struct sockaddr_in6 *) a;
        const struct sockaddr_in6 *sb6 = (const struct sockaddr_in6 *) b;
        return ngx_memcmp(&sa6->sin6_addr, &sb6->sin6_addr, 16) == 0;
    }
#endif
    return 0;
}


ngx_flag_t
ngx_rtmp_webrtc_is_at_capacity(void)
{
    if (!ngx_webrtc_worker.initialized) {
        return 0;
    }

    if (ngx_webrtc_worker.max_sessions > 0 &&
        ngx_webrtc_worker.session_count >= ngx_webrtc_worker.max_sessions)
    {
        return 1;
    }

    return 0;
}


ngx_int_t
ngx_rtmp_webrtc_check_session_access(ngx_webrtc_session_t *ws,
    ngx_http_request_t *r)
{
    u_char  req_hash[32];

    if (ws == NULL || r == NULL) {
        return NGX_ERROR;
    }

    if (ws->has_auth) {
        if (r->headers_in.authorization == NULL ||
            ngx_webrtc_hash_auth(&r->headers_in.authorization->value,
                                 req_hash) != NGX_OK ||
            CRYPTO_memcmp(req_hash, ws->auth_hash, 32) != 0)
        {
            return NGX_DECLINED;
        }
        return NGX_OK;
    }

    if (ws->dummy_conn == NULL ||
        !ngx_webrtc_addr_ip_eq(ws->dummy_conn->sockaddr,
                               r->connection->sockaddr))
    {
        return NGX_ERROR;
    }

    return NGX_OK;
}


/* ===== UDP send helper ===== */

static ngx_int_t
ngx_rtmp_webrtc_udp_send(ngx_webrtc_session_t *ws, const u_char *buf,
    size_t len)
{
    ssize_t  n;

    if (!ws->peer_addr_set || ngx_webrtc_worker.udp_fd == NGX_INVALID_FILE) {
        return NGX_ERROR;
    }

    n = sendto(ngx_webrtc_worker.udp_fd, buf, len, 0,
               (struct sockaddr *) &ws->peer_addr, ws->peer_addrlen);
    if (n < 0) {
        if (ngx_socket_errno == NGX_EAGAIN) {
            return NGX_OK;
        }
        return NGX_ERROR;
    }

    ws->bytes_sent += (uint64_t) n;
    return NGX_OK;
}


static ngx_int_t
ngx_rtmp_webrtc_dtls_send_cb(void *data, const u_char *buf, size_t len)
{
    return ngx_rtmp_webrtc_udp_send((ngx_webrtc_session_t *) data, buf, len);
}


/* ===== O(1) Session Registry Hash Tables ===== */

static ngx_uint_t
ngx_webrtc_hash_bytes(const u_char *data, size_t len)
{
    uint32_t  h = 2166136261U;
    size_t    i;

    for (i = 0; i < len; i++) {
        h ^= data[i];
        h *= 16777619U;
    }

    return (ngx_uint_t) (h & NGX_WEBRTC_HASH_MASK);
}


static ngx_uint_t
ngx_webrtc_hash_sockaddr(const struct sockaddr *a)
{
    if (a->sa_family == AF_INET) {
        const struct sockaddr_in  *sa = (const struct sockaddr_in *) a;
        uint32_t  h = (uint32_t) sa->sin_addr.s_addr ^
                      ((uint32_t) sa->sin_port * 2654435761U);
        h ^= h >> 16;
        return (ngx_uint_t) (h & NGX_WEBRTC_HASH_MASK);
    }
#if (NGX_HAVE_INET6)
    if (a->sa_family == AF_INET6) {
        const struct sockaddr_in6  *sa6 = (const struct sockaddr_in6 *) a;
        ngx_uint_t  h = ngx_webrtc_hash_bytes(
            (const u_char *) &sa6->sin6_addr, 16);
        return (h ^ (ngx_uint_t) sa6->sin6_port) & NGX_WEBRTC_HASH_MASK;
    }
#endif
    return 0;
}


static ngx_flag_t
ngx_webrtc_sockaddr_eq(const struct sockaddr *a, const struct sockaddr *b)
{
    if (a->sa_family != b->sa_family) {
        return 0;
    }

    if (a->sa_family == AF_INET) {
        const struct sockaddr_in *sa = (const struct sockaddr_in *) a;
        const struct sockaddr_in *sb = (const struct sockaddr_in *) b;
        return sa->sin_port == sb->sin_port &&
               sa->sin_addr.s_addr == sb->sin_addr.s_addr;
    }
#if (NGX_HAVE_INET6)
    if (a->sa_family == AF_INET6) {
        const struct sockaddr_in6 *sa6 = (const struct sockaddr_in6 *) a;
        const struct sockaddr_in6 *sb6 = (const struct sockaddr_in6 *) b;
        return sa6->sin6_port == sb6->sin6_port &&
               ngx_memcmp(&sa6->sin6_addr, &sb6->sin6_addr, 16) == 0;
    }
#endif
    return 0;
}


static void
ngx_rtmp_webrtc_link_session(ngx_webrtc_session_t *ws)
{
    ngx_uint_t  ib = ngx_webrtc_hash_bytes(ws->id, ws->id_len);
    ngx_uint_t  ub = ngx_webrtc_hash_bytes(ws->local_ufrag, ws->local_ufrag_len);

    ws->next = ngx_webrtc_worker.sessions;
    ws->prev = &ngx_webrtc_worker.sessions;
    if (ngx_webrtc_worker.sessions) {
        ngx_webrtc_worker.sessions->prev = &ws->next;
    }
    ngx_webrtc_worker.sessions = ws;

    ws->id_next = ngx_webrtc_worker.id_buckets[ib];
    ws->id_prev = &ngx_webrtc_worker.id_buckets[ib];
    if (ws->id_next) {
        ws->id_next->id_prev = &ws->id_next;
    }
    ngx_webrtc_worker.id_buckets[ib] = ws;

    ws->ufrag_next = ngx_webrtc_worker.ufrag_buckets[ub];
    ws->ufrag_prev = &ngx_webrtc_worker.ufrag_buckets[ub];
    if (ws->ufrag_next) {
        ws->ufrag_next->ufrag_prev = &ws->ufrag_next;
    }
    ngx_webrtc_worker.ufrag_buckets[ub] = ws;

    ngx_webrtc_worker.session_count++;
}


static void
ngx_rtmp_webrtc_update_peer_addr(ngx_webrtc_session_t *ws,
    const struct sockaddr *peer, socklen_t peer_len)
{
    ngx_uint_t  pb;

    if (ws->peer_addr_set &&
        ngx_webrtc_sockaddr_eq((struct sockaddr *) &ws->peer_addr, peer))
    {
        return;
    }

    if (ws->peer_prev) {
        *ws->peer_prev = ws->peer_next;
        if (ws->peer_next) {
            ws->peer_next->peer_prev = ws->peer_prev;
        }
        ws->peer_prev = NULL;
        ws->peer_next = NULL;
    }

    ngx_memcpy(&ws->peer_addr, peer, peer_len);
    ws->peer_addrlen = peer_len;
    ws->peer_addr_set = 1;

    pb = ngx_webrtc_hash_sockaddr(peer);
    ws->peer_next = ngx_webrtc_worker.peer_buckets[pb];
    ws->peer_prev = &ngx_webrtc_worker.peer_buckets[pb];
    if (ws->peer_next) {
        ws->peer_next->peer_prev = &ws->peer_next;
    }
    ngx_webrtc_worker.peer_buckets[pb] = ws;
}


static ngx_webrtc_session_t *
ngx_rtmp_webrtc_find_by_ufrag(const u_char *ufrag, size_t len)
{
    ngx_uint_t             b = ngx_webrtc_hash_bytes(ufrag, len);
    ngx_webrtc_session_t  *ws;

    for (ws = ngx_webrtc_worker.ufrag_buckets[b]; ws; ws = ws->ufrag_next) {
        if (ws->local_ufrag_len == len &&
            CRYPTO_memcmp(ws->local_ufrag, ufrag, len) == 0)
        {
            return ws;
        }
    }

    return NULL;
}


static ngx_webrtc_session_t *
ngx_rtmp_webrtc_find_by_peer(const struct sockaddr *addr)
{
    ngx_uint_t             b = ngx_webrtc_hash_sockaddr(addr);
    ngx_webrtc_session_t  *ws;

    for (ws = ngx_webrtc_worker.peer_buckets[b]; ws; ws = ws->peer_next) {
        if (ws->peer_addr_set &&
            ngx_webrtc_sockaddr_eq((struct sockaddr *) &ws->peer_addr, addr))
        {
            return ws;
        }
    }

    return NULL;
}


ngx_webrtc_session_t *
ngx_rtmp_webrtc_find_session_by_id(ngx_str_t *id)
{
    ngx_uint_t             b = ngx_webrtc_hash_bytes(id->data, id->len);
    ngx_webrtc_session_t  *ws;

    for (ws = ngx_webrtc_worker.id_buckets[b]; ws; ws = ws->id_next) {
        if (ws->id_len == id->len &&
            CRYPTO_memcmp(ws->id, id->data, id->len) == 0)
        {
            return ws;
        }
    }

    return NULL;
}


ngx_webrtc_session_t *
ngx_rtmp_webrtc_get_session(ngx_rtmp_session_t *s)
{
    ngx_rtmp_webrtc_ctx_t  *wctx;

    if (s == NULL || !s->webrtc) {
        return NULL;
    }

    wctx = ngx_rtmp_get_module_ctx(s, ngx_rtmp_webrtc_module);
    return wctx ? wctx->ws : NULL;
}


/* ===== Session Lifecycle ===== */

static void
ngx_rtmp_webrtc_unlink_sub(ngx_webrtc_session_t *ws)
{
    if (ws->sub_prev) {
        *ws->sub_prev = ws->sub_next;
        if (ws->sub_next) {
            ws->sub_next->sub_prev = ws->sub_prev;
        }
        ws->sub_prev = NULL;
        ws->sub_next = NULL;
    }
}


static void
ngx_rtmp_webrtc_link_sub(ngx_webrtc_session_t *ws,
    ngx_rtmp_live_stream_t *stream)
{
    ngx_webrtc_session_t  **head;

    ngx_rtmp_webrtc_unlink_sub(ws);

    head = (ngx_webrtc_session_t **) &stream->webrtc_subs;
    ws->sub_next = *head;
    ws->sub_prev = head;
    if (*head) {
        (*head)->sub_prev = &ws->sub_next;
    }
    *head = ws;
}


static void
ngx_rtmp_webrtc_unlink_session(ngx_webrtc_session_t *ws)
{
    ngx_rtmp_webrtc_unlink_sub(ws);

    if (ws->id_prev) {
        *ws->id_prev = ws->id_next;
        if (ws->id_next) {
            ws->id_next->id_prev = ws->id_prev;
        }
        ws->id_prev = NULL;
        ws->id_next = NULL;
    }

    if (ws->ufrag_prev) {
        *ws->ufrag_prev = ws->ufrag_next;
        if (ws->ufrag_next) {
            ws->ufrag_next->ufrag_prev = ws->ufrag_prev;
        }
        ws->ufrag_prev = NULL;
        ws->ufrag_next = NULL;
    }

    if (ws->peer_prev) {
        *ws->peer_prev = ws->peer_next;
        if (ws->peer_next) {
            ws->peer_next->peer_prev = ws->peer_prev;
        }
        ws->peer_prev = NULL;
        ws->peer_next = NULL;
    }

    if (ws->prev) {
        *ws->prev = ws->next;
        if (ws->next) {
            ws->next->prev = ws->prev;
        }
        ws->prev = NULL;
        ws->next = NULL;
        if (ngx_webrtc_worker.session_count > 0) {
            ngx_webrtc_worker.session_count--;
        }
    }
}


void
ngx_rtmp_webrtc_destroy_by_id(ngx_str_t *id)
{
    ngx_webrtc_session_t  *ws;

    ws = ngx_rtmp_webrtc_find_session_by_id(id);
    if (ws == NULL) {
        return;
    }

    if (ws->s) {
        ngx_rtmp_finalize_session(ws->s);
    }
}


static ngx_int_t
ngx_rtmp_webrtc_disconnect(ngx_rtmp_session_t *s, ngx_rtmp_header_t *h,
    ngx_chain_t *in)
{
    ngx_rtmp_webrtc_ctx_t  *wctx;

    wctx = ngx_rtmp_get_module_ctx(s, ngx_rtmp_webrtc_module);
    if (wctx == NULL) {
        return NGX_OK;
    }

    if (wctx->aac_to_opus) {
        ngx_webrtc_aac_to_opus_destroy(wctx->aac_to_opus);
        wctx->aac_to_opus = NULL;
    }

    return NGX_OK;
}


void
ngx_rtmp_webrtc_close_session(ngx_rtmp_session_t *s)
{
    ngx_rtmp_webrtc_ctx_t  *wctx;
    ngx_webrtc_session_t   *ws;
    ngx_pool_t             *pool;

    wctx = ngx_rtmp_get_module_ctx(s, ngx_rtmp_webrtc_module);
    if (wctx == NULL || wctx->ws == NULL) {
        if (s->connection && s->connection->pool) {
            ngx_destroy_pool(s->connection->pool);
        }
        return;
    }

    ws = wctx->ws;
    if (ws->closing) {
        return;
    }
    ws->closing = 1;

    ngx_log_error(NGX_LOG_INFO, s->connection->log, 0,
        "webrtc: close %s session id=%*s stream='%V'",
        ws->is_publisher ? "WHIP" : "WHEP",
        ws->id_len, ws->id, &s->stream);

    if (ws->pending_r && !ws->http_replied) {
        ws->http_replied = 1;
        ngx_http_webrtc_finish_request(ws, NGX_ERROR);
    }

    if (ws->dtls_evt.timer_set) {
        ngx_del_timer(&ws->dtls_evt);
    }
    if (ws->pli_evt.timer_set) {
        ngx_del_timer(&ws->pli_evt);
    }
    if (ws->dummy_conn) {
        if (ws->dummy_conn->read && ws->dummy_conn->read->timer_set) {
            ngx_del_timer(ws->dummy_conn->read);
        }
        if (ws->dummy_conn->write && ws->dummy_conn->write->timer_set) {
            ngx_del_timer(ws->dummy_conn->write);
        }
    }

    ngx_rtmp_webrtc_unlink_session(ws);

    if (ws->opus_to_aac) {
        ngx_webrtc_opus_to_aac_destroy(ws->opus_to_aac);
        ws->opus_to_aac = NULL;
    }

    ngx_webrtc_srtp_destroy(&ws->srtp_in);
    ngx_webrtc_srtp_destroy(&ws->srtp_out);
    ngx_webrtc_dtls_destroy(&ws->dtls);

    pool = ws->pool;
    wctx->ws = NULL;
    if (pool) {
        ngx_destroy_pool(pool);
    }
}


void
ngx_rtmp_webrtc_set_status(ngx_rtmp_session_t *s, unsigned active)
{
    ngx_rtmp_live_ctx_t    *lctx;
    ngx_webrtc_session_t   *ws;

    lctx = ngx_rtmp_get_module_ctx(s, ngx_rtmp_live_module);
    if (lctx) {
        lctx->active = active;
    }

    ws = ngx_rtmp_webrtc_get_session(s);
    if (ws) {
        ws->active = active;
        if (!active) {
            ws->wait_key_done = 0;
            ws->video_seq_synced = 0;
        }
    }
}


static void
ngx_rtmp_webrtc_sweep_handler(ngx_event_t *ev)
{
    ngx_webrtc_session_t  *ws, *next;
    ngx_msec_t             limit;

    for (ws = ngx_webrtc_worker.sessions; ws; ws = next) {
        next = ws->next;
        if (ws->closing) {
            continue;
        }

        limit = ws->srtp_ready
            ? ngx_webrtc_worker.timeout
            : ngx_min(ngx_webrtc_worker.timeout, (ngx_msec_t) 8000);

        if (ngx_current_msec - ws->last_rx_msec >= limit) {
            ngx_log_error(NGX_LOG_INFO, ws->dummy_conn->log, 0,
                "webrtc: session id=%*s timed out (%Mms idle, srtp=%i)",
                ws->id_len, ws->id, limit, ws->srtp_ready);
            ngx_rtmp_finalize_session(ws->s);
        }
    }

    if (ngx_webrtc_worker.initialized) {
        ngx_add_timer(&ngx_webrtc_worker.sweep_evt, 2000);
    }
}


static void
ngx_rtmp_webrtc_dtls_timer_handler(ngx_event_t *ev)
{
    ngx_webrtc_session_t  *ws = ev->data;

    if (ws->closing || ws->dtls_connected) {
        return;
    }

    if (ws->peer_addr_set) {
        ngx_webrtc_dtls_handle_timeout(&ws->dtls, ngx_rtmp_webrtc_dtls_send_cb,
                                       ws, ws->dummy_conn->log);
    }

    if (!ws->dtls_connected) {
        ngx_add_timer(&ws->dtls_evt, 500);
    }
}


static void
ngx_rtmp_webrtc_pli_timer_handler(ngx_event_t *ev)
{
    ngx_webrtc_session_t  *ws = ev->data;

    if (ws->closing || !ws->is_publisher || ws->keyframe_interval == 0) {
        return;
    }

    if (ws->srtp_ready && ws->video_ssrc_remote != 0) {
        ngx_rtmp_webrtc_send_pli_to_pub(ws);
    }

    ngx_add_timer(&ws->pli_evt, ws->keyframe_interval);
}


/* ===== WHIP Ingest: Inject frames into RTMP Core Bus ===== */

static ngx_int_t
ngx_rtmp_webrtc_inject_rtmp_msg(ngx_rtmp_session_t *s, uint8_t msg_type,
    uint32_t dts_ms, const u_char *body, size_t body_len)
{
    ngx_rtmp_header_t  h;
    ngx_chain_t        cl;
    ngx_buf_t          b;

    if (s == NULL || s->connection == NULL || s->connection->destroyed) {
        return NGX_ERROR;
    }

    s->current_time = dts_ms;

    ngx_memzero(&h, sizeof(h));
    h.type = msg_type;
    h.timestamp = dts_ms;
    h.mlen = (uint32_t) body_len;
    h.csid = (msg_type == NGX_RTMP_MSG_VIDEO) ? NGX_RTMP_CSID_VIDEO :
             (msg_type == NGX_RTMP_MSG_AUDIO) ? NGX_RTMP_CSID_AUDIO : 3;
    h.msid = NGX_RTMP_MSID;

    ngx_memzero(&b, sizeof(b));
    b.start = (u_char *) body;
    b.pos   = (u_char *) body;
    b.last  = (u_char *) body + body_len;
    b.end   = b.last;
    b.memory = 1;

    cl.buf = &b;
    cl.next = NULL;

    return ngx_rtmp_receive_message(s, &h, &cl);
}


static ngx_webrtc_video_codec_e
ngx_rtmp_webrtc_codec_from_rtmp(ngx_uint_t rtmp_cid)
{
    switch (rtmp_cid) {
    case NGX_RTMP_VIDEO_H264:
        return NGX_WEBRTC_VIDEO_H264;
    case NGX_RTMP_VIDEO_H265:
        return NGX_WEBRTC_VIDEO_H265;
    case NGX_RTMP_VIDEO_AV1:
        return NGX_WEBRTC_VIDEO_AV1;
    default:
        return NGX_WEBRTC_VIDEO_NONE;
    }
}


static void
ngx_rtmp_webrtc_inject_metadata(ngx_webrtc_session_t *ws)
{
    ngx_rtmp_session_t        *s = ws->s;
    ngx_rtmp_core_srv_conf_t  *cscf;
    ngx_rtmp_codec_ctx_t      *codec;
    ngx_chain_t               *out = NULL;
    ngx_rtmp_header_t          h;
    double                     vcodec = 7.0, acodec = 10.0, asr = 48000.0;
    double                     width = 0, height = 0;
    uint8_t                    stereo = 1;
    ngx_flag_t                 has_rtmp_audio = 0;

    if (ws->video_codec == NGX_WEBRTC_VIDEO_H265) {
        vcodec = (double) NGX_RTMP_FOURCC_HEVC;
    } else if (ws->video_codec == NGX_WEBRTC_VIDEO_AV1) {
        vcodec = (double) NGX_RTMP_FOURCC_AV1;
    }

    static ngx_rtmp_amf_elt_t  meta_props_av[] = {
        { NGX_RTMP_AMF_NUMBER, ngx_string("width"), NULL, 0 },
        { NGX_RTMP_AMF_NUMBER, ngx_string("height"), NULL, 0 },
        { NGX_RTMP_AMF_NUMBER, ngx_string("videocodecid"), NULL, 0 },
        { NGX_RTMP_AMF_NUMBER, ngx_string("audiocodecid"), NULL, 0 },
        { NGX_RTMP_AMF_NUMBER, ngx_string("audiosamplerate"), NULL, 0 },
        { NGX_RTMP_AMF_BOOLEAN, ngx_string("stereo"), NULL, 0 },
    };

    static ngx_rtmp_amf_elt_t  meta_props_v[] = {
        { NGX_RTMP_AMF_NUMBER, ngx_string("width"), NULL, 0 },
        { NGX_RTMP_AMF_NUMBER, ngx_string("height"), NULL, 0 },
        { NGX_RTMP_AMF_NUMBER, ngx_string("videocodecid"), NULL, 0 },
    };

    static ngx_rtmp_amf_elt_t  out_elts[] = {
        { NGX_RTMP_AMF_STRING, ngx_null_string, "@setDataFrame", 0 },
        { NGX_RTMP_AMF_STRING, ngx_null_string, "onMetaData", 0 },
        { NGX_RTMP_AMF_OBJECT, ngx_null_string, NULL, 0 }
    };

    if (ws->meta_sent) {
        return;
    }

    codec = ngx_rtmp_get_module_ctx(s, ngx_rtmp_codec_module);
    if (codec) {
        width = (double) codec->width;
        height = (double) codec->height;
    }

    if (ws->has_audio) {
#if (NGX_WEBRTC_HAVE_TRANSCODE)
        if (ws->audio_codec == NGX_WEBRTC_AUDIO_OPUS && ws->audio_transcode) {
            has_rtmp_audio = 1;
        }
#endif
        if (ws->audio_codec == NGX_WEBRTC_AUDIO_PCMU) {
            has_rtmp_audio = 1;
            acodec = (double) NGX_RTMP_AUDIO_G711U;
            asr = 8000.0;
            stereo = 0;
        } else if (ws->audio_codec == NGX_WEBRTC_AUDIO_PCMA) {
            has_rtmp_audio = 1;
            acodec = (double) NGX_RTMP_AUDIO_G711A;
            asr = 8000.0;
            stereo = 0;
        }
    }

    if (has_rtmp_audio) {
        meta_props_av[0].data = &width;
        meta_props_av[1].data = &height;
        meta_props_av[2].data = &vcodec;
        meta_props_av[3].data = &acodec;
        meta_props_av[4].data = &asr;
        meta_props_av[5].data = &stereo;
        out_elts[2].data = meta_props_av;
        out_elts[2].len = sizeof(meta_props_av);
    } else {
        meta_props_v[0].data = &width;
        meta_props_v[1].data = &height;
        meta_props_v[2].data = &vcodec;
        out_elts[2].data = meta_props_v;
        out_elts[2].len = sizeof(meta_props_v);
    }

    if (ngx_rtmp_append_amf(s, &out, NULL, out_elts,
                            sizeof(out_elts) / sizeof(out_elts[0])) != NGX_OK)
    {
        return;
    }

    ws->meta_sent = 1;

    ngx_memzero(&h, sizeof(h));
    h.type = NGX_RTMP_MSG_AMF_META;
    h.timestamp = 0;
    h.csid = 3;
    h.msid = NGX_RTMP_MSID;

    (void) ngx_rtmp_receive_message(s, &h, out);

    cscf = ngx_rtmp_get_module_srv_conf(s, ngx_rtmp_core_module);
    if (cscf && out) {
        ngx_rtmp_free_shared_chain(cscf, out);
    }
}


static ngx_int_t
ngx_rtmp_webrtc_flv_avc_cb(void *ctx, const u_char *flv_body, size_t flv_len,
    uint32_t dts_ms, ngx_flag_t is_seq_hdr)
{
    ngx_webrtc_session_t  *ws = ctx;
    ngx_int_t              rc;

    if (!ws->media_start_set) {
        ws->media_start_msec = ngx_current_msec;
        ws->media_start_set = 1;
    }
    if (!ws->video_ts_offset_set) {
        int64_t  elapsed = (int64_t) (ngx_current_msec - ws->media_start_msec);
        ws->video_ts_offset_ms = (elapsed > (int64_t) dts_ms)
            ? (uint32_t) (elapsed - (int64_t) dts_ms) : 0;
        ws->video_ts_offset_set = 1;
    }
    dts_ms += ws->video_ts_offset_ms;

    if (!is_seq_hdr && flv_len >= 2 &&
        (flv_body[0] == 0x17 ||
         ((flv_body[0] & NGX_RTMP_VIDEO_EX_HEADER_BIT) &&
          ((flv_body[0] & 0x70) >> 4) == NGX_RTMP_VIDEO_KEY_FRAME)))
    {
        ws->keyframe_count++;
        if (ws->keyframe_count == 1) {
            ngx_log_error(NGX_LOG_INFO, ws->dummy_conn->log, 0,
                "webrtc: WHIP first keyframe bridged (len=%uz dts=%uD)",
                flv_len, dts_ms);
        }
    }

    rc = ngx_rtmp_webrtc_inject_rtmp_msg(ws->s, NGX_RTMP_MSG_VIDEO,
                                         dts_ms, flv_body, flv_len);
    if (is_seq_hdr && !ws->meta_sent) {
        ngx_rtmp_webrtc_inject_metadata(ws);
    }

    return rc;
}


static ngx_int_t
ngx_rtmp_webrtc_flv_aac_cb(void *ctx, const u_char *flv_body, size_t flv_len,
    uint32_t dts_ms, ngx_flag_t is_seq_hdr)
{
    ngx_webrtc_session_t  *ws = ctx;

    if (!ws->media_start_set) {
        ws->media_start_msec = ngx_current_msec;
        ws->media_start_set = 1;
    }
    if (!ws->audio_ts_offset_set) {
        int64_t  elapsed = (int64_t) (ngx_current_msec - ws->media_start_msec);
        ws->audio_ts_offset_ms = (elapsed > (int64_t) dts_ms)
            ? (uint32_t) (elapsed - (int64_t) dts_ms) : 0;
        ws->audio_ts_offset_set = 1;
    }
    dts_ms += ws->audio_ts_offset_ms;

    return ngx_rtmp_webrtc_inject_rtmp_msg(ws->s, NGX_RTMP_MSG_AUDIO,
                                           dts_ms, flv_body, flv_len);
}


/* ===== Batched UDP Send Helper (sendmmsg on Linux, sendto fallback) ===== */

static void
ngx_rtmp_webrtc_batch_flush(ngx_webrtc_send_batch_t *batch)
{
    if (batch->count == 0) {
        return;
    }

#if defined(__linux__) && defined(MSG_DONTWAIT)
    (void) sendmmsg(ngx_webrtc_worker.udp_fd, batch->msgs,
                    (unsigned int) batch->count, MSG_DONTWAIT);
#else
    {
        ngx_uint_t  i;
        for (i = 0; i < batch->count; i++) {
            (void) ngx_rtmp_webrtc_udp_send(batch->subs[i], batch->bufs[i],
                                            batch->lens[i]);
        }
    }
#endif
    batch->count = 0;
}


static uint16_t
ngx_rtmp_webrtc_pub_nack_store(ngx_rtmp_session_t *pub_s,
    ngx_rtmp_webrtc_ctx_t *pub_wctx, uint8_t marker, uint32_t rtp_ts,
    const u_char *payload, size_t payload_len)
{
    uint16_t  pub_seq = pub_wctx->video_pub_seq++;

    if (!ngx_webrtc_worker.nack || pub_s == NULL || pub_s->connection == NULL ||
        payload_len + NGX_WEBRTC_RTP_HEADER_SIZE > NGX_WEBRTC_RTP_MAX_PACKET)
    {
        return pub_seq;
    }

    if (pub_wctx->nack_buf.slots == NULL && !pub_wctx->nack_init_tried) {
        pub_wctx->nack_init_tried = 1;
        (void) ngx_webrtc_nack_buf_init(&pub_wctx->nack_buf,
            pub_s->connection->pool, ngx_webrtc_worker.nack_buffer_size);
    }

    if (pub_wctx->nack_buf.slots != NULL) {
        ngx_webrtc_nack_buf_store_rtp(&pub_wctx->nack_buf, marker, pub_seq,
                                      rtp_ts, payload, payload_len);
    }

    return pub_seq;
}


/* ===== Send single RTP packet to a WHEP subscriber (encrypt + batched UDP) ===== */

static ngx_int_t
ngx_rtmp_webrtc_send_rtp_to_sub_ex(ngx_webrtc_session_t *sub_ws,
    ngx_flag_t is_video, uint8_t marker, uint32_t rtp_ts,
    const u_char *payload, size_t payload_len,
    ngx_flag_t use_pub_seq, uint16_t pub_seq,
    ngx_webrtc_send_batch_t *batch)
{
    u_char    local_pkt[NGX_WEBRTC_RTP_MAX_PACKET + 32];
    u_char   *pkt;
    size_t    pkt_len;
    uint8_t   pt;
    uint16_t  seq;
    uint32_t  ssrc;

    if (!sub_ws->srtp_ready || !sub_ws->peer_addr_set ||
        payload_len + NGX_WEBRTC_RTP_HEADER_SIZE + 20 > sizeof(local_pkt))
    {
        return NGX_OK;
    }

    if (is_video) {
        if (!sub_ws->has_video) {
            return NGX_OK;
        }
        pt = sub_ws->video_pt;
        if (use_pub_seq) {
            if (!sub_ws->video_seq_synced) {
                sub_ws->video_seq_offset = (uint16_t) (sub_ws->video_seq - pub_seq);
                sub_ws->video_seq_synced = 1;
            }
            seq = (uint16_t) (pub_seq + sub_ws->video_seq_offset);
            sub_ws->video_seq = (uint16_t) (seq + 1);
        } else {
            seq = sub_ws->video_seq++;
        }
        ssrc = sub_ws->video_ssrc_local;
    } else {
        if (!sub_ws->has_audio) {
            return NGX_OK;
        }
        pt   = sub_ws->audio_pt;
        seq  = sub_ws->audio_seq++;
        ssrc = sub_ws->audio_ssrc_local;
    }

    if (batch != NULL) {
        if (batch->count >= NGX_WEBRTC_UDP_BATCH) {
            ngx_rtmp_webrtc_batch_flush(batch);
        }
        pkt = batch->bufs[batch->count];
    } else {
        pkt = local_pkt;
    }

    pkt_len = ngx_webrtc_rtp_build(pkt, pt, marker, seq, rtp_ts, ssrc,
                                   payload, payload_len);

    if (ngx_webrtc_srtp_protect(&sub_ws->srtp_out, pkt, &pkt_len) != NGX_OK) {
        return NGX_ERROR;
    }

    sub_ws->pkt_sent++;

    if (batch != NULL) {
        ngx_uint_t  idx = batch->count++;
#if defined(__linux__) && defined(MSG_DONTWAIT)
        sub_ws->bytes_sent += pkt_len;
        batch->iovs[idx].iov_base = pkt;
        batch->iovs[idx].iov_len = pkt_len;
        batch->msgs[idx].msg_hdr.msg_name = &sub_ws->peer_addr;
        batch->msgs[idx].msg_hdr.msg_namelen = sub_ws->peer_addrlen;
#else
        batch->subs[idx] = sub_ws;
        batch->lens[idx] = pkt_len;
#endif
        return NGX_OK;
    }

    return ngx_rtmp_webrtc_udp_send(sub_ws, pkt, pkt_len);
}


static ngx_int_t
ngx_rtmp_webrtc_send_rtp_to_sub(ngx_webrtc_session_t *sub_ws,
    ngx_flag_t is_video, uint8_t marker, uint32_t rtp_ts,
    const u_char *payload, size_t payload_len)
{
    return ngx_rtmp_webrtc_send_rtp_to_sub_ex(sub_ws, is_video, marker, rtp_ts,
                                              payload, payload_len, 0, 0, NULL);
}


/* ===== WebRTC -> WebRTC Fast-Path Forwarding ===== */

static void
ngx_rtmp_webrtc_fastpath_forward(ngx_webrtc_session_t *pub_ws,
    ngx_flag_t is_video, const ngx_webrtc_rtp_pkt_t *pkt)
{
    ngx_rtmp_live_ctx_t     *pub_lctx;
    ngx_rtmp_webrtc_ctx_t   *pub_wctx;
    ngx_webrtc_session_t    *sub_ws;
    ngx_flag_t               is_key = 0;
    uint16_t                 pub_seq = 0;
    ngx_webrtc_send_batch_t *batch = &ngx_webrtc_worker.send_batch;

    pub_lctx = ngx_rtmp_get_module_ctx(pub_ws->s, ngx_rtmp_live_module);
    if (pub_lctx == NULL || pub_lctx->stream == NULL ||
        pub_lctx->stream->webrtc_subs == NULL)
    {
        return;
    }

    pub_wctx = ngx_rtmp_get_module_ctx(pub_ws->s, ngx_rtmp_webrtc_module);
    if (is_video && pub_wctx != NULL) {
        pub_seq = ngx_rtmp_webrtc_pub_nack_store(pub_ws->s, pub_wctx,
            pkt->marker, pkt->ts, pkt->payload, pkt->payload_len);
    }

    batch->count = 0;

    if (is_video && pkt->payload_len > 0) {
        if (pub_ws->video_codec == NGX_WEBRTC_VIDEO_H264) {
            uint8_t  nt = pkt->payload[0] & 0x1f;
            if (nt == 5 || nt == 7 || nt == 24) {
                is_key = 1;
            } else if (nt == 28 && pkt->payload_len >= 2 &&
                       (pkt->payload[1] & 0x80) &&
                       (pkt->payload[1] & 0x1f) == 5)
            {
                is_key = 1;
            }
        } else if (pub_ws->video_codec == NGX_WEBRTC_VIDEO_H265 &&
                   pkt->payload_len >= 2)
        {
            uint8_t  nt = (pkt->payload[0] >> 1) & 0x3f;
            if ((nt >= NGX_HEVC_NAL_BLA_W_LP && nt <= NGX_HEVC_NAL_CRA_NUT) ||
                nt == NGX_HEVC_NAL_VPS || nt == NGX_HEVC_NAL_SPS ||
                nt == NGX_HEVC_NAL_AP)
            {
                is_key = 1;
            } else if (nt == NGX_HEVC_NAL_FU && pkt->payload_len >= 3 &&
                       (pkt->payload[2] & 0x80))
            {
                uint8_t  ft = pkt->payload[2] & 0x3f;
                if (ft >= NGX_HEVC_NAL_BLA_W_LP && ft <= NGX_HEVC_NAL_CRA_NUT) {
                    is_key = 1;
                }
            }
        } else if (pub_ws->video_codec == NGX_WEBRTC_VIDEO_AV1) {
            /* AOM AV1 RTP aggregation header bit 3 (0x08) = N (new coded video seq) */
            if (pkt->payload[0] & 0x08) {
                is_key = 1;
            }
        }
    }

    for (sub_ws = pub_lctx->stream->webrtc_subs; sub_ws;
         sub_ws = sub_ws->sub_next)
    {
        if (!sub_ws->srtp_ready || sub_ws->closing) {
            continue;
        }

        if (is_video && sub_ws->video_codec != pub_ws->video_codec) {
            continue;
        }

        if (is_video && sub_ws->wait_key && !sub_ws->wait_key_done) {
            if (!is_key) {
                continue;
            }
            sub_ws->wait_key_done = 1;

            /* Inject cached parameter sets / sequence header before keyframe */
            if (pkt->payload_len > 0 && pub_ws->depack != NULL) {
                if (pub_ws->video_codec == NGX_WEBRTC_VIDEO_H264) {
                    uint8_t  nt = pkt->payload[0] & 0x1f;
                    if (nt != 7 && nt != 24) {
                        if (pub_ws->depack->h264.sps_len > 0) {
                            (void) ngx_rtmp_webrtc_send_rtp_to_sub_ex(sub_ws, 1, 0,
                                pkt->ts, pub_ws->depack->h264.sps,
                                pub_ws->depack->h264.sps_len, 0, 0, batch);
                        }
                        if (pub_ws->depack->h264.pps_len > 0) {
                            (void) ngx_rtmp_webrtc_send_rtp_to_sub_ex(sub_ws, 1, 0,
                                pkt->ts, pub_ws->depack->h264.pps,
                                pub_ws->depack->h264.pps_len, 0, 0, batch);
                        }
                    }
                } else if (pub_ws->video_codec == NGX_WEBRTC_VIDEO_H265 &&
                           pkt->payload_len >= 2)
                {
                    uint8_t  nt = (pkt->payload[0] >> 1) & 0x3f;
                    if (nt != NGX_HEVC_NAL_VPS && nt != NGX_HEVC_NAL_SPS &&
                        nt != NGX_HEVC_NAL_AP)
                    {
                        if (pub_ws->depack->h265.vps_len > 0) {
                            (void) ngx_rtmp_webrtc_send_rtp_to_sub_ex(sub_ws, 1, 0,
                                pkt->ts, pub_ws->depack->h265.vps,
                                pub_ws->depack->h265.vps_len, 0, 0, batch);
                        }
                        if (pub_ws->depack->h265.sps_len > 0) {
                            (void) ngx_rtmp_webrtc_send_rtp_to_sub_ex(sub_ws, 1, 0,
                                pkt->ts, pub_ws->depack->h265.sps,
                                pub_ws->depack->h265.sps_len, 0, 0, batch);
                        }
                        if (pub_ws->depack->h265.pps_len > 0) {
                            (void) ngx_rtmp_webrtc_send_rtp_to_sub_ex(sub_ws, 1, 0,
                                pkt->ts, pub_ws->depack->h265.pps,
                                pub_ws->depack->h265.pps_len, 0, 0, batch);
                        }
                    }
                } else if (pub_ws->video_codec == NGX_WEBRTC_VIDEO_AV1 &&
                           pub_ws->depack->av1.seq_hdr_raw_len > 0 &&
                           pub_ws->depack->av1.seq_hdr_raw_len + 1 <= NGX_WEBRTC_RTP_MTU)
                {
                    u_char  sh_pkt[NGX_WEBRTC_AV1_MAX_SEQ_HDR + 1];
                    sh_pkt[0] = 0x18; /* Z=0, Y=0, W=1, N=1 */
                    ngx_memcpy(sh_pkt + 1, pub_ws->depack->av1.seq_hdr_raw,
                               pub_ws->depack->av1.seq_hdr_raw_len);
                    (void) ngx_rtmp_webrtc_send_rtp_to_sub_ex(sub_ws, 1, 0,
                        pkt->ts, sh_pkt,
                        pub_ws->depack->av1.seq_hdr_raw_len + 1, 0, 0, batch);
                }
            }
        }

        (void) ngx_rtmp_webrtc_send_rtp_to_sub_ex(sub_ws, is_video, pkt->marker,
            pkt->ts, pkt->payload, pkt->payload_len,
            (is_video && pub_wctx != NULL) ? 1 : 0, pub_seq, batch);
    }

    ngx_rtmp_webrtc_batch_flush(batch);
}


/* ===== RTMP -> WebRTC Egress Broadcast (shared per publisher packet) ===== */

typedef struct {
    ngx_rtmp_session_t       *pub_s;
    ngx_rtmp_webrtc_ctx_t    *pub_wctx;
    ngx_rtmp_live_stream_t   *stream;
    ngx_webrtc_video_codec_e  video_codec;
    ngx_flag_t                is_key;
    ngx_uint_t                peers;
} ngx_webrtc_bcast_ctx_t;


static ngx_int_t
ngx_rtmp_webrtc_bcast_video_cb(void *ctx, const u_char *payload,
    size_t payload_len, uint32_t rtp_ts, uint8_t marker)
{
    ngx_webrtc_bcast_ctx_t  *bc = ctx;
    ngx_webrtc_session_t    *sub_ws;
    ngx_uint_t               sent = 0;
    uint16_t                 pub_seq = 0;
    ngx_webrtc_send_batch_t *batch = &ngx_webrtc_worker.send_batch;

    if (bc->pub_wctx != NULL) {
        pub_seq = ngx_rtmp_webrtc_pub_nack_store(bc->pub_s, bc->pub_wctx,
            marker, rtp_ts, payload, payload_len);
    }

    batch->count = 0;

    for (sub_ws = bc->stream->webrtc_subs; sub_ws; sub_ws = sub_ws->sub_next) {
        if (!sub_ws->srtp_ready || sub_ws->closing || !sub_ws->has_video ||
            sub_ws->video_codec != bc->video_codec)
        {
            continue;
        }

        if (sub_ws->wait_key && !sub_ws->wait_key_done) {
            if (!bc->is_key) {
                continue;
            }
            sub_ws->wait_key_done = 1;
        }

        if (ngx_rtmp_webrtc_send_rtp_to_sub_ex(sub_ws, 1, marker, rtp_ts,
                payload, payload_len, bc->pub_wctx != NULL ? 1 : 0,
                pub_seq, batch) == NGX_OK)
        {
            sent++;
        }
    }

    if (sent > bc->peers) {
        bc->peers = sent;
    }

    ngx_rtmp_webrtc_batch_flush(batch);
    return NGX_OK;
}


static ngx_int_t
ngx_rtmp_webrtc_bcast_opus_cb(void *ctx, const u_char *opus_data,
    size_t opus_len, uint32_t rtp_ts)
{
    ngx_webrtc_bcast_ctx_t  *bc = ctx;
    ngx_webrtc_session_t    *sub_ws;
    ngx_uint_t               sent = 0;
    ngx_webrtc_send_batch_t *batch = &ngx_webrtc_worker.send_batch;

    batch->count = 0;

    for (sub_ws = bc->stream->webrtc_subs; sub_ws; sub_ws = sub_ws->sub_next) {
        if (!sub_ws->srtp_ready || sub_ws->closing || !sub_ws->has_audio ||
            sub_ws->audio_codec != NGX_WEBRTC_AUDIO_OPUS)
        {
            continue;
        }

        if (ngx_rtmp_webrtc_send_rtp_to_sub_ex(sub_ws, 0, 0, rtp_ts,
                opus_data, opus_len, 0, 0, batch) == NGX_OK)
        {
            sent++;
        }
    }

    if (sent > bc->peers) {
        bc->peers = sent;
    }

    ngx_rtmp_webrtc_batch_flush(batch);
    return NGX_OK;
}


static size_t
ngx_rtmp_webrtc_flatten_chain(ngx_chain_t *in, u_char *buf, size_t max_len)
{
    ngx_chain_t  *cl;
    size_t        total = 0, n;

    for (cl = in; cl; cl = cl->next) {
        n = (size_t) (cl->buf->last - cl->buf->pos);
        if (total + n > max_len) {
            return 0;
        }
        if (n > 0) {
            ngx_memcpy(buf + total, cl->buf->pos, n);
            total += n;
        }
    }

    return total;
}


ngx_uint_t
ngx_rtmp_webrtc_broadcast_av(ngx_rtmp_session_t *pub_s,
    ngx_rtmp_live_stream_t *stream, ngx_rtmp_header_t *h,
    ngx_chain_t *in, ngx_rtmp_codec_ctx_t *codec_ctx)
{
    ngx_rtmp_webrtc_app_conf_t *wacf;
    ngx_rtmp_webrtc_ctx_t      *wctx;
    ngx_webrtc_bcast_ctx_t      bc;
    const u_char               *body;
    size_t                      body_len;

    if (pub_s->webrtc || stream->webrtc_subs == NULL) {
        /* WebRTC publisher already forwarded native RTP, or no WHEP viewers */
        return 0;
    }

    wacf = ngx_rtmp_get_module_app_conf(pub_s, ngx_rtmp_webrtc_module);
    if (wacf == NULL || !wacf->webrtc) {
        return 0;
    }

    wctx = ngx_rtmp_get_module_ctx(pub_s, ngx_rtmp_webrtc_module);
    if (wctx == NULL) {
        wctx = ngx_pcalloc(pub_s->connection->pool,
                           sizeof(ngx_rtmp_webrtc_ctx_t));
        if (wctx == NULL) {
            return 0;
        }
        ngx_rtmp_set_ctx(pub_s, wctx, ngx_rtmp_webrtc_module);
    }

    if (in->next == NULL) {
        body = in->buf->pos;
        body_len = (size_t) (in->buf->last - in->buf->pos);
    } else {
        if (ngx_webrtc_worker.flat_buf == NULL) {
            ngx_webrtc_worker.flat_buf = ngx_alloc(NGX_WEBRTC_H264_FRAME_BUF,
                                                   pub_s->connection->log);
            if (ngx_webrtc_worker.flat_buf == NULL) {
                return 0;
            }
        }
        body_len = ngx_rtmp_webrtc_flatten_chain(in, ngx_webrtc_worker.flat_buf,
                                                 NGX_WEBRTC_H264_FRAME_BUF);
        body = ngx_webrtc_worker.flat_buf;
    }

    if (body_len < 2) {
        return 0;
    }

    ngx_memzero(&bc, sizeof(bc));
    bc.pub_s = pub_s;
    bc.pub_wctx = wctx;
    bc.stream = stream;

    if (h->type == NGX_RTMP_MSG_VIDEO) {
        ngx_flag_t  is_bframe = 0;

        if (body[0] & NGX_RTMP_VIDEO_EX_HEADER_BIT) {
            uint8_t   pkt_type;
            uint32_t  fourcc;

            if (body_len < 5) {
                return 0;
            }
            pkt_type = body[0] & 0x0f;
            fourcc = NGX_RTMP_FOURCC(body[1], body[2], body[3], body[4]);
            bc.is_key = (((body[0] & 0x70) >> 4) == NGX_RTMP_VIDEO_KEY_FRAME)
                        ? 1 : 0;

            if (fourcc == NGX_RTMP_FOURCC_HEVC) {
                if (pkt_type == NGX_RTMP_EX_PKT_SEQ_START) {
                    if (ngx_webrtc_h265_parse_hvcc(body, body_len,
                                                   &wctx->h265_cfg) == NGX_OK)
                    {
                        wctx->h265_cfg_ok = 1;
                    }
                    return 0;
                }
                if (!wctx->h265_cfg_ok && codec_ctx && codec_ctx->avc_header) {
                    u_char  hdr_buf[2048];
                    size_t  hdr_len = ngx_rtmp_webrtc_flatten_chain(
                        codec_ctx->avc_header, hdr_buf, sizeof(hdr_buf));
                    if (hdr_len > 0 &&
                        ngx_webrtc_h265_parse_hvcc(hdr_buf, hdr_len,
                                                   &wctx->h265_cfg) == NGX_OK)
                    {
                        wctx->h265_cfg_ok = 1;
                    }
                }

                bc.video_codec = NGX_WEBRTC_VIDEO_H265;
                if (pkt_type == NGX_RTMP_EX_PKT_CODED_FRAMES && body_len >= 8) {
                    int32_t  cts = ((int32_t) body[5] << 16) |
                                   ((int32_t) body[6] << 8)  |
                                    (int32_t) body[7];
                    if (cts != 0) {
                        wctx->bframe_count++;
                        if (!wctx->bframe_warned &&
                            wacf->bframe_mode == NGX_WEBRTC_BFRAME_WARN)
                        {
                            wctx->bframe_warned = 1;
                            ngx_log_error(NGX_LOG_WARN, pub_s->connection->log, 0,
                                "webrtc: H.265 stream '%s' contains B-frames (CTS!=0)",
                                stream->name);
                        }
                        if (wacf->bframe_mode == NGX_WEBRTC_BFRAME_DROP && !bc.is_key) {
                            return 0;
                        }
                    }
                }

                (void) ngx_webrtc_h265_packetize_flv(body, body_len, h->timestamp,
                    wctx->h265_cfg_ok ? &wctx->h265_cfg : NULL, &is_bframe,
                    ngx_rtmp_webrtc_bcast_video_cb, &bc);
                return bc.peers;

            } else if (fourcc == NGX_RTMP_FOURCC_AV1) {
                if (pkt_type == NGX_RTMP_EX_PKT_SEQ_START) {
                    if (ngx_webrtc_av1_parse_av1c(body, body_len,
                                                  &wctx->av1_cfg) == NGX_OK)
                    {
                        wctx->av1_cfg_ok = 1;
                    }
                    return 0;
                }
                if (!wctx->av1_cfg_ok && codec_ctx && codec_ctx->avc_header) {
                    u_char  hdr_buf[2048];
                    size_t  hdr_len = ngx_rtmp_webrtc_flatten_chain(
                        codec_ctx->avc_header, hdr_buf, sizeof(hdr_buf));
                    if (hdr_len > 0 &&
                        ngx_webrtc_av1_parse_av1c(hdr_buf, hdr_len,
                                                  &wctx->av1_cfg) == NGX_OK)
                    {
                        wctx->av1_cfg_ok = 1;
                    }
                }

                bc.video_codec = NGX_WEBRTC_VIDEO_AV1;
                (void) ngx_webrtc_av1_packetize_flv(body, body_len, h->timestamp,
                    wctx->av1_cfg_ok ? &wctx->av1_cfg : NULL, &is_bframe,
                    ngx_rtmp_webrtc_bcast_video_cb, &bc);
                return bc.peers;
            }

            return 0;
        }

        if ((body[0] & 0x0f) != NGX_RTMP_VIDEO_H264) {
            return 0;
        }

        bc.video_codec = NGX_WEBRTC_VIDEO_H264;

        if (body[1] == 0) {
            if (ngx_webrtc_h264_parse_avcc(body, body_len, &wctx->h264_cfg)
                == NGX_OK)
            {
                wctx->h264_cfg_ok = 1;
            }
            return 0;
        }

        /* Ensure SPS/PPS parsed from codec_ctx if viewer joined mid-stream */
        if (!wctx->h264_cfg_ok && codec_ctx && codec_ctx->avc_header) {
            u_char  hdr_buf[1024];
            size_t  hdr_len = ngx_rtmp_webrtc_flatten_chain(
                codec_ctx->avc_header, hdr_buf, sizeof(hdr_buf));
            if (hdr_len > 0 &&
                ngx_webrtc_h264_parse_avcc(hdr_buf, hdr_len, &wctx->h264_cfg)
                == NGX_OK)
            {
                wctx->h264_cfg_ok = 1;
            }
        }

        bc.is_key = (((body[0] & 0xf0) >> 4) == NGX_RTMP_FRAME_IDR) ? 1 : 0;

        /* Check B-frame policy before packetizing */
        if (body_len >= 5) {
            int32_t  cts = ((int32_t) body[2] << 16) |
                           ((int32_t) body[3] << 8)  |
                            (int32_t) body[4];
            if (cts != 0) {
                wctx->bframe_count++;
                if (!wctx->bframe_warned &&
                    wacf->bframe_mode == NGX_WEBRTC_BFRAME_WARN)
                {
                    wctx->bframe_warned = 1;
                    ngx_log_error(NGX_LOG_WARN, pub_s->connection->log, 0,
                        "webrtc: stream '%s' contains H.264 B-frames (CTS!=0); "
                        "set encoder bframes=0 for smooth browser playback",
                        stream->name);
                }
                if (wacf->bframe_mode == NGX_WEBRTC_BFRAME_DROP && !bc.is_key) {
                    return 0;
                }
            }
        }

        (void) ngx_webrtc_h264_packetize_flv(body, body_len, h->timestamp,
            wctx->h264_cfg_ok ? &wctx->h264_cfg : NULL, &is_bframe,
            ngx_rtmp_webrtc_bcast_video_cb, &bc);

        return bc.peers;

    } else if (h->type == NGX_RTMP_MSG_AUDIO) {
        uint8_t  acodec = (body[0] & 0xf0) >> 4;

        if (acodec == NGX_RTMP_AUDIO_AAC && wacf->audio_transcode) {
            if (body[1] == 0) {
                /* AAC sequence header (AudioSpecificConfig) */
                if (wctx->aac_to_opus) {
                    ngx_webrtc_aac_to_opus_destroy(wctx->aac_to_opus);
                }
                wctx->aac_to_opus = ngx_webrtc_aac_to_opus_create(
                    body + 2, body_len - 2,
                    wacf->opus_complexity, wacf->opus_bitrate,
                    pub_s->connection->log);
                wctx->aac_init_tried = 1;
                return 0;
            }

            if (wctx->aac_to_opus == NULL && !wctx->aac_init_tried &&
                codec_ctx && codec_ctx->aac_header)
            {
                u_char  asc_buf[64];
                size_t  asc_len = ngx_rtmp_webrtc_flatten_chain(
                    codec_ctx->aac_header, asc_buf, sizeof(asc_buf));
                wctx->aac_init_tried = 1;
                if (asc_len > 2) {
                    wctx->aac_to_opus = ngx_webrtc_aac_to_opus_create(
                        asc_buf + 2, asc_len - 2,
                        wacf->opus_complexity, wacf->opus_bitrate,
                        pub_s->connection->log);
                }
            }

            if (wctx->aac_to_opus && body[1] == 1 && body_len > 2) {
                (void) ngx_webrtc_aac_to_opus_process(wctx->aac_to_opus,
                    body + 2, body_len - 2, h->timestamp,
                    ngx_rtmp_webrtc_bcast_opus_cb, &bc);
                return bc.peers;
            }
        } else if ((acodec == NGX_RTMP_AUDIO_G711U ||
                    acodec == NGX_RTMP_AUDIO_G711A) && body_len > 1)
        {
            ngx_webrtc_audio_codec_e  want = (acodec == NGX_RTMP_AUDIO_G711U)
                ? NGX_WEBRTC_AUDIO_PCMU : NGX_WEBRTC_AUDIO_PCMA;
            ngx_webrtc_session_t     *sub_ws;

            for (sub_ws = stream->webrtc_subs; sub_ws; sub_ws = sub_ws->sub_next) {
                if (sub_ws->srtp_ready && !sub_ws->closing &&
                    sub_ws->has_audio && sub_ws->audio_codec == want)
                {
                    (void) ngx_rtmp_webrtc_send_rtp_to_sub(sub_ws, 0, 0,
                        h->timestamp * 8U, body + 1, body_len - 1);
                    bc.peers++;
                }
            }
            return bc.peers;
        }
    }

    return 0;
}


/* ===== RTCP PLI Helper ===== */

static void
ngx_rtmp_webrtc_send_pli_to_pub(ngx_webrtc_session_t *pub_ws)
{
    u_char  rtcp[64];
    size_t  len;

    if (pub_ws == NULL || !pub_ws->srtp_ready || !pub_ws->peer_addr_set ||
        pub_ws->video_ssrc_remote == 0)
    {
        return;
    }

    /* Coalesce viewer PLI storms to at most 1 PLI per 500ms per publisher */
    if (pub_ws->last_pli_sent_msec != 0 &&
        ngx_current_msec - pub_ws->last_pli_sent_msec < NGX_WEBRTC_PLI_COALESCE_MS)
    {
        return;
    }

    len = ngx_webrtc_rtcp_build_compound_pli(rtcp, pub_ws->video_ssrc_local,
                                             pub_ws->video_ssrc_remote);
    if (ngx_webrtc_srtp_protect_rtcp(&pub_ws->srtp_out, rtcp, &len) == NGX_OK) {
        pub_ws->last_pli_sent_msec = ngx_current_msec;
        pub_ws->pli_count++;
        (void) ngx_rtmp_webrtc_udp_send(pub_ws, rtcp, len);
    }
}


void
ngx_rtmp_webrtc_request_pub_keyframe(ngx_rtmp_session_t *s)
{
    ngx_webrtc_session_t  *pub_ws;

    pub_ws = ngx_rtmp_webrtc_get_session(s);
    if (pub_ws && pub_ws->is_publisher) {
        ngx_rtmp_webrtc_send_pli_to_pub(pub_ws);
    }
}


static void
ngx_rtmp_webrtc_request_keyframe(ngx_webrtc_session_t *sub_ws)
{
    ngx_rtmp_live_ctx_t   *lctx;
    ngx_webrtc_session_t  *pub_ws;

    lctx = ngx_rtmp_get_module_ctx(sub_ws->s, ngx_rtmp_live_module);
    if (lctx == NULL || lctx->stream == NULL || lctx->stream->pub_ctx == NULL) {
        return;
    }

    pub_ws = ngx_rtmp_webrtc_get_session(lctx->stream->pub_ctx->session);
    if (pub_ws) {
        ngx_rtmp_webrtc_send_pli_to_pub(pub_ws);
    }
}


/* ===== Worker STUN Self-Discovery (RFC 5389) ===== */

static void
ngx_rtmp_webrtc_stun_send_probe(ngx_log_t *log, ngx_flag_t regen_txn)
{
    u_char                    req[NGX_STUN_HEADER_SIZE];
    size_t                    req_len = 0;
    const struct sockaddr_in *dst;
    ngx_msec_t                rto;
    ssize_t                   n;

    if (!ngx_webrtc_worker.initialized ||
        ngx_webrtc_worker.udp_fd == NGX_INVALID_FILE ||
        ngx_webrtc_worker.stun_naddrs == 0)
    {
        return;
    }

    if (regen_txn || !ngx_webrtc_worker.stun_pending) {
        if (RAND_bytes(ngx_webrtc_worker.stun_txn_id, 12) != 1) {
            ngx_log_error(NGX_LOG_ERR, log, 0,
                "webrtc stun: RAND_bytes() failed for transaction ID");
            return;
        }
    }

    if (ngx_webrtc_stun_build_binding_request(ngx_webrtc_worker.stun_txn_id,
                                              req, &req_len) != NGX_OK)
    {
        return;
    }

    dst = &ngx_webrtc_worker.stun_addrs[ngx_webrtc_worker.stun_addr_idx];
    n = sendto(ngx_webrtc_worker.udp_fd, req, req_len, 0,
               (const struct sockaddr *) dst, sizeof(*dst));
    if (n < 0 && ngx_socket_errno != NGX_EAGAIN) {
        ngx_log_error(NGX_LOG_WARN, log, ngx_socket_errno,
            "webrtc stun: sendto(\"%V\") failed",
            &ngx_webrtc_worker.stun_server);
    }

    ngx_webrtc_worker.stun_pending = 1;
    rto = (ngx_msec_t) (NGX_WEBRTC_STUN_INIT_RTO_MS
                        << ngx_webrtc_worker.stun_retries);
    ngx_add_timer(&ngx_webrtc_worker.stun_evt, rto);
}


static void
ngx_rtmp_webrtc_stun_timer_handler(ngx_event_t *ev)
{
    if (!ngx_webrtc_worker.initialized || ngx_webrtc_worker.stun_naddrs == 0) {
        return;
    }

    if (!ngx_webrtc_worker.stun_pending) {
        ngx_webrtc_worker.stun_retries = 0;
        ngx_rtmp_webrtc_stun_send_probe(ev->log, 1);
        return;
    }

    if (ngx_webrtc_worker.stun_retries < NGX_WEBRTC_STUN_MAX_RETRIES) {
        ngx_flag_t  rotated = 0;

        ngx_webrtc_worker.stun_retries++;
        if (ngx_webrtc_worker.stun_naddrs > 1) {
            ngx_webrtc_worker.stun_addr_idx =
                (ngx_webrtc_worker.stun_addr_idx + 1)
                % ngx_webrtc_worker.stun_naddrs;
            rotated = 1;
        }
        ngx_rtmp_webrtc_stun_send_probe(ev->log, rotated);
        return;
    }

    ngx_log_error(NGX_LOG_WARN, ev->log, 0,
        "webrtc stun: binding request to \"%V\" timed out after %ui attempts",
        &ngx_webrtc_worker.stun_server,
        ngx_webrtc_worker.stun_retries + 1);

    ngx_webrtc_worker.stun_pending = 0;
    ngx_webrtc_worker.stun_retries = 0;

    if (ngx_webrtc_worker.stun_refresh > 0) {
        ngx_msec_t  next_ms = ngx_webrtc_worker.stun_mapped_valid
            ? ngx_webrtc_worker.stun_refresh
            : ngx_min(ngx_webrtc_worker.stun_refresh, (ngx_msec_t) 30000);
        ngx_add_timer(&ngx_webrtc_worker.stun_evt, next_ms);
    }
}


static void
ngx_rtmp_webrtc_handle_stun_response(const ngx_webrtc_stun_msg_t *stun,
    const struct sockaddr *peer)
{
    const struct sockaddr_in  *sin;
    in_port_t                  port;
    u_char                     ip_buf[64];
    size_t                     ip_len;
    ngx_log_t                 *log;

    if (!ngx_webrtc_worker.stun_pending ||
        ngx_webrtc_worker.stun_naddrs == 0 ||
        ngx_webrtc_worker.udp_conn == NULL)
    {
        return;
    }

    log = ngx_webrtc_worker.udp_conn->log;

    if (!ngx_webrtc_sockaddr_eq(peer,
            (const struct sockaddr *)
            &ngx_webrtc_worker.stun_addrs[ngx_webrtc_worker.stun_addr_idx]))
    {
        return;
    }

    if (CRYPTO_memcmp(stun->txn_id, ngx_webrtc_worker.stun_txn_id, 12) != 0) {
        return;
    }

    /* Consume pending transaction immediately to prevent replay / log flooding */
    ngx_webrtc_worker.stun_pending = 0;
    ngx_webrtc_worker.stun_retries = 0;
    if (ngx_webrtc_worker.stun_evt.timer_set) {
        ngx_del_timer(&ngx_webrtc_worker.stun_evt);
    }

    if (stun->msg_type == NGX_STUN_BINDING_ERROR) {
        ngx_log_error(NGX_LOG_WARN, log, 0,
            "webrtc stun: received Binding Error response from \"%V\"",
            &ngx_webrtc_worker.stun_server);
        goto reschedule;
    }

    if (!stun->has_mapped_addr || stun->mapped_addr.ss_family != AF_INET) {
        ngx_log_error(NGX_LOG_WARN, log, 0,
            "webrtc stun: Binding Response from \"%V\" missing IPv4 mapped address",
            &ngx_webrtc_worker.stun_server);
        goto reschedule;
    }

    sin = (const struct sockaddr_in *) &stun->mapped_addr;
    port = ntohs(sin->sin_port);
    {
        uint32_t  ip_host = ntohl(sin->sin_addr.s_addr);
        /* Reject 0.0.0.0, 127.0.0.0/8 loopback, 224.0.0.0/4 multicast, 240.0.0.0/4 reserved/broadcast */
        if (port == 0 || ip_host == 0 || (ip_host >> 24) == 127 ||
            (ip_host & 0xe0000000U) == 0xe0000000U)
        {
            ngx_log_error(NGX_LOG_WARN, log, 0,
                "webrtc stun: ignoring invalid or non-unicast mapped address from \"%V\"",
                &ngx_webrtc_worker.stun_server);
            goto reschedule;
        }
    }

    if (inet_ntop(AF_INET, &sin->sin_addr, (char *) ip_buf, sizeof(ip_buf))
        == NULL)
    {
        goto reschedule;
    }
    ip_len = ngx_strlen(ip_buf);

    if (!ngx_webrtc_worker.stun_mapped_valid) {
        ngx_memcpy(ngx_webrtc_worker.stun_mapped_ip_buf, ip_buf, ip_len + 1);
        ngx_webrtc_worker.stun_mapped_ip.data =
            ngx_webrtc_worker.stun_mapped_ip_buf;
        ngx_webrtc_worker.stun_mapped_ip.len = ip_len;
        ngx_webrtc_worker.stun_mapped_port = port;
        ngx_webrtc_worker.stun_mapped_valid = 1;

        ngx_log_error(NGX_LOG_NOTICE, log, 0,
            "webrtc stun: discovered public endpoint %V:%ui (local UDP :%ui)",
            &ngx_webrtc_worker.stun_mapped_ip, (ngx_uint_t) port,
            (ngx_uint_t) ngx_webrtc_worker.udp_port);

    } else if (port != ngx_webrtc_worker.stun_mapped_port ||
               ip_len != ngx_webrtc_worker.stun_mapped_ip.len ||
               ngx_strncmp(ip_buf, ngx_webrtc_worker.stun_mapped_ip.data,
                           ip_len) != 0)
    {
        ngx_log_error(NGX_LOG_NOTICE, log, 0,
            "webrtc stun: public endpoint changed %V:%ui -> %s:%ui",
            &ngx_webrtc_worker.stun_mapped_ip,
            (ngx_uint_t) ngx_webrtc_worker.stun_mapped_port,
            ip_buf, (ngx_uint_t) port);

        ngx_memcpy(ngx_webrtc_worker.stun_mapped_ip_buf, ip_buf, ip_len + 1);
        ngx_webrtc_worker.stun_mapped_ip.data =
            ngx_webrtc_worker.stun_mapped_ip_buf;
        ngx_webrtc_worker.stun_mapped_ip.len = ip_len;
        ngx_webrtc_worker.stun_mapped_port = port;
    } else {
        ngx_log_debug2(NGX_LOG_DEBUG_CORE, log, 0,
            "webrtc stun: refreshed public endpoint %V:%ui (unchanged)",
            &ngx_webrtc_worker.stun_mapped_ip, (ngx_uint_t) port);
    }

reschedule:
    if (ngx_webrtc_worker.stun_refresh > 0) {
        ngx_msec_t  next_ms = ngx_webrtc_worker.stun_mapped_valid
            ? ngx_webrtc_worker.stun_refresh
            : ngx_min(ngx_webrtc_worker.stun_refresh, (ngx_msec_t) 30000);
        ngx_add_timer(&ngx_webrtc_worker.stun_evt, next_ms);
    }
}


/* ===== Per-Worker UDP Packet Receive & RFC 7983 Demux ===== */

static void
ngx_rtmp_webrtc_handle_stun(const u_char *buf, size_t len,
    const struct sockaddr *peer, socklen_t peer_len)
{
    ngx_webrtc_stun_msg_t  stun;
    ngx_webrtc_session_t  *ws;
    u_char                 resp[256];
    size_t                 resp_len = 0;

    if (ngx_webrtc_stun_parse(buf, len, &stun) != NGX_OK) {
        return;
    }

    if (stun.msg_type == NGX_STUN_BINDING_RESPONSE ||
        stun.msg_type == NGX_STUN_BINDING_ERROR)
    {
        ngx_rtmp_webrtc_handle_stun_response(&stun, peer);
        return;
    }

    if (stun.msg_type != NGX_STUN_BINDING_REQUEST ||
        !stun.has_integrity ||
        stun.local_ufrag_len == 0 ||
        stun.remote_ufrag_len == 0)
    {
        return;
    }

    ws = ngx_rtmp_webrtc_find_by_ufrag(stun.local_ufrag, stun.local_ufrag_len);
    if (ws == NULL) {
        return;
    }

    if (ws->remote_ufrag_len != stun.remote_ufrag_len ||
        CRYPTO_memcmp(ws->remote_ufrag, stun.remote_ufrag,
                      ws->remote_ufrag_len) != 0)
    {
        ngx_log_error(NGX_LOG_WARN, ws->dummy_conn->log, 0,
            "webrtc stun: remote ufrag mismatch");
        return;
    }

    if (ngx_webrtc_stun_verify_integrity(buf, len, &stun,
            ws->local_pwd, ws->local_pwd_len) != NGX_OK)
    {
        ngx_log_error(NGX_LOG_WARN, ws->dummy_conn->log, 0,
            "webrtc stun: MESSAGE-INTEGRITY verification failed");
        return;
    }

    /* Lock/update peer remote address in O(1) peer hash table (handles NAT rebinding) */
    ngx_rtmp_webrtc_update_peer_addr(ws, peer, peer_len);
    ws->last_rx_msec = ngx_current_msec;

    if (!ws->ice_connected) {
        ws->ice_connected = 1;
        ngx_log_error(NGX_LOG_INFO, ws->dummy_conn->log, 0,
            "webrtc: ICE connected for session id=%*s", ws->id_len, ws->id);
    }

    if (ngx_webrtc_stun_build_binding_response(&stun, peer,
            ws->local_pwd, ws->local_pwd_len, resp, &resp_len) == NGX_OK)
    {
        (void) ngx_rtmp_webrtc_udp_send(ws, resp, resp_len);
    }

    /* If we are DTLS active (client), kick off handshake once ICE binds */
    if (ws->dtls.is_client && !ws->dtls_connected) {
        (void) ngx_webrtc_dtls_start(&ws->dtls, ngx_rtmp_webrtc_dtls_send_cb,
                                     ws, ws->dummy_conn->log);
    }
}


static void
ngx_rtmp_webrtc_handle_dtls(ngx_webrtc_session_t *ws,
    const u_char *buf, size_t len)
{
    ngx_int_t  rc;

    ws->last_rx_msec = ngx_current_msec;

    rc = ngx_webrtc_dtls_on_packet(&ws->dtls, buf, len,
            ngx_rtmp_webrtc_dtls_send_cb, ws, ws->dummy_conn->log);

    if (rc == NGX_DONE) {
        ws->dtls_connected = 1;

        if (ngx_webrtc_srtp_init(&ws->srtp_in, ws->dtls.srtp_profile,
                ws->dtls.remote_key, ws->dtls.remote_key_len, 1,
                ws->dummy_conn->log) != NGX_OK ||
            ngx_webrtc_srtp_init(&ws->srtp_out, ws->dtls.srtp_profile,
                ws->dtls.local_key, ws->dtls.local_key_len, 0,
                ws->dummy_conn->log) != NGX_OK)
        {
            ngx_log_error(NGX_LOG_ERR, ws->dummy_conn->log, 0,
                "webrtc: SRTP initialization failed");
            ngx_rtmp_finalize_session(ws->s);
            return;
        }

        /* Lazily allocate publisher depacketizer only after DTLS+SRTP succeeds */
        if (ws->is_publisher) {
            if (ws->depack == NULL) {
                ws->depack = ngx_pcalloc(ws->pool, sizeof(ngx_webrtc_depack_u));
                if (ws->depack == NULL) {
                    ngx_rtmp_finalize_session(ws->s);
                    return;
                }
            }
            if (ws->video_codec == NGX_WEBRTC_VIDEO_H265) {
                if (ws->depack->h265.au_buf == NULL &&
                    ngx_webrtc_h265_depack_init(&ws->depack->h265, ws->pool)
                    != NGX_OK)
                {
                    ngx_rtmp_finalize_session(ws->s);
                    return;
                }
            } else if (ws->video_codec == NGX_WEBRTC_VIDEO_AV1) {
                if (ws->depack->av1.tu_buf == NULL &&
                    ngx_webrtc_av1_depack_init(&ws->depack->av1, ws->pool)
                    != NGX_OK)
                {
                    ngx_rtmp_finalize_session(ws->s);
                    return;
                }
            } else if (ws->depack->h264.au_buf == NULL &&
                       ngx_webrtc_h264_depack_init(&ws->depack->h264, ws->pool)
                       != NGX_OK)
            {
                ngx_rtmp_finalize_session(ws->s);
                return;
            }
        }

        ws->srtp_ready = 1;
        if (ws->dtls_evt.timer_set) {
            ngx_del_timer(&ws->dtls_evt);
        }

        ngx_log_error(NGX_LOG_INFO, ws->dummy_conn->log, 0,
            "webrtc: SRTP ready for %s session id=%*s",
            ws->is_publisher ? "WHIP" : "WHEP", ws->id_len, ws->id);

        if (!ws->is_publisher) {
            /* Request immediate keyframe if publisher is WebRTC */
            ngx_rtmp_webrtc_request_keyframe(ws);
        } else {
            /* Ask WHIP publisher for an initial keyframe */
            ngx_rtmp_webrtc_send_pli_to_pub(ws);
        }

    } else if (rc == NGX_ABORT || rc == NGX_ERROR) {
        ngx_rtmp_finalize_session(ws->s);
    }
}


static void
ngx_rtmp_webrtc_handle_rtcp(ngx_webrtc_session_t *ws, u_char *buf, size_t len)
{
    uint16_t    seqs[64];
    ngx_uint_t  n, i;

    if (!ws->srtp_ready) {
        return;
    }

    if (ngx_webrtc_srtp_unprotect_rtcp(&ws->srtp_in, buf, &len) != NGX_OK) {
        return;
    }

    ws->last_rx_msec = ngx_current_msec;

    if (!ws->is_publisher) {
        /* Handle viewer NACKs from shared per-publisher NACK ring buffer */
        if (ngx_webrtc_worker.nack && ws->video_seq_synced) {
            ngx_rtmp_live_ctx_t    *lctx = ngx_rtmp_get_module_ctx(
                ws->s, ngx_rtmp_live_module);
            ngx_rtmp_webrtc_ctx_t  *pub_wctx = NULL;

            if (lctx && lctx->stream && lctx->stream->pub_ctx &&
                lctx->stream->pub_ctx->session)
            {
                pub_wctx = ngx_rtmp_get_module_ctx(
                    lctx->stream->pub_ctx->session, ngx_rtmp_webrtc_module);
            }

            if (pub_wctx && pub_wctx->nack_buf.slots != NULL) {
                n = ngx_webrtc_rtcp_parse_nack(buf, len, seqs, 64);
                for (i = 0; i < n; i++) {
                    uint16_t                 pub_seq = (uint16_t) (seqs[i] - ws->video_seq_offset);
                    ngx_webrtc_nack_slot_t  *slot;

                    slot = ngx_webrtc_nack_buf_get(&pub_wctx->nack_buf, pub_seq);
                    if (slot && slot->len >= NGX_WEBRTC_RTP_HEADER_SIZE) {
                        u_char  re_pkt[NGX_WEBRTC_RTP_MAX_PACKET + 32];
                        size_t  re_len = slot->len;

                        ngx_memcpy(re_pkt, slot->data, re_len);
                        /* Patch 12-byte RTP header for this viewer's PT, Seq, SSRC */
                        re_pkt[1] = (uint8_t) ((re_pkt[1] & 0x80) | (ws->video_pt & 0x7f));
                        re_pkt[2] = (u_char) (seqs[i] >> 8);
                        re_pkt[3] = (u_char) (seqs[i] & 0xff);
                        re_pkt[8]  = (u_char) (ws->video_ssrc_local >> 24);
                        re_pkt[9]  = (u_char) (ws->video_ssrc_local >> 16);
                        re_pkt[10] = (u_char) (ws->video_ssrc_local >> 8);
                        re_pkt[11] = (u_char) (ws->video_ssrc_local & 0xff);

                        if (ngx_webrtc_srtp_protect(&ws->srtp_out, re_pkt, &re_len)
                            == NGX_OK)
                        {
                            ws->nack_count++;
                            (void) ngx_rtmp_webrtc_udp_send(ws, re_pkt, re_len);
                        }
                    }
                }
            }
        }

        /* Handle viewer PLI/FIR */
        if (ngx_webrtc_rtcp_has_pli(buf, len)) {
            ws->pli_count++;
            ngx_rtmp_webrtc_request_keyframe(ws);
        }
    }
}


static void
ngx_rtmp_webrtc_handle_rtp(ngx_webrtc_session_t *ws, u_char *buf, size_t len)
{
    ngx_webrtc_rtp_pkt_t  pkt;

    if (!ws->srtp_ready || !ws->is_publisher) {
        return;
    }

    if (ngx_webrtc_srtp_unprotect(&ws->srtp_in, buf, &len) != NGX_OK) {
        return;
    }

    if (ngx_webrtc_rtp_parse(buf, len, &pkt) != NGX_OK) {
        return;
    }

    ws->last_rx_msec = ngx_current_msec;
    ws->pkt_recv++;
    ws->bytes_recv += len;

    if (ws->has_video && pkt.pt == ws->video_pt) {
        if (ws->video_ssrc_remote == 0) {
            ngx_flag_t  emitted = 0;
            if (ws->depack != NULL) {
                emitted = (ws->video_codec == NGX_WEBRTC_VIDEO_H265)
                    ? ws->depack->h265.cfg_emitted
                    : (ws->video_codec == NGX_WEBRTC_VIDEO_AV1)
                        ? ws->depack->av1.cfg_emitted
                        : ws->depack->h264.cfg_emitted;
            }
            ws->video_ssrc_remote = pkt.ssrc;
            if (!emitted) {
                ngx_rtmp_webrtc_send_pli_to_pub(ws);
            }
        }

        /* 1. Fast-path forward native RTP to WHEP subscribers */
        ngx_rtmp_webrtc_fastpath_forward(ws, 1, &pkt);

        /* 2. Bridge to RTMP/FLV/HLS/DASH/Record/Relay bus */
        if (ws->depack != NULL) {
            if (ws->video_codec == NGX_WEBRTC_VIDEO_H265) {
                (void) ngx_webrtc_h265_depack_rtp(&ws->depack->h265, &pkt,
                    ngx_rtmp_webrtc_flv_avc_cb, ws);
            } else if (ws->video_codec == NGX_WEBRTC_VIDEO_AV1) {
                (void) ngx_webrtc_av1_depack_rtp(&ws->depack->av1, &pkt,
                    ngx_rtmp_webrtc_flv_avc_cb, ws);
            } else {
                (void) ngx_webrtc_h264_depack_rtp(&ws->depack->h264, &pkt,
                    ngx_rtmp_webrtc_flv_avc_cb, ws);
            }
        }

    } else if (ws->has_audio && pkt.pt == ws->audio_pt) {
        if (ws->audio_ssrc_remote == 0) {
            ws->audio_ssrc_remote = pkt.ssrc;
        }

        /* 1. Fast-path forward native Opus/G.711 RTP to WHEP subscribers */
        ngx_rtmp_webrtc_fastpath_forward(ws, 0, &pkt);

        /* 2. Bridge to RTMP/FLV/HLS/DASH/Record/Relay bus */
        if (ws->audio_codec == NGX_WEBRTC_AUDIO_OPUS && ws->audio_transcode) {
            if (ws->opus_to_aac == NULL && !ws->opus_to_aac_tried) {
                ws->opus_to_aac_tried = 1;
                ws->opus_to_aac = ngx_webrtc_opus_to_aac_create(
                    ws->dummy_conn->log);
            }
            if (ws->opus_to_aac) {
                (void) ngx_webrtc_opus_to_aac_process(ws->opus_to_aac,
                    pkt.payload, pkt.payload_len, pkt.ts,
                    ngx_rtmp_webrtc_flv_aac_cb, ws);
            }
        } else if (ws->audio_codec == NGX_WEBRTC_AUDIO_PCMU ||
                   ws->audio_codec == NGX_WEBRTC_AUDIO_PCMA)
        {
            u_char  flv[1 + 1500];
            if (pkt.payload_len + 1 <= sizeof(flv)) {
                uint8_t  cid = (ws->audio_codec == NGX_WEBRTC_AUDIO_PCMU)
                    ? NGX_RTMP_AUDIO_G711U : NGX_RTMP_AUDIO_G711A;
                flv[0] = (uint8_t) ((cid << 4) | 0x02);
                ngx_memcpy(flv + 1, pkt.payload, pkt.payload_len);
                (void) ngx_rtmp_webrtc_inject_rtmp_msg(ws->s,
                    NGX_RTMP_MSG_AUDIO, pkt.ts / 8U, flv, pkt.payload_len + 1);
            }
        }
    }
}


static void
ngx_rtmp_webrtc_dispatch_udp_pkt(u_char *buf, size_t n,
    const struct sockaddr *peer, socklen_t peer_len)
{
    ngx_webrtc_session_t  *ws;

    if (n == 0) {
        return;
    }

    /* RFC 7983 Packet Demultiplexing */
    if (buf[0] < 20) {
        /* STUN */
        ngx_rtmp_webrtc_handle_stun(buf, n, peer, peer_len);

    } else if (buf[0] >= 20 && buf[0] <= 63) {
        /* DTLS */
        ws = ngx_rtmp_webrtc_find_by_peer(peer);
        if (ws) {
            ngx_rtmp_webrtc_handle_dtls(ws, buf, n);
        }

    } else if (buf[0] >= 128 && buf[0] <= 191) {
        /* RTP / RTCP */
        ws = ngx_rtmp_webrtc_find_by_peer(peer);
        if (ws) {
            if (ngx_webrtc_rtcp_is_rtcp(buf, n)) {
                ngx_rtmp_webrtc_handle_rtcp(ws, buf, n);
            } else {
                ngx_rtmp_webrtc_handle_rtp(ws, buf, n);
            }
        }
    }
}


static void
ngx_rtmp_webrtc_udp_recv(ngx_event_t *rev)
{
    ngx_uint_t  processed = 0;

#if defined(__linux__) && defined(MSG_DONTWAIT)
    static u_char                   bufs[NGX_WEBRTC_UDP_BATCH][2048];
    static struct sockaddr_storage  peers[NGX_WEBRTC_UDP_BATCH];
    static struct iovec             iovs[NGX_WEBRTC_UDP_BATCH];
    static struct mmsghdr           msgs[NGX_WEBRTC_UDP_BATCH];
    int                             nmsgs, i;

    while (processed < NGX_WEBRTC_UDP_RECV_BUDGET) {
        for (i = 0; i < NGX_WEBRTC_UDP_BATCH; i++) {
            ngx_memzero(&msgs[i], sizeof(msgs[i]));
            iovs[i].iov_base = bufs[i];
            iovs[i].iov_len = sizeof(bufs[i]);
            msgs[i].msg_hdr.msg_name = &peers[i];
            msgs[i].msg_hdr.msg_namelen = sizeof(peers[i]);
            msgs[i].msg_hdr.msg_iov = &iovs[i];
            msgs[i].msg_hdr.msg_iovlen = 1;
        }

        nmsgs = recvmmsg(ngx_webrtc_worker.udp_fd, msgs,
                         NGX_WEBRTC_UDP_BATCH, MSG_DONTWAIT, NULL);
        if (nmsgs <= 0) {
            break;
        }

        for (i = 0; i < nmsgs; i++) {
            ngx_rtmp_webrtc_dispatch_udp_pkt(bufs[i], (size_t) msgs[i].msg_len,
                (struct sockaddr *) &peers[i], msgs[i].msg_hdr.msg_namelen);
        }

        processed += (ngx_uint_t) nmsgs;
        if (nmsgs < NGX_WEBRTC_UDP_BATCH) {
            break;
        }
    }
#else
    u_char                   buf[2048];
    struct sockaddr_storage  peer;
    socklen_t                peer_len;
    ssize_t                  n;

    while (processed < NGX_WEBRTC_UDP_RECV_BUDGET) {
        peer_len = sizeof(peer);
        n = recvfrom(ngx_webrtc_worker.udp_fd, buf, sizeof(buf), 0,
                     (struct sockaddr *) &peer, &peer_len);
        if (n <= 0) {
            break;
        }

        ngx_rtmp_webrtc_dispatch_udp_pkt(buf, (size_t) n,
            (struct sockaddr *) &peer, peer_len);
        processed++;
    }
#endif

    /* Yield to HTTP/RTMP/timers if budget was reached and re-arm for next tick */
    if (processed >= NGX_WEBRTC_UDP_RECV_BUDGET) {
        ngx_post_event(rev, &ngx_posted_events);
    }
}


/* ===== Publish / Play & Async Notify Hooks ===== */

static ngx_int_t
ngx_rtmp_webrtc_publish(ngx_rtmp_session_t *s, ngx_rtmp_publish_t *v)
{
    ngx_int_t                   rc;
    ngx_webrtc_session_t       *ws;
    ngx_rtmp_webrtc_app_conf_t *wacf;

    rc = next_publish(s, v);

    ws = ngx_rtmp_webrtc_get_session(s);
    if (ws == NULL) {
        return rc;
    }

    {
        ngx_rtmp_live_ctx_t  *lctx;
        lctx = ngx_rtmp_get_module_ctx(s, ngx_rtmp_live_module);
        if (lctx == NULL || !lctx->publishing) {
            ngx_rtmp_webrtc_on_notify_done(s, NGX_ERROR);
            return NGX_ERROR;
        }
    }

    wacf = ngx_rtmp_get_module_app_conf(s, ngx_rtmp_webrtc_module);
    if (wacf == NULL || !wacf->webrtc) {
        ngx_log_error(NGX_LOG_ERR, s->connection->log, 0,
            "webrtc: WHIP publish rejected because 'webrtc on;' is not enabled "
            "on app '%V'", &s->app);
        ngx_rtmp_webrtc_on_notify_done(s, NGX_ERROR);
        return NGX_ERROR;
    }

    ws->audio_transcode = wacf->audio_transcode;
    ws->bframe_mode = wacf->bframe_mode;
    ws->wait_key = wacf->wait_key;
    ws->keyframe_interval = wacf->keyframe_interval;

    if (ws->is_publisher && ws->keyframe_interval > 0 && !ws->pli_evt.timer_set) {
        ws->pli_evt.data = ws;
        ws->pli_evt.log = ws->dummy_conn->log;
        ws->pli_evt.handler = ngx_rtmp_webrtc_pli_timer_handler;
        ngx_add_timer(&ws->pli_evt, ws->keyframe_interval);
    }

    /* Update stream name if rewritten by on_publish 3xx redirect */
    if (v->name[0] != '\0') {
        size_t  nlen = ngx_strlen(v->name);
        s->stream.data = ngx_palloc(ws->pool, nlen + 1);
        if (s->stream.data) {
            ngx_memcpy(s->stream.data, v->name, nlen + 1);
            s->stream.len = nlen;
        }
    }

    if (rc == NGX_OK && !ws->http_replied) {
        ngx_rtmp_webrtc_on_notify_done(s, NGX_OK);
    }

    return rc;
}


static ngx_int_t
ngx_rtmp_webrtc_close_stream(ngx_rtmp_session_t *s,
    ngx_rtmp_close_stream_t *v)
{
    ngx_webrtc_session_t  *ws;

    ws = ngx_rtmp_webrtc_get_session(s);
    if (ws != NULL) {
        /* Unlink from stream->webrtc_subs BEFORE live_close_stream may recycle stream */
        ngx_rtmp_webrtc_unlink_sub(ws);
    }

    return next_close_stream(s, v);
}


static ngx_int_t
ngx_rtmp_webrtc_play(ngx_rtmp_session_t *s, ngx_rtmp_play_t *v)
{
    ngx_int_t                   rc;
    ngx_webrtc_session_t       *ws;
    ngx_rtmp_webrtc_app_conf_t *wacf;
    ngx_rtmp_live_ctx_t        *lctx;

    rc = next_play(s, v);

    ws = ngx_rtmp_webrtc_get_session(s);
    if (ws == NULL) {
        return rc;
    }

    {
        ngx_webrtc_video_codec_e  pub_codec = NGX_WEBRTC_VIDEO_NONE;

        lctx = ngx_rtmp_get_module_ctx(s, ngx_rtmp_live_module);
        if (lctx == NULL || lctx->stream == NULL) {
            ngx_rtmp_webrtc_on_notify_done(s, NGX_ERROR);
            return NGX_ERROR;
        }

        if (lctx->stream->pub_ctx && lctx->stream->pub_ctx->session) {
            ngx_rtmp_session_t    *pub_s = lctx->stream->pub_ctx->session;
            ngx_webrtc_session_t  *pub_ws = ngx_rtmp_webrtc_get_session(pub_s);

            if (pub_ws && pub_ws->has_video) {
                pub_codec = pub_ws->video_codec;
            } else {
                ngx_rtmp_codec_ctx_t  *cctx = ngx_rtmp_get_module_ctx(
                    pub_s, ngx_rtmp_codec_module);
                if (cctx) {
                    pub_codec = ngx_rtmp_webrtc_codec_from_rtmp(
                        cctx->video_codec_id);
                }
            }
        }

        if (pub_codec != NGX_WEBRTC_VIDEO_NONE && ws->has_video &&
            ws->video_codec != pub_codec)
        {
            if (ws->offer == NULL ||
                ngx_webrtc_sdp_select_video_codec(ws->offer, pub_codec)
                != NGX_OK)
            {
                ngx_log_error(NGX_LOG_WARN, s->connection->log, 0,
                    "webrtc: WHEP offer does not support active publisher "
                    "video codec (%ui)", (ngx_uint_t) pub_codec);
                ws->codec_mismatch = 1;
                ngx_rtmp_webrtc_on_notify_done(s, NGX_ERROR);
                return NGX_ERROR;
            }
            ws->video_codec = pub_codec;
            ws->video_pt = (uint8_t) ws->offer->media[ws->offer->video_idx].selected_pt;
        }
    }

    wacf = ngx_rtmp_get_module_app_conf(s, ngx_rtmp_webrtc_module);
    if (wacf == NULL || !wacf->webrtc) {
        ngx_log_error(NGX_LOG_ERR, s->connection->log, 0,
            "webrtc: WHEP play rejected because 'webrtc on;' is not enabled "
            "on app '%V'", &s->app);
        ngx_rtmp_webrtc_on_notify_done(s, NGX_ERROR);
        return NGX_ERROR;
    }

    ws->audio_transcode = wacf->audio_transcode;
    ws->bframe_mode = wacf->bframe_mode;
    ws->wait_key = wacf->wait_key;
    ws->keyframe_interval = wacf->keyframe_interval;

    /* Register in per-stream direct WebRTC subscriber list */
    ngx_rtmp_webrtc_link_sub(ws, lctx->stream);

    if (ws->is_publisher && ws->keyframe_interval > 0 && !ws->pli_evt.timer_set) {
        ws->pli_evt.data = ws;
        ws->pli_evt.log = ws->dummy_conn->log;
        ws->pli_evt.handler = ngx_rtmp_webrtc_pli_timer_handler;
        ngx_add_timer(&ws->pli_evt, ws->keyframe_interval);
    }

    /* Update stream name if rewritten by on_play 3xx redirect */
    if (v->name[0] != '\0') {
        size_t  nlen = ngx_strlen(v->name);
        s->stream.data = ngx_palloc(ws->pool, nlen + 1);
        if (s->stream.data) {
            ngx_memcpy(s->stream.data, v->name, nlen + 1);
            s->stream.len = nlen;
        }
    }

    if (rc == NGX_OK && !ws->http_replied) {
        ngx_rtmp_webrtc_on_notify_done(s, NGX_OK);
    }

    return rc;
}


void
ngx_rtmp_webrtc_on_connect_done(ngx_rtmp_session_t *s, ngx_int_t rc)
{
    ngx_webrtc_session_t  *ws;

    ws = ngx_rtmp_webrtc_get_session(s);
    if (ws == NULL || ws->closing) {
        return;
    }

    if (rc != NGX_OK) {
        ngx_rtmp_webrtc_on_notify_done(s, NGX_ERROR);
        return;
    }

    if (ws->is_publisher) {
        ngx_rtmp_publish_t  vp;

        ngx_memzero(&vp, sizeof(vp));
        ngx_memcpy(vp.name, s->stream.data,
                   ngx_min(s->stream.len, NGX_RTMP_MAX_NAME - 1));
        ngx_memcpy(vp.args, s->args.data,
                   ngx_min(s->args.len, NGX_RTMP_MAX_ARGS - 1));
        ngx_memcpy(vp.type, "live", 4);

        if (ngx_rtmp_publish(s, &vp) != NGX_OK) {
            ngx_rtmp_webrtc_on_notify_done(s, NGX_ERROR);
        }
    } else {
        ngx_rtmp_play_t  vpl;

        ngx_memzero(&vpl, sizeof(vpl));
        ngx_memcpy(vpl.name, s->stream.data,
                   ngx_min(s->stream.len, NGX_RTMP_MAX_NAME - 1));
        ngx_memcpy(vpl.args, s->args.data,
                   ngx_min(s->args.len, NGX_RTMP_MAX_ARGS - 1));

        if (ngx_rtmp_play(s, &vpl) != NGX_OK) {
            ngx_rtmp_webrtc_on_notify_done(s, NGX_ERROR);
        }
    }
}


void
ngx_rtmp_webrtc_on_notify_done(ngx_rtmp_session_t *s, ngx_int_t rc)
{
    ngx_webrtc_session_t  *ws;

    ws = ngx_rtmp_webrtc_get_session(s);
    if (ws == NULL || ws->http_replied) {
        return;
    }

    ws->http_replied = 1;
    ngx_http_webrtc_finish_request(ws, rc);

    if (rc != NGX_OK) {
        ngx_rtmp_finalize_session(s);
    }
}


/* ===== Session Creation & SDP Answer ===== */

ngx_int_t
ngx_rtmp_webrtc_build_session_answer(ngx_webrtc_session_t *ws,
    ngx_pool_t *pool, ngx_str_t *out_sdp)
{
    ngx_webrtc_sdp_answer_params_t  ap;
    ngx_int_t                       rc;

    if (ws->offer == NULL) {
        return NGX_ERROR;
    }

    ngx_memzero(&ap, sizeof(ap));
    ap.local_ufrag.data = ws->local_ufrag;
    ap.local_ufrag.len  = ws->local_ufrag_len;
    ap.local_pwd.data   = ws->local_pwd;
    ap.local_pwd.len    = ws->local_pwd_len;
    ap.local_fingerprint.data = ngx_webrtc_worker.dtls_ctx.fingerprint;
    ap.local_fingerprint.len  = ngx_webrtc_worker.dtls_ctx.fingerprint_len;
    ap.candidate_ip     = ngx_webrtc_worker.candidate_ip;
    ap.candidate_port   = ngx_webrtc_worker.udp_port;
    if (ngx_webrtc_worker.stun_mapped_valid) {
        ap.srflx_ip     = ngx_webrtc_worker.stun_mapped_ip;
        ap.srflx_port   = ngx_webrtc_worker.stun_mapped_port;
    }
    ap.is_publisher     = ws->is_publisher;
    ap.video_ssrc       = ws->video_ssrc_local;
    ap.audio_ssrc       = ws->audio_ssrc_local;
    ap.stream_id        = ws->s->stream;

    rc = ngx_webrtc_sdp_build_answer(pool, ws->offer, &ap, out_sdp);
    /* Offer lives on HTTP r->pool and is no longer needed once answer is built */
    ws->offer = NULL;
    return rc;
}


ngx_webrtc_session_t *
ngx_rtmp_webrtc_create_session(ngx_http_request_t *r,
    ngx_rtmp_addr_conf_t *addr_conf, ngx_str_t *app, ngx_str_t *stream,
    ngx_str_t *args, const ngx_webrtc_sdp_offer_t *offer,
    ngx_flag_t is_publisher, ngx_str_t *loc_prefix,
    ngx_flag_t redirect_passthrough, ngx_flag_t cors,
    ngx_str_t *cors_origin)
{
    ngx_pool_t                *pool = NULL;
    ngx_connection_t          *dc;
    ngx_rtmp_connection_t     *rconn;
    ngx_rtmp_session_t        *s;
    ngx_rtmp_core_srv_conf_t  *cscf;
    ngx_rtmp_error_log_ctx_t  *lctx;
    ngx_rtmp_webrtc_ctx_t     *wctx;
    ngx_webrtc_session_t      *ws;
    ngx_log_t                 *log;
    ngx_flag_t                 dtls_client = 0;
    const u_char              *expected_fp = offer->session_fingerprint;
    uint32_t                   rnd_seq = 0;

    if (!ngx_webrtc_worker.initialized) {
        ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
            "webrtc: worker UDP listener not initialized "
            "(ensure 'webrtc on;' is configured inside an rtmp application)");
        return NULL;
    }

    if (ngx_rtmp_webrtc_is_at_capacity()) {
        ngx_log_error(NGX_LOG_WARN, r->connection->log, 0,
            "webrtc: max_sessions limit (%ui) reached",
            ngx_webrtc_worker.max_sessions);
        return NULL;
    }

    pool = ngx_create_pool(is_publisher ? 8192 : 4096, ngx_cycle->log);
    if (pool == NULL) {
        return NULL;
    }

    log = ngx_pcalloc(pool, sizeof(ngx_log_t));
    dc  = ngx_pcalloc(pool, sizeof(ngx_connection_t));
    rconn = ngx_pcalloc(pool, sizeof(ngx_rtmp_connection_t));
    ws  = ngx_pcalloc(pool, sizeof(ngx_webrtc_session_t));
    s   = ngx_pcalloc(pool, sizeof(ngx_rtmp_session_t));
    lctx = ngx_pcalloc(pool, sizeof(ngx_rtmp_error_log_ctx_t));
    wctx = ngx_pcalloc(pool, sizeof(ngx_rtmp_webrtc_ctx_t));

    if (log == NULL || dc == NULL || rconn == NULL || ws == NULL ||
        s == NULL || lctx == NULL || wctx == NULL)
    {
        ngx_destroy_pool(pool);
        return NULL;
    }

    *log = *ngx_cycle->log;
    dc->pool = pool;
    dc->fd = (ngx_socket_t) -1;
    dc->tcp_nodelay = NGX_TCP_NODELAY_DISABLED;
    dc->tcp_nopush = NGX_TCP_NOPUSH_DISABLED;
    dc->log = log;
    dc->read = ngx_pcalloc(pool, sizeof(ngx_event_t));
    dc->write = ngx_pcalloc(pool, sizeof(ngx_event_t));
    if (dc->read == NULL || dc->write == NULL) {
        ngx_destroy_pool(pool);
        return NULL;
    }
    dc->read->log = log;
    dc->read->data = dc;
    dc->write->log = log;
    dc->write->data = dc;
    dc->write->write = 1;
    dc->number = ngx_atomic_fetch_add(ngx_connection_counter, 1);
    dc->addr_text.len = r->connection->addr_text.len;
    dc->addr_text.data = ngx_pstrdup(pool, &r->connection->addr_text);
    dc->sockaddr = ngx_palloc(pool, r->connection->socklen);
    if (dc->sockaddr) {
        ngx_memcpy(dc->sockaddr, r->connection->sockaddr,
                   r->connection->socklen);
        dc->socklen = r->connection->socklen;
    }
    dc->data = s;

    rconn->addr_conf = addr_conf;
    rconn->conf_ctx = addr_conf->default_server->ctx;

    s->rtmp_connection = rconn;
    s->main_conf = addr_conf->default_server->ctx->main_conf;
    s->srv_conf  = addr_conf->default_server->ctx->srv_conf;
    s->addr_text = &addr_conf->addr_text;
    s->connection = dc;
    s->webrtc = 1;

    lctx->client = &dc->addr_text;
    lctx->session = s;
    log->connection = dc->number;
    log->handler = ngx_rtmp_log_error;
    log->data = lctx;
    dc->log_error = NGX_ERROR_INFO;

    s->ctx = ngx_pcalloc(pool, sizeof(void *) * ngx_rtmp_max_module);
    if (s->ctx == NULL) {
        ngx_destroy_pool(pool);
        return NULL;
    }

    cscf = ngx_rtmp_get_module_srv_conf(s, ngx_rtmp_core_module);
    /* WebRTC sessions use UDP egress and never touch RTMP TCP out/in_streams queues */
    s->out_queue = cscf->out_queue;
    s->out_cork  = cscf->out_cork;
#if (nginx_version >= 1007005)
    ngx_queue_init(&s->posted_dry_events);
#endif
    s->epoch = ngx_current_msec;
    s->timeout = cscf->timeout;
    s->buflen = cscf->buflen;
    s->in_chunk_size = NGX_RTMP_DEFAULT_CHUNK_SIZE;

    /* Populate WebRTC session */
    ws->pool = pool;
    ws->dummy_conn = dc;
    ws->s = s;
    ws->pending_r = r;
    ws->redirect_passthrough = redirect_passthrough;
    ws->http_cors = cors;
    if (cors_origin && cors_origin->len > 0) {
        ws->http_cors_origin.data = ngx_pstrdup(pool, cors_origin);
        ws->http_cors_origin.len  = cors_origin->len;
    }
    ws->is_publisher = is_publisher;
    ws->offer = ngx_palloc(r->pool, sizeof(ngx_webrtc_sdp_offer_t));
    if (ws->offer == NULL) {
        goto failed;
    }
    *ws->offer = *offer;
    ws->created_msec = ngx_current_msec;
    ws->last_rx_msec = ngx_current_msec;

    if (r->headers_in.authorization &&
        r->headers_in.authorization->value.len > 0)
    {
        if (ngx_webrtc_hash_auth(&r->headers_in.authorization->value,
                                 ws->auth_hash) != NGX_OK)
        {
            goto failed;
        }
        ws->has_auth = 1;
    }

    if (loc_prefix && loc_prefix->len > 0) {
        ws->pending_location_prefix.data = ngx_pstrdup(pool, loc_prefix);
        ws->pending_location_prefix.len  = loc_prefix->len;
    }

    if (ngx_webrtc_gen_alnum(ws->id, 24) != NGX_OK ||
        ngx_webrtc_gen_alnum(ws->local_ufrag, 12) != NGX_OK ||
        ngx_webrtc_gen_alnum(ws->local_pwd, 24) != NGX_OK ||
        ngx_webrtc_rand_u32(&ws->video_ssrc_local) != NGX_OK ||
        ngx_webrtc_rand_u32(&ws->audio_ssrc_local) != NGX_OK ||
        ngx_webrtc_rand_u32(&rnd_seq) != NGX_OK)
    {
        goto failed;
    }
    ws->id_len = 24;
    ws->local_ufrag_len = 12;
    ws->local_pwd_len = 24;

    ngx_memcpy(ws->remote_ufrag, offer->session_ufrag,
               sizeof(ws->remote_ufrag));
    ws->remote_ufrag_len = ngx_strlen(ws->remote_ufrag);
    ngx_memcpy(ws->remote_pwd, offer->session_pwd,
               sizeof(ws->remote_pwd));

    ws->video_seq = (uint16_t) (rnd_seq & 0xffff);
    ws->audio_seq = (uint16_t) ((rnd_seq >> 16) & 0xffff);

    if (offer->video_idx >= 0 &&
        offer->media[offer->video_idx].selected_pt >= 0)
    {
        const ngx_webrtc_sdp_media_t *vm = &offer->media[offer->video_idx];
        ws->has_video = 1;
        ws->video_pt = (uint8_t) vm->selected_pt;
        ws->video_codec = vm->video_codec;
        ws->video_ssrc_remote = vm->remote_ssrc;
        if (vm->fingerprint[0] != '\0') {
            expected_fp = vm->fingerprint;
        }
        if (vm->setup == NGX_WEBRTC_SETUP_PASSIVE) {
            dtls_client = 1;
        }
    }

    if (offer->audio_idx >= 0 &&
        offer->media[offer->audio_idx].selected_pt >= 0)
    {
        const ngx_webrtc_sdp_media_t *am = &offer->media[offer->audio_idx];
        ws->has_audio = 1;
        ws->audio_pt = (uint8_t) am->selected_pt;
        ws->audio_codec = am->audio_codec;
        ws->audio_ssrc_remote = am->remote_ssrc;
        if (!ws->has_video && am->fingerprint[0] != '\0') {
            expected_fp = am->fingerprint;
        }
        if (!ws->has_video && am->setup == NGX_WEBRTC_SETUP_PASSIVE) {
            dtls_client = 1;
        }
    }

    if (!ws->has_video && !ws->has_audio) {
        ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
            "webrtc: no compatible H.264 video or Opus/G.711 audio codec in SDP offer");
        goto failed;
    }

    if (ngx_webrtc_dtls_init(&ws->dtls, &ngx_webrtc_worker.dtls_ctx,
                             dtls_client, expected_fp,
                             ngx_strlen(expected_fp), log) != NGX_OK)
    {
        goto failed;
    }

    wctx->ws = ws;
    ngx_rtmp_set_ctx(s, wctx, ngx_rtmp_webrtc_module);

    /* Register in worker session list & O(1) hash tables */
    ngx_rtmp_webrtc_link_session(ws);

    /* Start DTLS retransmit timer (idle timeouts use single worker sweep timer) */
    ws->dtls_evt.data = ws;
    ws->dtls_evt.log = log;
    ws->dtls_evt.handler = ngx_rtmp_webrtc_dtls_timer_handler;
    ngx_add_timer(&ws->dtls_evt, 500);

    ++ngx_rtmp_naccepted;

    if (ngx_rtmp_fire_event(s, NGX_RTMP_CONNECT, NULL, NULL) != NGX_OK) {
        goto failed_linked;
    }

    return ws;

failed_linked:
    ngx_rtmp_webrtc_unlink_session(ws);
    if (ws->dtls_evt.timer_set) {
        ngx_del_timer(&ws->dtls_evt);
    }
    if (ws->pli_evt.timer_set) {
        ngx_del_timer(&ws->pli_evt);
    }
    if (ws->dummy_conn) {
        if (ws->dummy_conn->read && ws->dummy_conn->read->timer_set) {
            ngx_del_timer(ws->dummy_conn->read);
        }
        if (ws->dummy_conn->write && ws->dummy_conn->write->timer_set) {
            ngx_del_timer(ws->dummy_conn->write);
        }
    }
    ngx_webrtc_dtls_destroy(&ws->dtls);

failed:
    if (s->in_pool) {
        ngx_destroy_pool(s->in_pool);
    }
    if (s->in_streams_pool) {
        ngx_destroy_pool(s->in_streams_pool);
    }
    if (s->out_pool) {
        ngx_destroy_pool(s->out_pool);
    }
    ngx_destroy_pool(pool);
    return NULL;
}


ngx_int_t
ngx_rtmp_webrtc_start_session(ngx_webrtc_session_t *ws,
    ngx_http_request_t *r, ngx_str_t *app, ngx_str_t *stream, ngx_str_t *args)
{
    ngx_rtmp_session_t  *s = ws->s;
    ngx_pool_t          *pool = ws->pool;
    ngx_rtmp_connect_t   v;
    u_char               name_buf[NGX_RTMP_MAX_NAME];

    ngx_memzero(&v, sizeof(v));
    ngx_memcpy(v.app, app->data, ngx_min(app->len, sizeof(v.app) - 1));
    if (args && args->len > 0) {
        ngx_memcpy(v.args, args->data,
                   ngx_min(args->len, sizeof(v.args) - 1));
    }
    ngx_memcpy(v.flashver, ws->is_publisher ? "webrtc-whip 1.0" : "webrtc-whep 1.0",
               15);

    if (r->headers_in.host) {
        *ngx_snprintf(v.tc_url, NGX_RTMP_MAX_URL - 1, "http://%V/%V",
                      &r->headers_in.host->value, app) = 0;
    } else {
        *ngx_snprintf(v.tc_url, NGX_RTMP_MAX_URL - 1, "http://localhost/%V",
                      app) = 0;
    }

    s->app.len = ngx_strlen(v.app);
    s->app.data = ngx_palloc(pool, s->app.len + 1);
    ngx_memcpy(s->app.data, v.app, s->app.len + 1);

    s->args.len = ngx_strlen(v.args);
    s->args.data = ngx_palloc(pool, s->args.len + 1);
    ngx_memcpy(s->args.data, v.args, s->args.len + 1);

    s->flashver.len = ngx_strlen(v.flashver);
    s->flashver.data = ngx_palloc(pool, s->flashver.len + 1);
    ngx_memcpy(s->flashver.data, v.flashver, s->flashver.len + 1);

    s->tc_url.len = ngx_strlen(v.tc_url);
    s->tc_url.data = ngx_palloc(pool, s->tc_url.len + 1);
    ngx_memcpy(s->tc_url.data, v.tc_url, s->tc_url.len + 1);

    s->stream.len = stream->len;
    s->stream.data = ngx_palloc(pool, stream->len + 1);
    ngx_memcpy(s->stream.data, stream->data, stream->len);
    s->stream.data[stream->len] = '\0';

    ngx_memzero(name_buf, sizeof(name_buf));
    ngx_memcpy(name_buf, stream->data,
               ngx_min(stream->len, NGX_RTMP_MAX_NAME - 1));

    if (ngx_rtmp_process_request_line(s, name_buf, v.args,
            (const u_char *) "webrtc connect") != NGX_OK)
    {
        ngx_rtmp_webrtc_on_notify_done(s, NGX_ERROR);
        return NGX_ERROR;
    }

    if (ngx_rtmp_process_virtual_host(s) != NGX_OK) {
        ngx_rtmp_webrtc_on_notify_done(s, NGX_ERROR);
        return NGX_ERROR;
    }

    if (ngx_rtmp_connect(s, &v) != NGX_OK) {
        ngx_rtmp_webrtc_on_notify_done(s, NGX_ERROR);
        return NGX_ERROR;
    }

    if (!s->notify_connect) {
        ngx_rtmp_webrtc_on_connect_done(s, NGX_OK);
    }

    return NGX_OK;
}
