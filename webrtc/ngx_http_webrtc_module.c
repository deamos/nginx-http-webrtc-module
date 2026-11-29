/*
 * Copyright (C) nginx-http-webrtc-module contributors
 * HTTP WHIP (RFC 9725) & WHEP signaling handler module
 */

#include <ngx_config.h>
#include <ngx_core.h>
#include <ngx_http.h>
#include "ngx_http_webrtc_module.h"
#include "ngx_http_flv_live_module.h"


typedef struct {
    ngx_flag_t    whip_live;
    ngx_flag_t    whep_live;
    ngx_str_t     default_app;
    ngx_uint_t    rtmp_port;
    ngx_flag_t    cors;
    ngx_str_t     cors_origin;
    ngx_flag_t    redirect_passthrough;
} ngx_http_webrtc_loc_conf_t;

typedef struct {
    ngx_webrtc_session_t  *ws;
    ngx_str_t              app;
    ngx_str_t              stream;
    ngx_uint_t             port;
    ngx_str_t              loc_prefix;
    ngx_flag_t             is_publisher;
} ngx_http_webrtc_req_ctx_t;


static ngx_int_t ngx_http_webrtc_postconfiguration(ngx_conf_t *cf);
static void *ngx_http_webrtc_create_loc_conf(ngx_conf_t *cf);
static char *ngx_http_webrtc_merge_loc_conf(ngx_conf_t *cf,
    void *parent, void *child);
static ngx_int_t ngx_http_webrtc_handler(ngx_http_request_t *r);
static void ngx_http_webrtc_body_handler(ngx_http_request_t *r);


static ngx_command_t  ngx_http_webrtc_commands[] = {

    { ngx_string("whip_live"),
      NGX_HTTP_LOC_CONF|NGX_CONF_TAKE1,
      ngx_conf_set_flag_slot,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_webrtc_loc_conf_t, whip_live),
      NULL },

    { ngx_string("whep_live"),
      NGX_HTTP_LOC_CONF|NGX_CONF_TAKE1,
      ngx_conf_set_flag_slot,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_webrtc_loc_conf_t, whep_live),
      NULL },

    { ngx_string("webrtc_app"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF|NGX_CONF_TAKE1,
      ngx_conf_set_str_slot,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_webrtc_loc_conf_t, default_app),
      NULL },

    { ngx_string("webrtc_port"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF|NGX_CONF_TAKE1,
      ngx_conf_set_num_slot,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_webrtc_loc_conf_t, rtmp_port),
      NULL },

    { ngx_string("webrtc_cors"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF|NGX_CONF_TAKE1,
      ngx_conf_set_flag_slot,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_webrtc_loc_conf_t, cors),
      NULL },

    { ngx_string("webrtc_cors_origin"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF|NGX_CONF_TAKE1,
      ngx_conf_set_str_slot,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_webrtc_loc_conf_t, cors_origin),
      NULL },

    { ngx_string("webrtc_redirect_passthrough"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF|NGX_CONF_TAKE1,
      ngx_conf_set_flag_slot,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_webrtc_loc_conf_t, redirect_passthrough),
      NULL },

    ngx_null_command
};


static ngx_http_module_t  ngx_http_webrtc_module_ctx = {
    NULL,
    ngx_http_webrtc_postconfiguration,
    NULL,
    NULL,
    NULL,
    NULL,
    ngx_http_webrtc_create_loc_conf,
    ngx_http_webrtc_merge_loc_conf
};


ngx_module_t  ngx_http_webrtc_module = {
    NGX_MODULE_V1,
    &ngx_http_webrtc_module_ctx,
    ngx_http_webrtc_commands,
    NGX_HTTP_MODULE,
    NULL,
    NULL,
    ngx_rtmp_webrtc_worker_init,
    NULL,
    NULL,
    ngx_rtmp_webrtc_worker_exit,
    NULL,
    NGX_MODULE_V1_PADDING
};


static ngx_int_t
ngx_http_webrtc_postconfiguration(ngx_conf_t *cf)
{
    ngx_http_handler_pt        *h;
    ngx_http_core_main_conf_t  *cmcf;

    cmcf = ngx_http_conf_get_module_main_conf(cf, ngx_http_core_module);

    h = ngx_array_push(&cmcf->phases[NGX_HTTP_CONTENT_PHASE].handlers);
    if (h == NULL) {
        return NGX_ERROR;
    }

    *h = ngx_http_webrtc_handler;

    return NGX_OK;
}


static void *
ngx_http_webrtc_create_loc_conf(ngx_conf_t *cf)
{
    ngx_http_webrtc_loc_conf_t  *conf;

    conf = ngx_pcalloc(cf->pool, sizeof(ngx_http_webrtc_loc_conf_t));
    if (conf == NULL) {
        return NULL;
    }

    conf->whip_live = NGX_CONF_UNSET;
    conf->whep_live = NGX_CONF_UNSET;
    conf->rtmp_port = NGX_CONF_UNSET_UINT;
    conf->cors = NGX_CONF_UNSET;
    conf->redirect_passthrough = NGX_CONF_UNSET;

    return conf;
}


static char *
ngx_http_webrtc_merge_loc_conf(ngx_conf_t *cf, void *parent, void *child)
{
    ngx_http_webrtc_loc_conf_t  *prev = parent;
    ngx_http_webrtc_loc_conf_t  *conf = child;

    ngx_conf_merge_value(conf->whip_live, prev->whip_live, 0);
    ngx_conf_merge_value(conf->whep_live, prev->whep_live, 0);
    ngx_conf_merge_str_value(conf->default_app, prev->default_app, "");
    ngx_conf_merge_uint_value(conf->rtmp_port, prev->rtmp_port, 1935);
    ngx_conf_merge_value(conf->cors, prev->cors, 1);
    ngx_conf_merge_str_value(conf->cors_origin, prev->cors_origin, "*");
    ngx_conf_merge_value(conf->redirect_passthrough,
                         prev->redirect_passthrough, 1);

    return NGX_CONF_OK;
}


static void
ngx_http_webrtc_add_header(ngx_http_request_t *r, const char *key,
    const u_char *val, size_t val_len)
{
    ngx_table_elt_t  *h;

    h = ngx_list_push(&r->headers_out.headers);
    if (h == NULL) {
        return;
    }

    h->hash = 1;
    h->key.data = (u_char *) key;
    h->key.len = ngx_strlen(key);
    h->value.data = (u_char *) val;
    h->value.len = val_len;
}


static void
ngx_http_webrtc_add_cors(ngx_http_request_t *r, ngx_flag_t cors,
    ngx_str_t *origin)
{
    const u_char  *orig_data = (const u_char *) "*";
    size_t         orig_len = 1;

    if (!cors) {
        return;
    }

    if (origin && origin->len > 0) {
        orig_data = origin->data;
        orig_len = origin->len;
    }

    ngx_http_webrtc_add_header(r, "Access-Control-Allow-Origin",
        orig_data, orig_len);
    ngx_http_webrtc_add_header(r, "Access-Control-Allow-Methods",
        (const u_char *) "POST, PATCH, DELETE, OPTIONS",
        sizeof("POST, PATCH, DELETE, OPTIONS") - 1);
    ngx_http_webrtc_add_header(r, "Access-Control-Allow-Headers",
        (const u_char *) "Authorization, Content-Type, If-Match",
        sizeof("Authorization, Content-Type, If-Match") - 1);
    ngx_http_webrtc_add_header(r, "Access-Control-Expose-Headers",
        (const u_char *) "Location, ETag, Link, Accept-Patch",
        sizeof("Location, ETag, Link, Accept-Patch") - 1);
}


static ngx_int_t
ngx_http_webrtc_send_simple(ngx_http_request_t *r, ngx_uint_t status,
    ngx_flag_t cors, ngx_str_t *cors_origin, const char *ctype,
    const u_char *body, size_t body_len)
{
    ngx_buf_t    *b;
    ngx_chain_t   out;
    ngx_int_t     rc;

    ngx_http_webrtc_add_cors(r, cors, cors_origin);

    r->headers_out.status = status;
    r->headers_out.content_length_n = (off_t) body_len;

    if (ctype) {
        r->headers_out.content_type.data = (u_char *) ctype;
        r->headers_out.content_type.len = ngx_strlen(ctype);
        r->headers_out.content_type_len = r->headers_out.content_type.len;
    }

    if (body_len == 0) {
        r->header_only = 1;
        return ngx_http_send_header(r);
    }

    rc = ngx_http_send_header(r);
    if (rc == NGX_ERROR || rc > NGX_OK || r->header_only) {
        return rc;
    }

    b = ngx_create_temp_buf(r->pool, body_len);
    if (b == NULL) {
        return NGX_HTTP_INTERNAL_SERVER_ERROR;
    }

    b->last = ngx_cpymem(b->pos, body, body_len);
    b->last_buf = 1;
    b->last_in_chain = 1;

    out.buf = b;
    out.next = NULL;

    return ngx_http_output_filter(r, &out);
}


/* Locate matching RTMP addr_conf for target port (same logic as flv_live) */
static ngx_rtmp_addr_conf_t *
ngx_http_webrtc_find_addr_conf(ngx_uint_t target_port)
{
    ngx_listening_t  *ls;
    ngx_uint_t        i;
    ngx_rtmp_port_t  *rport;

    ls = ngx_cycle->listening.elts;
    for (i = 0; i < ngx_cycle->listening.nelts; i++) {
        if (ls[i].handler != ngx_rtmp_init_connection) {
            continue;
        }

        if (ls[i].sockaddr->sa_family == AF_UNIX) {
            continue;
        }

        if (ngx_inet_get_port(ls[i].sockaddr) == (in_port_t) target_port) {
            rport = ls[i].servers;
            if (rport && rport->naddrs > 0) {
#if (NGX_HAVE_INET6)
                if (ls[i].sockaddr->sa_family == AF_INET6) {
                    ngx_rtmp_in6_addr_t  *addr6 = rport->addrs;
                    return &addr6[0].conf;
                }
#endif
                {
                    ngx_rtmp_in_addr_t  *addr = rport->addrs;
                    return &addr[0].conf;
                }
            }
        }
    }

    /* Fallback to first non-UNIX RTMP listener */
    for (i = 0; i < ngx_cycle->listening.nelts; i++) {
        if (ls[i].handler != ngx_rtmp_init_connection ||
            ls[i].sockaddr->sa_family == AF_UNIX)
        {
            continue;
        }
        rport = ls[i].servers;
        if (rport && rport->naddrs > 0) {
            ngx_rtmp_in_addr_t  *addr = rport->addrs;
            return &addr[0].conf;
        }
    }

    return NULL;
}


/*
 * Parse session resource path: .../session/<id>
 */
static ngx_flag_t
ngx_http_webrtc_extract_session_id(ngx_str_t *uri, ngx_str_t *out_id)
{
    static const char  needle[] = "/session/";
    size_t             nlen = sizeof(needle) - 1;
    size_t             i;

    if (uri->len <= nlen) {
        return 0;
    }

    for (i = 0; i + nlen < uri->len; i++) {
        if (ngx_strncmp(uri->data + i, needle, nlen) == 0) {
            out_id->data = uri->data + i + nlen;
            out_id->len  = uri->len - (i + nlen);
            while (out_id->len > 0 && out_id->data[out_id->len - 1] == '/') {
                out_id->len--;
            }
            return out_id->len > 0;
        }
    }

    return 0;
}


/*
 * Resolve app & stream from either:
 *   1. Query string: ?app=live&stream=mystream (compatible with flv_live)
 *   2. Path segments after location prefix: /whip/<app>/<stream> or /whip/<stream>
 */
static ngx_int_t
ngx_http_webrtc_parse_target(ngx_http_request_t *r,
    ngx_http_webrtc_loc_conf_t *wlcf, ngx_http_webrtc_req_ctx_t *ctx)
{
    ngx_str_t                  arg_port;
    ngx_http_core_loc_conf_t  *clcf;
    u_char                    *p, *end, *slash;
    size_t                     plen;

    ctx->port = wlcf->rtmp_port;
    if (ngx_http_arg(r, (u_char *) "port", 4, &arg_port) == NGX_OK) {
        ngx_int_t  pn = ngx_atoi(arg_port.data, arg_port.len);
        if (pn > 0 && pn <= 65535) {
            ctx->port = (ngx_uint_t) pn;
        }
    }

    (void) ngx_http_arg(r, (u_char *) "app", 3, &ctx->app);
    (void) ngx_http_arg(r, (u_char *) "stream", 6, &ctx->stream);

    clcf = ngx_http_get_module_loc_conf(r, ngx_http_core_module);
    ctx->loc_prefix = clcf->name;
    while (ctx->loc_prefix.len > 1 &&
           ctx->loc_prefix.data[ctx->loc_prefix.len - 1] == '/')
    {
        ctx->loc_prefix.len--;
    }

    if (ctx->app.len > 0 && ctx->stream.len > 0) {
        return NGX_OK;
    }

    /* Extract trailing path after location prefix */
    plen = ctx->loc_prefix.len;
    if (r->uri.len > plen &&
        ngx_strncmp(r->uri.data, ctx->loc_prefix.data, plen) == 0)
    {
        p = r->uri.data + plen;
        end = r->uri.data + r->uri.len;

        while (p < end && *p == '/') {
            p++;
        }
        while (end > p && *(end - 1) == '/') {
            end--;
        }

        if (p < end) {
            slash = ngx_strlchr(p, end, '/');
            if (slash != NULL) {
                if (ctx->app.len == 0) {
                    ctx->app.data = p;
                    ctx->app.len = (size_t) (slash - p);
                }
                p = slash + 1;
                while (p < end && *p == '/') {
                    p++;
                }
                if (ctx->stream.len == 0 && p < end) {
                    ctx->stream.data = p;
                    ctx->stream.len = (size_t) (end - p);
                }
            } else {
                if (ctx->stream.len == 0) {
                    ctx->stream.data = p;
                    ctx->stream.len = (size_t) (end - p);
                }
            }
        }
    }

    if (ctx->app.len == 0 && wlcf->default_app.len > 0) {
        ctx->app = wlcf->default_app;
    }

    if (ctx->app.len == 0 || ctx->stream.len == 0) {
        return NGX_ERROR;
    }

    return NGX_OK;
}


static void
ngx_http_webrtc_req_cleanup(void *data)
{
    ngx_http_webrtc_req_ctx_t  *ctx = data;

    if (ctx->ws) {
        if (ctx->ws->pending_r) {
            ctx->ws->pending_r = NULL;
        }
        ctx->ws->offer = NULL;
    }
}


void
ngx_http_webrtc_finish_request(ngx_webrtc_session_t *ws, ngx_int_t rc)
{
    ngx_http_request_t         *r = ws->pending_r;
    ngx_http_webrtc_req_ctx_t  *ctx;
    ngx_str_t                   sdp_answer;
    u_char                     *loc, *etag;
    size_t                      loc_len, etag_len;
    ngx_int_t                   hrc;

    if (r == NULL) {
        return;
    }
    ws->pending_r = NULL;
    ctx = ngx_http_get_module_ctx(r, ngx_http_webrtc_module);
    if (ctx) {
        ctx->ws = NULL;
    }

    if (rc == NGX_AGAIN && ws->redirect_passthrough &&
        ws->s->webrtc_redirect_url.len > 0)
    {
        ws->offer = NULL;
        /* External HTTP/HTTPS redirect from on_publish/on_play -> 307 Temporary Redirect */
        ngx_http_webrtc_add_header(r, "Location",
            ws->s->webrtc_redirect_url.data,
            ws->s->webrtc_redirect_url.len);
        hrc = ngx_http_webrtc_send_simple(r, NGX_HTTP_TEMPORARY_REDIRECT,
            ws->http_cors, &ws->http_cors_origin, NULL, NULL, 0);
        ngx_http_finalize_request(r, hrc);
        return;
    }

    if (rc != NGX_OK) {
        ws->offer = NULL;
        if (ws->codec_mismatch) {
            hrc = ngx_http_webrtc_send_simple(r, 406,
                ws->http_cors, &ws->http_cors_origin, "text/plain",
                (const u_char *) "WebRTC viewer SDP does not support active "
                                 "stream video codec\n",
                sizeof("WebRTC viewer SDP does not support active "
                       "stream video codec\n") - 1);
            ngx_http_finalize_request(r, hrc);
            return;
        }
        hrc = ngx_http_webrtc_send_simple(r, NGX_HTTP_FORBIDDEN,
            ws->http_cors, &ws->http_cors_origin, "text/plain",
            (const u_char *) "WebRTC session rejected\n",
            sizeof("WebRTC session rejected\n") - 1);
        ngx_http_finalize_request(r, hrc);
        return;
    }

    if (ngx_rtmp_webrtc_build_session_answer(ws, r->pool, &sdp_answer)
        != NGX_OK)
    {
        hrc = ngx_http_webrtc_send_simple(r, NGX_HTTP_INTERNAL_SERVER_ERROR,
            ws->http_cors, &ws->http_cors_origin, "text/plain",
            (const u_char *) "Failed to build SDP answer\n",
            sizeof("Failed to build SDP answer\n") - 1);
        ngx_http_finalize_request(r, hrc);
        return;
    }

    /* Location: <prefix>/session/<id> */
    loc_len = ws->pending_location_prefix.len + sizeof("/session/") - 1 +
              ws->id_len;
    loc = ngx_palloc(r->pool, loc_len + 1);
    if (loc) {
        u_char  *p = ngx_cpymem(loc, ws->pending_location_prefix.data,
                                ws->pending_location_prefix.len);
        p = ngx_cpymem(p, "/session/", sizeof("/session/") - 1);
        p = ngx_cpymem(p, ws->id, ws->id_len);
        *p = '\0';
        ngx_http_webrtc_add_header(r, "Location", loc, loc_len);
    }

    /* ETag: "<id>" */
    etag_len = ws->id_len + 2;
    etag = ngx_palloc(r->pool, etag_len + 1);
    if (etag) {
        etag[0] = '"';
        ngx_memcpy(etag + 1, ws->id, ws->id_len);
        etag[ws->id_len + 1] = '"';
        etag[ws->id_len + 2] = '\0';
        ngx_http_webrtc_add_header(r, "ETag", etag, etag_len);
    }

    ngx_http_webrtc_add_header(r, "Accept-Patch",
        (const u_char *) "application/trickle-ice-sdpfrag",
        sizeof("application/trickle-ice-sdpfrag") - 1);

    hrc = ngx_http_webrtc_send_simple(r, NGX_HTTP_CREATED, ws->http_cors,
        &ws->http_cors_origin, "application/sdp",
        sdp_answer.data, sdp_answer.len);
    ngx_http_finalize_request(r, hrc);
}


static u_char *
ngx_http_webrtc_collect_body(ngx_http_request_t *r, size_t *out_len)
{
    ngx_chain_t  *cl;
    size_t        total = 0, n;
    u_char       *buf, *p;

    if (r->request_body == NULL || r->request_body->bufs == NULL) {
        return NULL;
    }

    for (cl = r->request_body->bufs; cl; cl = cl->next) {
        if (cl->buf->in_file) {
            return NULL;
        }
        total += (size_t) (cl->buf->last - cl->buf->pos);
    }

    if (total == 0 || total > 65536) {
        return NULL;
    }

    buf = ngx_palloc(r->pool, total + 1);
    if (buf == NULL) {
        return NULL;
    }

    p = buf;
    for (cl = r->request_body->bufs; cl; cl = cl->next) {
        n = (size_t) (cl->buf->last - cl->buf->pos);
        if (n > 0) {
            p = ngx_cpymem(p, cl->buf->pos, n);
        }
    }
    *p = '\0';
    *out_len = total;

    return buf;
}


static void
ngx_http_webrtc_body_handler(ngx_http_request_t *r)
{
    ngx_http_webrtc_loc_conf_t  *wlcf;
    ngx_http_webrtc_req_ctx_t   *ctx;
    u_char                      *sdp_buf;
    size_t                       sdp_len = 0;
    ngx_webrtc_sdp_offer_t       offer;
    ngx_rtmp_addr_conf_t        *addr_conf;
    ngx_webrtc_session_t        *ws;
    ngx_int_t                    rc;

    wlcf = ngx_http_get_module_loc_conf(r, ngx_http_webrtc_module);
    ctx  = ngx_http_get_module_ctx(r, ngx_http_webrtc_module);

    sdp_buf = ngx_http_webrtc_collect_body(r, &sdp_len);
    if (sdp_buf == NULL) {
        rc = ngx_http_webrtc_send_simple(r, NGX_HTTP_BAD_REQUEST, wlcf->cors,
            &wlcf->cors_origin, "text/plain",
            (const u_char *) "Empty or invalid SDP body\n",
            sizeof("Empty or invalid SDP body\n") - 1);
        ngx_http_finalize_request(r, rc);
        return;
    }

    if (ngx_webrtc_sdp_parse_offer(sdp_buf, sdp_len, &offer,
                                   r->connection->log) != NGX_OK)
    {
        rc = ngx_http_webrtc_send_simple(r, NGX_HTTP_BAD_REQUEST, wlcf->cors,
            &wlcf->cors_origin, "text/plain",
            (const u_char *) "Failed to parse SDP offer\n",
            sizeof("Failed to parse SDP offer\n") - 1);
        ngx_http_finalize_request(r, rc);
        return;
    }

    addr_conf = ngx_http_webrtc_find_addr_conf(ctx->port);
    if (addr_conf == NULL) {
        rc = ngx_http_webrtc_send_simple(r, NGX_HTTP_INTERNAL_SERVER_ERROR,
            wlcf->cors, &wlcf->cors_origin, "text/plain",
            (const u_char *) "No RTMP server block configured\n",
            sizeof("No RTMP server block configured\n") - 1);
        ngx_http_finalize_request(r, rc);
        return;
    }

    if (ngx_rtmp_webrtc_is_at_capacity()) {
        rc = ngx_http_webrtc_send_simple(r, NGX_HTTP_SERVICE_UNAVAILABLE,
            wlcf->cors, &wlcf->cors_origin, "text/plain",
            (const u_char *) "WebRTC session capacity reached\n",
            sizeof("WebRTC session capacity reached\n") - 1);
        ngx_http_finalize_request(r, rc);
        return;
    }

    ws = ngx_rtmp_webrtc_create_session(r, addr_conf, &ctx->app, &ctx->stream,
            &r->args, &offer, ctx->is_publisher, &ctx->loc_prefix,
            wlcf->redirect_passthrough, wlcf->cors, &wlcf->cors_origin);
    if (ws == NULL) {
        rc = ngx_http_webrtc_send_simple(r, NGX_HTTP_INTERNAL_SERVER_ERROR,
            wlcf->cors, &wlcf->cors_origin, "text/plain",
            (const u_char *) "Failed to initialize WebRTC session\n",
            sizeof("Failed to initialize WebRTC session\n") - 1);
        ngx_http_finalize_request(r, rc);
        return;
    }

    ctx->ws = ws;
    /* Start RTMP connect/publish/play; r may be finalized synchronously inside */
    (void) ngx_rtmp_webrtc_start_session(ws, r, &ctx->app, &ctx->stream,
                                         &r->args);
}


static ngx_int_t
ngx_http_webrtc_handler(ngx_http_request_t *r)
{
    ngx_http_webrtc_loc_conf_t  *wlcf;
    ngx_http_webrtc_req_ctx_t   *ctx;
    ngx_http_cleanup_t          *cln;
    ngx_str_t                    sid;
    ngx_int_t                    rc;

    wlcf = ngx_http_get_module_loc_conf(r, ngx_http_webrtc_module);
    if (!wlcf->whip_live && !wlcf->whep_live) {
        return NGX_DECLINED;
    }

    /* CORS preflight */
    if (r->method == NGX_HTTP_OPTIONS) {
        return ngx_http_webrtc_send_simple(r, NGX_HTTP_NO_CONTENT,
            wlcf->cors, &wlcf->cors_origin, NULL, NULL, 0);
    }

    /* DELETE /.../session/<id> -> tear down WHIP/WHEP session */
    if (r->method == NGX_HTTP_DELETE) {
        ngx_webrtc_session_t  *dws;
        ngx_int_t              arc;

        if (!ngx_http_webrtc_extract_session_id(&r->uri, &sid)) {
            return ngx_http_webrtc_send_simple(r, NGX_HTTP_NOT_FOUND,
                wlcf->cors, &wlcf->cors_origin, NULL, NULL, 0);
        }
        dws = ngx_rtmp_webrtc_find_session_by_id(&sid);
        if (dws == NULL) {
            return ngx_http_webrtc_send_simple(r, NGX_HTTP_NOT_FOUND,
                wlcf->cors, &wlcf->cors_origin, NULL, NULL, 0);
        }
        arc = ngx_rtmp_webrtc_check_session_access(dws, r);
        if (arc == NGX_DECLINED) {
            return ngx_http_webrtc_send_simple(r, NGX_HTTP_UNAUTHORIZED,
                wlcf->cors, &wlcf->cors_origin, NULL, NULL, 0);
        }
        if (arc != NGX_OK) {
            return ngx_http_webrtc_send_simple(r, NGX_HTTP_FORBIDDEN,
                wlcf->cors, &wlcf->cors_origin, NULL, NULL, 0);
        }
        ngx_rtmp_webrtc_destroy_by_id(&sid);
        return ngx_http_webrtc_send_simple(r, NGX_HTTP_OK,
            wlcf->cors, &wlcf->cors_origin, NULL, NULL, 0);
    }

    /* PATCH /.../session/<id> -> RFC 9725 trickle ICE no-op (ICE-Lite uses server host candidate) */
    if (r->method == NGX_HTTP_PATCH) {
        ngx_webrtc_session_t  *pws;
        ngx_int_t              arc;

        if (!ngx_http_webrtc_extract_session_id(&r->uri, &sid)) {
            return ngx_http_webrtc_send_simple(r, NGX_HTTP_NOT_FOUND,
                wlcf->cors, &wlcf->cors_origin, NULL, NULL, 0);
        }
        pws = ngx_rtmp_webrtc_find_session_by_id(&sid);
        if (pws == NULL) {
            return ngx_http_webrtc_send_simple(r, NGX_HTTP_NOT_FOUND,
                wlcf->cors, &wlcf->cors_origin, NULL, NULL, 0);
        }
        arc = ngx_rtmp_webrtc_check_session_access(pws, r);
        if (arc == NGX_DECLINED) {
            (void) ngx_http_discard_request_body(r);
            return ngx_http_webrtc_send_simple(r, NGX_HTTP_UNAUTHORIZED,
                wlcf->cors, &wlcf->cors_origin, NULL, NULL, 0);
        }
        if (arc != NGX_OK) {
            (void) ngx_http_discard_request_body(r);
            return ngx_http_webrtc_send_simple(r, NGX_HTTP_FORBIDDEN,
                wlcf->cors, &wlcf->cors_origin, NULL, NULL, 0);
        }
        (void) ngx_http_discard_request_body(r);
        return ngx_http_webrtc_send_simple(r, NGX_HTTP_NO_CONTENT,
            wlcf->cors, &wlcf->cors_origin, NULL, NULL, 0);
    }

    if (r->method != NGX_HTTP_POST) {
        return ngx_http_webrtc_send_simple(r, NGX_HTTP_NOT_ALLOWED,
            wlcf->cors, &wlcf->cors_origin, NULL, NULL, 0);
    }

    ctx = ngx_pcalloc(r->pool, sizeof(ngx_http_webrtc_req_ctx_t));
    if (ctx == NULL) {
        return NGX_HTTP_INTERNAL_SERVER_ERROR;
    }
    ctx->is_publisher = wlcf->whip_live ? 1 : 0;

    if (ngx_http_webrtc_parse_target(r, wlcf, ctx) != NGX_OK) {
        (void) ngx_http_discard_request_body(r);
        return ngx_http_webrtc_send_simple(r, NGX_HTTP_BAD_REQUEST, wlcf->cors,
            &wlcf->cors_origin, "text/plain",
            (const u_char *) "Missing app or stream name "
                             "(use ?app=<app>&stream=<name> or /<app>/<name>)\n",
            sizeof("Missing app or stream name "
                   "(use ?app=<app>&stream=<name> or /<app>/<name>)\n") - 1);
    }

    ngx_http_set_ctx(r, ctx, ngx_http_webrtc_module);

    cln = ngx_http_cleanup_add(r, 0);
    if (cln == NULL) {
        return NGX_HTTP_INTERNAL_SERVER_ERROR;
    }
    cln->handler = ngx_http_webrtc_req_cleanup;
    cln->data = ctx;

    rc = ngx_http_read_client_request_body(r, ngx_http_webrtc_body_handler);
    if (rc >= NGX_HTTP_SPECIAL_RESPONSE) {
        return rc;
    }

    return NGX_DONE;
}
