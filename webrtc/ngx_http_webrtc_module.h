/*
 * Copyright (C) nginx-http-webrtc-module contributors
 * HTTP WHIP (RFC 9725) & WHEP signaling handler module
 */

#ifndef _NGX_HTTP_WEBRTC_MODULE_H_INCLUDED_
#define _NGX_HTTP_WEBRTC_MODULE_H_INCLUDED_

#include <ngx_config.h>
#include <ngx_core.h>
#include <ngx_http.h>
#include "ngx_rtmp_webrtc_module.h"

extern ngx_module_t  ngx_http_webrtc_module;

void ngx_http_webrtc_finish_request(ngx_webrtc_session_t *ws, ngx_int_t rc);

#endif /* _NGX_HTTP_WEBRTC_MODULE_H_INCLUDED_ */
