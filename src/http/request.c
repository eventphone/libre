/**
 * @file http/request.c HTTP request connection
 *
 * Supports:
 * - GET, POST and PUT requests
 * - basic, digest and token authentication (e.g. bearer)
 * - TLS
 *
 * Copyright (C) 2020 Commend.com
 */

#include <string.h>
#include <re_types.h>
#include <re_sys.h>
#include <re_mem.h>
#include <re_mbuf.h>
#include <re_sa.h>
#include <re_list.h>
#include <re_hash.h>
#include <re_fmt.h>
#include <re_tmr.h>
#include <re_srtp.h>
#include <re_tcp.h>
#include <re_tls.h>
#include <re_dns.h>
#include <re_msg.h>
#include <re_http.h>
#include <re_httpauth.h>
#include "http.h"

#define DEBUG_MODULE "reqconn"
#define DEBUG_LEVEL 5
#include <re_dbg.h>


enum {
	MAX_RETRIES = 3,
	MAX_REDIRECTS = 5,
};

struct http_reqconn {
	struct le le;

	struct http_cli *client;        /**< HTTP client                     */

	struct sa peer;          /**< Peer address                           */
	struct http_req *req;    /**< Current HTTP request                   */

	char *uri;               /**< Request URI                            */
	char *met;               /**< Request Method                         */
	char *path;              /**< Request path/resource                  */
	char *ctype;             /**< Content-type                           */
	uint32_t timeout;        /**< Timeout for DNS and HTTP               */
	char *user;              /**< Auth user                              */
	char *pass;              /**< Auth password                          */
	struct mbuf *body;       /**< HTTP body for POST/PUT request         */
	char *token;             /**< Auth token (e.g. bearer token)         */
	char *tokentype;         /**< Auth token type                        */
	struct mbuf *custhdr;    /**< Custom HTTP headers                    */

	char *dnonce;            /**< Server nonce of the last Digest answer */
	uint32_t dnc;            /**< Nonce count sent with it               */
	int retries;             /**< Auth retry counter                     */
	bool basic_plain;        /**< Answer Basic over plain HTTP           */
	unsigned redir_max;      /**< Redirects to follow, 0 is off          */
	unsigned redirs;         /**< Redirects followed for this send       */
	bool xorigin;            /**< A redirect left the first origin       */
	bool as_get;             /**< A redirect turned the request into GET */
	http_resp_h *resph;      /**< HTTP response handler                  */
	http_data_h *datah;      /**< HTTP data handler for downloads        */
	void *arg;               /**< User data pointer for resph and datah  */

	http_bodyh *bodyh;       /**< Handler for the request body           */
	uint64_t bodyl;          /**< Size of body if request handler used   */

#ifdef USE_TLS
	char *tlshn;             /**< TLS host name                          */
#endif
};


static void destructor(void *arg)
{
	struct http_reqconn *conn = arg;

	mem_deref(conn->req);
	mem_deref(conn->uri);
	mem_deref(conn->met);
	mem_deref(conn->path);
	mem_deref(conn->ctype);
	mem_deref(conn->user);
	mem_deref(conn->pass);
	mem_deref(conn->body);
	mem_deref(conn->token);
	mem_deref(conn->tokentype);
	mem_deref(conn->custhdr);
	mem_deref(conn->dnonce);
#ifdef USE_TLS
	mem_deref(conn->tlshn);
#endif
}


/* The method of the next request: GET once a redirect turned it into one */
static const char *req_met(const struct http_reqconn *conn)
{
	return conn->as_get ? "GET" : conn->met;
}


/* Does the next request carry a body? Not once it was turned into GET */
static bool req_has_body(const struct http_reqconn *conn)
{
	return !conn->as_get && (conn->body || conn->bodyh);
}


/* A value that goes into a quoted-string of the Authorization header
 * unescaped must hold no double quote and no backslash (RFC 7616, 3.4) */
static bool quoted_ok(const char *str)
{
	return str && !strpbrk(str, "\"\\");
}


static int make_digest_mb(struct mbuf *mb,
		struct httpauth_digest_chall *digest,
		struct http_reqconn *conn)
{
	struct httpauth_digest_enc_resp *resp = NULL;
	char *dnonce = NULL;
	uint32_t dnc;
	struct pl method;
	int err;

	if (!quoted_ok(conn->user) || !quoted_ok(conn->path))
		return EINVAL;

	/* The nonce count starts at 1 for each new server nonce and counts
	 * up while the server keeps its nonce (RFC 7616, 3.4). One nonce
	 * is remembered, the last one answered. */
	if (conn->dnonce && !pl_strcmp(&digest->nonce, conn->dnonce) &&
	    conn->dnc < UINT32_MAX) {
		dnc = conn->dnc + 1;
	}
	else {
		dnc = 1;
		err = pl_strdup(&dnonce, &digest->nonce);
		if (err)
			return err;
	}

	pl_set_str(&method, req_met(conn));

	/* Only qop=auth is offered: the full request body is not known
	 * up front for auth-int. A challenge without qop is answered in
	 * the RFC 2069 form. An unsupported qop list or algorithm is
	 * refused. */
	err = httpauth_digest_response_full(&resp, digest, &method,
			conn->path, conn->user, conn->pass, "auth", NULL,
			NULL, false);
	if (err == EPROTONOSUPPORT) {
		err = EAUTH;
		goto out;
	}
	else if (err) {
		goto out;
	}

	/* the response again, with this nonce's count */
	err = httpauth_digest_response_set_cnonce(resp, digest, &method,
			conn->user, conn->pass, NULL, resp->cnonce, dnc);
	if (err)
		goto out;

	err = mbuf_printf(mb, "Authorization: %H",
			  httpauth_digest_response_print, resp);
	mbuf_set_pos(mb, 0);
	if (err)
		goto out;

	if (dnonce) {
		mem_deref(conn->dnonce);
		conn->dnonce = dnonce;
		dnonce = NULL;
	}

	conn->dnc = dnc;

 out:
	mem_deref(dnonce);
	mem_deref(resp);
	return err;
}


static int make_token_mb(struct mbuf *mb, const struct http_reqconn *conn)
{
	int err;
	const char auth[] = "Authorization: ";
	const char defaulttype[] = "Bearer";

	if (!conn || !mb)
		return EINVAL;

	if (!str_isset(conn->token) || !mb)
		return EINVAL;

	err = mbuf_resize(mb, strlen(conn->token) + sizeof(auth) +
		strlen(conn->tokentype ? conn->tokentype : defaulttype) + 1);
	if (err)
		return err;

	err  = mbuf_write_str(mb, auth);

	if (conn->tokentype)
		err |= mbuf_write_str(mb, conn->tokentype);
	else
		err |= mbuf_write_str(mb, defaulttype);

	err |= mbuf_write_str(mb, " ");
	err |= mbuf_write_str(mb, conn->token);
	mbuf_set_pos(mb, 0);
	return err;
}


static int make_basic_mb(struct mbuf *mb, struct http_reqconn *conn)
{
	int err;
	struct httpauth_basic *basic;

	if (!conn || !mb)
		return EINVAL;

	basic = httpauth_basic_alloc();
	if (!basic)
		return ENOMEM;

	err = httpauth_basic_make_response(basic, conn->user, conn->pass);
	if (err)
		goto out;

	err = httpauth_basic_encode(basic, mb);

out:
	mem_deref(basic);
	return err;
}


static int send_req(struct http_reqconn *conn, const struct pl *auth);


/* Does the request URI use TLS? Decided from the URI scheme alone */
static bool uri_is_secure(const char *uri)
{
	struct http_uri hu;
	struct pl pl;

	pl_set_str(&pl, uri);
	if (http_uri_decode(&hu, &pl))
		return false;

	return !pl_strcasecmp(&hu.scheme, "https") ||
	       !pl_strcasecmp(&hu.scheme, "wss");
}


#ifdef USE_TLS
/* The host of a URI, as a string of its own */
static int uri_host(char **hostp, const char *uri)
{
	struct http_uri hu;
	struct pl pl;

	pl_set_str(&pl, uri);
	if (http_uri_decode(&hu, &pl))
		return EINVAL;

	return pl_strdup(hostp, &hu.host);
}
#endif


/* The port of a URI, the scheme's default if it names none */
static uint16_t uri_port(const struct http_uri *hu)
{
	if (hu->port)
		return hu->port;

	if (!pl_strcasecmp(&hu->scheme, "https") ||
	    !pl_strcasecmp(&hu->scheme, "wss"))
		return 443;

	return 80;
}


/* Same origin (RFC 6454): scheme, host and port */
static bool same_origin(const struct http_uri *a, const struct http_uri *b)
{
	return !pl_casecmp(&a->scheme, &b->scheme) &&
	       !pl_casecmp(&a->host, &b->host) &&
	       uri_port(a) == uri_port(b);
}


/* Custom headers that carry credentials or state of their origin */
static bool hdr_is_private(const struct pl *line)
{
	static const char *const names[] = {
		"Authorization", "Proxy-Authorization", "Cookie"
	};
	const char *colon = pl_strchr(line, ':');
	struct pl name;
	size_t i;

	if (!colon)
		return false;

	name.p = line->p;
	name.l = colon - line->p;

	for (i = 0; i < RE_ARRAY_SIZE(names); i++) {
		if (!pl_strcasecmp(&name, names[i]))
			return true;
	}

	return false;
}


/* The custom headers without the private ones. Each line is one header
 * ending in CRLF, with no CR or LF inside (http_reqconn_add_header()). */
static int custhdr_public(struct mbuf **mbp, const struct mbuf *custhdr)
{
	struct mbuf *mb;
	struct pl rest, line;
	const char *lf;
	int err = 0;

	mb = mbuf_alloc(custhdr->end ? custhdr->end : 1);
	if (!mb)
		return ENOMEM;

	rest.p = (const char *)custhdr->buf;
	rest.l = custhdr->end;

	while (rest.l && !err) {
		lf = pl_strchr(&rest, '\n');
		line.p = rest.p;
		line.l = lf ? (size_t)(lf - rest.p) + 1 : rest.l;
		pl_advance(&rest, line.l);

		if (!hdr_is_private(&line))
			err = mbuf_write_pl(mb, &line);
	}

	if (err) {
		mem_deref(mb);
		return err;
	}

	mbuf_set_pos(mb, 0);
	*mbp = mb;
	return 0;
}


/* Does a redirect with status `scode` turn the request into GET without a
 * body? For 303, and for 301 and 302 after a method other than GET and
 * HEAD (RFC 9110, 15.4) */
static bool redirect_as_get(const struct http_reqconn *conn, uint16_t scode)
{
	const char *met = req_met(conn);

	if (!str_casecmp(met, "GET") || !str_casecmp(met, "HEAD"))
		return false;

	return scode == 301 || scode == 302 || scode == 303;
}


/* A Location value without its fragment, checked: an absolute http or
 * https URI without user information, or an absolute path. The octets go
 * into the next request line, so the same checks apply as to a URI from
 * the caller. Never from https to http. */
static int location_check(const struct http_reqconn *conn,
			  const struct pl *loc)
{
	struct http_uri hu;
	size_t i;

	if (!pl_isset(loc))
		return EBADMSG;

	if (loc->p[0] == '/') {
		/* "//host/path" is a network-path reference */
		if (loc->l > 1 && loc->p[1] == '/')
			return EBADMSG;

		for (i = 0; i < loc->l; i++) {
			unsigned char c = (unsigned char)loc->p[i];

			if (c < 0x21 || c == 0x7f)
				return EBADMSG;
		}

		return 0;
	}

	if (http_uri_decode(&hu, loc))
		return EBADMSG;

	if (pl_strcasecmp(&hu.scheme, "http") &&
	    pl_strcasecmp(&hu.scheme, "https"))
		return EBADMSG;

	if (pl_isset(&hu.user))
		return EBADMSG;

	if (uri_is_secure(conn->uri) && pl_strcasecmp(&hu.scheme, "https"))
		return EPERM;

	return 0;
}


/* Is `msg` a redirect to follow? Sets `follow` and `loc` (the Location
 * value without its fragment) and returns 0 if so; returns 0 with
 * `follow` false if it is no redirect to follow; returns an error if
 * it is one that ends the request */
static int redirect_check(const struct http_reqconn *conn,
			  const struct http_msg *msg, bool *follow,
			  struct pl *loc)
{
	const struct http_hdr *hdr;
	const char *hash;
	int err;

	*follow = false;

	if (!conn->redir_max || !msg)
		return 0;

	switch (msg->scode) {

	case 301:
	case 302:
	case 303:
	case 307:
	case 308:
		break;

	default:
		return 0;
	}

	/* A streamed body cannot be sent again: the 3xx goes to the
	 * caller */
	if (req_has_body(conn) && conn->bodyh &&
	    !redirect_as_get(conn, msg->scode))
		return 0;

	if (conn->redirs >= conn->redir_max)
		return ELOOP;

	hdr = http_msg_hdr(msg, HTTP_HDR_LOCATION);
	if (!hdr)
		return EBADMSG;

	*loc = hdr->val;
	hash = pl_strchr(loc, '#');
	if (hash)
		loc->l = hash - loc->p;

	err = location_check(conn, loc);
	if (err)
		return err;

	*follow = true;
	return 0;
}


/* The URI a checked Location value points to, from the current URI */
static int redirect_uri(char **urip, const char *cur, const struct pl *loc)
{
	const char *auth, *path;

	if (loc->p[0] != '/')
		return pl_strdup(urip, loc);

	/* scheme and authority of the current URI, then the new path */
	auth = strstr(cur, "://");
	if (!auth)
		return EINVAL;

	path = strchr(auth + 3, '/');
	if (!path)
		path = cur + strlen(cur);

	return re_sdprintf(urip, "%b%r", cur, (size_t)(path - cur), loc);
}


static int send_auth_token(struct http_reqconn *conn);


/* Send the request again to the checked Location `loc` of a 3xx */
static int redirect_follow(struct http_reqconn *conn, uint16_t scode,
			   const struct pl *loc)
{
	struct http_uri cur, nxt;
	char *uri = NULL;
	char *path = NULL;
	struct pl pl;
	int err;

	err = redirect_uri(&uri, conn->uri, loc);
	if (err)
		return err;

	pl_set_str(&pl, uri);
	if (http_uri_decode(&nxt, &pl)) {
		err = EBADMSG;
		goto out;
	}

	pl_set_str(&pl, conn->uri);
	if (http_uri_decode(&cur, &pl)) {
		err = EINVAL;
		goto out;
	}

	err = pl_strdup(&path, &nxt.path);
	if (err)
		goto out;

	/* Credentials, the TLS name and the peer address belong to the
	 * first origin: dropped for the rest of the chain */
	if (!same_origin(&cur, &nxt))
		conn->xorigin = true;

	if (redirect_as_get(conn, scode))
		conn->as_get = true;

	mem_deref(conn->uri);
	mem_deref(conn->path);
	conn->uri = uri;
	conn->path = path;
	uri = NULL;
	path = NULL;

	++conn->redirs;
	mbuf_set_pos(conn->body, 0);

	DEBUG_INFO("redirect %u to %s\n", scode, conn->uri);

	if (conn->token && !conn->xorigin)
		err = send_auth_token(conn);
	else
		err = send_req(conn, NULL);

 out:
	mem_deref(uri);
	mem_deref(path);
	return err;
}


/* The strength of a Digest challenge by its algorithm: SHA-256 before
 * MD5 (the default), 0 for an algorithm the client doesn't know */
static int digest_rank(const struct httpauth_digest_chall *d)
{
	if (!pl_strcasecmp(&d->algorithm, "SHA-256") ||
	    !pl_strcasecmp(&d->algorithm, "SHA-256-sess"))
		return 3;

	if (!pl_isset(&d->algorithm) ||
	    !pl_strcasecmp(&d->algorithm, "MD5") ||
	    !pl_strcasecmp(&d->algorithm, "MD5-sess"))
		return 2;

	return 0;
}


/* Can the client answer this Digest challenge? Asks
 * httpauth_digest_response_full(), which knows its rules (qop,
 * algorithm). Other errors (bad user name, out of memory) come back when
 * the answer is made. */
static bool digest_usable(const struct http_reqconn *conn,
			  const struct httpauth_digest_chall *d)
{
	struct httpauth_digest_enc_resp *resp = NULL;
	struct pl method;
	int err;

	pl_set_str(&method, req_met(conn));

	err = httpauth_digest_response_full(&resp, d, &method, conn->path,
			conn->user, conn->pass, "auth", NULL, NULL, false);
	mem_deref(resp);

	return err != EPROTONOSUPPORT;
}


/* The challenges of a 401 and the one to answer */
struct auth_pick {
	const struct http_reqconn *conn;
	struct httpauth_digest_chall digest;  /* if rank >= 2 */
	struct httpauth_basic *basic;         /* if rank == 1 */
	int rank;          /* 3 SHA-256, 2 MD5, 1 Basic, 0 none yet */
	bool refused;      /* a Digest challenge the client can't answer */
	bool basic_seen;   /* a Basic challenge, answered or not */
	int err;
};


static bool auth_pick_handler(const struct http_hdr *hdr, void *arg)
{
	struct auth_pick *ap = arg;
	struct httpauth_digest_chall d;
	struct httpauth_basic *basic;
	int rank;

	if (!httpauth_digest_challenge_decode(&d, &hdr->val)) {

		/* an empty nonce is no challenge to answer */
		if (!pl_isset(&d.nonce))
			return false;

		rank = digest_rank(&d);
		if (!rank) {
			ap->refused = true;
			return false;
		}

		if (rank <= ap->rank)
			return false;

		if (!digest_usable(ap->conn, &d)) {
			ap->refused = true;
			return false;
		}

		ap->digest = d;
		ap->rank = rank;
		ap->basic = mem_deref(ap->basic);
		return false;
	}

	if (ap->rank >= 1 || ap->basic_seen)
		return false;

	basic = httpauth_basic_alloc();
	if (!basic) {
		ap->err = ENOMEM;
		return true;
	}

	if (httpauth_basic_decode(basic, &hdr->val)) {
		mem_deref(basic);
		return false;
	}

	ap->basic_seen = true;

	/* Basic sends the password in the clear: not over plain HTTP
	 * unless allowed */
	if (!ap->conn->basic_plain && !uri_is_secure(ap->conn->uri)) {
		mem_deref(basic);
		return false;
	}

	ap->basic = basic;
	ap->rank = 1;
	return false;
}


static void resp_handler(int err, const struct http_msg *msg, void *arg)
{
	struct http_reqconn *conn = arg;
	struct auth_pick ap;
	struct pl auth, loc;
	struct mbuf *abuf = NULL;
	bool follow;

	if (!conn)
		return;

	memset(&ap, 0, sizeof(ap));
	ap.conn = conn;

	if (!msg) {
		DEBUG_INFO("no http_msg (%m)\n", err);
		goto disconnect;
	}
	else {
		DEBUG_INFO("scode=%u (%m)\n", msg->scode, err);
	}

	if (err)
		goto disconnect;

	err = redirect_check(conn, msg, &follow, &loc);
	if (err)
		goto disconnect;

	if (follow) {
		err = redirect_follow(conn, msg->scode, &loc);
		if (err)
			goto disconnect;

		goto out;
	}

	/* After a redirect to another origin there are no credentials */
	if (msg->scode != 401 || conn->xorigin)
		goto disconnect;

	if (!http_msg_hdr(msg, HTTP_HDR_WWW_AUTHENTICATE))
		goto disconnect;

	conn->retries++;
	if (conn->retries > MAX_RETRIES) {
		err = EAUTH;
		DEBUG_INFO("not authorized\n");
		goto disconnect;
	}

	/* Every WWW-Authenticate header: the strongest challenge the
	 * client supports, Digest SHA-256, Digest MD5, then Basic */
	(void)http_msg_hdr_apply(msg, true, HTTP_HDR_WWW_AUTHENTICATE,
				 auth_pick_handler, &ap);
	if (ap.err) {
		err = ap.err;
		goto disconnect;
	}

	/* None to answer: EAUTH if a Digest challenge could not be
	 * answered, EBADMSG if no challenge was Digest or Basic; with
	 * Basic not allowed over plain HTTP the 401 goes to the handler
	 * as it is */
	if (!ap.rank) {
		err = ap.refused ? EAUTH : ap.basic_seen ? 0 : EBADMSG;
		goto disconnect;
	}

	abuf = mbuf_alloc(1);
	if (!abuf) {
		err = ENOMEM;
		goto disconnect;
	}

	if (ap.rank >= 2)
		err = make_digest_mb(abuf, &ap.digest, conn);
	else
		err = make_basic_mb(abuf, conn);

	if (err) {
		DEBUG_WARNING("Authentication failed (%m)\n", err);
		goto disconnect;
	}

	pl_set_mbuf(&auth, abuf);
	mbuf_set_pos(conn->body, 0);
	err = send_req(conn, &auth);
	if (err)
		goto disconnect;

	goto out;

 disconnect:
	if (conn && conn->resph)
		conn->resph(err, msg, conn->arg);

 out:
	mem_deref(abuf);
	mem_deref(ap.basic);
	mem_deref(conn);
}


static int data_handler(const uint8_t *buf, size_t size,
		const struct http_msg *msg, void *arg)
{
	struct http_reqconn *conn = arg;
	bool follow;
	struct pl loc;

	if (!conn)
		return EINVAL;

	if (!conn->datah)
		return 0;

	/* The body of a redirect that is followed is not delivered */
	if (!redirect_check(conn, msg, &follow, &loc) && follow)
		return 0;

	return conn->datah(buf, size, msg, conn->arg);
}


static size_t req_body_handler(struct mbuf *mb, void *arg)
{
	struct http_reqconn *conn = arg;
	size_t len = 0;

	if (!mb)
		return 0;

	if (conn->bodyh) {
		len = conn->bodyh(mb, conn->arg);
	}
	else if (conn->body) {
		len = min(mbuf_get_left(conn->body),
			http_client_get_bufsize_max(conn->client));
		if (!len)
			return len;

		mbuf_write_mem(mb, mbuf_buf(conn->body), len);
		mbuf_advance(conn->body, len);
	}

	return len;
}


static int send_req(struct http_reqconn *conn, const struct pl *auth)
{
	int err;
	struct mbuf *ctbuf = NULL;
	struct mbuf *clbuf = NULL;
	struct mbuf *chbuf = NULL;
	struct pl ct = PL_INIT;
	struct pl cl = PL_INIT;
	struct pl custh = PL_INIT;
	const char *tlshn = NULL;
	char *hosthn = NULL;
	bool body;
#if (DEBUG_LEVEL >= 7)
	struct pl dbg;
#endif

	if (!conn)
		return EINVAL;

	body = req_has_body(conn);

	if (body) {
		clbuf = mbuf_alloc(22);
		if (!clbuf)
			return ENOMEM;

		if (conn->bodyh)
			mbuf_printf(clbuf, "Content-Length: %llu\r\n",
				    conn->bodyl);
		else
			mbuf_printf(clbuf, "Content-Length: %zu\r\n",
				    mbuf_get_left(conn->body));

		mbuf_set_pos(clbuf, 0);
		pl_set_mbuf(&cl, clbuf);
	}

	if (conn->ctype && !conn->as_get) {
		ctbuf = mbuf_alloc(17 + strlen(conn->ctype));
		mbuf_printf(ctbuf, "Content-Type: %s\r\n", conn->ctype);
		mbuf_set_pos(ctbuf, 0);
		pl_set_mbuf(&ct, ctbuf);
	}

	DEBUG_INFO("send %s uri=%s path=%s len=%zu %s auth.\n",
			req_met(conn), conn->uri, conn->path,
			body ? mbuf_get_left(conn->body) : 0,
			auth ? "with" : "without");

	if (auth) {
		DEBUG_INFO("auth=|%r|\n", auth);
	}

#if (DEBUG_LEVEL >= 7)
	if (body && conn->body) {
		pl_set_mbuf(&dbg, conn->body);
		DEBUG_PRINTF("postdata:\n%r\n", &dbg);
	}
#endif

	if (conn->custhdr && conn->xorigin) {
		err = custhdr_public(&chbuf, conn->custhdr);
		if (err)
			goto out;

		pl_set_mbuf(&custh, chbuf);
	}
	else if (conn->custhdr) {
		pl_set_mbuf(&custh, conn->custhdr);
	}

#ifdef USE_TLS
	tlshn = conn->tlshn;

	/* While the chain stays at the first origin, the TLS name is the
	 * one the first request used. After an origin change, a target
	 * verifies its own host, never the reqconn's or the client-wide
	 * name. */
	if (conn->xorigin) {
		err = uri_host(&hosthn, conn->uri);
		if (err)
			goto out;

		tlshn = hosthn;
	}
#endif

	err = http_request_addr_tls(&conn->req, conn->client,
				    req_met(conn), conn->uri,
				    (!conn->xorigin &&
				     sa_isset(&conn->peer, SA_ADDR)) ?
					    &conn->peer : NULL,
				    tlshn,
				    resp_handler,
				    conn->datah ? data_handler : NULL,
				    body ? req_body_handler : NULL,
				    conn,
				    "%r%s"
				    "User-Agent: re " RE_VERSION "\r\n"
				    "%r"
				    "%r"
				    "%r"
				    "\r\n",
				    auth, auth ? "\r\n" : "",
				    &ct,
				    &custh,
				    &cl);

 out:
	mem_deref(clbuf);
	mem_deref(ctbuf);
	mem_deref(chbuf);
	mem_deref(hosthn);
	if (err) {
		DEBUG_WARNING("Could not send %s request. (%m)\n",
			      req_met(conn), err);
		return err;
	}

	/* keep internal reference for resp_handler */
	mem_ref(conn);
	return 0;
}


static int send_auth_token(struct http_reqconn *conn)
{
	struct pl auth;
	int err = 0;
	struct mbuf *mb = mbuf_alloc(1);

	if (!mb) {
		err = ENOMEM;
		goto out;
	}

	err = make_token_mb(mb, conn);
	if (err)
		goto out;

	pl_set_mbuf(&auth, mb);
	err = send_req(conn, &auth);

out:
	mem_deref(mb);
	return err;
}


/**
 * Allocates a new http_reqconn instance. Has to be freed after usage with
 * mem_deref().
 *
 * @param pconn   A pointer for returning the new http_reqconn.
 * @param client  The HTTP client. Multiple parallel HTTP request with the same
 *                HTTP client are possible.
 * @param resph   The optional response handler.
 * @param datah   The optional data handler. This is useful for downloading
 *                large files.
 * @param arg     A pointer that will be passed to resph and datah.
 *
 * @return 0 if success, otherwise errorcode
 */
int http_reqconn_alloc(struct http_reqconn **pconn,
		struct http_cli *client,
		http_resp_h *resph, http_data_h *datah, void* arg)
{
	struct http_reqconn *conn = NULL;
	int err;
	struct pl pl = PL("GET");

	if (!pconn || !client)
		return EINVAL;

	conn = mem_zalloc(sizeof(*conn), destructor);
	if (!conn)
		return ENOMEM;

	conn->client = client;
	conn->resph = resph;
	conn->datah = datah;
	conn->arg = arg;

	err = http_reqconn_set_method(conn, &pl);
	if (err)
		conn = mem_deref(conn);

	*pconn = conn;
	return err;
}


int http_reqconn_set_auth(struct http_reqconn *conn, const struct pl *user,
		const struct pl *pass)
{
	int err = 0;

	if (!conn)
		return EINVAL;

	if (!http_str_clean(user) || !http_str_clean(pass))
		return EINVAL;

	conn->user = mem_deref(conn->user);
	conn->pass = mem_deref(conn->pass);
	if (pl_isset(user))
		err |= pl_strdup(&conn->user, user);

	if (pl_isset(pass))
		err |= pl_strdup(&conn->pass, pass);

	return err;
}


int http_reqconn_set_bearer(struct http_reqconn *conn, const struct pl *bearer)
{
	if (!conn)
		return EINVAL;

	if (!http_str_clean(bearer))
		return EINVAL;

	conn->tokentype = mem_deref(conn->tokentype);
	return http_reqconn_set_authtoken(conn, bearer);
}


int http_reqconn_set_authtoken(struct http_reqconn *conn,
	const struct pl *token)
{
	if (!conn)
		return EINVAL;

	if (!http_str_clean(token))
		return EINVAL;

	conn->token = mem_deref(conn->token);
	if (!pl_isset(token))
		return 0;

	return pl_strdup(&conn->token, token);
}


int http_reqconn_set_tokentype(struct http_reqconn *conn,
	const struct pl *tokentype)
{
	if (!conn)
		return EINVAL;

	if (!http_str_clean(tokentype))
		return EINVAL;

	conn->tokentype = mem_deref(conn->tokentype);
	if (!pl_isset(tokentype))
		return 0;

	return pl_strdup(&conn->tokentype, tokentype);
}


int http_reqconn_set_method(struct http_reqconn *conn, const struct pl *met)
{
	if (!conn)
		return EINVAL;

	if (!met || !http_is_token(met->p, met->l))
		return EINVAL;

	conn->met = mem_deref(conn->met);
	return pl_strdup(&conn->met, met);
}


int http_reqconn_set_body(struct http_reqconn *conn, struct mbuf *body)
{
	if (!conn || !body)
		return EINVAL;

	conn->body = mbuf_alloc_ref(body);

	if (!conn->body)
		return ENOMEM;

	mbuf_set_pos(conn->body, 0);
	conn->bodyl = mbuf_get_left(conn->body);

	return 0;
}


int http_reqconn_set_ctype(struct http_reqconn *conn, const struct pl *ctype)
{
	if (!conn)
		return EINVAL;

	if (!http_str_clean(ctype))
		return EINVAL;

	conn->ctype = mem_deref(conn->ctype);
	if (!pl_isset(ctype))
		return 0;

	return pl_strdup(&conn->ctype, ctype);
}


int http_reqconn_add_header(struct http_reqconn *conn, const struct pl *header)
{
	int err;
	if (!conn)
		return EINVAL;

	if (!pl_isset(header))
		return 0;

	if (!http_hdr_valid(header))
		return EINVAL;

	if (!conn->custhdr)
		conn->custhdr = mbuf_alloc(8);

	if (!conn->custhdr)
		return ENOMEM;

	err = mbuf_write_pl(conn->custhdr, header);
	err |= mbuf_write_str(conn->custhdr, "\r\n");
	if (err)
		conn->custhdr = mem_deref(conn->custhdr);

	return err;
}


int http_reqconn_clr_header(struct http_reqconn *conn)
{
	if (!conn)
		return EINVAL;

	conn->custhdr = mem_deref(conn->custhdr);
	return 0;
}


/**
 * Allow or refuse answering a Basic challenge over plain HTTP
 *
 * Basic sends the password in the clear. By default a request to an
 * http:// URI does not answer a Basic challenge: the 401 response goes to
 * the response handler. Over https:// Basic is always answered. Digest and
 * token authentication are not affected.
 *
 * @param conn  HTTP request connection
 * @param allow True to answer Basic over plain HTTP (default false)
 *
 * @return 0 if success, otherwise errorcode
 */
int http_reqconn_set_basic_plain(struct http_reqconn *conn, bool allow)
{
	if (!conn)
		return EINVAL;

	conn->basic_plain = allow;
	return 0;
}


/**
 * Follow redirects
 *
 * A 301, 302, 303, 307 or 308 response with a Location that is an
 * absolute http or https URI or an absolute path is followed, up to `max`
 * times per http_reqconn_send(); the response handler gets the final
 * response only. 303, and 301 or 302 after a method other than GET or
 * HEAD, go on as GET without a body; 307 and 308 keep the method and the
 * body, but a body from a request body handler cannot be sent again, so
 * then the 3xx goes to the response handler. A redirect from https to
 * http ends the request with EPERM, a bad or missing Location with
 * EBADMSG, one hop too many with ELOOP; the 3xx goes to the response
 * handler with that error. Once the scheme, host or port changes, the
 * user and password, the token, the TLS host name, the peer address and
 * custom Authorization, Proxy-Authorization and Cookie headers are not
 * used for the rest of the chain, and each target verifies its own host
 * name. A redirect at the same origin checks the TLS name the first
 * request checked. The auth retry limit (MAX_RETRIES per send) counts
 * across the whole redirect chain, and http_reqconn_set_peer() is
 * dropped on a redirect to another origin.
 *
 * @param conn HTTP request connection
 * @param max  Redirects to follow, 0 for none (default); at most 5
 *
 * @return 0 if success, otherwise errorcode
 */
int http_reqconn_set_redirects(struct http_reqconn *conn, unsigned max)
{
	if (!conn)
		return EINVAL;

	conn->redir_max = min(max, (unsigned)MAX_REDIRECTS);
	return 0;
}


#ifdef USE_TLS
/**
 * Set the TLS host name to verify for the requests of this connection
 *
 * The name applies to the requests of this reqconn only, not to the
 * whole HTTP client, and is dropped on a redirect to another origin.
 *
 * @param conn     HTTP request connection
 * @param hostname TLS host name (NULL or empty to clear)
 *
 * @return 0 if success, otherwise errorcode
 */
int http_reqconn_set_tls_hostname(struct http_reqconn *conn,
		const struct pl *hostname)
{
	if (!conn)
		return EINVAL;

	conn->tlshn = mem_deref(conn->tlshn);
	if (!pl_isset(hostname))
		return 0;

	return pl_strdup(&conn->tlshn, hostname);
}
#endif


/**
 * Set explicit peer address for next request (bypasses DNS)
 *
 * If set, the TCP connection goes to this address while
 * the URI's hostname is still used for the Host header and
 * TLS SNI. Useful for routing through a local proxy. The peer is not
 * kept across a redirect to another origin.
 *
 * @param conn HTTP request connection
 * @param peer Peer address (NULL to clear)
 *
 * @return 0 if success, otherwise errorcode
 */
int http_reqconn_set_peer(struct http_reqconn *conn,
			  const struct sa *peer)
{
	if (!conn)
		return EINVAL;

	if (peer)
		conn->peer = *peer;
	else
		memset(&conn->peer, 0, sizeof(conn->peer));

	return 0;
}


int http_reqconn_send(struct http_reqconn *conn, const struct pl *uri)
{
	int err;
	struct http_uri hu;

	if (!conn || !pl_isset(uri))
		return EINVAL;

	err = http_uri_decode(&hu, uri);
	if (err)
		return EINVAL;

	conn->uri = mem_deref(conn->uri);
	conn->path = mem_deref(conn->path);
	err |= pl_strdup(&conn->uri, uri);
	err |= pl_strdup(&conn->path, &hu.path);
	if (err)
		return err;

	if (conn->custhdr)
		mbuf_set_pos(conn->custhdr, 0);

	conn->retries = 0;
	conn->redirs = 0;
	conn->xorigin = false;
	conn->as_get = false;
	if (conn->token)
		err = send_auth_token(conn);
	else
		err = send_req(conn, NULL);

	return err;
}


int http_reqconn_set_req_bodyh(struct http_reqconn *conn,
			       http_bodyh cb, uint64_t len)
{
	int err = 0;

	if (!conn)
		return EINVAL;

	conn->bodyh = cb;
	conn->bodyl = len;

	return err;
}
