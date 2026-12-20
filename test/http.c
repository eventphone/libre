/**
 * @file http.c HTTP Testcode
 *
 * Copyright (C) 2010 Creytiv.com
 */
#include <string.h>
#include <re.h>
#include <re_sha.h>
#include "test.h"


#define DEBUG_MODULE "test_http"
#define DEBUG_LEVEL 5
#include <re_dbg.h>

enum large_body_test {
	REQ_BODY_CHUNK_SIZE = 26 * 42,
	REQ_BODY_SIZE = REQ_BODY_CHUNK_SIZE * 480 - 26,
	REQ_HTTP_REQUESTS = 3
};

enum {
	IP_127_0_0_1 = 0x7f000001,
};

static int test_http_response_no_reasonphrase(void)
{
	struct http_msg *msg = NULL;
	struct mbuf *mb;
	int err;

	mb = mbuf_alloc(512);
	if (!mb)
		return ENOMEM;

	err = mbuf_write_str(mb, /*       _---- no space here! */
			     "HTTP/1.1 429\r\n"
			     "Server: nginx\r\n"
			     "Content-Length: 0\r\n"
			     "\r\n");
	if (err)
		goto out;

	mb->pos = 0;

	err = http_msg_decode(&msg, mb, false);
	if (err)
		goto out;

	TEST_STRCMP("1.1", 3, msg->ver.p, msg->ver.l);
	TEST_EQUALS(429, msg->scode);
	TEST_STRCMP("", 0, msg->reason.p, msg->reason.l);

 out:
	mem_deref(msg);
	mem_deref(mb);
	return err;
}


static int test_http_response_status(const char *line, int exp_err,
				     unsigned exp_scode)
{
	struct http_msg *msg = NULL;
	struct mbuf *mb;
	int err;

	mb = mbuf_alloc(512);
	if (!mb)
		return ENOMEM;

	err = mbuf_printf(mb, "%s\r\nContent-Length: 0\r\n\r\n", line);
	if (err)
		goto out;

	mb->pos = 0;

	err = http_msg_decode(&msg, mb, false);
	TEST_EQUALS(exp_err, err);
	if (!exp_err) {
		TEST_ASSERT(msg != NULL);
		TEST_EQUALS(exp_scode, msg->scode);
	}
	else {
		TEST_ASSERT(msg == NULL);
	}

	err = 0;

 out:
	mem_deref(msg);
	mem_deref(mb);
	return err;
}


static int test_http_response_status_range(void)
{
	int err;

	err = test_http_response_status("HTTP/1.1 200 OK", 0, 200);
	if (err)
		return err;
	err = test_http_response_status("HTTP/1.1 100 Continue", 0, 100);
	if (err)
		return err;
	err = test_http_response_status("HTTP/1.1 599 X", 0, 599);
	if (err)
		return err;
	err = test_http_response_status("HTTP/1.1 65736 OK", EBADMSG, 0);
	if (err)
		return err;
	err = test_http_response_status("HTTP/1.1 099 X", EBADMSG, 0);
	if (err)
		return err;
	err = test_http_response_status("HTTP/1.1 600 X", EBADMSG, 0);
	if (err)
		return err;
	err = test_http_response_status("HTTP/1.1 20 X", EBADMSG, 0);
	if (err)
		return err;
	return test_http_response_status("HTTP/1.1 0200 X", EBADMSG, 0);
}


static int test_http_decode_hdrs(bool req, const char *hdrs, int exp_err,
				 unsigned exp_clen)
{
	struct http_msg *msg = NULL;
	struct mbuf *mb;
	int err;

	mb = mbuf_alloc(512);
	if (!mb)
		return ENOMEM;

	err = mbuf_printf(mb, "%s\r\n%s\r\n",
			  req ? "POST /x HTTP/1.1" : "HTTP/1.1 200 OK", hdrs);
	if (err)
		goto out;

	mb->pos = 0;

	err = http_msg_decode(&msg, mb, req);
	if (err != exp_err) {
		DEBUG_WARNING("headers [%s]: err=%d, expected %d\n", hdrs,
			      err, exp_err);
		err = EINVAL;
		goto out;
	}

	if (!exp_err) {
		TEST_ASSERT(msg != NULL);
		TEST_EQUALS(exp_clen, msg->clen);
	}
	else {
		TEST_ASSERT(msg == NULL);
	}

	err = 0;

 out:
	mem_deref(msg);
	mem_deref(mb);
	return err;
}


static int test_http_content_length(void)
{
	static const struct {
		const char *hdrs;
		int err;
		unsigned clen;
	} tab[] = {
		{"Content-Length: 0\r\n",                         0, 0},
		{"Content-Length: 1234\r\n",                      0, 1234},
		{"Content-Length: 4294967295\r\n",                0,
		 4294967295U},
		{"Content-Length: 4294967296\r\n",                EBADMSG, 0},
		{"Content-Length: 99999999999999999999\r\n",      EBADMSG, 0},
		{"Content-Length: -1\r\n",                        EBADMSG, 0},
		{"Content-Length: +5\r\n",                        EBADMSG, 0},
		{"Content-Length: 1 2\r\n",                       EBADMSG, 0},
		{"Content-Length: 12abc\r\n",                     EBADMSG, 0},
		{"Content-Length: 5, 5\r\n",                      EBADMSG, 0},
		{"Content-Length: \r\n",                          EBADMSG, 0},
		{"Content-Length:\r\n",                           EBADMSG, 0},
		{"Content-Length: 5\r\nContent-Length: 5\r\n",  0, 5},
		{"Content-Length: 5\r\nContent-Length: 6\r\n",  EBADMSG, 0},
		{"Content-Length: 5\r\nTransfer-Encoding: chunked\r\n",
		 EBADMSG, 0},
		{"Transfer-Encoding: chunked\r\nContent-Length: 5\r\n",
		 EBADMSG, 0},
		{"Content-Length: 5\r\n"
		 "Transfer-Encoding: gzip, chunked\r\n",         EBADMSG, 0},
		{"Transfer-Encoding: gzip, chunked\r\n"
		 "Content-Length: 5\r\n",                        EBADMSG, 0},
		{"Transfer-Encoding: chunked\r\n",                0, 0},
	};
	size_t i;
	int err = 0;

	for (i = 0; i < RE_ARRAY_SIZE(tab) && !err; i++) {
		err = test_http_decode_hdrs(false, tab[i].hdrs, tab[i].err,
					    tab[i].clen);
		if (!err)
			err = test_http_decode_hdrs(true, tab[i].hdrs,
						    tab[i].err, tab[i].clen);
	}

	return err;
}


struct raw_client {
	struct tcp_conn *tc;
	struct mbuf *mb_send;
	unsigned n_request;
	bool closed;
	int err;
};


static void raw_client_destructor(void *arg)
{
	struct raw_client *rc = arg;

	mem_deref(rc->tc);
	mem_deref(rc->mb_send);
}


static void raw_client_estab_handler(void *arg)
{
	struct raw_client *rc = arg;

	rc->err = tcp_send(rc->tc, rc->mb_send);
	if (rc->err)
		re_cancel();
}


static void raw_client_recv_handler(struct mbuf *mb, void *arg)
{
	(void)mb;
	(void)arg;
}


static void raw_client_close_handler(int err, void *arg)
{
	struct raw_client *rc = arg;
	(void)err;

	rc->closed = true;
	re_cancel();
}


static void raw_req_handler(struct http_conn *conn,
			    const struct http_msg *msg, void *arg)
{
	struct raw_client *rc = arg;
	(void)msg;

	++rc->n_request;
	http_reply(conn, 200, "OK", "Content-Length: 0\r\n\r\n");
}


/* Send a raw request to a local http_listen() server: a request that
 * fails to decode must not reach the handler and closes the connection. */
static int test_http_server_bad_request(const char *request)
{
	struct raw_client *rc;
	struct http_sock *sock = NULL;
	struct sa laddr;
	int err;

	rc = mem_zalloc(sizeof(*rc), raw_client_destructor);
	if (!rc)
		return ENOMEM;

	rc->mb_send = mbuf_alloc(256);
	if (!rc->mb_send) {
		err = ENOMEM;
		goto out;
	}

	err = mbuf_write_str(rc->mb_send, request);
	if (err)
		goto out;

	rc->mb_send->pos = 0;

	sa_set_str(&laddr, "127.0.0.1", 0);
	err = http_listen(&sock, &laddr, raw_req_handler, rc);
	if (err)
		goto out;

	err = tcp_sock_local_get(http_sock_tcp(sock), &laddr);
	if (err)
		goto out;

	err = tcp_connect(&rc->tc, &laddr, raw_client_estab_handler,
			  raw_client_recv_handler, raw_client_close_handler,
			  rc);
	if (err)
		goto out;

	err = re_main_timeout(900);
	if (err)
		goto out;

	TEST_ERR(rc->err);
	TEST_ASSERT(rc->closed);
	TEST_EQUALS(0, rc->n_request);

 out:
	mem_deref(sock);
	mem_deref(rc);
	return err;
}


static int test_http_server_content_length(void)
{
	int err;

	err = test_http_server_bad_request(
		"POST /x HTTP/1.1\r\n"
		"Content-Length: 3\r\n"
		"Content-Length: 4\r\n"
		"\r\n"
		"abcd");
	if (err)
		return err;

	return test_http_server_bad_request(
		"POST /x HTTP/1.1\r\n"
		"Content-Length: 3\r\n"
		"Transfer-Encoding: chunked\r\n"
		"\r\n"
		"abc");
}


int test_http(void)
{
	static const char req[] =
		"GET /path/file.html HTTP/1.1\r\n"
		"From: plopp@klukk.no\r\n"
		"User-Agent: libre HTTP client/1.0\r\n"
		"Allow: GET, HEAD, PUT\r\n"
		"\r\n"
		"";
	struct mbuf *mb;
	struct http_msg *msg = NULL;
	const struct http_hdr *hdr;
	int err;

	mb = mbuf_alloc(512);
	if (!mb)
		return ENOMEM;

	err = mbuf_write_str(mb, req);
	if (err)
		goto out;

	mb->pos = 0;
	err = http_msg_decode(&msg, mb, true);
	if (err)
		goto out;

	if (0 != pl_strcmp(&msg->met, "GET"))              goto badmsg;
	if (0 != pl_strcmp(&msg->path, "/path/file.html")) goto badmsg;
	if (0 != pl_strcmp(&msg->ver, "1.1"))              goto badmsg;
	if (pl_isset(&msg->prm))                           goto badmsg;

	hdr = http_msg_hdr(msg, HTTP_HDR_FROM);
	if (!hdr || 0 != pl_strcmp(&hdr->val, "plopp@klukk.no"))
		goto badmsg;
	hdr = http_msg_hdr(msg, HTTP_HDR_USER_AGENT);
	if (!hdr || 0 != pl_strcmp(&hdr->val, "libre HTTP client/1.0"))
		goto badmsg;
	hdr = http_msg_hdr(msg, HTTP_HDR_CONTENT_TYPE);
	if (hdr)
		goto badmsg;
	if (msg->clen != 0)
		goto badmsg;

	if (!http_msg_hdr_has_value(msg, HTTP_HDR_ALLOW, "GET")  ||
	    !http_msg_hdr_has_value(msg, HTTP_HDR_ALLOW, "HEAD") ||
	    !http_msg_hdr_has_value(msg, HTTP_HDR_ALLOW, "PUT"))
		goto badmsg;
	if (3 != http_msg_hdr_count(msg, HTTP_HDR_ALLOW))
		goto badmsg;

	err = test_http_response_no_reasonphrase();
	if (err)
		goto out;

	err = test_http_response_status_range();
	if (err)
		goto out;

	err = test_http_content_length();
	if (err)
		goto out;

	err = test_http_server_content_length();
	if (err)
		goto out;

	goto out;

 badmsg:
	(void)re_fprintf(stderr, "%H\n", http_msg_print, msg);
	err = EBADMSG;

 out:
	mem_deref(msg);
	mem_deref(mb);

	return err;
}


struct test {
	struct mbuf *mb_body;
	size_t clen;
	uint32_t n_request;
	uint32_t n_response;
	size_t i_req_body;
	bool secure;
	bool cert_auth;
	int err;
};


static void abort_test(struct test *t, int err)
{
	t->err = err;
	re_cancel();
}


static enum re_https_verify_msg https_verify_msg_handler(
	struct http_conn *conn, const struct http_msg *msg, void *arg)
{
	(void) conn;
	struct test *t = arg;
	int err = 0;
	enum re_https_verify_msg res = HTTPS_MSG_OK;

	if (!t->cert_auth)
		goto out;

	TEST_STRCMP("/auth/index.html", 11+5, msg->path.p, msg->path.l);

	/* cert authorisation required, request client certificate */
	res = HTTPS_MSG_REQUEST_CERT;
out:
	if (err) {
		res = HTTPS_MSG_IGNORE;
		abort_test(t, err);
	}

	return res;
}


static void http_req_handler(struct http_conn *conn,
			     const struct http_msg *msg, void *arg)
{
	struct test *t = arg;
	struct mbuf *mb_body = mbuf_alloc(1024);
	int err = 0;

	if (!mb_body) {
		err = ENOMEM;
		goto out;
	}

	++t->n_request;

	if (t->secure) {
		TEST_ASSERT(http_conn_tls(conn) != NULL);
	}
	else {
		TEST_ASSERT(http_conn_tls(conn) == NULL);
	}

	/* verify HTTP request */
	TEST_STRCMP("1.1", 3, msg->ver.p, msg->ver.l);
	TEST_STRCMP("GET", 3, msg->met.p, msg->met.l);
	if (t->cert_auth) {
		TEST_STRCMP("/auth/index.html", 11+5, msg->path.p,
			msg->path.l);
	}
	else {
		TEST_STRCMP("/index.html", 11, msg->path.p, msg->path.l);
	}

	TEST_STRCMP("", 0, msg->prm.p, msg->prm.l);
	TEST_EQUALS(t->clen, msg->clen);
	TEST_STRCMP("abcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyz", 52,
		mbuf_buf(msg->mb), mbuf_get_left(msg->mb));

	/* Create a chunked response body */
	err = mbuf_write_str(mb_body,
			     "2\r\n"
			     "ab\r\n"

			     "4\r\n"
			     "cdef\r\n"

			     "8\r\n"
			     "ghijklmn\r\n"

			     "c\r\n"
			     "opqrstuvwxyz\r\n"

			     "0\r\n"
			     "\r\n"
			     );
	if (err)
		goto out;

	t->clen = mb_body->end;
	err = http_reply(conn, 200, "OK",
			"Transfer-Encoding: chunked\r\n"
			"Content-Type: text/plain\r\n"
			"\r\n"
			"%b",
			mb_body->buf, mb_body->end
			);

 out:
	mem_deref(mb_body);
	if (err)
		abort_test(t, err);
}


static void http_put_req_handler(struct http_conn *conn,
			     const struct http_msg *msg, void *arg)
{
	struct test *t = arg;
	struct mbuf *mb_body = mbuf_alloc(1024);
	int err = 0;
	size_t l = 0;
	size_t cmp_len;

	if (!mb_body) {
		err = ENOMEM;
		goto out;
	}

	++t->n_request;

	if (t->secure) {
		TEST_ASSERT(http_conn_tls(conn) != NULL);
	}
	else {
		TEST_ASSERT(http_conn_tls(conn) == NULL);
	}

	/* verify HTTP request */
	TEST_STRCMP("1.1", 3, msg->ver.p, msg->ver.l);
	TEST_STRCMP("PUT", 3, msg->met.p, msg->met.l);
	TEST_STRCMP("/index.html", 11, msg->path.p, msg->path.l);
	TEST_STRCMP("", 0, msg->prm.p, msg->prm.l);
	TEST_EQUALS(t->clen, msg->clen);

	l = mbuf_get_left(msg->mb);

	while (l > 0) {
		cmp_len = min(l, 26);
		TEST_STRCMP("abcdefghijklmnopqrstuvwxyz", cmp_len,
			mbuf_buf(msg->mb), cmp_len);
		mbuf_advance(msg->mb, cmp_len);
		l -= cmp_len;
	}

	/* Create a chunked response body */
	err = mbuf_write_str(mb_body,
			     "2\r\n"
			     "ab\r\n"

			     "4\r\n"
			     "cdef\r\n"

			     "8\r\n"
			     "ghijklmn\r\n"

			     "c\r\n"
			     "opqrstuvwxyz\r\n"

			     "0\r\n"
			     "\r\n"
			     );
	if (err)
		goto out;

	t->clen = mb_body->end;

	err = http_reply(conn, 200, "OK",
			 "Transfer-Encoding: chunked\r\n"
			 "Content-Type: text/plain\r\n"
			 "\r\n"
			 "%b",
			 mb_body->buf, mb_body->end
			 );

 out:
	mem_deref(mb_body);
	if (err)
		abort_test(t, err);
}


static void http_resp_handler(int err, const struct http_msg *msg, void *arg)
{
	struct test *t = arg;
	bool chunked;

	if (err) {
		/* translate error code */
		err = ENOMEM;
		goto out;
	}

#if 0
	re_printf("%H\n", http_msg_print, msg);
	re_printf("BODY: %b\n", msg->mb->buf, msg->mb->end);
#endif

	++t->n_response;

	/* verify HTTP response */
	TEST_STRCMP("1.1", 3, msg->ver.p, msg->ver.l);
	TEST_ASSERT(!msg->met.p);
	TEST_ASSERT(!msg->path.p);
	TEST_ASSERT(!msg->prm.p);
	TEST_EQUALS(200, msg->scode);
	TEST_STRCMP("OK", 2, msg->reason.p, msg->reason.l);
	/* chunked: no Content-Length */
	TEST_EQUALS(0, msg->clen);

	chunked = http_msg_hdr_has_value(msg, HTTP_HDR_TRANSFER_ENCODING,
					 "chunked");
	TEST_ASSERT(chunked);

	TEST_STRCMP("text", 4, msg->ctyp.type.p, msg->ctyp.type.l);
	TEST_STRCMP("plain", 5, msg->ctyp.subtype.p, msg->ctyp.subtype.l);

	re_cancel();

 out:
	if (err)
		abort_test(t, err);
}


static int http_data_handler(const uint8_t *buf, size_t size,
			     const struct http_msg *msg, void *arg)
{
	struct test *t = arg;
	(void)msg;

	if (!t->mb_body)
		t->mb_body = mbuf_alloc(256);
	if (!t->mb_body)
		return 0;

	return mbuf_write_mem(t->mb_body, buf, size);
}


static size_t http_req_body_handler(struct mbuf *mb, void *arg)
{
	struct test *t = arg;

	if (t->i_req_body >= t->clen)
		return 0;

	if (mbuf_write_mem(mb,
			(const uint8_t*) "abcdefghijklmnopqrstuvwxyz",
			strlen("abcdefghijklmnopqrstuvwxyz"))) {
		mbuf_reset(mb);
		return 0;
	}

	t->i_req_body += strlen("abcdefghijklmnopqrstuvwxyz");
	return strlen("abcdefghijklmnopqrstuvwxyz");
}


static size_t http_req_long_body_handler(struct mbuf *mb, void *arg)
{
	struct test *t = arg;
	size_t l = 0;
	size_t wlen;

	/* Create a chunked response body */
	while ( l < REQ_BODY_CHUNK_SIZE && t->i_req_body < t->clen) {
		wlen = min(min(26, REQ_BODY_CHUNK_SIZE - l),
			t->clen - t->i_req_body);
		if (wlen <= 0)
			return l;

		if (mbuf_write_mem(mb,
			(const uint8_t*) "abcdefghijklmnopqrstuvwxyz",
			wlen)) {
			mbuf_reset(mb);
			return 0;
		}
		l += wlen;
		t->i_req_body += (uint32_t)wlen;
	}

	return l;
}


static int test_http_loop_base(bool secure, const char *met, bool http_conn,
	bool dns_srv_query, bool dns_set_conf_test, bool post_handshake)
{
	struct http_sock *sock = NULL;
	struct http_cli *cli = NULL;
	struct http_req *req = NULL;
	struct http_reqconn *conn = NULL;
	struct dnsc *dnsc = NULL;
	struct dns_server *dns_srv = NULL;
	struct sa srv, dns;
	struct test t;
	char url[256];
	char path[256];
	int err = 0;
	unsigned int i;
	bool put = false;
	struct mbuf *mb_body = NULL;
	struct pl pl;
	struct dnsc_conf dconf;
	struct http_conf hconf = {
		30000,
		30000,
		900000,
	};


	if (!strcmp(met, "PUT"))
		put = true;

	memset(&t, 0, sizeof(t));

	t.secure = secure;
	t.cert_auth = secure && post_handshake;

	if (dns_srv_query) {
		/* Setup Mocking DNS Server */
		err = dns_server_alloc(&dns_srv, "127.0.0.1");
		TEST_ERR(err);

		err = dns_server_add_a(dns_srv, "test1.example.net",
			IP_127_0_0_1, 1);
		TEST_ERR(err);
	}

	err |= sa_set_str(&srv, "127.0.0.1", 0);
	err |= sa_set_str(&dns, "127.0.0.1", 53);    /* note: unused */
	TEST_ERR(err);

	if (secure) {
		if (t.cert_auth)
			re_snprintf(path, sizeof(path),
				"%s/sni/server-interm.pem", test_datapath());
		else
			re_snprintf(path, sizeof(path), "%s/server-ecdsa.pem",
					test_datapath());

		err = https_listen(&sock, &srv, path,
			put ? http_put_req_handler : http_req_handler, &t);
		if (err)
			goto out;

		if (t.cert_auth)
			err = https_set_verify_msgh(sock,
				https_verify_msg_handler);
	}
	else {
		err = http_listen(&sock, &srv,
			put ? http_put_req_handler : http_req_handler, &t);
	}
	if (err)
		goto out;

	http_set_max_body_size(sock, 1024 * 1024 / 2);

	err = tcp_sock_local_get(http_sock_tcp(sock), &srv);
	if (err)
		goto out;

	err = dnsc_alloc(&dnsc, NULL, dns_srv ? &dns_srv->addr : &dns, 1);
	if (err)
		goto out;

	dconf.query_hash_size = 16;
	dconf.tcp_hash_size	 = 2;
	dconf.conn_timeout	 = hconf.conn_timeout;
	dconf.idle_timeout	 = hconf.idle_timeout;
	dconf.cache_ttl_max	 = 1800;
	dconf.getaddrinfo	 = dnsc_getaddrinfo_enabled(dnsc);

	if (dns_set_conf_test) {
		err = dnsc_conf_set(dnsc, &dconf);
		if (err)
			goto out;
	}

	err = http_client_alloc(&cli, dnsc);
	if (err)
		goto out;

	err = http_client_set_config(cli, &hconf);
	if (err)
		goto out;

#ifdef USE_TLS
	if (secure) {
		struct tls*	 cli_tls;
		http_client_get_tls(cli, &cli_tls);

		if (t.cert_auth) {
			re_snprintf(path, sizeof(path),
				"%s/sni/client-interm.pem", test_datapath());
			err |= http_client_set_cert(cli, path);
			err |= http_client_set_key(cli, path);
			if (err)
				goto out;

			tls_set_posthandshake_auth(cli_tls, 1);

			/* add CAs to http server */
			re_snprintf(path, sizeof(path), "%s/sni/root-ca.pem",
				test_datapath());

			err |=  tls_add_ca(http_sock_tls(sock), path);
			re_snprintf(path, sizeof(path),
				"%s/sni/server-interm.pem", test_datapath());

			err |=  tls_add_ca(http_sock_tls(sock), path);
			if (err)
				goto out;

			struct pl tlshn;
			pl_set_str(&tlshn, "retest.server.org");
			err = http_client_set_tls_hostname(cli, &tlshn);
			if (err)
				goto out;
		}

		if (http_conn && !t.cert_auth)
			err = tls_set_session_reuse(cli_tls, true);

		if (err)
			goto out;
	}
#endif

	if (put)
		http_client_set_bufsize_max(cli, REQ_BODY_CHUNK_SIZE + 128);

#ifdef USE_TLS
	/* add root CA to http client */
	if (secure) {
		if (t.cert_auth)
			re_snprintf(path, sizeof(path), "%s/sni/root-ca.pem",
					test_datapath());
		else
			re_snprintf(path, sizeof(path), "%s/server-ecdsa.pem",
					test_datapath());
		err = http_client_add_ca(cli, path);
		if (err)
			goto out;
	}

	if (t.cert_auth) {
		re_snprintf(path, sizeof(path), "%s/sni/client-interm.pem",
				test_datapath());
		err |= http_client_set_cert(cli, path);
		err |= http_client_set_key(cli, path);
		if (err)
			goto out;
	}
#endif

	(void)re_snprintf(url, sizeof(url),
					"http%s://%s:%u/%sindex.html",
					secure ? "s" : "",
					dns_srv_query ?
					"test1.example.net"
					: "127.0.0.1",
					sa_port(&srv),
					t.cert_auth ? "auth/" : "");

	for (i = 1; i <= REQ_HTTP_REQUESTS; i++) {
		t.i_req_body = 0;

		t.clen = put ? REQ_BODY_SIZE :
			2 * strlen("abcdefghijklmnopqrstuvwxyz");

		if (http_conn) {
			err = http_reqconn_alloc(&conn, cli,
				http_resp_handler, http_data_handler, &t);
			if (err)
				goto out;

			if (put) {
				err = http_reqconn_set_req_bodyh(conn,
					put ? 	http_req_long_body_handler :
						http_req_body_handler,
					t.clen);
				if (err)
					goto out;

				pl_set_str(&pl, "PUT");
				err = http_reqconn_set_method(conn, &pl);
				if (err)
					goto out;
			}
			else {
				mb_body = mbuf_alloc(t.clen);
				if (!mb_body)
					goto out;

				if (mbuf_write_str(mb_body,
					"abcdefghijklmnopqrstuvwxyz"\
					"abcdefghijklmnopqrstuvwxyz"))
					goto out;

				err = http_reqconn_set_body(conn, mb_body);
				mb_body = mem_deref(mb_body);
				if (err)
					goto out;
			}

			pl_set_str(&pl, url);
			err = http_reqconn_send(conn, &pl);
		}
		else {
			err = http_request(&req, cli, met, url,
				http_resp_handler, http_data_handler,
				put ? 	http_req_long_body_handler :
					http_req_body_handler,
				&t,
				"Content-Length: %zu\r\n%s\r\n%s",
				t.clen,
				t.clen > REQ_BODY_CHUNK_SIZE ?
					"Expect: 100-continue\r\n" : "",
				"abcdefghijklmnopqrstuvwxyz");
		}

		if (err)
			goto out;

		err = re_main_timeout(secure ? 1800 : 900);
		if (err)
			goto out;

		if (t.err) {
			err = t.err;
			goto out;
		}

		/* verify results after HTTP traffic */
		TEST_EQUALS(i, t.n_request);
		TEST_EQUALS(i, t.n_response);

		if (t.mb_body)
			TEST_STRCMP("abcdefghijklmnopqrstuvwxyz", 26,
				t.mb_body->buf, t.mb_body->end);

		t.mb_body = mem_deref(t.mb_body);
		req =  mem_deref(req);
		conn = mem_deref(conn);
	}

 out:
	mem_deref(t.mb_body);
	mem_deref(mb_body);
	mem_deref(req);
	mem_deref(conn);
	mem_deref(cli);
	mem_deref(dnsc);
	mem_deref(sock);
	mem_deref(dns_srv);

	return err;
}


#ifdef USE_TLS
int test_http_client_set_tls(void)
{
	struct sa dns;
	struct dnsc *dnsc = NULL;
	struct http_cli *cli = NULL;
	struct tls *tls = NULL, *tls_test = NULL, *tls_cli = NULL;
	int err;

	TEST_EINVAL(http_client_get_tls, NULL, NULL);
	TEST_EINVAL(http_client_set_tls, NULL, NULL);

	/* Setup */
	err = sa_set_str(&dns, "127.0.0.1", 53);    /* note: unused */
	TEST_ERR(err);

	err = dnsc_alloc(&dnsc, NULL, &dns, 1);
	TEST_ERR(err);

	err = http_client_alloc(&cli, dnsc);
	TEST_ERR(err);

	/* Test original Http Client TLS Context */
	TEST_EINVAL(http_client_get_tls, cli, NULL);
	err = http_client_get_tls(cli, &tls_cli);
	TEST_ERR(err);
	tls_cli = mem_ref(tls_cli);
	TEST_EQUALS(2, mem_nrefs(tls_cli));

	/* Allocate new TLS Context */
	err = tls_alloc(&tls, TLS_METHOD_TLS, NULL, NULL);
	TEST_ERR(err);
	TEST_NOT_EQUALS(tls, tls_cli);

	/* Set and verify new TLS Context */
	TEST_EINVAL(http_client_set_tls, cli, NULL);
	err = http_client_set_tls(cli, tls);
	TEST_ERR(err);
	TEST_EQUALS(2, mem_nrefs(tls));
	TEST_EQUALS(1, mem_nrefs(tls_cli));

	err = http_client_get_tls(cli, &tls_test);
	TEST_ERR(err);

	TEST_EQUALS(tls, tls_test);

out:
	if (cli) {
		mem_deref(cli);
		mem_deref(tls_cli);
	}

	if (dnsc)
		mem_deref(dnsc);

	if (tls) {
		TEST_EQUALS(1, mem_nrefs(tls));
		mem_deref(tls);
	}

	return err;
}
#endif


int test_http_loop(void)
{
	return test_http_loop_base(false, "GET", false, false, false, false);
}


#ifdef USE_TLS
int test_https_loop(void)
{
	return test_http_loop_base(true, "GET", false, false, false, false);
}
#endif


int test_http_large_body(void)
{
	return test_http_loop_base(false, "PUT", false, false, false, false);
}


#ifdef USE_TLS
int test_https_large_body(void)
{
	return test_http_loop_base(true, "PUT", false, false, false, false);
}
#endif


int test_http_conn(void)
{
	return test_http_loop_base(false, "GET", true, false, false, false);
}


int test_http_conn_large_body(void)
{
	return test_http_loop_base(false, "PUT", true, false, false, false);
}


int test_dns_http_integration(void)
{
	return test_http_loop_base(false, "GET", true, true, false, false);
}


int test_dns_cache_http_integration(void)
{
	return test_http_loop_base(false, "GET", true, true, true, false);
}

#ifdef HAVE_TLS1_3_POST_HANDSHAKE_AUTH
int test_https_conn_post_handshake(void)
{
	return test_http_loop_base(true, "GET", true, false, false, true);
}
#endif


static void http_req_addr_handler(struct http_conn *conn,
				   const struct http_msg *msg, void *arg)
{
	struct test *t = arg;
	(void)msg;

	++t->n_request;
	http_reply(conn, 200, "OK", "Content-Length: 0\r\n\r\n");
}


static void http_resp_addr_handler(int err, const struct http_msg *msg,
				   void *arg)
{
	struct test *t = arg;

	if (err)
		goto out;

	++t->n_response;
	TEST_EQUALS(200, msg->scode);
	re_cancel();

 out:
	if (err)
		abort_test(t, err);
}


static int test_http_request_addr_base(bool secure)
{
	struct http_sock *sock = NULL;
	struct http_cli *cli = NULL;
	struct http_req *req = NULL;
	struct dnsc *dnsc = NULL;
	struct dns_server *dns_srv = NULL;
	struct sa srv;
	struct test t;
	char url[256];
	int err = 0;
#ifdef USE_TLS
	char path[256];
#endif
	memset(&t, 0, sizeof(t));
	t.secure = secure;

	err = sa_set_str(&srv, "127.0.0.1", 0);
	TEST_ERR(err);

	/* Mock DNS server with no records */
	err = dns_server_alloc(&dns_srv, "127.0.0.1");
	TEST_ERR(err);

#ifdef USE_TLS
	if (secure) {
		re_snprintf(path, sizeof(path), "%s/server-ecdsa.pem",
			    test_datapath());
		err = https_listen(&sock, &srv, path, http_req_addr_handler,
				   &t);
	}
	else
#endif
	{
		err = http_listen(&sock, &srv, http_req_addr_handler, &t);
	}
	if (err)
		goto out;

	err = tcp_sock_local_get(http_sock_tcp(sock), &srv);
	if (err)
		goto out;

	err = dnsc_alloc(&dnsc, NULL, &dns_srv->addr, 1);
	if (err)
		goto out;

	err = http_client_alloc(&cli, dnsc);
	if (err)
		goto out;

#ifdef USE_TLS
	if (secure) {
		re_snprintf(path, sizeof(path), "%s/server-ecdsa.pem",
			    test_datapath());
		err = http_client_add_ca(cli, path);
		if (err)
			goto out;
	}
#endif

	/* Port 1 in URL — without explicit addr the connect goes to port 1
	 * (nothing listens), proving http_request_addr bypasses ip and port
	 * in the URL and uses the given ip and port */
	re_snprintf(url, sizeof(url), "http%s://127.0.0.1:1/index.html",
		    secure ? "s" : "");

	err = http_request_addr(&req, cli, "GET", url, &srv,
				http_resp_addr_handler, NULL, NULL, &t,
				"\r\n");
	if (err)
		goto out;

	err = re_main_timeout(secure ? 1800 : 900);
	if (err)
		goto out;

	if (t.err) {
		err = t.err;
		goto out;
	}

	TEST_EQUALS(1, t.n_request);
	TEST_EQUALS(1, t.n_response);

 out:
	mem_deref(t.mb_body);
	mem_deref(req);
	mem_deref(cli);
	mem_deref(dnsc);
	mem_deref(sock);
	mem_deref(dns_srv);

	return err;
}


int test_http_request_addr(void)
{
	return test_http_request_addr_base(false);
}


#ifdef USE_TLS
int test_https_request_addr(void)
{
	return test_http_request_addr_base(true);
}
#endif


/* Raw canned-response server: a tcp_listen() socket on 127.0.0.1 and an
 * ephemeral port. For every accepted connection it sends the byte string
 * `data` once the first bytes of the request arrive, then does nothing:
 * it never closes the connection itself (a client that is not done after
 * the canned bytes runs into the test's timeout). Stop it with mem_deref(),
 * which closes the connections. `n_conn` counts the accepted connections.
 * Use canned_srv_alloc() and canned_srv_addr(). */
struct canned_srv {
	struct tcp_sock *ts;
	struct tcp_conn *tc;
	struct mbuf *mb;
	struct tmr tmr;
	const char *const *pieces;  /* more pieces, one per `gap` ms */
	size_t npieces;
	size_t ipiece;
	uint64_t gap;
	unsigned n_conn;
	bool sent;
	bool oom;  /* a send failed, the response is incomplete */
};


static void canned_srv_destructor(void *arg)
{
	struct canned_srv *cs = arg;

	tmr_cancel(&cs->tmr);
	mem_deref(cs->tc);
	mem_deref(cs->ts);
	mem_deref(cs->mb);
}


static void canned_srv_send(struct canned_srv *cs, const uint8_t *p,
			    size_t len)
{
	struct mbuf *mbs;

	mbs = mbuf_alloc(len);
	if (!mbs) {
		cs->oom = true;
		return;
	}

	if (mbuf_write_mem(mbs, p, len)) {
		cs->oom = true;
	}
	else {
		mbs->pos = 0;
		if (tcp_send(cs->tc, mbs))
			cs->oom = true;
	}

	mem_deref(mbs);
}


static void canned_srv_piece_handler(void *arg)
{
	struct canned_srv *cs = arg;
	const char *piece;

	if (!cs->tc || cs->ipiece >= cs->npieces)
		return;

	piece = cs->pieces[cs->ipiece++];
	canned_srv_send(cs, (const uint8_t *)piece, strlen(piece));

	if (cs->ipiece < cs->npieces)
		tmr_start(&cs->tmr, cs->gap, canned_srv_piece_handler, cs);
}


static void canned_srv_recv_handler(struct mbuf *mb, void *arg)
{
	struct canned_srv *cs = arg;
	(void)mb;

	if (cs->sent)
		return;

	cs->sent = true;

	canned_srv_send(cs, mbuf_buf(cs->mb), mbuf_get_left(cs->mb));

	if (cs->npieces)
		tmr_start(&cs->tmr, cs->gap, canned_srv_piece_handler, cs);
}


static void canned_srv_close_handler(int err, void *arg)
{
	struct canned_srv *cs = arg;
	(void)err;

	cs->tc = mem_deref(cs->tc);
}


static void canned_srv_conn_handler(const struct sa *peer, void *arg)
{
	struct canned_srv *cs = arg;
	(void)peer;

	++cs->n_conn;
	cs->tc = mem_deref(cs->tc);
	cs->sent = false;
	cs->ipiece = 0;
	tmr_cancel(&cs->tmr);
	tcp_accept(&cs->tc, cs->ts, NULL, canned_srv_recv_handler,
		   canned_srv_close_handler, cs);
}


static int canned_srv_alloc(struct canned_srv **csp, const char *data)
{
	struct canned_srv *cs;
	struct sa laddr;
	int err;

	cs = mem_zalloc(sizeof(*cs), canned_srv_destructor);
	if (!cs)
		return ENOMEM;

	tmr_init(&cs->tmr);

	cs->mb = mbuf_alloc(strlen(data));
	if (!cs->mb) {
		err = ENOMEM;
		goto out;
	}

	err = mbuf_write_str(cs->mb, data);
	if (err)
		goto out;

	cs->mb->pos = 0;

	sa_set_str(&laddr, "127.0.0.1", 0);
	err = tcp_listen(&cs->ts, &laddr, canned_srv_conn_handler, cs);

 out:
	if (err)
		mem_deref(cs);
	else
		*csp = cs;

	return err;
}


/* After the canned bytes, send the `n` strings of `pieces` one by one,
 * `gap` ms apart (the array must outlive the server) */
static void canned_srv_set_pieces(struct canned_srv *cs,
				  const char *const *pieces, size_t n,
				  uint64_t gap)
{
	cs->pieces = pieces;
	cs->npieces = n;
	cs->gap = gap;
}


static int canned_srv_addr(struct sa *addr, const struct canned_srv *cs)
{
	return tcp_sock_local_get(cs->ts, addr);
}


struct canned_test {
	size_t blen;
	size_t nstreamed;
	unsigned n_response;
	uint16_t scode;
	int err;
};


static void canned_resp_handler(int err, const struct http_msg *msg,
				void *arg)
{
	struct canned_test *ct = arg;

	++ct->n_response;
	ct->err = err;
	if (msg) {
		ct->scode = msg->scode;
		ct->blen = mbuf_get_left(msg->mb);
	}

	re_cancel();
}


static int canned_data_handler(const uint8_t *buf, size_t size,
				const struct http_msg *msg, void *arg)
{
	struct canned_test *ct = arg;
	(void)buf;
	(void)msg;

	ct->nstreamed += size;

	return 0;
}


/* Request `met` against a canned response and check how it ends. With
 * `pieces`, the response goes on with them, `gap` ms apart; with
 * `recv_timeout` the client's receive timeout is set; with `stream` the
 * body goes to a data handler (then `exp_blen` counts what it got). */
static int test_http_canned_ex(const char *met, const char *data,
			       const char *const *pieces, size_t npieces,
			       uint64_t gap, uint32_t recv_timeout,
			       bool stream, uint64_t main_timeout,
			       int exp_err, uint16_t exp_scode,
			       size_t exp_blen)
{
	struct http_conf conf = {30000, 60000, 900000};
	struct canned_srv *cs = NULL;
	struct http_cli *cli = NULL;
	struct http_req *req = NULL;
	struct dnsc *dnsc = NULL;
	struct dns_server *dns_srv = NULL;
	struct canned_test ct;
	struct sa srv;
	int err;

	memset(&ct, 0, sizeof(ct));

	err = dns_server_alloc(&dns_srv, "127.0.0.1");
	TEST_ERR(err);

	err = canned_srv_alloc(&cs, data);
	TEST_ERR(err);

	canned_srv_set_pieces(cs, pieces, npieces, gap);

	err = canned_srv_addr(&srv, cs);
	TEST_ERR(err);

	err = dnsc_alloc(&dnsc, NULL, &dns_srv->addr, 1);
	TEST_ERR(err);

	err = http_client_alloc(&cli, dnsc);
	TEST_ERR(err);

	if (recv_timeout) {
		conf.recv_timeout = recv_timeout;
		err = http_client_set_config(cli, &conf);
		TEST_ERR(err);
	}

	err = http_request_addr(&req, cli, met, "http://127.0.0.1:1/x", &srv,
				canned_resp_handler,
				stream ? canned_data_handler : NULL, NULL,
				&ct, "\r\n");
	TEST_ERR(err);

	err = re_main_timeout(main_timeout);
	TEST_ERR(err);

	TEST_EQUALS(1, ct.n_response);

	/* out of memory inside the client ends the request with ENOMEM */
	if (ct.err == ENOMEM || cs->oom) {
		err = ENOMEM;
		goto out;
	}

	TEST_EQUALS(exp_err, ct.err);
	if (!exp_err) {
		TEST_EQUALS(exp_scode, ct.scode);
		TEST_EQUALS(exp_blen, stream ? ct.nstreamed : ct.blen);
	}

 out:
	mem_deref(req);
	mem_deref(cli);
	mem_deref(dnsc);
	mem_deref(cs);
	mem_deref(dns_srv);

	return err;
}


/* Request `met` against a canned response and check how it ends */
static int test_http_canned(const char *met, const char *data,
			    int exp_err, uint16_t exp_scode, size_t exp_blen)
{
	return test_http_canned_ex(met, data, NULL, 0, 0, 0, false, 900,
				   exp_err, exp_scode, exp_blen);
}


int test_http_client_nobody(void)
{
	int err;

	/* HEAD: the length is that of the entity, no body follows */
	err = test_http_canned("HEAD",
			       "HTTP/1.1 200 OK\r\n"
			       "Content-Length: 100\r\n\r\n", 0, 200, 0);
	if (err)
		return err;

	err = test_http_canned("GET",
			       "HTTP/1.1 204 No Content\r\n"
			       "Content-Length: 5\r\n\r\n", 0, 204, 0);
	if (err)
		return err;

	err = test_http_canned("GET",
			       "HTTP/1.1 304 Not Modified\r\n"
			       "Content-Length: 5\r\n\r\n", 0, 304, 0);
	if (err)
		return err;

	err = test_http_canned("GET",
			       "HTTP/1.1 100 Continue\r\n"
			       "Content-Length: 5\r\n\r\n", 0, 100, 0);
	if (err)
		return err;

	/* A 2xx without length and without chunked encoding is refused */
	err = test_http_canned("GET", "HTTP/1.1 200 OK\r\n\r\nabc",
			       EBADMSG, 0, 0);
	if (err)
		return err;

	/* Other codes without length keep their empty body */
	err = test_http_canned("GET",
			       "HTTP/1.1 302 Found\r\n"
			       "Location: /y\r\n\r\n", 0, 302, 0);
	if (err)
		return err;

	/* A normal response is not affected */
	return test_http_canned("GET",
				"HTTP/1.1 200 OK\r\n"
				"Content-Length: 2\r\n\r\nok", 0, 200, 2);
}


int test_http_client_chunk_size(void)
{
	char resp[256];
	char digits[2 * sizeof(size_t) + 4];
	size_t n = 2 * sizeof(size_t);
	int err;

	/* A normal chunked body, with an extension and trailing blanks */
	err = test_http_canned("GET",
			       "HTTP/1.1 200 OK\r\n"
			       "Transfer-Encoding: chunked\r\n\r\n"
			       "2;ext=1 \r\nok\r\n0\r\n\r\n", 0, 200, 2);
	if (err)
		return err;

	/* The largest value + 1 for the host's size_t: "1" and zeros */
	memset(digits, '0', sizeof(digits));
	digits[0] = '1';
	digits[n + 1] = '\0';
	re_snprintf(resp, sizeof(resp), "HTTP/1.1 200 OK\r\n"
		    "Transfer-Encoding: chunked\r\n\r\n%s\r\nab\r\n",
		    digits);
	err = test_http_canned("GET", resp, EPROTO, 0, 0);
	if (err)
		return err;

	/* One digit more than the size type has, all ones */
	memset(digits, 'f', n + 1);
	digits[n + 1] = '\0';
	re_snprintf(resp, sizeof(resp), "HTTP/1.1 200 OK\r\n"
		    "Transfer-Encoding: chunked\r\n\r\n%s\r\nab\r\n",
		    digits);
	err = test_http_canned("GET", resp, EPROTO, 0, 0);
	if (err)
		return err;

	/* Blanks between digits join them in today's code */
	err = test_http_canned("GET",
			       "HTTP/1.1 200 OK\r\n"
			       "Transfer-Encoding: chunked\r\n\r\n"
			       "1 1\r\nok\r\n0\r\n\r\n", EPROTO, 0, 0);
	if (err)
		return err;

	/* A character that is no hex digit */
	return test_http_canned("GET",
				"HTTP/1.1 200 OK\r\n"
				"Transfer-Encoding: chunked\r\n\r\n"
				"2x\r\nok\r\n0\r\n\r\n", EPROTO, 0, 0);
}


int test_http_client_port(void)
{
	static const char *const bad[] = {
		"http://127.0.0.1:65616/",
		"http://127.0.0.1:65536/",
		"http://127.0.0.1:0/",
		"http://127.0.0.1:99999999999/",
		"http://[::1]:70000/"
	};
	struct http_cli *cli = NULL;
	struct http_req *req = NULL;
	struct dnsc *dnsc = NULL;
	struct dns_server *dns_srv = NULL;
	size_t i;
	int err;

	err = dns_server_alloc(&dns_srv, "127.0.0.1");
	TEST_ERR(err);

	err = dnsc_alloc(&dnsc, NULL, &dns_srv->addr, 1);
	TEST_ERR(err);

	err = http_client_alloc(&cli, dnsc);
	TEST_ERR(err);

	for (i = 0; i < RE_ARRAY_SIZE(bad); i++) {
		err = http_request(&req, cli, "GET", bad[i], NULL, NULL,
				   NULL, NULL, "\r\n");
		if (err == ENOMEM)
			goto out;
		TEST_EQUALS(EINVAL, err);
		TEST_ASSERT(!req);
	}

	/* A normal port, 1 and 65535, is accepted */
	err = http_request(&req, cli, "GET", "http://127.0.0.1:8080/", NULL,
			   NULL, NULL, NULL, "\r\n");
	TEST_ERR(err);
	req = mem_deref(req);
	err = http_request(&req, cli, "GET", "http://127.0.0.1:65535/", NULL,
			   NULL, NULL, NULL, "\r\n");
	TEST_ERR(err);
	req = mem_deref(req);
	err = http_request(&req, cli, "GET", "http://127.0.0.1:1/", NULL,
			   NULL, NULL, NULL, "\r\n");
	TEST_ERR(err);

 out:
	mem_deref(req);
	mem_deref(cli);
	mem_deref(dnsc);
	mem_deref(dns_srv);

	return err;
}


/* Digest test server: a tcp_listen() socket on 127.0.0.1 that answers a
 * request without an Authorization header with 401 and `challenge` as its
 * WWW-Authenticate value, and one with the header with 200 (a request
 * with the header is kept in `auth`). `n_req` counts the requests. */
struct digest_srv {
	struct tcp_sock *ts;
	struct tcp_conn *tc;
	struct mbuf *rx;
	const char *challenge;
	unsigned scode;         /* of the challenge, 0 is 401 */
	char auth[1024];
	unsigned n_req;
};


static void digest_srv_destructor(void *arg)
{
	struct digest_srv *ds = arg;

	mem_deref(ds->tc);
	mem_deref(ds->ts);
	mem_deref(ds->rx);
}


static void digest_srv_recv_handler(struct mbuf *mb, void *arg)
{
	struct digest_srv *ds = arg;
	struct pl hdr, line;
	struct mbuf *mbs;
	int err;

	if (mbuf_write_mem(ds->rx, mbuf_buf(mb), mbuf_get_left(mb)))
		return;

	hdr.p = (const char *)ds->rx->buf;
	hdr.l = ds->rx->end;
	if (!pl_strstr(&hdr, "\r\n\r\n"))
		return;

	++ds->n_req;

	mbs = mbuf_alloc(256);
	if (!mbs)
		return;

	if (!re_regex(hdr.p, hdr.l, "\r\nAuthorization: [^\r\n]+", &line)) {
		re_snprintf(ds->auth, sizeof(ds->auth), "%r", &line);
		err = mbuf_printf(mbs, "HTTP/1.1 200 OK\r\n"
				  "Content-Length: 0\r\n\r\n");
	}
	else {
		err = mbuf_printf(mbs, "HTTP/1.1 %u Challenge\r\n"
				  "WWW-Authenticate: %s\r\n"
				  "Content-Length: 0\r\n\r\n",
				  ds->scode ? ds->scode : 401, ds->challenge);
	}

	ds->rx->pos = ds->rx->end = 0;
	if (!err) {
		mbs->pos = 0;
		tcp_send(ds->tc, mbs);
	}

	mem_deref(mbs);
}


static void digest_srv_close_handler(int err, void *arg)
{
	struct digest_srv *ds = arg;
	(void)err;

	ds->tc = mem_deref(ds->tc);
}


static void digest_srv_conn_handler(const struct sa *peer, void *arg)
{
	struct digest_srv *ds = arg;
	(void)peer;

	ds->tc = mem_deref(ds->tc);
	ds->rx->pos = ds->rx->end = 0;
	tcp_accept(&ds->tc, ds->ts, NULL, digest_srv_recv_handler,
		   digest_srv_close_handler, ds);
}


static int digest_srv_alloc(struct digest_srv **dsp, const char *challenge)
{
	struct digest_srv *ds;
	struct sa laddr;
	int err;

	ds = mem_zalloc(sizeof(*ds), digest_srv_destructor);
	if (!ds)
		return ENOMEM;

	ds->challenge = challenge;
	ds->rx = mbuf_alloc(512);
	if (!ds->rx) {
		err = ENOMEM;
		goto out;
	}

	sa_set_str(&laddr, "127.0.0.1", 0);
	err = tcp_listen(&ds->ts, &laddr, digest_srv_conn_handler, ds);

 out:
	if (err)
		mem_deref(ds);
	else
		*dsp = ds;

	return err;
}


/* The response value for the `auth` header the server saw, computed here
 * from the pieces the client sent: H = md5 or sha256, with qop or in the
 * RFC 2069 form */
static int digest_expect(const char *auth, bool sha, const char *user,
			 const char *pass, const char *path)
{
	struct httpauth_digest_resp resp;
	uint8_t h1[32], h2[32], r[32];
	char exp[65];
	size_t n = sha ? 32 : 16;
	struct pl hval;
	int err;

	pl_set_str(&hval, auth);
	err = httpauth_digest_response_decode(&resp, &hval);
	if (err)
		return err;

	if (sha) {
		sha256_printf(h1, "%s:%r:%s", user, &resp.realm, pass);
		sha256_printf(h2, "GET:%s", path);
	}
	else {
		md5_printf(h1, "%s:%r:%s", user, &resp.realm, pass);
		md5_printf(h2, "GET:%s", path);
	}

	if (pl_strstr(&resp.algorithm, "-sess")) {
		if (sha)
			sha256_printf(h1, "%w:%r:%r", h1, n, &resp.nonce,
				      &resp.cnonce);
		else
			md5_printf(h1, "%w:%r:%r", h1, n, &resp.nonce,
				   &resp.cnonce);
	}

	if (pl_isset(&resp.qop)) {
		if (sha)
			sha256_printf(r, "%w:%r:%r:%r:%r:%w", h1, n,
				      &resp.nonce, &resp.nc, &resp.cnonce,
				      &resp.qop, h2, n);
		else
			md5_printf(r, "%w:%r:%r:%r:%r:%w", h1, n,
				   &resp.nonce, &resp.nc, &resp.cnonce,
				   &resp.qop, h2, n);
	}
	else {
		if (sha)
			sha256_printf(r, "%w:%r:%w", h1, n, &resp.nonce,
				      h2, n);
		else
			md5_printf(r, "%w:%r:%w", h1, n, &resp.nonce,
				   h2, n);
	}

	re_snprintf(exp, sizeof(exp), "%w", r, n);

	return pl_strcasecmp(&resp.response, exp) ? EAUTH : 0;
}


struct digest_case {
	const char *challenge;
	const char *user;
	int exp_err;            /* what the response handler gets */
	uint16_t exp_scode;     /* 200 after a retry, 401 if refused */
	bool sha;
	const char *has[4];     /* strings the Authorization must hold */
	const char *hasnt[3];   /* ... and must not hold */
};


static int test_http_digest_one(const struct digest_case *dc)
{
	struct digest_srv *ds = NULL;
	struct http_reqconn *conn = NULL;
	struct http_cli *cli = NULL;
	struct dnsc *dnsc = NULL;
	struct dns_server *dns_srv = NULL;
	struct canned_test ct;
	struct pl user, pass, url;
	struct sa srv;
	char uri[64];
	size_t i;
	int err;

	memset(&ct, 0, sizeof(ct));

	err = dns_server_alloc(&dns_srv, "127.0.0.1");
	TEST_ERR(err);

	err = digest_srv_alloc(&ds, dc->challenge);
	TEST_ERR(err);

	err = tcp_sock_local_get(ds->ts, &srv);
	TEST_ERR(err);

	err = dnsc_alloc(&dnsc, NULL, &dns_srv->addr, 1);
	TEST_ERR(err);

	err = http_client_alloc(&cli, dnsc);
	TEST_ERR(err);

	err = http_reqconn_alloc(&conn, cli, canned_resp_handler, NULL, &ct);
	TEST_ERR(err);

	pl_set_str(&user, dc->user);
	pl_set_str(&pass, "Circle Of Life");
	err = http_reqconn_set_auth(conn, &user, &pass);
	TEST_ERR(err);

	err = http_reqconn_set_peer(conn, &srv);
	TEST_ERR(err);

	re_snprintf(uri, sizeof(uri), "http://127.0.0.1:%u/dir/index.html",
		    sa_port(&srv));
	pl_set_str(&url, uri);
	err = http_reqconn_send(conn, &url);
	TEST_ERR(err);

	err = re_main_timeout(1800);
	TEST_ERR(err);

	if (ct.err == ENOMEM) {
		err = ENOMEM;
		goto out;
	}

	TEST_EQUALS(1, ct.n_response);
	TEST_EQUALS(dc->exp_err, ct.err);
	TEST_EQUALS(dc->exp_scode, ct.scode);

	if (dc->exp_err) {
		/* refused: only the first request, no answer */
		TEST_EQUALS(1, ds->n_req);
		TEST_EQUALS(0, ds->auth[0]);
		goto out;
	}

	TEST_EQUALS(2, ds->n_req);

	for (i = 0; i < RE_ARRAY_SIZE(dc->has) && dc->has[i]; i++) {
		if (!strstr(ds->auth, dc->has[i])) {
			DEBUG_WARNING("missing '%s' in '%s'\n", dc->has[i],
				      ds->auth);
			err = EINVAL;
			goto out;
		}
	}

	for (i = 0; i < RE_ARRAY_SIZE(dc->hasnt) && dc->hasnt[i]; i++) {
		if (strstr(ds->auth, dc->hasnt[i])) {
			DEBUG_WARNING("unexpected '%s' in '%s'\n",
				      dc->hasnt[i], ds->auth);
			err = EINVAL;
			goto out;
		}
	}

	err = digest_expect(ds->auth, dc->sha, dc->user, "Circle Of Life",
			    "/dir/index.html");
	TEST_ERR(err);

 out:
	mem_deref(conn);
	mem_deref(cli);
	mem_deref(dnsc);
	mem_deref(ds);
	mem_deref(dns_srv);

	return err;
}


/* The Digest answer of the client (RFC 7616): the algorithm and qop the
 * challenge names, opaque echoed, nc unquoted, the response value right;
 * a challenge it cannot answer (auth-int only, an algorithm it doesn't
 * know) is refused with EAUTH instead of being answered with MD5 */
int test_http_client_digest(void)
{
	static const struct digest_case cases[] = {
		/* SHA-256 with a qop list and opaque */
		{"Digest realm=\"testrealm@host.com\", qop=\"auth,auth-int\","
		 " nonce=\"dcd98b7102dd2f0e8b11d0f600bfb0c093\","
		 " opaque=\"5ccc069c403ebaf9f0171e9517f40e41\","
		 " algorithm=SHA-256", "Mufasa", 0, 200, true,
		 {"algorithm=SHA-256", "qop=auth,", "nc=0",
		  "opaque=\"5ccc069c403ebaf9f0171e9517f40e41\""},
		 {"qop=auth-int", "nc=\""}},
		/* MD5, qop list with auth-int first */
		{"Digest realm=\"r\", qop=\"auth-int, auth\","
		 " nonce=\"abc\"", "Mufasa", 0, 200, false,
		 {"algorithm=MD5", "qop=auth,"}, {"opaque", "nc=\""}},
		/* MD5-sess */
		{"Digest realm=\"r\", qop=\"auth\", nonce=\"abc\","
		 " algorithm=MD5-sess", "Mufasa", 0, 200, false,
		 {"algorithm=MD5-sess"}, {NULL}},
		/* no qop: RFC 2069 form */
		{"Digest realm=\"r\", nonce=\"abc\"", "Mufasa", 0, 200, false,
		 {"algorithm=MD5"}, {"qop", "cnonce", "nc="}},
		/* refused */
		{"Digest realm=\"r\", qop=\"auth-int\", nonce=\"abc\"",
		 "Mufasa", EAUTH, 401, false, {NULL}, {NULL}},
		{"Digest realm=\"r\", qop=\"auth\", nonce=\"abc\","
		 " algorithm=SHA-512-256", "Mufasa", EAUTH, 401, false,
		 {NULL}, {NULL}},
		{"Digest realm=\"r\", qop=\"auth\", nonce=\"abc\","
		 " algorithm=MD5-foo", "Mufasa", EAUTH, 401, false,
		 {NULL}, {NULL}},
		/* a double quote in the user name would break the header */
		{"Digest realm=\"r\", qop=\"auth\", nonce=\"abc\"",
		 "Mu\"fasa", EINVAL, 401, false, {NULL}, {NULL}},
		{"Digest realm=\"r\", qop=\"auth\", nonce=\"abc\"",
		 "Mu\\fasa", EINVAL, 401, false, {NULL}, {NULL}},
	};
	size_t i;
	int err = 0;

	for (i = 0; i < RE_ARRAY_SIZE(cases); i++) {
		err = test_http_digest_one(&cases[i]);
		if (err) {
			DEBUG_WARNING("digest case %zu failed (%m)\n", i, err);
			break;
		}
	}

	return err;
}


struct basic_case {
	const char *scheme_host;  /* "http://127.0.0.1" */
	const char *challenge;
	unsigned scode;           /* of the challenge */
	bool plain_ok;            /* http_reqconn_set_basic_plain() */
	unsigned exp_req;         /* requests the server must see */
	uint16_t exp_scode;       /* what the response handler gets */
	const char *exp_auth;     /* start of Authorization seen, or NULL */
};


static int test_http_basic_one(const struct basic_case *bc)
{
	struct digest_srv *ds = NULL;
	struct http_reqconn *conn = NULL;
	struct http_cli *cli = NULL;
	struct dnsc *dnsc = NULL;
	struct dns_server *dns_srv = NULL;
	struct canned_test ct;
	struct pl user, pass, url;
	struct sa srv;
	char uri[64];
	int err;

	memset(&ct, 0, sizeof(ct));

	err = dns_server_alloc(&dns_srv, "127.0.0.1");
	TEST_ERR(err);

	err = digest_srv_alloc(&ds, bc->challenge);
	TEST_ERR(err);
	ds->scode = bc->scode;

	err = tcp_sock_local_get(ds->ts, &srv);
	TEST_ERR(err);

	err = dnsc_alloc(&dnsc, NULL, &dns_srv->addr, 1);
	TEST_ERR(err);

	err = http_client_alloc(&cli, dnsc);
	TEST_ERR(err);

	err = http_reqconn_alloc(&conn, cli, canned_resp_handler, NULL, &ct);
	TEST_ERR(err);

	pl_set_str(&user, "Aladdin");
	pl_set_str(&pass, "open sesame");
	err = http_reqconn_set_auth(conn, &user, &pass);
	TEST_ERR(err);

	if (bc->plain_ok) {
		err = http_reqconn_set_basic_plain(conn, true);
		TEST_ERR(err);
	}

	err = http_reqconn_set_peer(conn, &srv);
	TEST_ERR(err);

	re_snprintf(uri, sizeof(uri), "%s:%u/x", bc->scheme_host,
		    sa_port(&srv));
	pl_set_str(&url, uri);
	err = http_reqconn_send(conn, &url);
	TEST_ERR(err);

	err = re_main_timeout(1800);
	TEST_ERR(err);

	if (ct.err == ENOMEM) {
		err = ENOMEM;
		goto out;
	}

	TEST_EQUALS(1, ct.n_response);
	TEST_EQUALS(0, ct.err);
	TEST_EQUALS(bc->exp_scode, ct.scode);
	TEST_EQUALS(bc->exp_req, ds->n_req);

	if (bc->exp_auth) {
		TEST_STRCMP(bc->exp_auth, strlen(bc->exp_auth), ds->auth,
			    strlen(bc->exp_auth));
	}
	else {
		TEST_EQUALS(0, ds->auth[0]);
	}

 out:
	mem_deref(conn);
	mem_deref(cli);
	mem_deref(dnsc);
	mem_deref(ds);
	mem_deref(dns_srv);

	return err;
}


/* A Basic challenge is answered over plain HTTP only when the caller
 * allows it; a 403 never leads to an answer; Digest over plain HTTP is
 * still answered */
int test_http_client_basic(void)
{
	static const char basic[] = "Basic realm=\"r\"";
	static const char digest[] =
		"Digest realm=\"r\", qop=\"auth\", nonce=\"abc\"";
	static const struct basic_case cases[] = {
		/* not allowed: the 401 is delivered, no second request */
		{"http://127.0.0.1", basic, 401, false, 1, 401, NULL},
		/* allowed: Aladdin:open sesame */
		{"http://127.0.0.1", basic, 401, true, 2, 200,
		 "Basic QWxhZGRpbjpvcGVuIHNlc2FtZQ=="},
		/* 403 is no reason to retry, allowed or not */
		{"http://127.0.0.1", basic, 403, true, 1, 403, NULL},
		{"http://127.0.0.1", basic, 403, false, 1, 403, NULL},
		{"http://127.0.0.1", digest, 403, false, 1, 403, NULL},
		/* Digest over plain HTTP is answered without the opt-in */
		{"http://127.0.0.1", digest, 401, false, 2, 200, "Digest "},
	};
	size_t i;
	int err = 0;

	for (i = 0; i < RE_ARRAY_SIZE(cases); i++) {
		err = test_http_basic_one(&cases[i]);
		if (err) {
			DEBUG_WARNING("basic case %zu failed (%m)\n", i, err);
			break;
		}
	}

	return err;
}


/* Request line and header injection: every bad input is refused with
 * EINVAL before a connection is made. The server must see no connection. */
int test_http_client_ctrl_octets(void)
{
	static const char *const bad_uri[] = {
		"/a b", "/a\r\nX: y", "/a\nb", "/a\rb", "/a\tb", "/a\x7f",
		"/a\x01", "/a "
	};
	static const char *const bad_met[] = {
		"", "GE T", "GET\r\nX: y", "GET\n", "G@T", "GET/", "GE\tT",
		"GET:"
	};
	static const char *const bad_hdr[] = {
		"X-A: b\r\nX-B: c", "X-A: b\nX-B: c", "X-A: b\rc",
		"X-A\r\n: b", "no colon", ": value", "X A: b"
	};
	static const char *const bad_val[] = {
		"a\r\nX-B: c", "a\nb", "a\rb"
	};
	struct canned_srv *cs = NULL;
	struct http_reqconn *conn = NULL;
	struct http_cli *cli = NULL;
	struct http_req *req = NULL;
	struct dnsc *dnsc = NULL;
	struct dns_server *dns_srv = NULL;
	struct canned_test ct;
	struct sa srv;
	char base[64];
	char uri[128];
	struct pl pl;
	size_t i;
	int err;

	memset(&ct, 0, sizeof(ct));

	err = dns_server_alloc(&dns_srv, "127.0.0.1");
	TEST_ERR(err);

	err = canned_srv_alloc(&cs, "HTTP/1.1 204 No Content\r\n\r\n");
	TEST_ERR(err);

	err = canned_srv_addr(&srv, cs);
	TEST_ERR(err);

	re_snprintf(base, sizeof(base), "http://127.0.0.1:%u",
		    sa_port(&srv));

	err = dnsc_alloc(&dnsc, NULL, &dns_srv->addr, 1);
	TEST_ERR(err);

	err = http_client_alloc(&cli, dnsc);
	TEST_ERR(err);

	/* http_request(): URI */
	for (i = 0; i < RE_ARRAY_SIZE(bad_uri); i++) {
		re_snprintf(uri, sizeof(uri), "%s%s", base, bad_uri[i]);
		err = http_request(&req, cli, "GET", uri, canned_resp_handler,
				   NULL, NULL, &ct, "\r\n");
		if (err == ENOMEM)
			goto out;
		TEST_EQUALS(EINVAL, err);
		TEST_ASSERT(!req);
	}

	/* http_request(): method */
	re_snprintf(uri, sizeof(uri), "%s/", base);
	for (i = 0; i < RE_ARRAY_SIZE(bad_met); i++) {
		err = http_request(&req, cli, bad_met[i], uri,
				   canned_resp_handler, NULL, NULL, &ct,
				   "\r\n");
		if (err == ENOMEM)
			goto out;
		TEST_EQUALS(EINVAL, err);
		TEST_ASSERT(!req);
	}

	err = http_reqconn_alloc(&conn, cli, canned_resp_handler, NULL, &ct);
	if (err)
		goto out;

	/* http_reqconn_send(): URI, with a NUL inside */
	pl.p = "http://127.0.0.1:1/a\0b";
	pl.l = 22;
	err = http_reqconn_send(conn, &pl);
	TEST_EQUALS(EINVAL, err);
	re_snprintf(uri, sizeof(uri), "%s/a\r\nX: y", base);
	pl_set_str(&pl, uri);
	err = http_reqconn_send(conn, &pl);
	TEST_EQUALS(EINVAL, err);

	/* http_reqconn_set_method() */
	for (i = 0; i < RE_ARRAY_SIZE(bad_met); i++) {
		pl_set_str(&pl, bad_met[i]);
		err = http_reqconn_set_method(conn, &pl);
		if (err == ENOMEM)
			goto out;
		TEST_EQUALS(EINVAL, err);
	}

	/* http_reqconn_add_header(): CR, LF, NUL, bad names */
	for (i = 0; i < RE_ARRAY_SIZE(bad_hdr); i++) {
		pl_set_str(&pl, bad_hdr[i]);
		err = http_reqconn_add_header(conn, &pl);
		if (err == ENOMEM)
			goto out;
		TEST_EQUALS(EINVAL, err);
	}
	pl.p = "X-A: b\0c";
	pl.l = 8;
	err = http_reqconn_add_header(conn, &pl);
	TEST_EQUALS(EINVAL, err);

	/* user name, password, tokens, content type */
	for (i = 0; i < RE_ARRAY_SIZE(bad_val); i++) {
		struct pl ok;

		pl_set_str(&pl, bad_val[i]);
		pl_set_str(&ok, "ok");
		err = http_reqconn_set_auth(conn, &pl, &ok);
		TEST_EQUALS(EINVAL, err);
		err = http_reqconn_set_auth(conn, &ok, &pl);
		TEST_EQUALS(EINVAL, err);
		err = http_reqconn_set_bearer(conn, &pl);
		TEST_EQUALS(EINVAL, err);
		err = http_reqconn_set_authtoken(conn, &pl);
		TEST_EQUALS(EINVAL, err);
		err = http_reqconn_set_tokentype(conn, &pl);
		TEST_EQUALS(EINVAL, err);
		err = http_reqconn_set_ctype(conn, &pl);
		TEST_EQUALS(EINVAL, err);
	}
	pl.p = "a\0b";
	pl.l = 3;
	err = http_reqconn_set_auth(conn, &pl, NULL);
	TEST_EQUALS(EINVAL, err);
	err = http_reqconn_set_auth(conn, NULL, &pl);
	TEST_EQUALS(EINVAL, err);
	err = http_reqconn_set_authtoken(conn, &pl);
	TEST_EQUALS(EINVAL, err);

	/* nothing was sent */
	err = re_main_timeout(150);
	TEST_EQUALS(ETIMEDOUT, err);
	TEST_EQUALS(0, cs->n_conn);
	TEST_EQUALS(0, ct.n_response);

	/* a clean request still goes out */
	pl_set_str(&pl, "X-Ok: 1");
	err = http_reqconn_add_header(conn, &pl);
	TEST_ERR(err);
	re_snprintf(uri, sizeof(uri), "%s/", base);
	pl_set_str(&pl, uri);
	err = http_reqconn_send(conn, &pl);
	TEST_ERR(err);
	err = re_main_timeout(900);
	TEST_ERR(err);
	TEST_EQUALS(1, cs->n_conn);
	TEST_EQUALS(1, ct.n_response);
	if (ct.err == ENOMEM || cs->oom) {
		err = ENOMEM;
		goto out;
	}
	TEST_EQUALS(0, ct.err);
	TEST_EQUALS(204, ct.scode);

 out:
	mem_deref(conn);
	mem_deref(req);
	mem_deref(cli);
	mem_deref(dnsc);
	mem_deref(cs);
	mem_deref(dns_srv);

	return err;
}


int test_http_uri_decode(void)
{
	static const struct {
		const char *uri;
		const char *scheme;
		const char *user;
		const char *host;
		uint16_t port;
		const char *path;
		int af;
	} testv[] = {
		{
			"http://host/path",
			"http", NULL, "host", 0, "/path", AF_UNSPEC
		},
		{
			"https://host:8080/path",
			"https", NULL, "host", 8080, "/path", AF_UNSPEC
		},
		{
			"http://user@host/path",
			"http", "user", "host", 0, "/path", AF_UNSPEC
		},
		{
			"http://user@host:8080/path",
			"http", "user", "host", 8080, "/path", AF_UNSPEC
		},
		{
			"http://[::1]/path",
			"http", NULL, "::1", 0, "/path", AF_INET6
		},
		{
			"http://[::1]:8080/path",
			"http", NULL, "::1", 8080, "/path", AF_INET6
		},
		{
			"http://user@[::1]:8080/path",
			"http", "user", "::1", 8080, "/path", AF_INET6
		},
		{
			"http://host",
			"http", NULL, "host", 0, "/", AF_UNSPEC
		},
		{
			"http://127.0.0.1:38073/index.html",
			"http", NULL, "127.0.0.1", 38073, "/index.html",
			AF_INET
		},

	};

	struct mbuf mb;
	int err = 0;
	size_t i;

	mbuf_init(&mb);

	for (i = 0; i < RE_ARRAY_SIZE(testv); i++) {
		struct http_uri hu;
		struct pl pl;

		/* Decode */
		pl_set_str(&pl, testv[i].uri);
		err = http_uri_decode(&hu, &pl);
		TEST_ERR(err);

		TEST_STRCMP(testv[i].scheme, strlen(testv[i].scheme),
			    hu.scheme.p, hu.scheme.l);

		if (testv[i].user) {
			TEST_STRCMP(testv[i].user, strlen(testv[i].user),
				    hu.user.p, hu.user.l);
		}
		else {
			TEST_ASSERT(!pl_isset(&hu.user));
		}

		TEST_STRCMP(testv[i].host, strlen(testv[i].host),
			    hu.host.p, hu.host.l);

		TEST_EQUALS(testv[i].port, hu.port);

		TEST_STRCMP(testv[i].path, strlen(testv[i].path),
			    hu.path.p, hu.path.l);

		TEST_EQUALS(testv[i].af, hu.af);
	}

out:
	mbuf_reset(&mb);
	return err;
}


int test_http_uri_encode(void)
{
	static const struct {
		struct http_uri hu;
		const char *enc;
	} testv[] = {
		{
			{PL("http"), PL_INIT,
			 PL("host"), AF_UNSPEC, 8080, PL("/path")},
			"http://host:8080/path"
		},
		{
			{PL("https"), PL("user"),
			 PL("host"), AF_UNSPEC, 8080, PL("/path")},
			"https://user@host:8080/path"
		},
		{
			{PL("http"), PL_INIT,
			 PL("::1"), AF_INET6, 8080, PL("/path")},
			"http://[::1]:8080/path"
		},
		{
			{PL("http"), PL("user"),
			 PL("::1"), AF_INET6, 8080, PL("/path")},
			"http://user@[::1]:8080/path"
		},
	};

	struct mbuf mb;
	int err = 0;
	size_t i;

	mbuf_init(&mb);

	for (i = 0; i < RE_ARRAY_SIZE(testv); i++) {
		struct pl pl;

		mb.pos = 0;
		mb.end = 0;
		err = mbuf_printf(&mb, "%H", http_uri_encode, &testv[i].hu);
		if (err)
			goto out;

		pl.p = (const char *)mb.buf;
		pl.l = mb.end;
		err = pl_strcmp(&pl, testv[i].enc);
		if (err) {
			DEBUG_WARNING("http uri encode: ref=(%s),"
				      " gen=(%r)\n", testv[i].enc, &pl);
			goto out;
		}
	}

out:
	mbuf_reset(&mb);
	return err;
}


/* A streamed body without chunked encoding has an idle receive timeout */
int test_http_client_stream_timeout(void)
{
	static const char *const pieces[] = {
		"0123456789", "0123456789", "0123456789", "0123456789",
		"0123456789", "0123456789", "0123456789", "0123456789"
	};
	int err;

	/* The server stalls in the middle of the body */
	err = test_http_canned_ex("GET",
				  "HTTP/1.1 200 OK\r\n"
				  "Content-Length: 1000\r\n\r\n"
				  "0123456789", NULL, 0, 0, 500, true, 2500,
				  ETIMEDOUT, 0, 0);
	if (err)
		return err;

	/* Every gap is shorter than the timeout, the total is longer */
	return test_http_canned_ex("GET",
				   "HTTP/1.1 200 OK\r\n"
				   "Content-Length: 90\r\n\r\n"
				   "0123456789", pieces, RE_ARRAY_SIZE(pieces),
				   100, 500, true, 3000, 0, 200, 90);
}


#ifdef USE_TLS
/* HTTPS server and client on 127.0.0.1 for the TLS name tests. The server
 * notes the client address of each request, which tells the connections
 * apart. Use tlsname_alloc(), tlsname_get() and tlsname_free(). */
struct tlsname_test {
	struct http_sock *sock;
	struct http_cli *cli;
	struct dnsc *dnsc;
	struct dns_server *dns_srv;
	struct sa srv;
	struct sa peer;
	unsigned n_req;
	uint16_t scode;
	int err;
};


static void tlsname_req_handler(struct http_conn *conn,
				const struct http_msg *msg, void *arg)
{
	struct tlsname_test *t = arg;
	(void)msg;

	t->peer = *http_conn_peer(conn);
	++t->n_req;
	http_reply(conn, 200, "OK", "Content-Length: 0\r\n\r\n");
}


static void tlsname_resp_handler(int err, const struct http_msg *msg,
				 void *arg)
{
	struct tlsname_test *t = arg;

	t->err = err;
	t->scode = msg ? msg->scode : 0;
	re_cancel();
}


static void tlsname_free(struct tlsname_test *t)
{
	mem_deref(t->cli);
	mem_deref(t->dnsc);
	mem_deref(t->sock);
	mem_deref(t->dns_srv);
}


/* Server with the certificate and key in `cert`, which the client trusts */
static int tlsname_alloc(struct tlsname_test *t, const char *cert)
{
	char path[256];
	int err;

	memset(t, 0, sizeof(*t));

	re_snprintf(path, sizeof(path), "%s/%s", test_datapath(), cert);

	err = sa_set_str(&t->srv, "127.0.0.1", 0);
	TEST_ERR(err);

	/* no records: every request names its address or an IP */
	err = dns_server_alloc(&t->dns_srv, "127.0.0.1");
	TEST_ERR(err);

	err = https_listen(&t->sock, &t->srv, path, tlsname_req_handler, t);
	TEST_ERR(err);

	err = tcp_sock_local_get(http_sock_tcp(t->sock), &t->srv);
	TEST_ERR(err);

	err = dnsc_alloc(&t->dnsc, NULL, &t->dns_srv->addr, 1);
	TEST_ERR(err);

	err = http_client_alloc(&t->cli, t->dnsc);
	TEST_ERR(err);

	err = http_client_add_ca(t->cli, path);
	TEST_ERR(err);

 out:
	return err;
}


/* GET https://`host`/ at the server's address and wait for the answer */
static int tlsname_get(struct tlsname_test *t, const char *host)
{
	struct http_req *req = NULL;
	char url[128];
	int err;

	re_snprintf(url, sizeof(url), "https://%s/", host);

	t->err = 0;
	t->scode = 0;
	err = http_request_addr(&req, t->cli, "GET", url, &t->srv,
				tlsname_resp_handler, NULL, NULL, t, "\r\n");
	if (err)
		return err;

	err = re_main_timeout(1800);
	mem_deref(req);

	return err;
}


/* A reqconn's TLS name applies to its own request only: a later request
 * on the same client verifies its own URI host */
int test_https_client_tls_name(void)
{
	struct tlsname_test t;
	struct http_reqconn *conn = NULL;
	char url[64];
	struct pl pl;
	int err;

	/* names retest.server.org and 127.0.0.1 */
	err = tlsname_alloc(&t, "sni/server-verifyhost.pem");
	if (err)
		goto out;

	re_snprintf(url, sizeof(url), "https://127.0.0.1:%u/",
		    sa_port(&t.srv));

	err = http_reqconn_alloc(&conn, t.cli, tlsname_resp_handler, NULL,
				 &t);
	TEST_ERR(err);

	pl_set_str(&pl, "wrong.retest.org");
	err = http_reqconn_set_tls_hostname(conn, &pl);
	TEST_ERR(err);

	pl_set_str(&pl, url);
	err = http_reqconn_send(conn, &pl);
	TEST_ERR(err);

	err = re_main_timeout(1800);
	TEST_ERR(err);

	/* the certificate doesn't carry the reqconn's name */
	TEST_ASSERT(t.err != 0);
	TEST_EQUALS(0, t.n_req);

	err = tlsname_get(&t, "127.0.0.1");
	TEST_ERR(err);
	err = t.err;
	TEST_ERR(err);
	TEST_EQUALS(200, t.scode);
	TEST_EQUALS(1, t.n_req);

 out:
	mem_deref(conn);
	tlsname_free(&t);

	return err;
}


/* An idle TLS connection serves only a request to the name it verified:
 * two names at one address get two connections, and each request verifies
 * its own name. (Idle connections are not reused at all today, see
 * conn_connect(); this guards the name check for when they are.) */
int test_https_client_tls_reuse(void)
{
	static const char *const hosts[] = {
		"alt2.retest.org", "ALT1.Retest.Org", "127.0.0.1"
	};
	struct tlsname_test t;
	struct sa peer1;
	size_t i;
	int err;

	/* names alt1.retest.org, alt2.retest.org and 127.0.0.1 */
	err = tlsname_alloc(&t, "sni/server-altname.pem");
	if (err)
		goto out;

	err = tlsname_get(&t, "alt1.retest.org");
	TEST_ERR(err);
	err = t.err;
	TEST_ERR(err);
	TEST_EQUALS(200, t.scode);
	peer1 = t.peer;

	for (i = 0; i < RE_ARRAY_SIZE(hosts); i++) {
		err = tlsname_get(&t, hosts[i]);
		TEST_ERR(err);
		err = t.err;
		TEST_ERR(err);
		TEST_EQUALS(200, t.scode);

		/* another name at the same address, a host name or the bare
		 * IP address: its own connection */
		if (i == 0 || i == 2)
			TEST_ASSERT(!sa_cmp(&peer1, &t.peer, SA_ALL));
	}

	TEST_EQUALS(4, t.n_req);

 out:
	tlsname_free(&t);

	return err;
}
#endif
