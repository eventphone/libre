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


static int test_http_server_bad_request(const char *request);


/* Header lines: none may start with white space before the first header
 * (RFC 9112 2.2); obs-fold (RFC 9112 5.2) is refused in a request and
 * read as white space in a response; a name must be a token */
static int test_http_hdr_lines(void)
{
	static const struct {
		const char *hdrs;
		int req_err;
		int resp_err;
		unsigned clen;
	} tab[] = {
		{" Content-Length: 5\r\n",        EBADMSG, EBADMSG, 0},
		{"\tContent-Length: 5\r\n",       EBADMSG, EBADMSG, 0},
		{"Host: x\r\n Content-Length: 5\r\n", EBADMSG, 0, 0},
		{"Content-Length:\r\n 5\r\n",     EBADMSG, 0, 5},
		{"Content Length: 5\r\n",          EBADMSG, EBADMSG, 0},
		{"Content-Length\"x: 5\r\n",       EBADMSG, EBADMSG, 0},
		{"X(y): 5\r\n",                    EBADMSG, EBADMSG, 0},
		{"X-y_z.1!: 5\r\nContent-Length: 2\r\n", 0, 0, 2},
	};
	size_t i;
	int err = 0;

	for (i = 0; i < RE_ARRAY_SIZE(tab) && !err; i++) {
		err = test_http_decode_hdrs(true, tab[i].hdrs, tab[i].req_err,
					    tab[i].clen);
		if (!err)
			err = test_http_decode_hdrs(false, tab[i].hdrs,
						    tab[i].resp_err,
						    tab[i].clen);
	}

	if (err)
		return err;

	/* the server closes the connection */
	return test_http_server_bad_request(
		"POST /x HTTP/1.1\r\n"
		" Content-Length: 3\r\n"
		"\r\n"
		"abc");
}


/* A header whose name has the hash ID of Content-Length, Transfer-Encoding
 * or Connection is found by its name only, not by that ID */
static int test_http_hdr_collision(void)
{
	static const char resp[] =
		"HTTP/1.1 200 OK\r\n"
		"Khd: 40\r\n"
		"Cxo: chunked\r\n"
		"Axl: close\r\n"
		"\r\n";
	struct http_msg *msg = NULL;
	struct mbuf *mb;
	int err;

	mb = mbuf_alloc(sizeof(resp));
	if (!mb)
		return ENOMEM;

	err = mbuf_write_str(mb, resp);
	if (err)
		goto out;

	mb->pos = 0;

	err = http_msg_decode(&msg, mb, false);
	TEST_ERR(err);

	TEST_ASSERT(!http_msg_hdr(msg, HTTP_HDR_CONTENT_LENGTH));
	TEST_ASSERT(!http_msg_hdr(msg, HTTP_HDR_TRANSFER_ENCODING));
	TEST_ASSERT(!http_msg_hdr(msg, HTTP_HDR_CONNECTION));
	TEST_ASSERT(http_msg_xhdr(msg, "Khd") != NULL);
	TEST_ASSERT(http_msg_xhdr(msg, "Cxo") != NULL);
	TEST_ASSERT(http_msg_xhdr(msg, "Axl") != NULL);
	TEST_EQUALS(0, msg->clen);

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
		/* the coding name ignores case */
		{"Content-Length: 5\r\n"
		 "Transfer-Encoding: Chunked\r\n",               EBADMSG, 0},
		{"Transfer-Encoding: CHUNKED\r\n"
		 "Content-Length: 5\r\n",                        EBADMSG, 0},
		/* obs-fold inside the value: refused (more in
		 * test_http_hdr_lines()) */
		{"Content-Length: 5\r\n 6\r\n",                EBADMSG, 0},
		{"Content-Length: 5\r\n\t6\r\n",              EBADMSG, 0},
		/* no white space between name and colon (RFC 9112 5.1) */
		{"Content-Length : 5\r\n",                       EBADMSG, 0},
		{"Content-Length\t: 5\r\n",                     EBADMSG, 0},
		{"Foo : bar\r\n",                                EBADMSG, 0},
		{"Transfer-Encoding: chunked\r\n",                0, 0},
		/* names whose 12-bit hash IDs equal those of Content-Length
		 * (Khd, Kxd) and Transfer-Encoding (Cxo) are ordinary
		 * headers */
		{"Khd: 40\r\n",                                   0, 0},
		{"Khd: abc\r\n",                                  0, 0},
		{"Content-Length: 5\r\nKxd: 6\r\n",           0, 5},
		{"Cxo: chunked\r\nContent-Length: 5\r\n",     0, 5},
		{"Content-Length: 5\r\nCxo: chunked\r\n",     0, 5},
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
	struct mbuf *mb_recv;
	unsigned n_request;
	bool closed;
	int err;
};


static void raw_client_destructor(void *arg)
{
	struct raw_client *rc = arg;

	mem_deref(rc->tc);
	mem_deref(rc->mb_send);
	mem_deref(rc->mb_recv);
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
	struct raw_client *rc = arg;

	if (mbuf_write_mem(rc->mb_recv, mbuf_buf(mb), mbuf_get_left(mb)))
		rc->err = ENOMEM;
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
 * fails to decode must not reach the handler and closes the connection.
 * With `reply`, the server answers with a response starting so first. */
static int test_http_server_refused(const char *request, const char *reply)
{
	struct raw_client *rc;
	struct http_sock *sock = NULL;
	struct sa laddr;
	int err;

	rc = mem_zalloc(sizeof(*rc), raw_client_destructor);
	if (!rc)
		return ENOMEM;

	rc->mb_send = mbuf_alloc(256);
	rc->mb_recv = mbuf_alloc(256);
	if (!rc->mb_send || !rc->mb_recv) {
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

	if (reply) {
		TEST_ASSERT(rc->mb_recv->end >= strlen(reply));
		TEST_MEMCMP(reply, strlen(reply), rc->mb_recv->buf,
			    strlen(reply));
	}
	else {
		TEST_EQUALS(0, rc->mb_recv->end);
	}

 out:
	mem_deref(sock);
	mem_deref(rc);
	return err;
}


static int test_http_server_bad_request(const char *request)
{
	return test_http_server_refused(request, NULL);
}


/* The server reads request bodies by Content-Length only: a request with
 * Transfer-Encoding gets 501 and the connection is closed, so its body is
 * never taken for the next request */
static int test_http_server_transfer_encoding(void)
{
	static const char *const reqs[] = {
		"POST /x HTTP/1.1\r\n"
		"Transfer-Encoding: chunked\r\n"
		"\r\n"
		"1c\r\nGET /y HTTP/1.1\r\nHost: z\r\n\r\n\r\n"
		"0\r\n\r\n",
		"POST /x HTTP/1.1\r\n"
		"Transfer-Encoding: Chunked\r\n"
		"\r\n"
		"0\r\n\r\n",
		"POST /x HTTP/1.1\r\n"
		"Transfer-Encoding: gzip\r\n"
		"\r\n",
	};
	size_t i;
	int err = 0;

	for (i = 0; i < RE_ARRAY_SIZE(reqs) && !err; i++)
		err = test_http_server_refused(reqs[i], "HTTP/1.1 501 ");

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

	err = test_http_server_bad_request(
		"POST /x HTTP/1.1\r\n"
		"Content-Length: 3\r\n"
		"Transfer-Encoding: chunked\r\n"
		"\r\n"
		"abc");
	if (err)
		return err;

	return test_http_server_bad_request(
		"POST /x HTTP/1.1\r\n"
		"Content-Length : 3\r\n"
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

	err = test_http_hdr_collision();
	if (err)
		goto out;

	err = test_http_hdr_lines();
	if (err)
		goto out;

	err = test_http_server_content_length();
	if (err)
		goto out;

	err = test_http_server_transfer_encoding();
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

	/* a client certificate is not requested for now */
	if (t->cert_auth) {
		TEST_EQUALS(403, msg->scode);
		re_cancel();
		goto out;
	}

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
		TEST_EQUALS(t.cert_auth ? 0 : i, t.n_request);
		TEST_EQUALS(i, t.n_response);

		if (t.mb_body && !t.cert_auth)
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
		{"Digest realm=\"r\", nonce=\"abc\", algorithm=MD5-sess",
		 "Mufasa", EAUTH, 401, false, {NULL}, {NULL}},
		{"Digest realm=\"r\", nonce=\"abc\","
		 " algorithm=SHA-256-sess", "Mufasa", EAUTH, 401, false,
		 {NULL}, {NULL}},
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
		/* several challenges: the strongest supported one */
		{"Basic realm=\"b\"\r\n"
		 "WWW-Authenticate: Digest realm=\"r\", nonce=\"abc\","
		 " qop=\"auth\"", "Mufasa", 0, 200, false,
		 {"Digest ", "algorithm=MD5"}, {NULL}},
		{"Digest realm=\"r\", nonce=\"abc\", qop=\"auth\"\r\n"
		 "WWW-Authenticate: Digest realm=\"r\", nonce=\"def\","
		 " qop=\"auth\", algorithm=SHA-256\r\n"
		 "WWW-Authenticate: Basic realm=\"b\"", "Mufasa", 0, 200,
		 true, {"algorithm=SHA-256", "nonce=\"def\""}, {NULL}},
		{"Digest realm=\"r\", nonce=\"abc\", qop=\"auth\","
		 " algorithm=SHA-256-sess\r\n"
		 "WWW-Authenticate: Digest realm=\"r\", nonce=\"def\","
		 " qop=\"auth\"", "Mufasa", 0, 200,
		 true, {"algorithm=SHA-256-sess", "nonce=\"abc\""}, {NULL}},
		/* the stronger one cannot be answered: the next one */
		{"Digest realm=\"r\", nonce=\"abc\", qop=\"auth-int\","
		 " algorithm=SHA-256\r\n"
		 "WWW-Authenticate: Digest realm=\"r\", nonce=\"def\","
		 " qop=\"auth\"", "Mufasa", 0, 200, false,
		 {"algorithm=MD5", "nonce=\"def\""}, {NULL}},
		{"Digest realm=\"r\", nonce=\"abc\", qop=\"auth\","
		 " algorithm=SHA-512-256\r\n"
		 "WWW-Authenticate: Newauth realm=\"x\"\r\n"
		 "WWW-Authenticate: Digest realm=\"r\", nonce=\"def\","
		 " qop=\"auth\"", "Mufasa", 0, 200, false,
		 {"algorithm=MD5", "nonce=\"def\""}, {NULL}},
		/* an empty nonce is no challenge */
		{"Digest realm=\"r\", nonce=\"\", qop=\"auth\"",
		 "Mufasa", EBADMSG, 401, false, {NULL}, {NULL}},
		{"Digest realm=\"r\", nonce=\"\", qop=\"auth\","
		 " algorithm=SHA-256\r\n"
		 "WWW-Authenticate: Digest realm=\"r\", nonce=\"def\","
		 " qop=\"auth\"", "Mufasa", 0, 200, false,
		 {"algorithm=MD5", "nonce=\"def\""}, {NULL}},
		/* none of them: Basic is not answered over plain HTTP */
		{"Basic realm=\"b\"\r\n"
		 "WWW-Authenticate: Digest realm=\"r\", nonce=\"abc\","
		 " qop=\"auth-int\"", "Mufasa", EAUTH, 401,
		 false, {NULL}, {NULL}},
		{"Newauth realm=\"x\"\r\n"
		 "WWW-Authenticate: Digest realm=\"r\", nonce=\"abc\","
		 " qop=\"auth\", algorithm=SHA-512-256", "Mufasa", EAUTH, 401,
		 false, {NULL}, {NULL}},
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


/* The Digest nonce count starts at 00000001 for each new server nonce and
 * counts up while the server keeps its nonce (RFC 7616, 3.4) */
int test_http_client_digest_nc(void)
{
	static const struct {
		const char *challenge;
		const char *nc;
	} steps[] = {
		{"Digest realm=\"r\", qop=\"auth\", nonce=\"n1\"",
		 "nc=00000001"},
		{"Digest realm=\"r\", qop=\"auth\", nonce=\"n1\"",
		 "nc=00000002"},
		{"Digest realm=\"r\", qop=\"auth\", nonce=\"n1\"",
		 "nc=00000003"},
		{"Digest realm=\"r\", qop=\"auth\", nonce=\"n2\"",
		 "nc=00000001"},
		{"Digest realm=\"r\", qop=\"auth\", nonce=\"n2\","
		 " algorithm=SHA-256", "nc=00000002"},
	};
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

	err = dns_server_alloc(&dns_srv, "127.0.0.1");
	TEST_ERR(err);

	err = digest_srv_alloc(&ds, steps[0].challenge);
	TEST_ERR(err);

	err = tcp_sock_local_get(ds->ts, &srv);
	TEST_ERR(err);

	err = dnsc_alloc(&dnsc, NULL, &dns_srv->addr, 1);
	TEST_ERR(err);

	err = http_client_alloc(&cli, dnsc);
	TEST_ERR(err);

	err = http_reqconn_alloc(&conn, cli, canned_resp_handler, NULL, &ct);
	TEST_ERR(err);

	pl_set_str(&user, "Mufasa");
	pl_set_str(&pass, "Circle Of Life");
	err = http_reqconn_set_auth(conn, &user, &pass);
	TEST_ERR(err);

	err = http_reqconn_set_peer(conn, &srv);
	TEST_ERR(err);

	re_snprintf(uri, sizeof(uri), "http://127.0.0.1:%u/dir/index.html",
		    sa_port(&srv));
	pl_set_str(&url, uri);

	for (i = 0; i < RE_ARRAY_SIZE(steps); i++) {
		memset(&ct, 0, sizeof(ct));
		ds->challenge = steps[i].challenge;
		ds->auth[0] = '\0';

		err = http_reqconn_send(conn, &url);
		TEST_ERR(err);

		err = re_main_timeout(1800);
		TEST_ERR(err);

		if (ct.err == ENOMEM) {
			err = ENOMEM;
			goto out;
		}

		TEST_ERR(ct.err);
		TEST_EQUALS(200, ct.scode);

		if (!strstr(ds->auth, steps[i].nc)) {
			DEBUG_WARNING("step %zu: no '%s' in '%s'\n", i,
				      steps[i].nc, ds->auth);
			err = EINVAL;
			goto out;
		}

		err = digest_expect(ds->auth, strstr(ds->auth, "SHA-256"),
				    "Mufasa", "Circle Of Life",
				    "/dir/index.html");
		TEST_ERR(err);
	}

 out:
	mem_deref(conn);
	mem_deref(cli);
	mem_deref(dnsc);
	mem_deref(ds);
	mem_deref(dns_srv);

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
	static const char basic_digest[] =
		"Basic realm=\"r\"\r\n"
		"WWW-Authenticate: Digest realm=\"r\", qop=\"auth\","
		" nonce=\"abc\"";
	static const char digest_basic[] =
		"Digest realm=\"r\", qop=\"auth\", nonce=\"abc\"\r\n"
		"WWW-Authenticate: Basic realm=\"r\"";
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
		/* Digest is preferred to Basic, in either order */
		{"http://127.0.0.1", basic_digest, 401, true, 2, 200,
		 "Digest "},
		{"http://127.0.0.1", digest_basic, 401, true, 2, 200,
		 "Digest "},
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


/* Keep-alive test: an http_listen() server that notes the client address
 * of each request, which tells the connections apart. With `drop` it
 * closes the connection after its answer without saying so, as a server
 * does whose idle timeout ran out. */
struct ka_test {
	struct http_sock *sock;
	struct http_cli *cli;
	struct dnsc *dnsc;
	struct dns_server *dns_srv;
	struct sa srv;
	struct sa peer;
	unsigned n_req;
	uint16_t scode;
	bool drop;
	bool noanswer;    /* close the next request's connection unanswered */
	int err;
};


static void ka_req_handler(struct http_conn *conn, const struct http_msg *msg,
			   void *arg)
{
	struct ka_test *t = arg;
	(void)msg;

	t->peer = *http_conn_peer(conn);
	++t->n_req;

	if (t->noanswer) {
		t->noanswer = false;
		http_conn_close(conn);
		return;
	}

	http_reply(conn, 200, "OK", "Content-Length: 0\r\n\r\n");

	if (t->drop)
		http_conn_close(conn);
}


static void ka_resp_handler(int err, const struct http_msg *msg, void *arg)
{
	struct ka_test *t = arg;

	t->err = err;
	t->scode = msg ? msg->scode : 0;
	re_cancel();
}


/* `met` http://127.0.0.1/ at the test server; its client address goes to
 * `peer` */
static int ka_send(struct ka_test *t, const char *met, struct sa *peer)
{
	struct http_req *req = NULL;
	int err;

	t->err = 0;
	t->scode = 0;
	memset(&t->peer, 0, sizeof(t->peer));

	err = http_request_addr(&req, t->cli, met, "http://127.0.0.1/",
				&t->srv, ka_resp_handler, NULL, NULL, t,
				"Content-Length: 0\r\n\r\n");
	TEST_ERR(err);

	err = re_main_timeout(900);
	TEST_ERR(err);

	err = t->err;
	TEST_ERR(err);
	TEST_EQUALS(200, t->scode);

	*peer = t->peer;

 out:
	mem_deref(req);
	return err;
}


/* An idle connection serves the next idempotent request to the same
 * address. A POST never goes onto an idle connection. A connection the
 * server closed meanwhile costs the request nothing: it is sent again on a
 * new connection. */
int test_http_client_keepalive(void)
{
	struct ka_test t;
	struct sa p1, p2, p3;
	int err;

	memset(&t, 0, sizeof(t));

	err = sa_set_str(&t.srv, "127.0.0.1", 0);
	TEST_ERR(err);

	err = dns_server_alloc(&t.dns_srv, "127.0.0.1");
	TEST_ERR(err);

	err = http_listen(&t.sock, &t.srv, ka_req_handler, &t);
	TEST_ERR(err);

	err = tcp_sock_local_get(http_sock_tcp(t.sock), &t.srv);
	TEST_ERR(err);

	err = dnsc_alloc(&t.dnsc, NULL, &t.dns_srv->addr, 1);
	TEST_ERR(err);

	err = http_client_alloc(&t.cli, t.dnsc);
	TEST_ERR(err);

	/* GET, GET, HEAD: one connection */
	err = ka_send(&t, "GET", &p1);
	TEST_ERR(err);
	err = ka_send(&t, "GET", &p2);
	TEST_ERR(err);
	TEST_ASSERT(sa_cmp(&p1, &p2, SA_ALL));
	err = ka_send(&t, "HEAD", &p2);
	TEST_ERR(err);
	TEST_ASSERT(sa_cmp(&p1, &p2, SA_ALL));

	/* POST: a new connection; then a GET uses one of the two idle
	 * ones */
	err = ka_send(&t, "POST", &p2);
	TEST_ERR(err);
	TEST_ASSERT(!sa_cmp(&p1, &p2, SA_ALL));
	p3 = p2;
	err = ka_send(&t, "GET", &p2);
	TEST_ERR(err);
	TEST_ASSERT(sa_cmp(&p1, &p2, SA_ALL) || sa_cmp(&p3, &p2, SA_ALL));
	TEST_EQUALS(5, t.n_req);

	/* The server drops the connection after each answer. The next GET
	 * finds the idle connection closed and goes on a new one. */
	t.drop = true;
	err = ka_send(&t, "GET", &p1);
	TEST_ERR(err);
	err = ka_send(&t, "GET", &p2);
	TEST_ERR(err);
	TEST_ASSERT(!sa_cmp(&p1, &p2, SA_ALL));
	TEST_EQUALS(7, t.n_req);

	/* The server reads the request on the reused connection and closes
	 * it without an answer: the request goes again on a new
	 * connection */
	t.drop = false;
	err = ka_send(&t, "GET", &p1);
	TEST_ERR(err);
	t.noanswer = true;
	err = ka_send(&t, "GET", &p2);
	TEST_ERR(err);
	TEST_ASSERT(!sa_cmp(&p1, &p2, SA_ALL));
	TEST_EQUALS(10, t.n_req);

 out:
	mem_deref(t.cli);
	mem_deref(t.dnsc);
	mem_deref(t.sock);
	mem_deref(t.dns_srv);

	return err;
}


static void ka_wait_handler(void *arg)
{
	(void)arg;
	re_cancel();
}


/* Run the main loop for `ms` milliseconds */
static void ka_wait(uint32_t ms)
{
	struct tmr tmr;

	tmr_init(&tmr);
	tmr_start(&tmr, ms, ka_wait_handler, NULL);
	(void)re_main_timeout(ms + 1000);
	tmr_cancel(&tmr);
}


/* Two GETs against the canned server `data` (then `pieces`, `gap` ms
 * apart): did they take `exp_conn` connections? The second GET waits
 * until the pieces have arrived. */
static int ka_canned(const char *data, const char *const *pieces,
		     size_t npieces, uint64_t gap, unsigned exp_conn)
{
	struct canned_srv *cs = NULL;
	struct http_cli *cli = NULL;
	struct http_req *req = NULL;
	struct dnsc *dnsc = NULL;
	struct dns_server *dns_srv = NULL;
	struct canned_test ct;
	struct sa srv;
	int i, err;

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

	for (i = 0; i < 2; i++) {
		err = http_request_addr(&req, cli, "GET",
					"http://127.0.0.1/x", &srv,
					canned_resp_handler, NULL, NULL, &ct,
					"\r\n");
		TEST_ERR(err);

		err = re_main_timeout(900);
		TEST_ERR(err);

		if (ct.err == ENOMEM || cs->oom) {
			err = ENOMEM;
			goto out;
		}

		TEST_ERR(ct.err);
		req = mem_deref(req);

		/* let what the server sends after its answer arrive */
		if (npieces)
			ka_wait((uint32_t)(gap * (npieces + 1)));
	}

	TEST_EQUALS(exp_conn, cs->n_conn);

 out:
	mem_deref(req);
	mem_deref(cli);
	mem_deref(dnsc);
	mem_deref(cs);
	mem_deref(dns_srv);

	return err;
}


/* A response without Content-Length and without chunked encoding (here a
 * 404) has a body that runs until the connection closes. The connection
 * is not used again: the rest of that body (which looks like a response)
 * must not become the answer to the next request, sent at once. */
static int ka_nolen(void)
{
	static const char *const rest[] = {
		"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nEVIL"
	};
	struct canned_srv *cs = NULL;
	struct http_cli *cli = NULL;
	struct http_req *req = NULL;
	struct dnsc *dnsc = NULL;
	struct dns_server *dns_srv = NULL;
	struct canned_test ct;
	struct sa srv;
	int i, err;

	err = dns_server_alloc(&dns_srv, "127.0.0.1");
	TEST_ERR(err);

	err = canned_srv_alloc(&cs, "HTTP/1.1 404 Not Found\r\n\r\n");
	TEST_ERR(err);

	canned_srv_set_pieces(cs, rest, RE_ARRAY_SIZE(rest), 50);

	err = canned_srv_addr(&srv, cs);
	TEST_ERR(err);

	err = dnsc_alloc(&dnsc, NULL, &dns_srv->addr, 1);
	TEST_ERR(err);

	err = http_client_alloc(&cli, dnsc);
	TEST_ERR(err);

	for (i = 0; i < 2; i++) {
		memset(&ct, 0, sizeof(ct));

		err = http_request_addr(&req, cli, "GET",
					"http://127.0.0.1/x", &srv,
					canned_resp_handler, NULL, NULL, &ct,
					"\r\n");
		TEST_ERR(err);

		err = re_main_timeout(900);
		TEST_ERR(err);

		if (ct.err == ENOMEM || cs->oom) {
			err = ENOMEM;
			goto out;
		}

		TEST_ERR(ct.err);
		TEST_EQUALS(404, ct.scode);
		req = mem_deref(req);
	}

	TEST_EQUALS(2, cs->n_conn);

 out:
	mem_deref(req);
	mem_deref(cli);
	mem_deref(dnsc);
	mem_deref(cs);
	mem_deref(dns_srv);

	return err;
}


/* A connection goes back to idle only when its response was complete and
 * nothing follows it. (An ordinary answer leaves it idle: see
 * test_http_client_keepalive; the canned server answers once per
 * connection.) */
int test_http_client_keepalive_close(void)
{
	static const char *const junk[] = {"HTTP/1.1 200 OK\r\n"};
	static const char *const body_more[] = {"abHTTP/1.1 200 OK\r\n"};
	int err;

	err = ka_nolen();
	if (err)
		return err;

	/* Connection: close */
	err = ka_canned("HTTP/1.1 200 OK\r\n"
			"Connection: close\r\n"
			"Content-Length: 0\r\n\r\n", NULL, 0, 0, 2);
	if (err)
		return err;

	/* close as a later token of the list */
	err = ka_canned("HTTP/1.1 200 OK\r\n"
			"Connection: keep-alive, close\r\n"
			"Content-Length: 0\r\n\r\n", NULL, 0, 0, 2);
	if (err)
		return err;

	/* HTTP/1.0 without keep-alive */
	err = ka_canned("HTTP/1.0 200 OK\r\n"
			"Content-Length: 0\r\n\r\n", NULL, 0, 0, 2);
	if (err)
		return err;

	/* octets after the response */
	err = ka_canned("HTTP/1.1 200 OK\r\n"
			"Content-Length: 2\r\n\r\n"
			"abHTTP/1.1 200 OK\r\n"
			"Content-Length: 0\r\n\r\n", NULL, 0, 0, 2);
	if (err)
		return err;

	/* the same, with the body in a later segment */
	err = ka_canned("HTTP/1.1 200 OK\r\n"
			"Content-Length: 2\r\n\r\n", body_more,
			RE_ARRAY_SIZE(body_more), 50, 2);
	if (err)
		return err;

	/* a chunked response followed by more octets */
	err = ka_canned("HTTP/1.1 200 OK\r\n"
			"Transfer-Encoding: chunked\r\n\r\n"
			"2\r\nab\r\n0\r\n\r\n"
			"HTTP/1.1 200 OK\r\n"
			"Content-Length: 0\r\n\r\n", NULL, 0, 0, 2);
	if (err)
		return err;

	/* octets that arrive while the connection is idle */
	err = ka_canned("HTTP/1.1 200 OK\r\n"
			"Content-Length: 0\r\n\r\n", junk,
			RE_ARRAY_SIZE(junk), 100, 2);
	if (err)
		return err;

	/* a 1xx response ends the request (interim responses are not
	 * supported), and the connection is not used again */
	return ka_canned("HTTP/1.1 100 Continue\r\n\r\n", NULL, 0, 0, 2);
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
	bool refuse;      /* the connection filter refuses every peer */
	char host[64];    /* the Host header of the last request */
	int err;
};


static void tlsname_req_handler(struct http_conn *conn,
				const struct http_msg *msg, void *arg)
{
	struct tlsname_test *t = arg;
	const struct http_hdr *hdr = http_msg_hdr(msg, HTTP_HDR_HOST);

	t->host[0] = '\0';
	if (hdr)
		(void)pl_strcpy(&hdr->val, t->host, sizeof(t->host));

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


/* Server with the certificate and key in `cert`, which the client trusts;
 * NULL: a server without TLS */
static int tlsname_alloc(struct tlsname_test *t, const char *cert)
{
	char path[256];
	int err;

	memset(t, 0, sizeof(*t));

	if (cert)
		re_snprintf(path, sizeof(path), "%s/%s", test_datapath(),
			    cert);

	err = sa_set_str(&t->srv, "127.0.0.1", 0);
	TEST_ERR(err);

	/* no records: every request names its address or an IP */
	err = dns_server_alloc(&t->dns_srv, "127.0.0.1");
	TEST_ERR(err);

	if (cert)
		err = https_listen(&t->sock, &t->srv, path,
				   tlsname_req_handler, t);
	else
		err = http_listen(&t->sock, &t->srv, tlsname_req_handler, t);
	TEST_ERR(err);

	err = tcp_sock_local_get(http_sock_tcp(t->sock), &t->srv);
	TEST_ERR(err);

	err = dnsc_alloc(&t->dnsc, NULL, &t->dns_srv->addr, 1);
	TEST_ERR(err);

	err = http_client_alloc(&t->cli, t->dnsc);
	TEST_ERR(err);

	if (cert) {
		err = http_client_add_ca(t->cli, path);
		TEST_ERR(err);
	}

 out:
	return err;
}


/* GET `scheme`://`host`/ at the server's address and wait for the answer */
static int tlsname_get_scheme(struct tlsname_test *t, const char *scheme,
			      const char *host)
{
	struct http_req *req = NULL;
	char url[128];
	int err;

	re_snprintf(url, sizeof(url), "%s://%s/", scheme, host);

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


static int tlsname_get(struct tlsname_test *t, const char *host)
{
	return tlsname_get_scheme(t, "https", host);
}


struct host_case {
	const char *uri;   /* the host and port of the URI */
	const char *host;  /* the Host header it gives */
};


static int test_host_header(const char *cert, const char *scheme,
			    const struct host_case *hcv, size_t hcc)
{
	struct tlsname_test t;
	size_t i;
	int err;

	err = tlsname_alloc(&t, cert);
	TEST_ERR(err);

	for (i = 0; i < hcc; i++) {

		err = tlsname_get_scheme(&t, scheme, hcv[i].uri);
		TEST_ERR(err);
		err = t.err;
		TEST_ERR(err);
		TEST_EQUALS(200, t.scode);
		TEST_STRCMP(hcv[i].host, strlen(hcv[i].host),
			    t.host, strlen(t.host));
	}

 out:
	tlsname_free(&t);

	return err;
}


/* The Host header names the port of the URI unless it is the scheme's
 * default (RFC 9110, 7.2). The port of the address the request is sent to
 * is the test server's and doesn't show up in it. */
int test_http_client_host(void)
{
	static const struct host_case casev[] = {
		{"a.test",         "a.test"},
		{"a.test:80",      "a.test"},
		{"a.test:443",     "a.test:443"},
		{"a.test:8080",    "a.test:8080"},
		{"127.0.0.1:8080", "127.0.0.1:8080"},
		{"[::1]",          "[::1]"},
		{"[::1]:8080",     "[::1]:8080"},
	};

	return test_host_header(NULL, "http", casev, RE_ARRAY_SIZE(casev));
}


int test_https_client_host(void)
{
	static const struct host_case casev[] = {
		{"127.0.0.1",      "127.0.0.1"},
		{"127.0.0.1:443",  "127.0.0.1"},
		{"127.0.0.1:80",   "127.0.0.1:80"},
		{"127.0.0.1:8443", "127.0.0.1:8443"},
	};

	/* names retest.server.org and 127.0.0.1 */
	return test_host_header("sni/server-verifyhost.pem", "https", casev,
				RE_ARRAY_SIZE(casev));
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
 * its own name. The same name (in any case) reuses the connection. */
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
		 * IP address: its own connection; the first name again: the
		 * first connection */
		if (i == 0 || i == 2) {
			TEST_ASSERT(!sa_cmp(&peer1, &t.peer, SA_ALL));
		}
		else {
			TEST_ASSERT(sa_cmp(&peer1, &t.peer, SA_ALL));
		}
	}

	TEST_EQUALS(4, t.n_req);

 out:
	tlsname_free(&t);

	return err;
}


/* After a change of the client's TLS context or of its settings, an idle
 * TLS connection made under the old ones is not used again: the next
 * request makes a new connection, which is checked by the new settings */
int test_https_client_tls_change(void)
{
	struct tlsname_test t;
	struct tls *tls2 = NULL;
	struct http_req *req = NULL;
	char path[256];
	char url[128];
	struct sa peer1;
	int step, err;

	re_snprintf(path, sizeof(path), "%s/sni/server-altname.pem",
		    test_datapath());

	/* a new context that trusts no CA: the request fails */
	err = tlsname_alloc(&t, "sni/server-altname.pem");
	if (err)
		goto out;

	err = tlsname_get(&t, "alt1.retest.org");
	TEST_ERR(err);
	err = t.err;
	TEST_ERR(err);
	TEST_EQUALS(1, t.n_req);

	err = tls_alloc(&tls2, TLS_METHOD_TLS, NULL, NULL);
	TEST_ERR(err);
	err = http_client_set_tls(t.cli, tls2);
	TEST_ERR(err);

	err = tlsname_get(&t, "alt1.retest.org");
	TEST_ERR(err);
	TEST_ASSERT(t.err != 0);
	TEST_EQUALS(1, t.n_req);

	tlsname_free(&t);

	/* settings changed in place: a new connection */
	for (step = 0; step < 2; step++) {
		err = tlsname_alloc(&t, "sni/server-altname.pem");
		if (err)
			goto out;

		err = tlsname_get(&t, "alt1.retest.org");
		TEST_ERR(err);
		err = t.err;
		TEST_ERR(err);
		peer1 = t.peer;

		if (step == 0)
			err = http_client_add_ca(t.cli, path);
		else
			err = http_client_disable_verify_server(t.cli);
		TEST_ERR(err);

		err = tlsname_get(&t, "alt1.retest.org");
		TEST_ERR(err);
		err = t.err;
		TEST_ERR(err);
		TEST_EQUALS(2, t.n_req);
		TEST_ASSERT(!sa_cmp(&peer1, &t.peer, SA_ALL));

		tlsname_free(&t);
	}

	/* a change while a request is under way: its connection does not
	 * go back to idle afterwards */
	err = tlsname_alloc(&t, "sni/server-altname.pem");
	if (err)
		goto out;

	re_snprintf(url, sizeof(url), "https://alt1.retest.org:%u/",
		    sa_port(&t.srv));
	err = http_request_addr(&req, t.cli, "GET", url, &t.srv,
				tlsname_resp_handler, NULL, NULL, &t, "\r\n");
	TEST_ERR(err);

	err = http_client_add_ca(t.cli, path);
	TEST_ERR(err);

	err = re_main_timeout(1800);
	TEST_ERR(err);
	err = t.err;
	TEST_ERR(err);
	peer1 = t.peer;
	req = mem_deref(req);

	err = tlsname_get(&t, "alt1.retest.org");
	TEST_ERR(err);
	err = t.err;
	TEST_ERR(err);
	TEST_EQUALS(2, t.n_req);
	TEST_ASSERT(!sa_cmp(&peer1, &t.peer, SA_ALL));

 out:
	mem_deref(req);
	tlsname_free(&t);
	mem_deref(tls2);

	return err;
}
#endif


/* Redirect test server: http_listen() on 127.0.0.1, or https_listen()
 * with a certificate. It answers its n-th request with the n-th of its
 * `nresp` responses (the last one again after the end) and keeps what the
 * tests look at of its first requests in `req`. */
struct redir_req {
	char met[8];
	char path[64];       /* path and query */
	char auth[512];      /* the Authorization value, "" if none */
	size_t blen;         /* body length */
	bool proxy_auth;     /* had Proxy-Authorization */
	bool cookie;         /* had Cookie */
	bool keep;           /* had X-Keep */
	bool ctype;          /* had Content-Type */
};

struct redir_resp {
	uint16_t scode;
	char hdrs[192];      /* header lines, empty line and body */
};

struct redir_srv {
	struct http_sock *sock;
	struct sa addr;
	struct redir_resp resp[3];
	size_t nresp;
	struct redir_req req[8];
	unsigned n_req;
};

/* Two servers, A and B, and a client with a reqconn whose handlers note
 * how the request ends */
struct redir_test {
	struct redir_srv a;
	struct redir_srv b;
	struct dns_server *dns_srv;
	struct dnsc *dnsc;
	struct http_cli *cli;
	struct http_reqconn *conn;
	size_t blen;
	size_t nstreamed;
	unsigned n_response;
	uint16_t scode;
	bool body_sent;
	int err;
};


static void redir_srv_req_handler(struct http_conn *hc,
				  const struct http_msg *msg, void *arg)
{
	struct redir_srv *rs = arg;
	const struct redir_resp *resp;
	const struct http_hdr *hdr;

	if (rs->n_req < RE_ARRAY_SIZE(rs->req)) {
		struct redir_req *rq = &rs->req[rs->n_req];

		re_snprintf(rq->met, sizeof(rq->met), "%r", &msg->met);
		re_snprintf(rq->path, sizeof(rq->path), "%r%r", &msg->path,
			    &msg->prm);
		hdr = http_msg_hdr(msg, HTTP_HDR_AUTHORIZATION);
		if (hdr)
			re_snprintf(rq->auth, sizeof(rq->auth), "%r",
				    &hdr->val);
		rq->blen = mbuf_get_left(msg->mb);
		rq->proxy_auth = NULL != http_msg_hdr(msg,
					      HTTP_HDR_PROXY_AUTHORIZATION);
		rq->cookie = NULL != http_msg_xhdr(msg, "Cookie");
		rq->keep = NULL != http_msg_xhdr(msg, "X-Keep");
		rq->ctype = NULL != http_msg_hdr(msg, HTTP_HDR_CONTENT_TYPE);
	}

	resp = &rs->resp[min((size_t)rs->n_req, rs->nresp - 1)];
	++rs->n_req;

	(void)http_reply(hc, resp->scode, "R", "%s", resp->hdrs);
}


/* Set the `i`-th response of `rs`; `fmt` gets the port of `port_of` */
static void redir_srv_resp(struct redir_srv *rs, size_t i, uint16_t scode,
			   const char *fmt, const struct redir_srv *port_of)
{
	rs->resp[i].scode = scode;
	re_snprintf(rs->resp[i].hdrs, sizeof(rs->resp[i].hdrs), fmt,
		    port_of ? sa_port(&port_of->addr) : 0);
	if (i >= rs->nresp)
		rs->nresp = i + 1;
}


static int redir_srv_listen(struct redir_srv *rs, const char *cert)
{
	char path[256];
	int err;

	memset(rs, 0, sizeof(*rs));
	sa_set_str(&rs->addr, "127.0.0.1", 0);

	if (cert) {
		re_snprintf(path, sizeof(path), "%s/%s", test_datapath(),
			    cert);
		err = https_listen(&rs->sock, &rs->addr, path,
				   redir_srv_req_handler, rs);
	}
	else {
		err = http_listen(&rs->sock, &rs->addr,
				  redir_srv_req_handler, rs);
	}
	if (err)
		return err;

	return tcp_sock_local_get(http_sock_tcp(rs->sock), &rs->addr);
}


static void redir_resp_handler(int err, const struct http_msg *msg,
			       void *arg)
{
	struct redir_test *t = arg;

	++t->n_response;
	t->err = err;
	if (msg) {
		t->scode = msg->scode;
		t->blen = mbuf_get_left(msg->mb);
	}

	re_cancel();
}


static int redir_data_handler(const uint8_t *buf, size_t size,
			      const struct http_msg *msg, void *arg)
{
	struct redir_test *t = arg;
	(void)buf;
	(void)msg;

	t->nstreamed += size;

	return 0;
}


static size_t redir_bodyh(struct mbuf *mb, void *arg)
{
	struct redir_test *t = arg;

	if (t->body_sent)
		return 0;

	t->body_sent = true;
	return mbuf_write_str(mb, "abc") ? 0 : 3;
}


static void redir_test_free(struct redir_test *t)
{
	mem_deref(t->conn);
	mem_deref(t->cli);
	mem_deref(t->dnsc);
	mem_deref(t->a.sock);
	mem_deref(t->b.sock);
	mem_deref(t->dns_srv);
}


/* Servers A and B with the certificates `cert_a` and `cert_b` (NULL for
 * plain HTTP), the client trusting them, the reqconn with a data handler
 * if `stream` */
static int redir_test_alloc(struct redir_test *t, const char *cert_a,
			    const char *cert_b, bool stream)
{
	char path[256];
	int err;

	memset(t, 0, sizeof(*t));

	err = dns_server_alloc(&t->dns_srv, "127.0.0.1");
	TEST_ERR(err);

	err = redir_srv_listen(&t->a, cert_a);
	TEST_ERR(err);

	err = redir_srv_listen(&t->b, cert_b);
	TEST_ERR(err);

	err = dnsc_alloc(&t->dnsc, NULL, &t->dns_srv->addr, 1);
	TEST_ERR(err);

	err = http_client_alloc(&t->cli, t->dnsc);
	TEST_ERR(err);

	if (cert_a || cert_b) {
		re_snprintf(path, sizeof(path), "%s/%s", test_datapath(),
			    cert_a ? cert_a : cert_b);
		err = http_client_add_ca(t->cli, path);
		TEST_ERR(err);
	}

	err = http_reqconn_alloc(&t->conn, t->cli, redir_resp_handler,
				 stream ? redir_data_handler : NULL, t);
	TEST_ERR(err);

 out:
	return err;
}


/* Send the reqconn to `fmt` with the port of A and wait for the end; one
 * call of the response handler */
static int redir_test_send(struct redir_test *t, const char *fmt)
{
	char uri[128];
	struct pl pl;
	int err;

	t->n_response = 0;
	t->err = 0;
	t->scode = 0;
	t->blen = 0;
	t->nstreamed = 0;
	t->body_sent = false;

	re_snprintf(uri, sizeof(uri), fmt, sa_port(&t->a.addr));
	pl_set_str(&pl, uri);
	err = http_reqconn_send(t->conn, &pl);
	TEST_ERR(err);

	err = re_main_timeout(1800);
	TEST_ERR(err);

	/* out of memory inside the client ends the request with ENOMEM */
	if (t->err == ENOMEM) {
		err = ENOMEM;
		goto out;
	}

	TEST_EQUALS(1, t->n_response);

 out:
	return err;
}


struct redir_case {
	const char *met;
	bool body;          /* a body in an mbuf, with a Content-Type */
	bool bodyh;         /* a body from a body handler */
	bool stream;        /* the response body goes to a data handler */
	unsigned max;       /* http_reqconn_set_redirects() */
	uint16_t scode;     /* of the redirect */
	const char *loc;    /* Location, "%u" is A's port; NULL for none */
	bool loop;          /* A redirects every request */
	int exp_err;        /* what the response handler gets */
	uint16_t exp_scode;
	unsigned exp_req;   /* requests A sees */
	const char *exp_met;   /* of the last request */
	const char *exp_path;  /* of the last request */
	bool exp_body;      /* the last request has the body */
};


/* A redirects to itself, then answers 200 with "ok" */
static int test_http_redirect_one(const struct redir_case *rc)
{
	struct redir_test t;
	const struct redir_req *last;
	struct mbuf *body = NULL;
	char fmt[160];
	struct pl pl;
	int err;

	err = redir_test_alloc(&t, NULL, NULL, rc->stream);
	TEST_ERR(err);

	if (rc->loc)
		re_snprintf(fmt, sizeof(fmt), "Location: %s\r\n"
			    "Content-Length: 5\r\n\r\nxxxxx", rc->loc);
	else
		re_snprintf(fmt, sizeof(fmt),
			    "Content-Length: 5\r\n\r\nxxxxx");

	redir_srv_resp(&t.a, 0, rc->scode, fmt, &t.a);
	if (!rc->loop)
		redir_srv_resp(&t.a, 1, 200, "Content-Length: 2\r\n\r\nok",
			       NULL);

	err = http_reqconn_set_redirects(t.conn, rc->max);
	TEST_ERR(err);

	pl_set_str(&pl, rc->met);
	err = http_reqconn_set_method(t.conn, &pl);
	TEST_ERR(err);

	if (rc->body) {
		body = mbuf_alloc(8);
		if (!body) {
			err = ENOMEM;
			goto out;
		}

		err = mbuf_write_str(body, "abc");
		TEST_ERR(err);

		err = http_reqconn_set_body(t.conn, body);
		TEST_ERR(err);

		pl_set_str(&pl, "text/plain");
		err = http_reqconn_set_ctype(t.conn, &pl);
		TEST_ERR(err);
	}

	if (rc->bodyh) {
		err = http_reqconn_set_req_bodyh(t.conn, redir_bodyh, 3);
		TEST_ERR(err);
	}

	err = redir_test_send(&t, "http://127.0.0.1:%u/start");
	TEST_ERR(err);

	TEST_EQUALS(rc->exp_err, t.err);
	TEST_EQUALS(rc->exp_scode, t.scode);
	TEST_EQUALS(rc->exp_req, t.a.n_req);
	TEST_EQUALS(0, t.b.n_req);

	/* the 200's "ok"; nothing of the redirect's body */
	if (rc->exp_scode == 200) {
		size_t exp_blen = str_casecmp(rc->exp_met, "HEAD") ? 2 : 0;

		TEST_EQUALS(exp_blen, rc->stream ? t.nstreamed : t.blen);
	}

	last = &t.a.req[t.a.n_req - 1];
	if (rc->exp_met)
		TEST_STRCMP(rc->exp_met, strlen(rc->exp_met),
			    last->met, strlen(last->met));
	if (rc->exp_path)
		TEST_STRCMP(rc->exp_path, strlen(rc->exp_path),
			    last->path, strlen(last->path));
	if (rc->exp_met) {
		TEST_EQUALS(rc->exp_body ? 3 : 0, last->blen);
		TEST_EQUALS(rc->exp_body && rc->body, last->ctype);
	}

 out:
	mem_deref(body);
	redir_test_free(&t);

	return err;
}


/* A request with credentials, a peer address and custom headers that A
 * redirects to B, another origin: B sees none of them and its challenge
 * is not answered. Then the reqconn's next request to A has them again. */
static int test_http_redirect_xorigin(void)
{
	static const char *const hdrs[] = {
		"Authorization: Custom x", "Proxy-Authorization: Basic eA==",
		"Cookie: a=b", "cookie: c=d", "X-Keep: 1"
	};
	struct redir_test t;
	struct pl pl, pass;
	size_t i;
	int err;

	err = redir_test_alloc(&t, NULL, NULL, false);
	TEST_ERR(err);

	redir_srv_resp(&t.a, 0, 302, "Location: http://127.0.0.1:%u/b\r\n"
		       "Content-Length: 0\r\n\r\n", &t.b);
	redir_srv_resp(&t.a, 1, 200, "Content-Length: 0\r\n\r\n", NULL);
	redir_srv_resp(&t.b, 0, 401, "WWW-Authenticate: Digest realm=\"r\", "
		       "qop=\"auth\", nonce=\"abc\"\r\n"
		       "Content-Length: 0\r\n\r\n", NULL);
	redir_srv_resp(&t.b, 1, 200, "Content-Length: 0\r\n\r\n", NULL);

	err = http_reqconn_set_redirects(t.conn, 3);
	TEST_ERR(err);

	pl_set_str(&pl, "Mufasa");
	pl_set_str(&pass, "Circle Of Life");
	err = http_reqconn_set_auth(t.conn, &pl, &pass);
	TEST_ERR(err);

	pl_set_str(&pl, "tok");
	err = http_reqconn_set_bearer(t.conn, &pl);
	TEST_ERR(err);

	for (i = 0; i < RE_ARRAY_SIZE(hdrs); i++) {
		pl_set_str(&pl, hdrs[i]);
		err = http_reqconn_add_header(t.conn, &pl);
		TEST_ERR(err);
	}

	/* the URI names port 1: only the peer address leads to A */
	err = http_reqconn_set_peer(t.conn, &t.a.addr);
	TEST_ERR(err);

	err = redir_test_send(&t, "http://127.0.0.1:1/start");
	TEST_ERR(err);

	TEST_EQUALS(0, t.err);
	TEST_EQUALS(401, t.scode);
	TEST_EQUALS(1, t.a.n_req);
	TEST_EQUALS(1, t.b.n_req);

	/* A got everything */
	TEST_ASSERT(!strncmp(t.a.req[0].auth, "Bearer tok", 10));
	TEST_ASSERT(t.a.req[0].proxy_auth);
	TEST_ASSERT(t.a.req[0].cookie);
	TEST_ASSERT(t.a.req[0].keep);

	/* B got none of it but X-Keep */
	TEST_EQUALS(0, t.b.req[0].auth[0]);
	TEST_ASSERT(!t.b.req[0].proxy_auth);
	TEST_ASSERT(!t.b.req[0].cookie);
	TEST_ASSERT(t.b.req[0].keep);
	TEST_STRCMP("/b", 2, t.b.req[0].path, strlen(t.b.req[0].path));

	/* the credentials were dropped for that chain only */
	err = redir_test_send(&t, "http://127.0.0.1:1/again");
	TEST_ERR(err);

	TEST_EQUALS(0, t.err);
	TEST_EQUALS(200, t.scode);
	TEST_EQUALS(2, t.a.n_req);
	TEST_ASSERT(!strncmp(t.a.req[1].auth, "Bearer tok", 10));
	TEST_ASSERT(t.a.req[1].cookie);

 out:
	redir_test_free(&t);

	return err;
}


/* A redirect at the same origin keeps the credentials and headers; a
 * challenge after it is answered by the usual rules */
static int test_http_redirect_same_origin(const char *challenge,
					  uint16_t exp_scode,
					  const char *exp_auth)
{
	struct redir_test t;
	char fmt[160];
	struct pl pl, pass;
	int err;

	err = redir_test_alloc(&t, NULL, NULL, false);
	TEST_ERR(err);

	re_snprintf(fmt, sizeof(fmt), "WWW-Authenticate: %s\r\n"
		    "Content-Length: 0\r\n\r\n", challenge);

	redir_srv_resp(&t.a, 0, 301, "Location: /next\r\n"
		       "Content-Length: 0\r\n\r\n", NULL);
	redir_srv_resp(&t.a, 1, 401, fmt, NULL);
	redir_srv_resp(&t.a, 2, 200, "Content-Length: 0\r\n\r\n", NULL);

	err = http_reqconn_set_redirects(t.conn, 1);
	TEST_ERR(err);

	pl_set_str(&pl, "Mufasa");
	pl_set_str(&pass, "Circle Of Life");
	err = http_reqconn_set_auth(t.conn, &pl, &pass);
	TEST_ERR(err);

	pl_set_str(&pl, "tok");
	err = http_reqconn_set_bearer(t.conn, &pl);
	TEST_ERR(err);

	pl_set_str(&pl, "Cookie: a=b");
	err = http_reqconn_add_header(t.conn, &pl);
	TEST_ERR(err);

	err = http_reqconn_set_peer(t.conn, &t.a.addr);
	TEST_ERR(err);

	err = redir_test_send(&t, "http://127.0.0.1:%u/start");
	TEST_ERR(err);

	TEST_EQUALS(0, t.err);
	TEST_EQUALS(exp_scode, t.scode);
	TEST_EQUALS(exp_auth ? 3 : 2, t.a.n_req);

	TEST_ASSERT(!strncmp(t.a.req[1].auth, "Bearer tok", 10));
	TEST_ASSERT(t.a.req[1].cookie);
	TEST_STRCMP("/next", 5, t.a.req[1].path, strlen(t.a.req[1].path));

	if (exp_auth)
		TEST_ASSERT(!strncmp(t.a.req[2].auth, exp_auth,
				     strlen(exp_auth)));

 out:
	redir_test_free(&t);

	return err;
}


/* The default port, named or not, is the same origin: http://h:80/ to
 * http://h/ and back keeps the token, the cookie and the peer address
 * (the request still goes to the test server, whose port is set by the
 * peer, not by the URI) */
static int test_http_redirect_default_port(const char *uri,
					   const char *loc)
{
	struct redir_test t;
	char hdr[96];
	struct pl pl;
	int err;

	err = redir_test_alloc(&t, NULL, NULL, false);
	TEST_ERR(err);

	re_snprintf(hdr, sizeof(hdr), "Location: %s\r\n"
		    "Content-Length: 0\r\n\r\n", loc);

	redir_srv_resp(&t.a, 0, 301, hdr, NULL);
	redir_srv_resp(&t.a, 1, 200, "Content-Length: 0\r\n\r\n", NULL);

	err = http_reqconn_set_redirects(t.conn, 1);
	TEST_ERR(err);

	pl_set_str(&pl, "tok");
	err = http_reqconn_set_bearer(t.conn, &pl);
	TEST_ERR(err);

	pl_set_str(&pl, "Cookie: a=b");
	err = http_reqconn_add_header(t.conn, &pl);
	TEST_ERR(err);

	err = http_reqconn_set_peer(t.conn, &t.a.addr);
	TEST_ERR(err);

	err = redir_test_send(&t, uri);
	TEST_ERR(err);

	TEST_EQUALS(0, t.err);
	TEST_EQUALS(200, t.scode);
	TEST_EQUALS(2, t.a.n_req);
	TEST_ASSERT(!strncmp(t.a.req[1].auth, "Bearer tok", 10));
	TEST_ASSERT(t.a.req[1].cookie);
	TEST_STRCMP("/next", 5, t.a.req[1].path, strlen(t.a.req[1].path));

 out:
	redir_test_free(&t);

	return err;
}


/* Redirects of the reqconn: the codes followed and the method and body
 * after each, the forms of Location, the hop limit, bodies of followed
 * redirects, and what changes when the origin does */
int test_http_client_redirect(void)
{
	static const struct redir_case cases[] = {
		/* off by default: the 302 goes to the handler */
		{"GET", false, false, false, 0, 302, "/n", false,
		 0, 302, 1, "GET", "/start", false},

		/* the codes, and the method and body after them */
		{"GET", false, false, false, 1, 301, "/n", false,
		 0, 200, 2, "GET", "/n", false},
		{"GET", false, false, false, 1, 302, "/n", false,
		 0, 200, 2, "GET", "/n", false},
		{"GET", false, false, false, 1, 303, "/n", false,
		 0, 200, 2, "GET", "/n", false},
		{"GET", false, false, false, 1, 307, "/n", false,
		 0, 200, 2, "GET", "/n", false},
		{"GET", false, false, false, 1, 308, "/n", false,
		 0, 200, 2, "GET", "/n", false},
		{"POST", true, false, false, 1, 301, "/n", false,
		 0, 200, 2, "GET", "/n", false},
		{"POST", true, false, false, 1, 302, "/n", false,
		 0, 200, 2, "GET", "/n", false},
		{"POST", true, false, false, 1, 303, "/n", false,
		 0, 200, 2, "GET", "/n", false},
		{"PUT", true, false, false, 1, 303, "/n", false,
		 0, 200, 2, "GET", "/n", false},
		{"POST", true, false, false, 1, 307, "/n", false,
		 0, 200, 2, "POST", "/n", true},
		{"PUT", true, false, false, 1, 308, "/n", false,
		 0, 200, 2, "PUT", "/n", true},
		{"HEAD", false, false, false, 1, 303, "/n", false,
		 0, 200, 2, "HEAD", "/n", false},
		{"HEAD", false, false, false, 1, 301, "/n", false,
		 0, 200, 2, "HEAD", "/n", false},
		/* a streamed request body cannot be sent again */
		{"POST", false, true, false, 1, 307, "/n", false,
		 0, 307, 1, "POST", "/start", true},
		{"PUT", false, true, false, 1, 308, "/n", false,
		 0, 308, 1, "PUT", "/start", true},
		{"POST", false, true, false, 1, 303, "/n", false,
		 0, 200, 2, "GET", "/n", false},

		/* Location forms; the fragment is dropped */
		{"GET", false, false, false, 1, 302,
		 "http://127.0.0.1:%u/abs?q=1", false,
		 0, 200, 2, "GET", "/abs?q=1", false},
		{"GET", false, false, false, 1, 302,
		 "http://127.0.0.1:%u/abs#frag", false,
		 0, 200, 2, "GET", "/abs", false},
		{"GET", false, false, false, 1, 302, "/n?q=1#frag", false,
		 0, 200, 2, "GET", "/n?q=1", false},
		{"GET", false, false, false, 1, 302, "n", false,
		 EBADMSG, 302, 1, NULL, NULL, false},
		{"GET", false, false, false, 1, 302, "../n", false,
		 EBADMSG, 302, 1, NULL, NULL, false},
		{"GET", false, false, false, 1, 302, "#frag", false,
		 EBADMSG, 302, 1, NULL, NULL, false},
		{"GET", false, false, false, 1, 302,
		 "//127.0.0.1:%u/n", false,
		 EBADMSG, 302, 1, NULL, NULL, false},
		{"GET", false, false, false, 1, 302,
		 "ftp://127.0.0.1:%u/n", false,
		 EBADMSG, 302, 1, NULL, NULL, false},
		{"GET", false, false, false, 1, 302,
		 "http://u:p@127.0.0.1:%u/n", false,
		 EBADMSG, 302, 1, NULL, NULL, false},
		{"GET", false, false, false, 1, 302, "/a b", false,
		 EBADMSG, 302, 1, NULL, NULL, false},
		{"GET", false, false, false, 1, 302, "/a\x7f", false,
		 EBADMSG, 302, 1, NULL, NULL, false},
		{"GET", false, false, false, 1, 302, NULL, false,
		 EBADMSG, 302, 1, NULL, NULL, false},

		/* hop limit; more than 5 is 5 */
		{"GET", false, false, false, 2, 302, "/loop", true,
		 ELOOP, 302, 3, "GET", "/loop", false},
		{"GET", false, false, false, 9, 307, "/loop", true,
		 ELOOP, 307, 6, "GET", "/loop", false},

		/* the redirect's body is not passed on, streamed or not */
		{"GET", false, false, true, 1, 302, "/n", false,
		 0, 200, 2, "GET", "/n", false},
	};
	size_t i;
	int err = 0;

	for (i = 0; i < RE_ARRAY_SIZE(cases); i++) {
		err = test_http_redirect_one(&cases[i]);
		if (err) {
			DEBUG_WARNING("redirect case %zu failed (%m)\n", i,
				      err);
			return err;
		}
	}

	err = test_http_redirect_xorigin();
	if (err)
		return err;

	err = test_http_redirect_default_port("http://127.0.0.1:80/start",
					      "http://127.0.0.1/next");
	if (err)
		return err;

	err = test_http_redirect_default_port("http://127.0.0.1/start",
					      "http://127.0.0.1:80/next");
	if (err)
		return err;

	/* Digest is answered after the redirect ... */
	err = test_http_redirect_same_origin(
		"Digest realm=\"r\", qop=\"auth\", nonce=\"abc\"", 200,
		"Digest ");
	if (err)
		return err;

	/* ... Basic over plain HTTP still is not */
	return test_http_redirect_same_origin("Basic realm=\"r\"", 401,
					      NULL);
}


#ifdef USE_TLS
/* A to itself over https, reached by its peer address under a name its
 * certificate does not carry: only the configured TLS name (the reqconn's
 * if `reqconn`, else the client-wide one) verifies, for both requests */
static int test_https_redirect_same_name(const char *cert, bool reqconn)
{
	struct redir_test t;
	struct pl pl;
	int err;

	err = redir_test_alloc(&t, cert, NULL, false);
	TEST_ERR(err);

	redir_srv_resp(&t.a, 0, 302, "Location: /next\r\n"
		       "Content-Length: 0\r\n\r\n", NULL);
	redir_srv_resp(&t.a, 1, 200, "Content-Length: 2\r\n\r\nok", NULL);

	err = http_reqconn_set_redirects(t.conn, 1);
	TEST_ERR(err);

	err = http_reqconn_set_peer(t.conn, &t.a.addr);
	TEST_ERR(err);

	pl_set_str(&pl, "retest.server.org");
	if (reqconn)
		err = http_reqconn_set_tls_hostname(t.conn, &pl);
	else
		err = http_client_set_tls_hostname(t.cli, &pl);
	TEST_ERR(err);

	err = redir_test_send(&t, "https://wrong.retest.org:%u/start");
	TEST_ERR(err);

	err = t.err;
	TEST_ERR(err);
	TEST_EQUALS(200, t.scode);
	TEST_EQUALS(2, t.blen);
	TEST_EQUALS(2, t.a.n_req);
	TEST_STRCMP("/next", 5, t.a.req[1].path, strlen(t.a.req[1].path));

 out:
	redir_test_free(&t);

	return err;
}


/* Redirects between http and https: from http to https the TLS name is
 * the new host, not the reqconn's or the client's; at the same origin it
 * is the configured name; from https to http never. Basic over https
 * after a redirect at the same origin. */
int test_https_client_redirect(void)
{
	/* names retest.server.org and 127.0.0.1 */
	static const char cert[] = "sni/server-verifyhost.pem";
	struct redir_test t;
	struct pl pl, pass;
	int err;

	/* http A to https B */
	err = redir_test_alloc(&t, NULL, cert, false);
	TEST_ERR(err);

	redir_srv_resp(&t.a, 0, 302, "Location: https://127.0.0.1:%u/b\r\n"
		       "Content-Length: 0\r\n\r\n", &t.b);
	redir_srv_resp(&t.b, 0, 200, "Content-Length: 2\r\n\r\nok", NULL);

	err = http_reqconn_set_redirects(t.conn, 1);
	TEST_ERR(err);

	pl_set_str(&pl, "wrong.retest.org");
	err = http_reqconn_set_tls_hostname(t.conn, &pl);
	TEST_ERR(err);

	err = http_client_set_tls_hostname(t.cli, &pl);
	TEST_ERR(err);

	err = redir_test_send(&t, "http://127.0.0.1:%u/start");
	TEST_ERR(err);

	err = t.err;
	TEST_ERR(err);
	TEST_EQUALS(200, t.scode);
	TEST_EQUALS(2, t.blen);
	TEST_EQUALS(1, t.a.n_req);
	TEST_EQUALS(1, t.b.n_req);

	redir_test_free(&t);
	memset(&t, 0, sizeof(t));

	/* same origin over https: the configured TLS name, client-wide or
	 * the reqconn's, is checked again, not the URI host */
	err = test_https_redirect_same_name(cert, false);
	TEST_ERR(err);

	err = test_https_redirect_same_name(cert, true);
	TEST_ERR(err);

	/* https A to http B: refused */
	err = redir_test_alloc(&t, cert, NULL, false);
	TEST_ERR(err);

	redir_srv_resp(&t.a, 0, 302, "Location: http://127.0.0.1:%u/b\r\n"
		       "Content-Length: 0\r\n\r\n", &t.b);
	redir_srv_resp(&t.b, 0, 200, "Content-Length: 0\r\n\r\n", NULL);

	err = http_reqconn_set_redirects(t.conn, 1);
	TEST_ERR(err);

	err = redir_test_send(&t, "https://127.0.0.1:%u/start");
	TEST_ERR(err);

	TEST_EQUALS(EPERM, t.err);
	TEST_EQUALS(302, t.scode);
	TEST_EQUALS(1, t.a.n_req);
	TEST_EQUALS(0, t.b.n_req);

	/* https A to itself, then Basic: answered over TLS */
	redir_srv_resp(&t.a, 0, 302, "Location: /next\r\n"
		       "Content-Length: 0\r\n\r\n", NULL);
	redir_srv_resp(&t.a, 1, 401, "WWW-Authenticate: Basic realm=\"r\"\r\n"
		       "Content-Length: 0\r\n\r\n", NULL);
	redir_srv_resp(&t.a, 2, 200, "Content-Length: 0\r\n\r\n", NULL);
	t.a.n_req = 0;

	pl_set_str(&pl, "Aladdin");
	pl_set_str(&pass, "open sesame");
	err = http_reqconn_set_auth(t.conn, &pl, &pass);
	TEST_ERR(err);

	err = redir_test_send(&t, "https://127.0.0.1:%u/start");
	TEST_ERR(err);

	err = t.err;
	TEST_ERR(err);
	TEST_EQUALS(200, t.scode);
	TEST_EQUALS(3, t.a.n_req);
	TEST_STRCMP("Basic QWxhZGRpbjpvcGVuIHNlc2FtZQ==", 34,
		    t.a.req[2].auth, strlen(t.a.req[2].auth));

 out:
	redir_test_free(&t);

	return err;
}
#endif


/* Server options: an http_listen() server and raw TCP clients that a test
 * drives step by step, running the main loop with ka_wait() */
struct opt_srv {
	struct http_sock *sock;
	struct sa addr;
	unsigned n_req;
	unsigned n_filter;
	bool refuse;         /* the filter refuses every peer */
	struct http_conn *held[2];  /* held requests' connections */
	unsigned n_held;
	uint16_t refuse_port; /* the filter refuses this client port */
	int recheck_err;      /* the reply after a re-check */
	int filter_af;        /* address family the filter saw last */
	int conn_af;          /* http_conn_peer()'s, last request */
};

/* path of a request whose handler refuses its own peer and re-checks */
static const char opt_recheck[] = "/recheck";

/* path of a request the server holds unanswered (in progress) */
static const char opt_hold[] = "/hold";

/* path of a request the server answers with OPT_BIG_SIZE octets of body */
static const char opt_big[] = "/big";

enum {
	OPT_BIG_SIZE = 16 * 1024 * 1024,
};

struct opt_cli {
	struct tcp_conn *tc;
	struct mbuf *mb_send;  /* sent once the connection is up */
	struct tmr tmr;
	const char *trickle;   /* sent one octet at a time */
	char head[64];         /* the first octets received */
	size_t nrecv;
	bool closed;
};


static void opt_req_handler(struct http_conn *conn,
			    const struct http_msg *msg, void *arg)
{
	struct opt_srv *s = arg;

	++s->n_req;

	if (!pl_strcmp(&msg->path, opt_hold)) {
		if (s->n_held < RE_ARRAY_SIZE(s->held))
			s->held[s->n_held++] = mem_ref(conn);
		return;
	}

	if (!pl_strcmp(&msg->path, opt_recheck)) {
		s->refuse_port = sa_port(http_conn_peer(conn));
		http_sock_recheck(s->sock);
		s->recheck_err = http_reply(conn, 200, "OK",
					    "Content-Length: 0\r\n\r\n");
		return;
	}

	if (!pl_strcmp(&msg->path, opt_big)) {
		/* more than the socket buffers of both ends take */
		uint8_t *body = mem_zalloc(OPT_BIG_SIZE, NULL);
		if (!body)
			return;

		tcp_conn_txqsz_set(http_conn_tcp(conn), 2 * OPT_BIG_SIZE);
		(void)http_reply(conn, 200, "OK",
				 "Content-Length: %zu\r\n\r\n%b",
				 (size_t)OPT_BIG_SIZE, body,
				 (size_t)OPT_BIG_SIZE);
		mem_deref(body);
		return;
	}

	s->conn_af = sa_af(http_conn_peer(conn));
	(void)http_reply(conn, 200, "OK", "Content-Length: 0\r\n\r\n");
}


static void opt_srv_free(struct opt_srv *s)
{
	unsigned i;

	for (i = 0; i < s->n_held; i++)
		mem_deref(s->held[i]);

	s->sock = mem_deref(s->sock);
	s->n_held = 0;
}


static bool opt_filter(const struct sa *peer, void *arg)
{
	struct opt_srv *s = arg;

	++s->n_filter;
	s->filter_af = sa_af(peer);

	return !s->refuse && sa_port(peer) != s->refuse_port;
}


static int opt_srv_listen(struct opt_srv *s, const char *cert)
{
	char path[256];
	int err;

	memset(s, 0, sizeof(*s));
	sa_set_str(&s->addr, "127.0.0.1", 0);

	if (cert) {
		re_snprintf(path, sizeof(path), "%s/%s", test_datapath(),
			    cert);
		err = https_listen(&s->sock, &s->addr, path,
				   opt_req_handler, s);
	}
	else {
		err = http_listen(&s->sock, &s->addr, opt_req_handler, s);
	}
	if (err)
		return err;

	return tcp_sock_local_get(http_sock_tcp(s->sock), &s->addr);
}


static void opt_cli_destructor(void *arg)
{
	struct opt_cli *c = arg;

	tmr_cancel(&c->tmr);
	mem_deref(c->tc);
	mem_deref(c->mb_send);
}


static void opt_cli_estab_handler(void *arg)
{
	struct opt_cli *c = arg;

	if (c->mb_send && mbuf_get_left(c->mb_send))
		(void)tcp_send(c->tc, c->mb_send);
}


static void opt_cli_recv_handler(struct mbuf *mb, void *arg)
{
	struct opt_cli *c = arg;
	size_t n = mbuf_get_left(mb);

	if (c->nrecv < sizeof(c->head) - 1)
		memcpy(c->head + c->nrecv, mbuf_buf(mb),
		       min(n, sizeof(c->head) - 1 - c->nrecv));

	c->nrecv += n;
}


static void opt_cli_close_handler(int err, void *arg)
{
	struct opt_cli *c = arg;
	(void)err;

	c->closed = true;
}


/* Connect a raw client to `addr`; it sends `data` (if any) once the
 * connection is up */
static int opt_cli_alloc(struct opt_cli **cp, const struct sa *addr,
			 const char *data)
{
	struct opt_cli *c;
	int err;

	c = mem_zalloc(sizeof(*c), opt_cli_destructor);
	if (!c)
		return ENOMEM;

	if (data) {
		c->mb_send = mbuf_alloc(strlen(data));
		if (!c->mb_send) {
			err = ENOMEM;
			goto out;
		}

		err = mbuf_write_str(c->mb_send, data);
		if (err)
			goto out;

		c->mb_send->pos = 0;
	}

	err = tcp_connect(&c->tc, addr, opt_cli_estab_handler,
			  opt_cli_recv_handler, opt_cli_close_handler, c);

 out:
	if (err)
		mem_deref(c);
	else
		*cp = c;

	return err;
}


/* Send `data` on an established client connection */
static int opt_cli_send(struct opt_cli *c, const char *data)
{
	struct mbuf mb;

	mb.buf  = (uint8_t *)data;
	mb.pos  = 0;
	mb.end  = mb.size = strlen(data);

	return tcp_send(c->tc, &mb);
}


static void opt_cli_trickle_handler(void *arg)
{
	struct opt_cli *c = arg;
	struct mbuf mb;

	if (c->closed || !*c->trickle)
		return;

	mb.buf  = (uint8_t *)c->trickle++;
	mb.pos  = 0;
	mb.end  = mb.size = 1;

	(void)tcp_send(c->tc, &mb);
	tmr_start(&c->tmr, 20, opt_cli_trickle_handler, c);
}


/* Send `data` one octet every 20 ms */
static void opt_cli_trickle(struct opt_cli *c, const char *data)
{
	c->trickle = data;
	tmr_start(&c->tmr, 20, opt_cli_trickle_handler, c);
}


/* Did the client get a response starting with "HTTP/1.1 `scode` "? */
static bool opt_cli_got(const struct opt_cli *c, uint16_t scode)
{
	char line[16];

	re_snprintf(line, sizeof(line), "HTTP/1.1 %u ", scode);

	return 0 == strncmp(c->head, line, strlen(line));
}


static const char opt_get[] = "GET / HTTP/1.1\r\nHost: x\r\n\r\n";
static const char opt_resp[] = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";


/* Run the main loop until the client has received `n` octets or, with
 * `n` 0, is closed; at most a second, which is quick normally and
 * patient under valgrind or the sanitizers */
static void opt_wait_for(const struct opt_cli *c, size_t n)
{
	uint32_t t;

	for (t = 0; t < 1000; t += 10) {

		if (n ? c->nrecv >= n : c->closed)
			return;

		ka_wait(10);
	}
}


/* In the OOM run, a failed allocation in the server or a client shows
 * only as another outcome: count it as the expected ENOMEM, so that the
 * run still checks those paths for crashes and leaks */
static int opt_oom(int err)
{
	return (err && test_mode == TEST_MEMORY) ? ENOMEM : err;
}


/* The filter runs before the connection is accepted: a refused peer is
 * closed without a request handler call; an accepted one is served */
int test_http_server_filter(void)
{
	struct opt_srv s;
	struct opt_cli *c1 = NULL, *c2 = NULL;
	int err;

	err = opt_srv_listen(&s, NULL);
	TEST_ERR(err);

	http_set_conn_filter(NULL, opt_filter);
	http_set_conn_filter(s.sock, opt_filter);

	s.refuse = true;
	err = opt_cli_alloc(&c1, &s.addr, opt_get);
	TEST_ERR(err);

	opt_wait_for(c1, 0);
	TEST_ASSERT(c1->closed);
	TEST_EQUALS(0, c1->nrecv);
	TEST_EQUALS(1, s.n_filter);
	TEST_EQUALS(0, s.n_req);

	s.refuse = false;
	err = opt_cli_alloc(&c2, &s.addr, opt_get);
	TEST_ERR(err);

	opt_wait_for(c2, strlen(opt_resp));
	TEST_ASSERT(!c2->closed);
	TEST_ASSERT(opt_cli_got(c2, 200));
	TEST_EQUALS(2, s.n_filter);
	TEST_EQUALS(1, s.n_req);

 out:
	mem_deref(c2);
	mem_deref(c1);
	mem_deref(s.sock);

	return opt_oom(err);
}


/* An IPv4 client of a dual-stack listener reaches the filter and
 * http_conn_peer() as AF_INET, not as an IPv4-mapped IPv6 address */
int test_http_server_filter_v4mapped(void)
{
	struct opt_srv s;
	struct opt_cli *c = NULL;
	struct sa laddr;
	int err;

	memset(&s, 0, sizeof(s));

	if (!test_ipv6_supported())
		return 0;

	err = sa_set_str(&laddr, "::", 0);
	TEST_ERR(err);

	err = http_listen(&s.sock, &laddr, opt_req_handler, &s);
	TEST_ERR(err);

	err = tcp_sock_local_get(http_sock_tcp(s.sock), &laddr);
	TEST_ERR(err);

	err = sa_set_str(&s.addr, "127.0.0.1", sa_port(&laddr));
	TEST_ERR(err);

	http_set_conn_filter(s.sock, opt_filter);

	err = opt_cli_alloc(&c, &s.addr, opt_get);
	TEST_ERR(err);

	opt_wait_for(c, strlen(opt_resp));
	TEST_ASSERT(opt_cli_got(c, 200));
	TEST_EQUALS(1, s.n_filter);
	TEST_EQUALS(AF_INET, s.filter_af);
	TEST_EQUALS(AF_INET, s.conn_af);

 out:
	mem_deref(c);
	mem_deref(s.sock);

	return opt_oom(err);
}


#ifdef USE_TLS
static bool tlsname_filter(const struct sa *peer, void *arg)
{
	struct tlsname_test *t = arg;
	(void)peer;

	return !t->refuse;
}


/* Over TLS, a refused peer costs no handshake: the client sees the close
 * before any TLS record. An accepted peer is served as before. */
int test_https_server_filter(void)
{
	/* a TLS 1.2 ClientHello record header and the first octets */
	static const char hello[] = "\x16\x03\x01\x00\x30\x01\x00\x00\x2c";
	struct tlsname_test t;
	struct opt_cli *c = NULL;
	int err;

	err = tlsname_alloc(&t, "sni/server-verifyhost.pem");
	if (err)
		goto out;

	http_set_conn_filter(t.sock, tlsname_filter);

	t.refuse = true;
	err = opt_cli_alloc(&c, &t.srv, hello);
	TEST_ERR(err);

	opt_wait_for(c, 0);
	TEST_ASSERT(c->closed);
	TEST_EQUALS(0, c->nrecv);

	err = tlsname_get(&t, "127.0.0.1");
	TEST_ERR(err);
	TEST_ASSERT(t.err != 0);
	TEST_EQUALS(0, t.n_req);

	t.refuse = false;
	err = tlsname_get(&t, "127.0.0.1");
	TEST_ERR(err);
	err = t.err;
	TEST_ERR(err);
	TEST_EQUALS(200, t.scode);
	TEST_EQUALS(1, t.n_req);

 out:
	mem_deref(c);
	tlsname_free(&t);

	return opt_oom(err);
}
#endif


/* A dual-stack listener, its IPv4 (127.0.0.1) and IPv6 (::1) addresses */
static int opt_srv_listen46(struct opt_srv *s, struct sa *addr6)
{
	struct sa laddr;
	int err;

	memset(s, 0, sizeof(*s));

	err = sa_set_str(&laddr, "::", 0);
	if (err)
		return err;

	err = http_listen(&s->sock, &laddr, opt_req_handler, s);
	if (err)
		return err;

	err = tcp_sock_local_get(http_sock_tcp(s->sock), &laddr);
	if (err)
		return err;

	err  = sa_set_str(&s->addr, "127.0.0.1", sa_port(&laddr));
	err |= sa_set_str(addr6, "::1", sa_port(&laddr));

	return err;
}


/* With two connections per peer and four in all: a peer at its limit
 * closes its own idle connection, never another peer's; with both its
 * connections busy it is refused, while another peer still gets in */
int test_http_server_max_peer_conns(void)
{
	struct opt_srv s;
	struct opt_cli *a[6] = {NULL}, *b[2] = {NULL};
	struct sa addr6;
	size_t i;
	int err;

	if (!test_ipv6_supported())
		return 0;

	err = opt_srv_listen46(&s, &addr6);
	TEST_ERR(err);

	http_set_max_peer_conns(NULL, 2);
	http_set_max_peer_conns(s.sock, 2);
	http_set_max_conns(s.sock, 4);

	/* b[0] (::1) idle longest, then a[1]; a[0] used last */
	err = opt_cli_alloc(&b[0], &addr6, opt_get);
	TEST_ERR(err);
	opt_wait_for(b[0], strlen(opt_resp));
	err = opt_cli_alloc(&a[0], &s.addr, opt_get);
	TEST_ERR(err);
	err = opt_cli_alloc(&a[1], &s.addr, opt_get);
	TEST_ERR(err);
	opt_wait_for(a[0], strlen(opt_resp));
	opt_wait_for(a[1], strlen(opt_resp));
	err = opt_cli_send(a[0], opt_get);
	TEST_ERR(err);
	opt_wait_for(a[0], 2 * strlen(opt_resp));
	TEST_EQUALS(4, s.n_req);

	/* a[2] is served, a[1] closed to make room, b[0] left alone */
	err = opt_cli_alloc(&a[2], &s.addr, opt_get);
	TEST_ERR(err);
	opt_wait_for(a[2], strlen(opt_resp));
	opt_wait_for(a[1], 0);
	TEST_ASSERT(opt_cli_got(a[2], 200));
	TEST_ASSERT(a[1]->closed);
	TEST_ASSERT(!a[0]->closed);
	TEST_ASSERT(!b[0]->closed);
	TEST_EQUALS(5, s.n_req);

	opt_srv_free(&s);
	for (i = 0; i < RE_ARRAY_SIZE(a); i++)
		a[i] = mem_deref(a[i]);
	b[0] = mem_deref(b[0]);

	err = opt_srv_listen46(&s, &addr6);
	TEST_ERR(err);

	http_set_max_peer_conns(s.sock, 2);
	http_set_max_conns(s.sock, 4);

	/* 127.0.0.1 at its limit with two busy connections */
	err = opt_cli_alloc(&a[3], &s.addr, "GET / HT");
	TEST_ERR(err);
	err = opt_cli_alloc(&a[4], &s.addr,
			    "GET /hold HTTP/1.1\r\nHost: x\r\n\r\n");
	TEST_ERR(err);
	for (i = 0; i < 100 && s.n_req < 1; i++)
		ka_wait(10);
	ka_wait(20);
	TEST_EQUALS(1, s.n_req);

	/* a[5] is refused, though the socket has room for two more */
	err = opt_cli_alloc(&a[5], &s.addr, opt_get);
	TEST_ERR(err);
	opt_wait_for(a[5], 0);
	TEST_ASSERT(a[5]->closed);
	TEST_EQUALS(0, a[5]->nrecv);
	TEST_ASSERT(!a[3]->closed);
	TEST_ASSERT(!a[4]->closed);

	/* another peer gets in */
	err = opt_cli_alloc(&b[1], &addr6, opt_get);
	TEST_ERR(err);
	opt_wait_for(b[1], strlen(opt_resp));
	TEST_ASSERT(opt_cli_got(b[1], 200));
	TEST_ASSERT(!b[1]->closed);
	TEST_ASSERT(!a[3]->closed);
	TEST_ASSERT(!a[4]->closed);
	TEST_EQUALS(2, s.n_req);

 out:
	opt_srv_free(&s);
	for (i = 0; i < RE_ARRAY_SIZE(a); i++)
		mem_deref(a[i]);
	for (i = 0; i < RE_ARRAY_SIZE(b); i++)
		mem_deref(b[i]);

	return opt_oom(err);
}


/* With a limit of two connections: a third client takes the place of the
 * connection idle longest; if both are busy it is refused, and accepted
 * once one of them has closed */
int test_http_server_max_conns(void)
{
	static const char two_held[] =
		"GET /hold HTTP/1.1\r\nHost: x\r\n\r\n"
		"GET /hold HTTP/1.1\r\nHost: x\r\n\r\n";
	struct opt_srv s;
	struct opt_cli *c[9] = {NULL};
	size_t i;
	int err;

	err = opt_srv_listen(&s, NULL);
	TEST_ERR(err);

	http_set_max_conns(NULL, 2);
	http_set_max_conns(s.sock, 2);

	/* two idle kept-alive connections; c[0] is used last */
	err = opt_cli_alloc(&c[0], &s.addr, opt_get);
	TEST_ERR(err);
	err = opt_cli_alloc(&c[1], &s.addr, opt_get);
	TEST_ERR(err);
	opt_wait_for(c[0], strlen(opt_resp));
	opt_wait_for(c[1], strlen(opt_resp));
	err = opt_cli_send(c[0], opt_get);
	TEST_ERR(err);
	opt_wait_for(c[0], 2 * strlen(opt_resp));
	TEST_EQUALS(2 * strlen(opt_resp), c[0]->nrecv);
	TEST_EQUALS(strlen(opt_resp), c[1]->nrecv);

	/* c[2] is served, c[1] closed to make room */
	err = opt_cli_alloc(&c[2], &s.addr, opt_get);
	TEST_ERR(err);
	opt_wait_for(c[2], strlen(opt_resp));
	opt_wait_for(c[1], 0);
	TEST_ASSERT(opt_cli_got(c[2], 200));
	TEST_ASSERT(!c[2]->closed);
	TEST_ASSERT(c[1]->closed);
	TEST_ASSERT(!c[0]->closed);
	TEST_EQUALS(4, s.n_req);

	opt_srv_free(&s);
	for (i = 0; i < RE_ARRAY_SIZE(c); i++)
		c[i] = mem_deref(c[i]);

	err = opt_srv_listen(&s, NULL);
	TEST_ERR(err);

	http_set_max_conns(s.sock, 2);

	/* two busy connections: half a request, and a request without an
	 * answer yet */
	err = opt_cli_alloc(&c[3], &s.addr, "GET / HT");
	TEST_ERR(err);
	err = opt_cli_alloc(&c[4], &s.addr,
			    "GET /hold HTTP/1.1\r\nHost: x\r\n\r\n");
	TEST_ERR(err);
	for (i = 0; i < 100 && s.n_req < 1; i++)
		ka_wait(10);
	ka_wait(20);
	TEST_EQUALS(1, s.n_req);

	err = opt_cli_alloc(&c[5], &s.addr, opt_get);
	TEST_ERR(err);
	opt_wait_for(c[5], 0);
	TEST_ASSERT(c[5]->closed);
	TEST_EQUALS(0, c[5]->nrecv);
	TEST_ASSERT(!c[3]->closed);
	TEST_ASSERT(!c[4]->closed);

	/* c[3] goes away: room for c[6] */
	c[3] = mem_deref(c[3]);
	ka_wait(50);
	err = opt_cli_alloc(&c[6], &s.addr, opt_get);
	TEST_ERR(err);
	opt_wait_for(c[6], strlen(opt_resp));
	TEST_ASSERT(opt_cli_got(c[6], 200));
	TEST_ASSERT(!c[6]->closed);
	TEST_EQUALS(2, s.n_req);

	opt_srv_free(&s);
	for (i = 0; i < RE_ARRAY_SIZE(c); i++)
		c[i] = mem_deref(c[i]);

	err = opt_srv_listen(&s, NULL);
	TEST_ERR(err);

	http_set_max_conns(s.sock, 1);

	/* two pipelined requests wait for their replies: after the first
	 * reply the connection is still busy, and a new client is
	 * refused */
	err = opt_cli_alloc(&c[7], &s.addr, two_held);
	TEST_ERR(err);
	for (i = 0; i < 100 && s.n_held < 2; i++)
		ka_wait(10);
	TEST_EQUALS(2, s.n_held);

	err = http_reply(s.held[0], 200, "OK", "Content-Length: 0\r\n\r\n");
	TEST_ERR(err);
	opt_wait_for(c[7], strlen(opt_resp));

	err = opt_cli_alloc(&c[8], &s.addr, opt_get);
	TEST_ERR(err);
	opt_wait_for(c[8], 0);
	TEST_ASSERT(c[8]->closed);
	TEST_ASSERT(!c[7]->closed);

	err = http_reply(s.held[1], 200, "OK", "Content-Length: 0\r\n\r\n");
	TEST_ERR(err);
	opt_wait_for(c[7], 2 * strlen(opt_resp));
	TEST_EQUALS(2 * strlen(opt_resp), c[7]->nrecv);

 out:
	opt_srv_free(&s);
	for (i = 0; i < RE_ARRAY_SIZE(c); i++)
		mem_deref(c[i]);

	return opt_oom(err);
}


/* req_ms runs from accept (or the first octet of a later request) to the
 * end of the headers, and octets trickling in don't restart it; the first
 * request's body must arrive within it too; idle_ms closes a kept-alive
 * connection with no request in progress */
int test_http_server_timeouts(void)
{
	static const char slow[] =
		"GET /aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
		"aa HTTP/1.1\r\n\r\n";
	struct opt_srv s1, s2;
	struct opt_cli *a = NULL, *b = NULL, *c = NULL, *d = NULL, *e = NULL;
	struct opt_cli *f = NULL;
	int err;

	memset(&s2, 0, sizeof(s2));

	err = opt_srv_listen(&s1, NULL);
	TEST_ERR(err);
	err = opt_srv_listen(&s2, NULL);
	TEST_ERR(err);

	http_set_timeouts(NULL, 200, 0, 800);
	http_set_timeouts(s1.sock, 200, 0, 800);
	http_set_timeouts(s2.sock, 200, 0, 3000);

	/* a: half a request line; b: trickles; c: idle after a request;
	 * d: half a second request after a pause longer than req_ms; e: the
	 * first request's body stops short; f: trickles a second request */
	err = opt_cli_alloc(&a, &s1.addr, "GET / HT");
	TEST_ERR(err);
	err = opt_cli_alloc(&b, &s1.addr, NULL);
	TEST_ERR(err);
	err = opt_cli_alloc(&c, &s1.addr, opt_get);
	TEST_ERR(err);
	err = opt_cli_alloc(&d, &s2.addr, opt_get);
	TEST_ERR(err);
	err = opt_cli_alloc(&e, &s1.addr, "POST / HTTP/1.1\r\n"
			    "Content-Length: 10\r\n\r\nabc");
	TEST_ERR(err);
	err = opt_cli_alloc(&f, &s2.addr, opt_get);
	TEST_ERR(err);
	opt_cli_trickle(b, slow);

	/* margins of 100 ms or more around each timeout */
	ka_wait(100);
	TEST_ASSERT(!a->closed);
	TEST_ASSERT(!b->closed);
	TEST_ASSERT(!e->closed);
	TEST_ASSERT(opt_cli_got(c, 200));
	TEST_ASSERT(opt_cli_got(d, 200));
	TEST_ASSERT(opt_cli_got(f, 200));

	ka_wait(400);
	TEST_ASSERT(a->closed);
	TEST_ASSERT(b->closed);
	TEST_ASSERT(e->closed);
	TEST_ASSERT(*b->trickle);
	TEST_ASSERT(!c->closed);
	TEST_ASSERT(!d->closed);
	TEST_ASSERT(!f->closed);
	TEST_EQUALS(0, a->nrecv);
	TEST_EQUALS(0, b->nrecv);

	err = opt_cli_send(d, "GET / HT");
	TEST_ERR(err);
	opt_cli_trickle(f, slow);

	ka_wait(100);
	TEST_ASSERT(!c->closed);
	TEST_ASSERT(!d->closed);
	TEST_ASSERT(!f->closed);

	/* c: idle_ms after its request; d and f: req_ms after their second
	 * request's first octet, long before their idle_ms */
	ka_wait(550);
	TEST_ASSERT(c->closed);
	TEST_ASSERT(d->closed);
	TEST_ASSERT(f->closed);
	TEST_ASSERT(*f->trickle);
	TEST_EQUALS(1, s1.n_req);
	TEST_EQUALS(2, s2.n_req);

 out:
	mem_deref(f);
	mem_deref(e);
	mem_deref(d);
	mem_deref(c);
	mem_deref(b);
	mem_deref(a);
	mem_deref(s2.sock);
	mem_deref(s1.sock);

	return opt_oom(err);
}


/* resp_ms: a client that reads a large response too slowly is closed; a
 * client that reads it at once is not */
int test_http_server_resp_timeout(void)
{
	static const char big[] = "GET /big HTTP/1.1\r\nHost: x\r\n\r\n";
	struct opt_srv s;
	struct opt_cli *slow = NULL, *fast = NULL;
	unsigned i;
	int err;

	err = opt_srv_listen(&s, NULL);
	TEST_ERR(err);

	http_set_timeouts(s.sock, 10000, 800, 600000);

	err = opt_cli_alloc(&slow, &s.addr, big);
	TEST_ERR(err);
	err = opt_cli_alloc(&fast, &s.addr, big);
	TEST_ERR(err);

	/* one octet per read */
	tcp_conn_rxsz_set(slow->tc, 1);

	/* then reads at full speed what the socket buffers still hold: the
	 * server has closed the connection */
	ka_wait(1200);
	tcp_conn_rxsz_set(slow->tc, 8192);
	opt_wait_for(slow, 0);
	TEST_ASSERT(slow->closed);
	TEST_ASSERT(slow->nrecv < OPT_BIG_SIZE);
	/* the fast client may still be reading under heavy load */
	for (i = 0; i < 5 && fast->nrecv <= OPT_BIG_SIZE; i++)
		opt_wait_for(fast, OPT_BIG_SIZE + 1);
	TEST_ASSERT(!fast->closed);
	TEST_ASSERT(opt_cli_got(fast, 200));
	TEST_ASSERT(fast->nrecv > OPT_BIG_SIZE);
	TEST_EQUALS(2, s.n_req);

 out:
	mem_deref(fast);
	mem_deref(slow);
	mem_deref(s.sock);

	return opt_oom(err);
}


/* A request whose headers from the request line through the blank line
 * take `size` octets: a padded X header, then `extra` */
static int opt_hdr_req(char *buf, size_t sz, size_t size, const char *extra)
{
	static const char start[] = "GET / HTTP/1.1\r\nX: ";
	const size_t fixed = strlen(start) + 2 + strlen(extra) + 2;
	char pad[256];

	if (size < fixed || size - fixed >= sizeof(pad))
		return EINVAL;

	memset(pad, 'a', size - fixed);
	pad[size - fixed] = '\0';

	return re_snprintf(buf, sz, "%s%s\r\n%s\r\n", start, pad, extra) < 0 ?
		ENOMEM : 0;
}


/* Headers of exactly the limit pass (a body doesn't count); one octet
 * more, complete or not, gets 431 and the connection closes */
int test_http_server_header_size(void)
{
	enum { LIMIT = 100 };
	char req[4][256];
	struct opt_srv s;
	struct opt_cli *c[4] = {NULL};
	size_t i;
	int err;

	err = opt_hdr_req(req[0], sizeof(req[0]), LIMIT, "");
	TEST_ERR(err);
	err = opt_hdr_req(req[1], sizeof(req[1]), LIMIT,
			  "Content-Length: 4\r\n");
	TEST_ERR(err);
	strcat(req[1], "body");
	err = opt_hdr_req(req[2], sizeof(req[2]), LIMIT + 1, "");
	TEST_ERR(err);

	/* incomplete: the blank line is missing */
	err = opt_hdr_req(req[3], sizeof(req[3]), LIMIT + 1, "");
	TEST_ERR(err);
	req[3][LIMIT + 1 - 2] = '\0';
	TEST_EQUALS(LIMIT - 1, strlen(req[3]));
	strcat(req[3], "aa");

	err = opt_srv_listen(&s, NULL);
	TEST_ERR(err);

	http_set_max_header_size(NULL, LIMIT);
	http_set_max_header_size(s.sock, LIMIT);

	for (i = 0; i < RE_ARRAY_SIZE(c); i++) {
		err = opt_cli_alloc(&c[i], &s.addr, req[i]);
		TEST_ERR(err);
	}

	opt_wait_for(c[0], strlen(opt_resp));
	opt_wait_for(c[1], strlen(opt_resp));
	opt_wait_for(c[2], 0);
	opt_wait_for(c[3], 0);

	TEST_ASSERT(opt_cli_got(c[0], 200));
	TEST_ASSERT(!c[0]->closed);
	TEST_ASSERT(opt_cli_got(c[1], 200));
	TEST_ASSERT(!c[1]->closed);
	TEST_ASSERT(opt_cli_got(c[2], 431));
	TEST_ASSERT(c[2]->closed);
	TEST_ASSERT(opt_cli_got(c[3], 431));
	TEST_ASSERT(c[3]->closed);
	TEST_EQUALS(2, s.n_req);

 out:
	for (i = 0; i < RE_ARRAY_SIZE(c); i++)
		mem_deref(c[i]);
	mem_deref(s.sock);

	return opt_oom(err);
}


/* After the filter's state changed, a re-check closes the connections it
 * refuses now and keeps the others, also when it runs in the request
 * handler of a connection it closes */
int test_http_server_recheck(void)
{
	struct opt_srv s;
	struct opt_cli *c1 = NULL, *c2 = NULL, *c3 = NULL;
	struct sa local;
	int err;

	err = opt_srv_listen(&s, NULL);
	TEST_ERR(err);

	http_set_conn_filter(s.sock, opt_filter);

	err = opt_cli_alloc(&c1, &s.addr, opt_get);
	TEST_ERR(err);
	err = opt_cli_alloc(&c2, &s.addr, opt_get);
	TEST_ERR(err);
	opt_wait_for(c1, strlen(opt_resp));
	opt_wait_for(c2, strlen(opt_resp));
	TEST_ASSERT(opt_cli_got(c1, 200));
	TEST_ASSERT(opt_cli_got(c2, 200));

	err = tcp_conn_local_get(c1->tc, &local);
	TEST_ERR(err);
	s.refuse_port = sa_port(&local);

	http_sock_recheck(NULL);
	http_sock_recheck(s.sock);
	TEST_EQUALS(4, s.n_filter);

	opt_wait_for(c1, 0);
	TEST_ASSERT(c1->closed);
	TEST_ASSERT(!c2->closed);

	err = opt_cli_send(c2, opt_get);
	TEST_ERR(err);
	opt_wait_for(c2, 2 * strlen(opt_resp));
	TEST_EQUALS(2 * strlen(opt_resp), c2->nrecv);

	/* c3's own request handler refuses c3 */
	err = opt_cli_alloc(&c3, &s.addr,
			    "GET /recheck HTTP/1.1\r\nHost: x\r\n\r\n");
	TEST_ERR(err);
	opt_wait_for(c3, 0);
	TEST_ASSERT(c3->closed);
	TEST_EQUALS(0, c3->nrecv);
	TEST_EQUALS(ENOTCONN, s.recheck_err);
	TEST_ASSERT(!c2->closed);
	TEST_EQUALS(4, s.n_req);

 out:
	mem_deref(c3);
	mem_deref(c2);
	mem_deref(c1);
	opt_srv_free(&s);

	return opt_oom(err);
}
