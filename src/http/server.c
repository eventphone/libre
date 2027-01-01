/**
 * @file http/server.c HTTP Server
 *
 * Copyright (C) 2011 Creytiv.com
 */

#include <string.h>
#include <re_types.h>
#include <re_mem.h>
#include <re_mbuf.h>
#include <re_sa.h>
#include <re_list.h>
#include <re_fmt.h>
#include <re_tmr.h>
#include <re_srtp.h>
#include <re_tcp.h>
#include <re_tls.h>
#include <re_msg.h>
#include <re_http.h>


enum {
	TIMEOUT_IDLE = 600000,
	TIMEOUT_INIT = 10000,
	BUFSIZE_MAX  = 1024 * 1024 * 1, /* 1 MB */
};

struct http_sock {
	struct list connl;
	struct tcp_sock *ts;
	struct tls *tls;
	http_req_h *reqh;
	https_verify_msg_h *verifyh;
	http_conn_filter_h *filterh;
	size_t max_body_size;
	size_t max_hdr_size;
	uint32_t max_conns;
	uint32_t max_peer_conns;
	uint32_t req_ms;
	uint32_t resp_ms;
	uint32_t idle_ms;
	void *arg;
};

struct http_conn {
	struct le le;
	struct tmr tmr;
	struct tmr rtmr;   /* response deadline */
	struct sa peer;
	struct http_sock *sock;
	struct tcp_conn *tc;
	struct tls_conn *sc;
	struct mbuf *mb;
	struct http_verify_msg_d *verify_msg_d;
	bool ka;           /* a request was read: kept alive       */
	unsigned pending;  /* requests waiting for their reply     */
	bool body;         /* headers read, body not complete      */
};


static void conn_close(struct http_conn *conn);


static void sock_destructor(void *arg)
{
	struct http_sock *sock = arg;
	struct le *le;

	for (le=sock->connl.head; le;) {

		struct http_conn *conn = le->data;

		le = le->next;

		conn_close(conn);
		mem_deref(conn);
	}

	mem_deref(sock->tls);
	mem_deref(sock->ts);
}


static void conn_destructor(void *arg)
{
	struct http_conn *conn = arg;

	list_unlink(&conn->le);
	tmr_cancel(&conn->tmr);
	tmr_cancel(&conn->rtmr);
	mem_deref(conn->verify_msg_d);
	mem_deref(conn->sc);
	mem_deref(conn->tc);
	mem_deref(conn->mb);
}


static void conn_close(struct http_conn *conn)
{
	list_unlink(&conn->le);
	tmr_cancel(&conn->tmr);
	tmr_cancel(&conn->rtmr);
	conn->verify_msg_d = mem_deref(conn->verify_msg_d);
	conn->sc = mem_deref(conn->sc);
	conn->tc = mem_deref(conn->tc);
	conn->sock = NULL;
}


static void timeout_handler(void *arg)
{
	struct http_conn *conn = arg;

	conn_close(conn);
	mem_deref(conn);
}


/* Start the connection timer, or stop it for 0 (no timeout) */
static void conn_tmr_start(struct http_conn *conn, uint32_t ms)
{
	if (ms)
		tmr_start(&conn->tmr, ms, timeout_handler, conn);
	else
		tmr_cancel(&conn->tmr);
}


/* The response deadline: what is still in the send queue has not been
 * handed to the TCP stack in time */
static void resp_timeout_handler(void *arg)
{
	struct http_conn *conn = arg;

	if (!tcp_conn_txqsz(conn->tc))
		return;

	conn_close(conn);
	mem_deref(conn);
}


/* Idle: kept alive, with no request in progress (none being read, none
 * waiting for its reply, no reply still in the send queue) */
static bool conn_idle(const struct http_conn *conn)
{
	return conn->tc && conn->ka && !conn->pending && !conn->mb &&
		!conn->verify_msg_d && !tcp_conn_txqsz(conn->tc);
}


/* Make room for a new connection under a limit of max, counting the
 * connections of peer (all of them for NULL): close those idle longest
 * (the list is in order of the last request) as needed. False if there
 * are too many busy connections. */
static bool sock_make_room(struct http_sock *sock, const struct sa *peer,
			   uint32_t max)
{
	struct le *le;
	uint32_t n = 0;

	LIST_FOREACH(&sock->connl, le) {
		const struct http_conn *conn = le->data;

		if (conn->tc &&
		    (!peer || sa_cmp(&conn->peer, peer, SA_ADDR)))
			++n;
	}

	for (le = sock->connl.head; le && n >= max;) {

		struct http_conn *conn = le->data;

		le = le->next;

		if (!conn_idle(conn) ||
		    (peer && !sa_cmp(&conn->peer, peer, SA_ADDR)))
			continue;

		conn_close(conn);
		mem_deref(conn);
		--n;
	}

	return n < max;
}


#ifdef HAVE_TLS1_3_POST_HANDSHAKE_AUTH
struct http_verify_msg_d {
	struct http_conn *conn;
	struct http_msg *msg;
	int err;
	int scode;
	const char *reason;
	struct tmr tmr;
};


static void verify_msg_destructor(void *arg)
{
	struct http_verify_msg_d *d = arg;
	tmr_cancel(&d->tmr);
	mem_deref(d->msg);
}


static void verify_cert_done(void *arg)
{
	struct http_verify_msg_d *d = arg;
	struct http_conn *conn = d->conn;

	/* The request handler may free the HTTP socket, which closes the
	 * connection: keep both until it is done */
	mem_ref(conn);
	conn->verify_msg_d = NULL;

	if (d->err)
		http_ereply(conn, d->scode, d->reason);
	else
		conn->sock->reqh(conn, d->msg, conn->sock->arg);

	mem_deref(d);
	mem_deref(conn);
}


static int http_verify_handler(int ok, void *arg)
{
	struct http_verify_msg_d *d = arg;

	if (ok) {
		d->err = 0;
	}
	else {
		d->err = EACCES;
		d->scode = 403;
		d->reason = "Forbidden";
	}

	tmr_start(&d->tmr, 1, verify_cert_done, d);
	return ok;
}


/* The caller keeps its reference to msg */
static enum re_https_verify_msg verify_msg(struct http_conn *conn,
	struct http_msg *msg)
{
	const unsigned pending = conn->pending;
	enum re_https_verify_msg res;
	struct http_verify_msg_d *d;

	if (!conn->sock)
		return HTTPS_MSG_IGNORE;
	else if (!conn->sock->verifyh)
		return HTTPS_MSG_OK;

	res = conn->sock->verifyh(conn, msg, conn->sock->arg);

	/* the handler freed the HTTP socket */
	if (!conn->sock)
		return HTTPS_MSG_IGNORE;

	/* no reply will come, unless the handler has sent one itself */
	if (res == HTTPS_MSG_IGNORE && conn->pending == pending)
		--conn->pending;

	/* Not safe yet: the request would be handled before the client has
	 * proven that it has the certificate's key, and http_verify_handler()
	 * can run after its argument is freed. Refused until both are solved;
	 * what follows is not reached. */
	if (res == HTTPS_MSG_REQUEST_CERT) {
		if (conn->pending == pending)
			(void)http_ereply(conn, 403, "Forbidden");

		return HTTPS_MSG_IGNORE;
	}

	if (res == HTTPS_MSG_REQUEST_CERT) {

		d = mem_zalloc(sizeof(*d), verify_msg_destructor);
		if (!d) {
			if (conn->pending == pending)
				--conn->pending;

			res = HTTPS_MSG_IGNORE;
			goto out;
		}

		d->conn = conn;
		d->err = ETIMEDOUT;
		d->scode = 408;
		d->reason = "Request Timeout";
		d->msg = mem_ref(msg);

		mem_deref(conn->verify_msg_d);
		conn->verify_msg_d = d;
		if (conn->sock->idle_ms)
			tmr_start(&d->tmr, conn->sock->idle_ms,
				  verify_cert_done, d);

		int err = tls_set_verify_client_handler(http_conn_tls(conn),
			-1, http_verify_handler, d);
		if (err) {
			res = HTTPS_MSG_IGNORE;
			goto out;
		}

		err = tls_verify_client_post_handshake(
				http_conn_tls(conn));
		if (err) {
			res = HTTPS_MSG_IGNORE;
			goto out;
		}
	}

out:
	return res;
}
#endif


/* 431, and the connection closes */
static int hdr_too_large(struct http_conn *conn)
{
	(void)http_reply(conn, 431, "Request Header Fields Too Large",
			 "Connection: close\r\n"
			 "Content-Length: 0\r\n"
			 "\r\n");

	return EOVERFLOW;
}


static void recv_handler(struct mbuf *mb, void *arg)
{
	struct http_conn *conn = arg;
	int err = 0;

	if (conn->mb) {

		const size_t len = mbuf_get_left(mb), pos = conn->mb->pos;

		if ((mbuf_get_left(conn->mb) + len) >
		    conn->sock->max_body_size) {
			err = EOVERFLOW;
			goto out;
		}

		conn->mb->pos = conn->mb->end;

		err = mbuf_write_mem(conn->mb, mbuf_buf(mb), len);
		if (err)
			goto out;

		conn->mb->pos = pos;
	}
	else {
		conn->mb = mem_ref(mb);

		/* the first octet of a later request */
		if (conn->ka)
			conn_tmr_start(conn, conn->sock->req_ms);
	}

	while (conn->mb) {
		size_t end, pos = conn->mb->pos;
		struct http_msg *msg;

		err = http_msg_decode(&msg, conn->mb, true);
		if (err) {
			if (err == ENODATA) {
				conn->mb->pos = pos;

				/* the headers can't fit any more */
				if (conn->sock->max_hdr_size &&
				    mbuf_get_left(conn->mb) >=
				    conn->sock->max_hdr_size) {
					err = hdr_too_large(conn);
					goto out;
				}

				err = 0;
				break;
			}

			goto out;
		}

		if (conn->sock->max_hdr_size &&
		    conn->mb->pos - pos > conn->sock->max_hdr_size) {
			mem_deref(msg);
			err = hdr_too_large(conn);
			goto out;
		}

		/* Request bodies are read by Content-Length only. A request
		 * with Transfer-Encoding cannot be read: taken as having no
		 * body, its body would become the next request (request
		 * smuggling). 501, and the connection closes (RFC 9112,
		 * 6.1). */
		if (http_msg_hdr(msg, HTTP_HDR_TRANSFER_ENCODING)) {
			mem_deref(msg);
			(void)http_reply(conn, 501, "Not Implemented",
					 "Connection: close\r\n"
					 "Content-Length: 0\r\n"
					 "\r\n");
			err = ENOTSUP;
			goto out;
		}

		if (mbuf_get_left(conn->mb) < msg->clen) {
			conn->mb->pos = pos;
			mem_deref(msg);

			/* the body, as before: the first request's within
			 * the timeout from the accept, a later one's within
			 * idle_ms from the end of its headers */
			if (!conn->body) {
				conn->body = true;
				if (conn->ka)
					conn_tmr_start(conn,
						       conn->sock->idle_ms);
			}

			break;
		}

		mem_deref(msg->mb);
		msg->mb = mem_ref(msg->_mb);

		mb = conn->mb;

		end     = mb->end;
		mb->end = mb->pos + msg->clen;

		if (end > mb->end) {
			struct mbuf *mbn = mbuf_alloc(end - mb->end);
			if (!mbn) {
				mem_deref(msg);
				err = ENOMEM;
				goto out;
			}

			(void)mbuf_write_mem(mbn, mb->buf + mb->end,
					     end - mb->end);
			mbn->pos = 0;

			mem_deref(conn->mb);
			conn->mb = mbn;
		}
		else {
			conn->mb = mem_deref(conn->mb);
		}

		/* the list stays in order of the last request */
		list_unlink(&conn->le);
		list_append(&conn->sock->connl, &conn->le, conn);
		conn->ka = true;
		++conn->pending;
		conn->body = false;

		/* The handlers may free the HTTP socket: that closes the
		 * connection and drops the socket's reference to it */
		mem_ref(conn);

#ifdef HAVE_TLS1_3_POST_HANDSHAKE_AUTH
		if (verify_msg(conn, msg) == HTTPS_MSG_OK)
			conn->sock->reqh(conn, msg, conn->sock->arg);
#else
		conn->sock->reqh(conn, msg, conn->sock->arg);
#endif
		mem_deref(msg);

		if (!conn->sock) {
			mem_deref(conn);
			return;
		}

		mem_deref(conn);

		if (!conn->tc) {
			err = ENOTCONN;
			goto out;
		}

		/* req_ms if the next request has begun */
		conn_tmr_start(conn, conn->mb ? conn->sock->req_ms :
			       conn->sock->idle_ms);
	}

 out:
	if (err) {
		conn_close(conn);
		mem_deref(conn);
	}
}


static void close_handler(int err, void *arg)
{
	struct http_conn *conn = arg;
	(void)err;

	conn_close(conn);
	mem_deref(conn);
}


static void connect_handler(const struct sa *peer, void *arg)
{
	struct http_sock *sock = arg;
	struct http_conn *conn;
	struct sa addr = *peer;
	int err;

	/* an IPv4 client of a dual-stack listener: its IPv4 address */
	if (sa_af(&addr) == AF_INET6 &&
	    IN6_IS_ADDR_V4MAPPED(&addr.u.in6.sin6_addr)) {
		uint32_t a;

		memcpy(&a, &addr.u.in6.sin6_addr.s6_addr[12], 4);
		sa_set_in(&addr, ntohl(a), sa_port(peer));
	}

	if (sock->filterh && !sock->filterh(&addr, sock->arg)) {
		tcp_reject(sock->ts);
		return;
	}

	if (sock->max_peer_conns &&
	    !sock_make_room(sock, &addr, sock->max_peer_conns)) {
		tcp_reject(sock->ts);
		return;
	}

	if (sock->max_conns &&
	    !sock_make_room(sock, NULL, sock->max_conns)) {
		tcp_reject(sock->ts);
		return;
	}

	conn = mem_zalloc(sizeof(*conn), conn_destructor);
	if (!conn) {
		err = ENOMEM;
		goto out;
	}

	list_append(&sock->connl, &conn->le, conn);
	conn->peer = addr;
	conn->sock = sock;

	err = tcp_accept(&conn->tc, sock->ts, NULL, recv_handler,
			 close_handler, conn);
	if (err)
		goto out;

#ifdef USE_TLS
	if (sock->tls) {
		err = tls_start_tcp(&conn->sc, sock->tls, conn->tc, 0);
		if (err)
			goto out;
	}
#endif

	conn_tmr_start(conn, sock->req_ms);

 out:
	if (err) {
		mem_deref(conn);
		tcp_reject(sock->ts);
	}
}


/**
 * Create an HTTP socket from file descriptor
 *
 * @param sockp Pointer to returned HTTP Socket
 * @param fd    File descriptor
 * @param reqh  Request handler
 * @param arg   Handler argument
 *
 * @return 0 if success, otherwise errorcode
 */
int http_listen_fd(struct http_sock **sockp, re_sock_t fd, http_req_h *reqh,
		   void *arg)
{
	struct http_sock *sock;
	int err;

	if (!sockp || fd == RE_BAD_SOCK || !reqh)
		return EINVAL;

	sock = mem_zalloc(sizeof(*sock), sock_destructor);
	if (!sock)
		return ENOMEM;

	err = tcp_sock_alloc_fd(&sock->ts, fd, connect_handler, sock);
	if (err)
		goto out;

	sock->reqh = reqh;
	sock->arg  = arg;
	sock->max_body_size = BUFSIZE_MAX;
	sock->req_ms  = TIMEOUT_INIT;
	sock->idle_ms = TIMEOUT_IDLE;

out:
	if (err)
		mem_deref(sock);
	else
		*sockp = sock;

	return err;
}


/**
 * Create an HTTP socket
 *
 * @param sockp Pointer to returned HTTP Socket
 * @param laddr Network address to listen on
 * @param reqh  Request handler
 * @param arg   Handler argument
 *
 * @return 0 if success, otherwise errorcode
 */
int http_listen(struct http_sock **sockp, const struct sa *laddr,
		http_req_h *reqh, void *arg)
{
	struct http_sock *sock;
	int err;

	if (!sockp || !laddr || !reqh)
		return EINVAL;

	sock = mem_zalloc(sizeof(*sock), sock_destructor);
	if (!sock)
		return ENOMEM;

	err = tcp_listen(&sock->ts, laddr, connect_handler, sock);
	if (err)
		goto out;

	sock->reqh = reqh;
	sock->arg  = arg;
	sock->max_body_size = BUFSIZE_MAX;
	sock->req_ms  = TIMEOUT_INIT;
	sock->idle_ms = TIMEOUT_IDLE;

 out:
	if (err)
		mem_deref(sock);
	else
		*sockp = sock;

	return err;
}


/**
 * Create an HTTP secure socket
 *
 * @param sockp Pointer to returned HTTP Socket
 * @param laddr Network address to listen on
 * @param cert  File path of TLS certificate
 * @param reqh  Request handler
 * @param arg   Handler argument
 *
 * @return 0 if success, otherwise errorcode
 */
int https_listen(struct http_sock **sockp, const struct sa *laddr,
		 const char *cert, http_req_h *reqh, void *arg)
{
	struct http_sock *sock;
	int err;

	if (!sockp || !laddr || !cert || !reqh)
		return EINVAL;

	err = http_listen(&sock, laddr, reqh, arg);
	if (err)
		return err;

#ifdef USE_TLS
	err = tls_alloc(&sock->tls, TLS_METHOD_TLS, cert, NULL);
#else
	err = EPROTONOSUPPORT;
#endif
	if (err)
		goto out;

 out:
	if (err)
		mem_deref(sock);
	else
		*sockp = sock;

	return err;
}


/**
 * Set verify http msg handler. (Needs TLS v1.3 post-handshake auth)
 *
 * This handler allows to decide whether e.g. a certificate
 * should be requested from the client or not.
 * E.g. This decision can done based on the http path contained in
 * struct http_msg.
 *
 * A certificate is not requested for now: a request for which the handler
 * returns HTTPS_MSG_REQUEST_CERT gets 403 Forbidden, or no reply at all if
 * the handler has sent one on this connection itself.
 *
 * @param sock 		HTTP socket
 * @param verifyh 	Verify handler called before the https request
 *                      handler is called to return a http response
 *                      to the client.
 *
 * @return 0 if success, otherwise errorcode
 */
int  https_set_verify_msgh(struct http_sock *sock,
	https_verify_msg_h *verifyh)
{
#ifdef HAVE_TLS1_3_POST_HANDSHAKE_AUTH
	if (!sock || !verifyh)
		return EINVAL;


	sock->verifyh = verifyh;
	return 0;
#else
	(void)sock;
	(void)verifyh;
	return ENOTSUP;
#endif
}


/**
 * Set Request buffer size limit
 *
 * @param sock  HTTP socket
 * @param limit New limit in bytes
 */
void http_set_max_body_size(struct http_sock *sock, size_t limit)
{
	if (!sock)
		return;

	sock->max_body_size = limit;
}


/**
 * Set a peer filter on an HTTP socket
 *
 * The filter is called with the peer address of each new connection,
 * before it is accepted and before any TLS state exists. If it returns
 * false, the connection is closed at once: there is no TLS handshake and
 * no request handler call. The handler argument is the socket's own.
 * An IPv4 client of a dual-stack (IPv6) listener is passed as AF_INET,
 * not as an IPv4-mapped IPv6 address; http_conn_peer() gives the same.
 *
 * A filter whose answer depends on state that changes (such as the
 * local subnet after a network change) needs http_sock_recheck() after
 * each change, to close the open connections it refuses now.
 *
 * The filter must not free the HTTP socket. Request and verify handlers
 * may.
 *
 * @param sock    HTTP socket
 * @param filterh Filter handler, NULL for none (the default)
 */
void http_set_conn_filter(struct http_sock *sock, http_conn_filter_h *filterh)
{
	if (!sock)
		return;

	sock->filterh = filterh;
}


/**
 * Set the maximum number of open connections of an HTTP socket
 *
 * A new connection (one the filter, if any, let pass) that arrives while
 * `n` connections are open takes the place of the connection idle
 * longest: kept alive after a request, with no request being read, none
 * waiting for its reply (sent with http_reply(), http_creply() or
 * http_ereply()) and no reply left in the send queue. Only if all `n`
 * are busy (a new connection before its first request counts as busy) is
 * the new one closed. The idle eviction keeps `n` idle
 * keep-alive connections from locking out every other client. Busy
 * connections still can: any peer the filter lets pass can open `n`
 * connections and send nothing (see http_set_max_peer_conns()).
 *
 * After a reply, a connection on which the application goes on writing
 * itself through http_conn_tcp() (long polling, server-sent events)
 * counts as idle and may be closed for a new one. Pipelined requests
 * with replies still to come are closed by the timeouts as well. An
 * application that keeps a connection beyond its request handler holds
 * a reference (mem_ref()) to it, and one that streams this way does not
 * use a limit. Connections handed over after a WebSocket upgrade don't
 * count. Lowering the limit while connections are open can close idle
 * ones and still refuse the new connection.
 *
 * @param sock HTTP socket
 * @param n    Maximum number of connections, 0 for no limit (the default)
 */
void http_set_max_conns(struct http_sock *sock, uint32_t n)
{
	if (!sock)
		return;

	sock->max_conns = n;
}


/**
 * Set the maximum number of open connections per peer of an HTTP socket
 *
 * As http_set_max_conns(), but counting only the connections from the
 * new connection's peer address (the port does not count; an IPv4 client
 * of a dual-stack listener counts by its IPv4 address): its idle
 * connections make room, and only if all `n` are busy is the new one
 * closed. This check comes first, so a peer at its limit never closes
 * the connections of other peers. It stops one address from taking all
 * connections of http_set_max_conns(); a host that uses many addresses
 * (IPv6 privacy addresses, for example) gets `n` for each. So a host
 * with max_conns / n addresses can still fill every place with silent
 * connections: the limit raises the cost of that, it doesn't prevent it.
 *
 * @param sock HTTP socket
 * @param n    Maximum number of connections per peer address, 0 for no
 *             limit (the default)
 */
void http_set_max_peer_conns(struct http_sock *sock, uint32_t n)
{
	if (!sock)
		return;

	sock->max_peer_conns = n;
}


/**
 * Set the request header size limit of an HTTP socket
 *
 * A request whose headers, from the first octet of the request line
 * through the blank line, take more than `limit` octets gets 431 Request
 * Header Fields Too Large, and the connection is closed. Incomplete
 * headers are refused as soon as they hold `limit` octets. The
 * connection is closed right after the reply, so a client still sending
 * may get a TCP reset instead of the 431.
 *
 * @param sock  HTTP socket
 * @param limit Limit in octets, 0 for none (the default: the request
 *              buffer limit of http_set_max_body_size() applies)
 */
void http_set_max_header_size(struct http_sock *sock, size_t limit)
{
	if (!sock)
		return;

	sock->max_hdr_size = limit;
}


/**
 * Run the peer filter again on every open connection of an HTTP socket
 *
 * Connections the filter refuses now are closed: their TCP and TLS
 * connections at once, the rest from the main loop, so this may be
 * called from a request handler, also of a connection it closes.
 *
 * @param sock HTTP socket
 */
void http_sock_recheck(struct http_sock *sock)
{
	struct le *le;

	if (!sock || !sock->filterh)
		return;

	for (le = sock->connl.head; le;) {

		struct http_conn *conn = le->data;

		le = le->next;

		if (!conn->tc || sock->filterh(&conn->peer, sock->arg))
			continue;

		http_conn_close(conn);
		tmr_start(&conn->tmr, 0, timeout_handler, conn);
	}
}


/**
 * Set the timeouts of an HTTP socket
 *
 * - req_ms runs from the accept (the TLS handshake included) to the end
 *   of the first request's headers, and from the first octet of each
 *   later request on a kept-alive connection to the end of its headers.
 *   Octets trickling in don't restart it. As before, the body of the
 *   first request must arrive within req_ms of the accept too; a later
 *   request's body has idle_ms from the end of its headers. On HTTPS,
 *   the first octet of a later request is the first one decrypted: a
 *   peer that trickles a TLS record keeps the connection on idle_ms,
 *   and the connection counts as idle for http_set_max_conns().
 * - resp_ms runs from the first octet of a response sent with
 *   http_reply(), http_creply() or http_ereply() to the last one handed
 *   to the TCP stack: a peer that reads so slowly that the response is
 *   still in the connection's send queue then is closed. What the
 *   kernel's socket buffer holds counts as handed over, so a response
 *   that fits into it is never late. Output written with tcp_send() on
 *   http_conn_tcp() starts no deadline; with several responses in the
 *   send queue at once, the deadline runs from the first of them.
 * - idle_ms closes a kept-alive connection with no request in progress.
 *   It also limits a client certificate request and is the timeout that
 *   http_conn_reset_timeout() starts.
 *
 * 0 means no timeout. The values apply from the next start of a timer.
 * With idle_ms 0, a connection waiting for a client certificate holds
 * its place until the client answers; with req_ms and idle_ms both 0,
 * a connection the application closes outside a request handler is
 * freed only with the socket.
 *
 * @param sock    HTTP socket
 * @param req_ms  Request header timeout in [ms] (default 10000)
 * @param resp_ms Response deadline in [ms] (default 0, none)
 * @param idle_ms Idle timeout in [ms] (default 600000)
 */
void http_set_timeouts(struct http_sock *sock, uint32_t req_ms,
		       uint32_t resp_ms, uint32_t idle_ms)
{
	if (!sock)
		return;

	sock->req_ms  = req_ms;
	sock->resp_ms = resp_ms;
	sock->idle_ms = idle_ms;
}


/**
 * Get the TCP socket of an HTTP socket
 *
 * @param sock HTTP socket
 *
 * @return TCP socket
 */
struct tcp_sock *http_sock_tcp(struct http_sock *sock)
{
	return sock ? sock->ts : NULL;
}


/**
 * Get the TLS struct of an HTTP sock
 *
 * @param sock HTTP socket
 *
 * @return TLS struct
 */
struct tls *http_sock_tls(const struct http_sock *sock)
{
	return sock ? sock->tls : NULL;
}


/**
 * Get the peer address of an HTTP connection
 *
 * @param conn HTTP connection
 *
 * @return Peer address
 */
const struct sa *http_conn_peer(const struct http_conn *conn)
{
	return conn ? &conn->peer : NULL;
}


/**
 * Get the TCP connection of an HTTP connection
 *
 * @param conn HTTP connection
 *
 * @return TCP connection
 */
struct tcp_conn *http_conn_tcp(struct http_conn *conn)
{
	return conn ? conn->tc : NULL;
}


/**
 * Get the TLS connection of an HTTP connection
 *
 * @param conn HTTP connection
 *
 * @return TLS connection
 */
struct tls_conn *http_conn_tls(struct http_conn *conn)
{
	return conn ? conn->sc : NULL;
}


/**
 * Reset IDLE Timeout of an HTTP Connection
 *
 * Restarts idle_ms (see http_set_timeouts()); no-op on a closed one.
 *
 * @param conn HTTP connection
 */
void http_conn_reset_timeout(struct http_conn *conn)
{
	if (!conn || !conn->tc)
		return;

	conn_tmr_start(conn, conn->sock->idle_ms);
}


/**
 * Close the HTTP connection
 *
 * @param conn HTTP connection
 */
void http_conn_close(struct http_conn *conn)
{
	if (!conn)
		return;

	conn->sc = mem_deref(conn->sc);
	conn->tc = mem_deref(conn->tc);
}


static int http_vreply(struct http_conn *conn, uint16_t scode,
		       const char *reason, const char *fmt, va_list ap)
{
	struct mbuf *mb;
	bool sent;
	int err;

	if (!conn || !scode || !reason)
		return EINVAL;

	if (!conn->tc)
		return ENOTCONN;

	/* all earlier responses were handed over */
	sent = !tcp_conn_txqsz(conn->tc);

	mb = mbuf_alloc(8192);
	if (!mb)
		return ENOMEM;

	err = mbuf_printf(mb, "HTTP/1.1 %u %s\r\n", scode, reason);
	if (fmt)
		err |= mbuf_vprintf(mb, fmt, ap);
	else
		err |= mbuf_write_str(mb, "Content-Length: 0\r\n\r\n");
	if (err)
		goto out;

	mb->pos = 0;

	/* answered, even if the send fails */
	if (conn->pending)
		--conn->pending;

	err = tcp_send(conn->tc, mb);
	if (err)
		goto out;

	if (conn->sock->resp_ms && tcp_conn_txqsz(conn->tc) &&
	    (sent || !tmr_isrunning(&conn->rtmr)))
		tmr_start(&conn->rtmr, conn->sock->resp_ms,
			  resp_timeout_handler, conn);

 out:
	mem_deref(mb);

	return err;
}


/**
 * Send an HTTP response
 *
 * @param conn   HTTP connection
 * @param scode  Response status code
 * @param reason Response reason phrase
 * @param fmt    Formatted HTTP message
 *
 * @return 0 if success, otherwise errorcode
 */
int http_reply(struct http_conn *conn, uint16_t scode, const char *reason,
	       const char *fmt, ...)
{
	va_list ap;
	int err;

	va_start(ap, fmt);
	err = http_vreply(conn, scode, reason, fmt, ap);
	va_end(ap);

	return err;
}


/**
 * Send an HTTP response with content formatting
 *
 * @param conn   HTTP connection
 * @param scode  Response status code
 * @param reason Response reason phrase
 * @param ctype  Content type
 * @param fmt    Formatted HTTP content
 *
 * @return 0 if success, otherwise errorcode
 */
int http_creply(struct http_conn *conn, uint16_t scode, const char *reason,
		const char *ctype, const char *fmt, ...)
{
	struct mbuf *mb;
	va_list ap;
	int err;

	if (!ctype || !fmt)
		return EINVAL;

	mb = mbuf_alloc(8192);
	if (!mb)
		return ENOMEM;

	va_start(ap, fmt);
	err = mbuf_vprintf(mb, fmt, ap);
	va_end(ap);
	if (err)
		goto out;

	err = http_reply(conn, scode, reason,
			 "Content-Type: %s\r\n"
			 "Content-Length: %zu\r\n"
			 "\r\n"
			 "%b",
			 ctype,
			 mb->end,
			 mb->buf, mb->end);
	if (err)
		goto out;

 out:
	mem_deref(mb);

	return err;
}


/**
 * Send an HTTP error response
 *
 * @param conn   HTTP connection
 * @param scode  Response status code
 * @param reason Response reason phrase
 *
 * @return 0 if success, otherwise errorcode
 */
int http_ereply(struct http_conn *conn, uint16_t scode, const char *reason)
{
	return http_creply(conn, scode, reason, "text/html",
			   "<!DOCTYPE html>\n"
			   "<html>\n"
			   "<head><title>%u %s</title></head>\n"
			   "<body><h2>%u %s</h2></body>\n"
			   "</html>\n",
			   scode, reason,
			   scode, reason);
}
