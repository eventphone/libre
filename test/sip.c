/**
 * @file sip.c SIP Testcode
 *
 * Copyright (C) 2010 Creytiv.com
 */
#include <string.h>
#include <re.h>
#include "test.h"


#define DEBUG_MODULE "siptest"
#define DEBUG_LEVEL 5
#include <re_dbg.h>


static int sip_addr_encode(const struct sip_addr *addr, struct mbuf *mb)
{
	bool anglebr = addr->dname.p || addr->uri.params.p;
	int err;

	if (addr->dname.p) {
		err = mbuf_printf(mb, "\"%r\" ", &addr->dname);
		if (err)
			return err;
	}

	if (anglebr) {
		err = mbuf_write_u8(mb, '<');
		if (err)
			return err;
	}

	err = mbuf_printf(mb, "%H", uri_encode, &addr->uri);
	if (err)
		return err;

	if (anglebr) {
		err = mbuf_write_u8(mb, '>');
		if (err)
			return err;
	}

	if (addr->params.p) {
		err = mbuf_write_pl(mb, &addr->params);
		if (err)
			return err;
	}

	return 0;
}


int test_sip_addr(void)
{
	const char *addrv[] = {

		/* With Display name */
		"\"Agmund Bolt\" <sip:agmund@bolt.com:5060;lr;user=phone>",
		"\"Agmund Bolt\" <sip:agmund@bolt.com:5060;user=phone>",
		"\"Agmund Bolt\" <sip:agmund@bolt.com:5060>",
		"\"Agmund Bolt\" <sip:agmund@bolt.com>",
		"\"Agmund Bolt\" <sip:bolt.com:5060>",
		"\"Agmund Bolt\" <sip:bolt.com>",

		"<sip:user@host:5060;transport=udp>",
		"<sip:user@host:5060>",
		"<sip:host:5060>",
		"<sip:host>",
		"<sip:user@81.187.91.2:28481>",
		"<sip:user@81.187.91.2:28481>",
		"<sip:81.187.91.2:28481>",
		"<sips:81.187.91.2:28481>",

		/* RFC 3261 */
		"<sip:alice@atlanta.com>",
		"<sips:alice@atlanta.co"
		  "?subject=project%20x&priority=urgent>",
		"<sips:1212@gateway.com>",
		"<sip:alice@192.0.2.4>",
		"<sip:atlanta.com;method=REGISTER?to=alice%40atlanta.com>",
		"<sip:alice;day=tuesday@atlanta.com>",

		/* With address parameters */
		"\"Agmund Bolt\" <sip:agmund@bolt.com:5060;lr;user=phone>"
		    ";tag=foo123",
		"\"Agmund Bolt\" <sip:agmund@bolt.com:5060;lr;user=phone>"
		   ";tag=foo123;bar=9d7j3",

		/* RFC 5118 - SIP Torture Test Messages for IPv6 */
		"\"Caller\" <sip:caller@[2001:db8::1]>",
		"\"Caller\" <sip:caller@[2001:db8::1]:5080>",

		/* gruu */
		"\"hei\" <sip:alfred1@10.0.0.4:32829;keepalive=crlf>"
		";expires=3845"
		";gruu=\"sip:alfred1@devel.sip.su.se"
		";opaque=t49sgjnwu8;gruu\""
		";+sip.instance="
		"\"<urn:uuid:6B3639EB-77A3-4882-97F7-A357A1F1B4D0>\""
		";reg-id=1",
	};
	struct sip_addr addr;
	struct mbuf mb;
	int err = EINVAL;
	size_t i;

	mbuf_init(&mb);

	for (i=0; i<RE_ARRAY_SIZE(addrv); i++) {
		struct pl pl, pl2;

		pl_set_str(&pl, addrv[i]);

		/* Decode */
		err = sip_addr_decode(&addr, &pl);
		if (err) {
			DEBUG_WARNING("sip_addr: test %u: sip_addr_decode()"
				      " failed (%s) (%m)\n",
				      i, addrv[i], err);
			goto out;
		}

		DEBUG_INFO("addr: dname=(%r) uri=(%r@%r) params=(%r)\n",
			   &addr.dname, &addr.uri.user, &addr.uri.host,
			   &addr.params);

		/* Encode */
		mbuf_reset(&mb);
		err = sip_addr_encode(&addr, &mb);
		if (err) {
			DEBUG_INFO("sip_addr: sip_addr_encode failed (%m)\n",
				   err);
			goto out;
		}

		/* Compare */
		pl2.p = (const char *)mb.buf;
		pl2.l = mb.end;
		err = pl_cmp(&pl2, &pl);
		if (err) {
			DEBUG_WARNING("%u: sip addr cmp: ref='%r' gen='%r'\n",
				      i, &pl, &pl2);
			goto out;
		}
	}

	err = 0;

 out:
	mbuf_reset(&mb);
	return err;
}


int test_sip_via(void)
{
	struct {
		enum sip_transp tp;
		const char *host;
		uint16_t port;
		const char *branch;
	} testv[] = {
		{SIP_TRANSP_UDP, "1.2.3.4",         1234, "z9ghkdkasd"},
		{SIP_TRANSP_TCP, "123.123.123.123", 0,    "b0ajsd01abcdef918"},
		{SIP_TRANSP_TCP, "myhost.com",      0,    "b0ajsd01ab2838475"},
		{SIP_TRANSP_TCP, "fe80::215:58ff:fe2d:90ab", 5060,
		 "b0ajs01cde38475"},
		{SIP_TRANSP_TLS, "fe80::215:58ff:fe2d:90ab", 0, "47daasd5"}
	};
	struct sip_msg *msg = NULL;
	struct mbuf *mb;
	int err = EINVAL;
	size_t i;

	mb = mbuf_alloc(1024);
	if (!mb) {
		err = ENOMEM;
		goto out;
	}

	for (i=0; i<RE_ARRAY_SIZE(testv); i++) {
		bool ipaddr;
		struct sa addr;

		mbuf_rewind(mb);

		/* Encode message */
		err = mbuf_printf(mb,
				  "BYE sip:foo SIP/2.0\r\n"
				  "Via : SIP / 2.0 / %s ",
				  sip_transp_name(testv[i].tp));
		if (err)
			goto out;

		ipaddr = !sa_set_str(&addr, testv[i].host, testv[i].port);

		if (ipaddr && AF_INET6 == sa_af(&addr))
			err = mbuf_printf(mb, "[%s]", testv[i].host);
		else
			err = mbuf_printf(mb, "%s", testv[i].host);
		if (err)
			goto out;

		if (testv[i].port)
			err = mbuf_printf(mb, ":%u", testv[i].port);
		err |= mbuf_printf(mb, ";branch=%s\r\n\r\n",
				   testv[i].branch);
		if (err)
			goto out;

		mbuf_set_pos(mb, 0);

		/* Decode message */

		err = sip_msg_decode(&msg, mb);
		if (err) {
			goto out;
		}

		/* Compare */

		if (msg->via.tp != testv[i].tp) {
			DEBUG_WARNING("%u: via transp: '%s' != '%s'\n",
				      i, sip_transp_name(msg->via.tp),
				      sip_transp_name(testv[i].tp));
			goto out;
		}

		/* Numeric IP address */
		if (ipaddr) {
			if (!sa_cmp(&msg->via.addr, &addr, SA_ALL)) {
				DEBUG_WARNING("%u: via addr: addr=%J\n",
					      i, &msg->via.addr);
				err = EINVAL;
				goto out;
			}
		}
		else {
			err = pl_strcmp(&msg->via.sentby, testv[i].host);
			if (err) {
				DEBUG_WARNING("%u: via uri: sentby='%r'\n",
					      i, &msg->via.sentby);
				goto out;
			}

			if (sa_port(&msg->via.addr) != testv[i].port) {
				DEBUG_WARNING("%u: via: port mismatch (%u)\n",
					      i, sa_port(&msg->via.addr));
				err = EINVAL;
				goto out;
			}
		}

		err = pl_strcmp(&msg->via.branch, testv[i].branch);
		if (err) {
			DEBUG_WARNING("%u: via branch: '%r' != '%s'\n",
				      i, &msg->via.branch, testv[i].branch);
			goto out;
		}

		msg = mem_deref(msg);
	}

	err = 0;
 out:
	mem_deref(mb);
	mem_deref(msg);
	return err;
}


struct apply {
	uint32_t n;
	int err;
};


static bool apply_handler(const struct sip_hdr *hdr, const struct sip_msg *msg,
			  void *arg)
{
	const char *ref = "SIP/2.0/UDP 123.45.67.89:12345;branch=z9hG4bK123";
	struct apply *apply = arg;

	(void)msg;
	(void)arg;

	if (hdr->id != SIP_HDR_VIA) {
		apply->err = EINVAL;
		return true;
	}

	apply->err = pl_strcmp(&hdr->val, ref);
	if (apply->err) {
		return true;
	}

	++apply->n;

	return false;
}


int test_sip_apply(void)
{
	struct {
		uint32_t n;
		const char *msg;
	} testv[] = {
		{0,
		 "Tull: tull\r\n"},
		{1,
		 "Via: SIP/2.0/UDP 123.45.67.89:12345"
		 ";branch=z9hG4bK123\r\n"},
		{1,
		 "Via:   SIP/2.0/UDP 123.45.67.89:12345"
		 ";branch=z9hG4bK123\r\n"},
		{2,
		 "Via: SIP/2.0/UDP 123.45.67.89:12345"
		 ";branch=z9hG4bK123\r\n"
		 "Via: SIP/2.0/UDP 123.45.67.89:12345"
		 ";branch=z9hG4bK123\r\n"
		},
		{2,
		 "Via: SIP/2.0/UDP 123.45.67.89:12345;branch=z9hG4bK123,"
		 " SIP/2.0/UDP 123.45.67.89:12345;branch=z9hG4bK123\r\n"
		},
		{2,
		 "v: SIP/2.0/UDP 123.45.67.89:12345;branch=z9hG4bK123,"
		 " SIP/2.0/UDP 123.45.67.89:12345;branch=z9hG4bK123\r\n"
		},
		{2,
		 "v: SIP/2.0/UDP 123.45.67.89:12345;branch=z9hG4bK123"
		 ",SIP/2.0/UDP 123.45.67.89:12345;branch=z9hG4bK123\r\n"
		},
		{3,
		 "Via: SIP/2.0/UDP 123.45.67.89:12345"
		 ";branch=z9hG4bK123\r\n"
		 "v: SIP/2.0/UDP 123.45.67.89:12345;branch=z9hG4bK123\r\n"
		 "Via: SIP/2.0/UDP 123.45.67.89:12345"
		 ";branch=z9hG4bK123\r\n"
		},
		{3,
		 "Via: SIP/2.0/UDP 123.45.67.89:12345"
		 ";branch=z9hG4bK123\r\n"
		 "Tull: tull\r\n"
		 "v: SIP/2.0/UDP 123.45.67.89:12345;branch=z9hG4bK123\r\n"
		 "Via: SIP/2.0/UDP 123.45.67.89:12345"
		 ";branch=z9hG4bK123\r\n"
		},
	};
	struct sip_msg *msg = NULL;
	struct mbuf *mb;
	int err = 0;
	size_t i;

	mb = mbuf_alloc(1024);
	if (!mb) {
		err = ENOMEM;
		goto out;
	}

	for (i=0; i<RE_ARRAY_SIZE(testv); i++) {

		struct apply apply;

		memset(&apply, 0, sizeof(apply));

		mbuf_rewind(mb);
		err = mbuf_printf(mb, "OPTIONS sip:213.175.63.232:56102"
				  ";transport=TCP;dstip=212.13.202.25"
				  ";dstport=5060 SIP/2.0\r\n%s\r\n",
				  testv[i].msg);
		if (err)
			goto out;
		mbuf_set_pos(mb, 0);

		err = sip_msg_decode(&msg, mb);
		if (err) {
			goto out;
		}

		apply.n = 0;
		if (sip_msg_hdr_apply(msg, true, SIP_HDR_VIA,
				      apply_handler, &apply)) {
			err = apply.err;
			goto out;
		}

		if (apply.n != testv[i].n) {
			DEBUG_WARNING("%u: apply: expected"
				      " %u headers, got %u\n",
				      i, testv[i].n, apply.n);
			err = EINVAL;
			goto out;
		}
		if (err) {
			DEBUG_WARNING("%u: apply: header cmp failed (%m)\n",
				      i, err);
			goto out;
		}

		msg = mem_deref(msg);
	}

	err = 0;
 out:
	mem_deref(mb);
	mem_deref(msg);
	return err;
}


int test_sip_param(void)
{
	static const struct {
		const char *str;
		const char *exist;  /* param exist */
		const char *nexist; /* param not exist */
		const char *val;    /* expected value, if any */
	} testv[] = {
		{
			" ; rport ",
			"rport",
			"port",
			NULL,
		},
		{
			" ; branch = 123 ",
			"branch",
			"bra",
			"123",
		},
		{
			" ; expires = 3600 ; reg-id = 1 ",
			"expires",
			"xpires",
			"3600",
		},
		{
			" ; expires = 3600 ; reg-id = 1 ",
			"reg-id",
			"regid",
			"1",
		},
		{
			" ; gruu = \"sip:alfred1@devel.sip.su.se"
			    ";opaque=t49sgjnwu8;gruu\"; foo",
			"gruu",
			"ruu",
			"sip:alfred1@devel.sip.su.se"
			   ";opaque=t49sgjnwu8;gruu",
		},
	};

	int err = EINVAL;
	size_t i;

	for (i=0; i<RE_ARRAY_SIZE(testv); i++) {
		struct pl pl, foo;

		pl_set_str(&pl, testv[i].str);

		err = msg_param_exists(&pl, testv[i].exist, &foo);
		if (err) {
			DEBUG_WARNING("%u: expected param not exist (%s)\n", i,
				      testv[i].exist);
			goto out;
		}

		if (0 == msg_param_exists(&pl, testv[i].nexist, &foo)) {
			DEBUG_WARNING("%u: unexpected param (%s)\n", i,
				      testv[i].nexist);
			err = EINVAL;
			goto out;
		}

		if (testv[i].val) {
			struct pl val;

			err = msg_param_decode(&pl, testv[i].exist, &val);
			if (err) {
				DEBUG_WARNING("%u: could not get param (%r)\n",
					      i, &testv[i].exist);
				goto out;
			}

			err = pl_strcmp(&val, testv[i].val);
			if (err) {
				DEBUG_WARNING("%u: cmp: got='%r' exp='%s'\n",
					      i, &val, testv[i].val);
				goto out;
			}
		}
	}

	err = 0;

 out:
	return err;
}


int test_sip_parse(void)
{
	const char str_raw[] =
		"INVITE sip:bob@biloxi.com SIP/2.0\r\n"
		"Via : SIP/2.0/UDP 127.0.0.1:1234;branch=z9hG4bK.2ed0447\r\n"
		"Max-Forwards: 70\r\n"
		"Record-Route: <sip:p2.domain.com;lr>\r\n"
		"t: Bob <sip:bob@biloxi.com>\r\n"
		"f: Alice <sip:alice@atlanta.com>\r\n"
		" ;tag=1928301774\r\n"
		"Call-ID : a84b4c76e66710@pc33.atlanta.com\r\n"
		"CSeq  : 314159 INVITE\r\n"
		"Contact:  <sip:alice@pc33.atlanta.com>\r\n"
		"Content-Type: application/sdp\r\n"
		"Content-Length: 142\r\n"
		"\r\n";
	/* No Record-Route and broken Contact URI */
	const char str_dlg[] =
		"INVITE sip:bob@biloxi.com SIP/2.0\r\n"
		"Via: SIP/2.0/UDP 127.0.0.1:1234;branch=z9hG4bK.1\r\n"
		"To: <sip:bob@biloxi.com>\r\n"
		"From: <sip:alice@atlanta.com>;tag=1\r\n"
		"Call-ID: 1\r\n"
		"CSeq: 1 INVITE\r\n"
		"Contact: : sip:alice@pc33.atlanta.com\r\n"
		"\r\n";
	const char hdr_maxf[]   = "70";
	const char hdr_from[]   = "sip:alice@atlanta.com";
	const char hdr_to[]     = "sip:bob@biloxi.com";
	const char hdr_callid[] = "a84b4c76e66710@pc33.atlanta.com";
	struct mbuf *mb;
	struct sip_msg *msg = NULL;
	struct sip_dialog *dlg = NULL;
	int err = EINVAL;

	mb = mbuf_alloc(1024);
	if (!mb) {
		err = ENOMEM;
		goto out;
	}

	err = mbuf_write_str(mb, str_raw);
	if (err)
		goto out;

	mbuf_set_pos(mb, 0);
	err = sip_msg_decode(&msg, mb);
	if (err) {
		goto out;
	}

	/* Max-Forwards */
	err = pl_strcmp(&msg->maxfwd, hdr_maxf);
	if (err)
		goto out;

	/* From */
	err = pl_strcmp(&msg->from.auri, hdr_from);
	if (err) {
		DEBUG_WARNING("from header mismatch (%r)\n", &msg->from.auri);
		goto out;
	}

	/* To */
	err = pl_strcmp(&msg->to.auri, hdr_to);
	if (err) {
		DEBUG_WARNING("to header mismatch\n");
		goto out;
	}

	/* Call-ID */
	err = pl_strcmp(&msg->callid, hdr_callid);
	if (err) {
		DEBUG_WARNING("callid header mismatch\n");
		goto out;
	}

	/* CSeq */
	if (314159 != msg->cseq.num) {
		DEBUG_WARNING("cseq number mismatch\n");
		goto out;
	}
	err = pl_strcmp(&msg->cseq.met, "INVITE");
	if (err) {
		DEBUG_WARNING("cseq method mismatch\n");
		goto out;
	}

	/* Content-Type */
	if (!msg_ctype_cmp(&msg->ctyp, "application", "sdp")) {
		DEBUG_WARNING("content type mismatch (%r/%r)\n",
			      &msg->ctyp.type, &msg->ctyp.subtype);
		err = EBADMSG;
		goto out;
	}

	/* Content-Length */
	if (142 != pl_u32(&msg->clen)) {
		DEBUG_WARNING("content length mismatch\n");
		err = EINVAL;
		goto out;
	}

	/* Dialog update */
	msg = mem_deref(msg);
	mbuf_rewind(mb);
	err = mbuf_write_str(mb, str_dlg);
	TEST_ERR(err);
	mbuf_set_pos(mb, 0);
	err = sip_msg_decode(&msg, mb);
	TEST_ERR(err);

	err = sip_dialog_accept(&dlg, msg);
	TEST_ERR(err);
	err = sip_dialog_update(dlg, msg);
	TEST_ERR(err);

 out:
	mem_deref(dlg);
	mem_deref(mb);
	mem_deref(msg);
	return err;
}


static bool count_handler(const struct sip_hdr *hdr, const struct sip_msg *msg,
			  void *arg)
{
	(void)hdr;
	(void)msg;
	++(*(uint32_t *)arg);
	return false;
}


static uint32_t xhdr_count(const struct sip_msg *msg, const char *name)
{
	uint32_t n = 0;
	sip_msg_xhdr_apply(msg, true, name, count_handler, &n);
	return n;
}


int test_sip_hdr(void)
{
	const char str[] =
		"REGISTER sip:telio.no SIP/2.0\r\n"
		"Via: SIP/2.0/UDP 85.119.136.184:5080"
		" ;branch=z9hG4bKe282.0c5b6835.0;i=2b505\r\n"
		"Via: SIP/2.0/TCP 172.17.18.219:5060;received=85.0.35.235"
		" ;branch=z9hG4bK6ec163d6cebbbe491e1940b91.1;rport=49505\r\n"
		"Call-ID: 2e60298e76751681@172.17.18.219\r\n"
		"CSeq: 67139 REGISTER\r\n"
		"Contact: <sip:21696001@85.0.35.235:49505;transport=tcp>\r\n"
		"From: <sip:21696001@telio.no>;tag=1ea582725e044bf6\r\n"
		"To: <sip:21696001@telio.no>\r\n"
		"Max-Forwards: 16\r\n"
		"Allow: INVITE,ACK,CANCEL,BYE,UPDATE,INFO,OPTIONS\r\n"
		"User-Agent: TANDBERG/67 (F7.2 PAL)\r\n"
		"Expires: 3600\r\n"
		"Supported: replaces,100rel,timer\r\n"
		"Content-Length: 0\r\n"
		"\r\n";
	struct mbuf *mb;
	struct sip_msg *msg = NULL;
	int err = EINVAL;

	mb = mbuf_alloc(1024);
	if (!mb)
		return ENOMEM;

	err = mbuf_write_str(mb, str);
	if (err)
		goto out;

	mbuf_set_pos(mb, 0);
	err = sip_msg_decode(&msg, mb);
	if (err)
		goto out;

	if (xhdr_count(msg, "Call-ID") != 1) {
		err = EBADMSG;
		goto out;
	}

	if (xhdr_count(msg, "Supported") != 3) {
		err = EBADMSG;
		goto out;
	}

	if (xhdr_count(msg, "Allow") != 7) {
		err = EBADMSG;
		goto out;
	}

	if (xhdr_count(msg, "NonExisting") != 0) {
		err = EBADMSG;
		goto out;
	}


 out:
	mem_deref(msg);
	mem_deref(mb);

	return err;
}


/** SIP Authenticated Request */
struct sip_req {
	struct sip_request *req;
	struct sip_auth *auth;
	struct sip_dialog *dlg;
	struct sip *sip;
};


static int do_sip_drequestf(struct sa *laddr)
{
	struct sip_req *sr;
	int err;
	char uri[64];
	char touri[64];

	sr = mem_zalloc(sizeof(*sr), NULL);
	if (!sr)
		return ENOMEM;

	re_snprintf(uri, sizeof(uri), "sip:%J;transport=UDP", laddr);
	re_snprintf(touri, sizeof(touri), "sip:test@%J", laddr);

	err = sip_dialog_alloc(&sr->dlg, uri,
			       touri, NULL,
			       touri, NULL, 0);
	TEST_ERR(err);

	err = sip_auth_alloc(&sr->auth, NULL, NULL, false);
	TEST_ERR(err);

	err = sip_alloc(&sr->sip, NULL, 32, 32, 32, "retest", NULL, NULL);
	TEST_ERR(err);

	err  = sip_transp_add(sr->sip, SIP_TRANSP_UDP, laddr);
	TEST_ERR(err);

	err = sip_drequestf(&sr->req, sr->sip, true, "REGISTER", sr->dlg, 0,
			    sr->auth, NULL, NULL, NULL, "");
	TEST_ERR(err);

out:
	mem_deref(sr->dlg);
	mem_deref(sr->auth);
	mem_deref(sr->sip);
	mem_deref(sr);

	return err;
}


int test_sip_drequestf(void)
{
	int err;
	struct sa laddr;

	err = sa_set_str(&laddr, "127.0.0.1", 0);
	TEST_ERR(err);

	err = do_sip_drequestf(&laddr);
	TEST_ERR(err);

out:
	return err;
}


int test_sip_drequestf_network(void)
{
	struct sa laddr;
	int err = 0;

	sa_init(&laddr, AF_INET6);

	if (0 == net_if_getlinklocal(NULL, AF_INET6, &laddr)) {

		err = do_sip_drequestf(&laddr);
		TEST_ERR(err);
	}

out:
	return err;
}


/* A request released before any response is freed at once */
int test_sip_request_release(void)
{
	struct sip *sip = NULL;
	struct sip_request *req = NULL;
	struct mbuf *mb = NULL;
	struct sa laddr;
	struct uri route;
	struct pl pl;
	char uri[64];
	int err;

	err = sip_alloc(&sip, NULL, 32, 32, 32, "retest", NULL, NULL);
	TEST_ERR(err);
	err = sa_set_str(&laddr, "127.0.0.1", 0);
	TEST_ERR(err);
	err = sip_transp_add(sip, SIP_TRANSP_UDP, &laddr);
	TEST_ERR(err);
	err = sip_transp_laddr(sip, &laddr, SIP_TRANSP_UDP, NULL);
	TEST_ERR(err);

	re_snprintf(uri, sizeof(uri), "sip:test@%J", &laddr);
	pl_set_str(&pl, uri);
	err = uri_decode(&route, &pl);
	TEST_ERR(err);

	mb = mbuf_alloc(32);
	if (!mb) {
		err = ENOMEM;
		goto out;
	}
	err = mbuf_write_str(mb, "Content-Length: 0\r\n\r\n");
	TEST_ERR(err);
	mb->pos = 0;

	err = sip_request(&req, sip, true, "OPTIONS", -1, uri, -1, &route, mb,
			  0, NULL, NULL, NULL);
	TEST_ERR(err);

	/* the destructor clears the owner's pointer */
	mem_deref(req);
	ASSERT_TRUE(req == NULL);
	ASSERT_EQ(1, mem_nrefs(mb));

	/* Repeated cancellation must be safe before release. */
	err = sip_request(&req, sip, true, "OPTIONS", -1, uri, -1, &route, mb,
			  0, NULL, NULL, NULL);
	TEST_ERR(err);
	sip_request_cancel(req);
	sip_request_cancel(req);
	mem_deref(req);
	ASSERT_TRUE(req == NULL);
	ASSERT_EQ(1, mem_nrefs(mb));

	/* Releasing an INVITE before a response must free it too. */
	err = sip_request(&req, sip, true, "INVITE", -1, uri, -1, &route, mb,
			  0, NULL, NULL, NULL);
	TEST_ERR(err);
	mem_deref(req);
	ASSERT_TRUE(req == NULL);
	ASSERT_EQ(1, mem_nrefs(mb));

out:
	mem_deref(req);
	mem_deref(mb);
	if (sip) {
		sip_close(sip, false);
		mem_deref(sip);
	}

	return err;
}


int test_sip_transp_udp_sock(void)
{
	struct sip *sip = NULL;
	struct udp_sock *us;
	struct sa laddr, local;
	int err;

	ASSERT_TRUE(sip_transp_udp_sock(NULL) == NULL);

	err = sip_alloc(&sip, NULL, 32, 32, 32, "retest", NULL, NULL);
	TEST_ERR(err);

	ASSERT_TRUE(sip_transp_udp_sock(sip) == NULL);

	err = sa_set_str(&laddr, "127.0.0.1", 0);
	TEST_ERR(err);

	/* A TCP transport has no UDP socket */
	err = sip_transp_add(sip, SIP_TRANSP_TCP, &laddr);
	TEST_ERR(err);
	ASSERT_TRUE(sip_transp_udp_sock(sip) == NULL);

	err = sip_transp_add(sip, SIP_TRANSP_UDP, &laddr);
	TEST_ERR(err);

	us = sip_transp_udp_sock(sip);
	ASSERT_TRUE(us != NULL);

	/* The socket is the one bound to the UDP transport address */
	err = udp_local_get(us, &local);
	TEST_ERR(err);
	err = sip_transp_laddr(sip, &laddr, SIP_TRANSP_UDP, NULL);
	TEST_ERR(err);
	ASSERT_TRUE(sa_cmp(&local, &laddr, SA_ALL));

out:
	if (sip) {
		sip_close(sip, false);
		mem_deref(sip);
	}

	return err;
}


struct tcp_close {
	struct tcp_sock *ts;
	struct tcp_conn *tc;
	int err;
};


static void tcp_close_recv_handler(struct mbuf *mb, void *arg)
{
	(void)mb;
	(void)arg;

	re_cancel();
}


static void tcp_close_conn_handler(const struct sa *peer, void *arg)
{
	struct tcp_close *tcl = arg;
	(void)peer;

	(void)tcp_accept(&tcl->tc, tcl->ts, NULL, tcp_close_recv_handler,
			 NULL, tcl);
}


static void tcp_close_resp_handler(int err, const struct sip_msg *msg,
				   void *arg)
{
	struct tcp_close *tcl = arg;
	(void)msg;

	tcl->err = err;
	re_cancel();
}


/* A request sent on an established TCP connection fails when the
 * connection is closed. */
int test_sip_transp_tcp_close(void)
{
	struct tcp_close tcl = {0};
	struct sip *sip = NULL;
	struct sip_dialog *dlg = NULL;
	struct sip_request *req1 = NULL;
	struct sip_request *req2 = NULL;
	struct sa laddr, srv;
	char uri[64];
	int err;

	err = sa_set_str(&laddr, "127.0.0.1", 0);
	TEST_ERR(err);

	err = tcp_listen(&tcl.ts, &laddr, tcp_close_conn_handler, &tcl);
	TEST_ERR(err);
	err = tcp_local_get(tcl.ts, &srv);
	TEST_ERR(err);

	err = sip_alloc(&sip, NULL, 32, 32, 32, "retest", NULL, NULL);
	TEST_ERR(err);
	err = sip_transp_add(sip, SIP_TRANSP_TCP, &laddr);
	TEST_ERR(err);

	re_snprintf(uri, sizeof(uri), "sip:test@%J;transport=tcp", &srv);
	err = sip_dialog_alloc(&dlg, uri, uri, NULL, uri, NULL, 0);
	TEST_ERR(err);

	/* sets up the connection */
	err = sip_drequestf(&req1, sip, true, "OPTIONS", dlg, 0, NULL, NULL,
			    NULL, NULL, "Content-Length: 0\r\n\r\n");
	TEST_ERR(err);

	err = re_main_timeout(1000);
	TEST_ERR(err);

	/* sent at once on the established connection */
	err = sip_drequestf(&req2, sip, true, "OPTIONS", dlg, 0, NULL, NULL,
			    tcp_close_resp_handler, &tcl,
			    "Content-Length: 0\r\n\r\n");
	TEST_ERR(err);

	tcl.tc = mem_deref(tcl.tc);

	err = re_main_timeout(1000);
	TEST_ERR(err);

#ifdef WIN32
	ASSERT_EQ(WSAECONNRESET, tcl.err);
#else
	ASSERT_EQ(ECONNRESET, tcl.err);
#endif

out:
	mem_deref(req2);
	mem_deref(req1);
	mem_deref(dlg);
	if (sip) {
		sip_close(sip, false);
		mem_deref(sip);
	}
	mem_deref(tcl.tc);
	mem_deref(tcl.ts);

	return err;
}


static void conn_close_resp_handler(int err, const struct sip_msg *msg,
				    void *arg)
{
	struct sip_request **reqp = arg;
	(void)err;
	(void)msg;

	*reqp = mem_deref(*reqp);
	re_cancel();
}


/* A response handler may free other requests queued on the closing
 * connection */
int test_sip_transp_conn_close(void)
{
	struct tcp_sock *ts = NULL;
	struct sip *sip = NULL;
	struct sip_request *req1 = NULL, *req2 = NULL;
	struct sa laddr, srv;
	char uri[64];
	int err;

	/* a closed port, so the connection is refused */
	err = sa_set_str(&laddr, "127.0.0.1", 0);
	TEST_ERR(err);
	err = tcp_listen(&ts, &laddr, NULL, NULL);
	TEST_ERR(err);
	err = tcp_local_get(ts, &srv);
	TEST_ERR(err);
	ts = mem_deref(ts);

	err = sip_alloc(&sip, NULL, 32, 32, 32, "retest", NULL, NULL);
	TEST_ERR(err);
	err = sip_transp_add(sip, SIP_TRANSP_TCP, &laddr);
	TEST_ERR(err);

	re_snprintf(uri, sizeof(uri), "sip:test@%J;transport=tcp", &srv);

	err = sip_requestf(&req1, sip, true, "OPTIONS", uri, NULL, NULL,
			   NULL, conn_close_resp_handler, &req2,
			   "Content-Length: 0\r\n\r\n");
	TEST_ERR(err);
	err = sip_requestf(&req2, sip, true, "OPTIONS", uri, NULL, NULL,
			   NULL, NULL, NULL, "Content-Length: 0\r\n\r\n");
	TEST_ERR(err);

	err = re_main_timeout(5000);
	TEST_ERR(err);

out:
	mem_deref(req2);
	mem_deref(req1);
	if (sip) {
		sip_close(sip, false);
		mem_deref(sip);
	}
	mem_deref(ts);

	return err;
}


struct flush_held {
	const struct sip_msg *msg;
	bool failed;
};


static bool flush_held_req_handler(const struct sip_msg *msg, void *arg)
{
	struct flush_held *fh = arg;

	fh->msg = mem_ref((void *)msg);
	re_cancel();

	return true;
}


static void flush_held_resp_handler(int err, const struct sip_msg *msg,
				    void *arg)
{
	struct flush_held *fh = arg;
	(void)err;
	(void)msg;

	fh->msg = mem_deref((void *)fh->msg);
	fh->failed = true;
	re_cancel();
}


/* A connection held by a received request outlives sip_transp_flush(),
 * and a request sent on it fails when it closes */
int test_sip_transp_flush_held(void)
{
	struct flush_held fh = {0};
	struct sip *sip = NULL;
	struct sip_lsnr *lsnr = NULL;
	struct sip_request *req1 = NULL, *req2 = NULL;
	struct sa laddr, srv;
	char uri[64];
	int err;

	err = sa_set_str(&laddr, "127.0.0.1", 0);
	TEST_ERR(err);

	err = sip_alloc(&sip, NULL, 32, 32, 32, "retest", NULL, NULL);
	TEST_ERR(err);
	err = sip_transp_add(sip, SIP_TRANSP_TCP, &laddr);
	TEST_ERR(err);
	err = sip_listen(&lsnr, sip, true, flush_held_req_handler, &fh);
	TEST_ERR(err);

	err = sip_transp_laddr(sip, &srv, SIP_TRANSP_TCP, NULL);
	TEST_ERR(err);
	re_snprintf(uri, sizeof(uri), "sip:test@%J;transport=tcp", &srv);

	err = sip_requestf(&req1, sip, true, "OPTIONS", uri, NULL, NULL,
			   NULL, NULL, NULL,
			   "From: <sip:test@127.0.0.1>;tag=a\r\n"
			   "To: <%s>\r\n"
			   "Call-ID: flushheld\r\n"
			   "CSeq: 1 OPTIONS\r\n"
			   "Content-Length: 0\r\n\r\n", uri);
	TEST_ERR(err);

	err = re_main_timeout(1000);
	TEST_ERR(err);
	ASSERT_TRUE(fh.msg != NULL);

	/* back to the client, on the connection the request came on */
	re_snprintf(uri, sizeof(uri), "sip:test@%J;transport=tcp",
		    &fh.msg->src);

	err = sip_requestf(&req2, sip, true, "OPTIONS", uri, NULL, NULL,
			   NULL, flush_held_resp_handler, &fh,
			   "Content-Length: 0\r\n\r\n");
	TEST_ERR(err);

	/* the client side closes, and the server side gets the close */
	sip_transp_flush(sip);

	err = re_main_timeout(1000);
	TEST_ERR(err);
	ASSERT_TRUE(fh.failed);

out:
	mem_deref((void *)fh.msg);
	mem_deref(req2);
	mem_deref(req1);
	mem_deref(lsnr);
	if (sip) {
		sip_close(sip, false);
		mem_deref(sip);
	}

	return err;
}


struct reqfilt_test {
	struct tcp_sock *ts;
	struct tcp_conn *tc;
	unsigned filtered;
	bool sent;
	bool closed;
	int err;
};


static const char reqfilt_req[] =
	"MESSAGE sip:retest@127.0.0.1 SIP/2.0\r\n"
	"Via: SIP/2.0/TCP 127.0.0.1:5060;branch=z9hG4bKreqfilt\r\n"
	"From: <sip:peer@127.0.0.1>;tag=1\r\n"
	"To: <sip:retest@127.0.0.1>\r\n"
	"Call-ID: reqfilt\r\n"
	"CSeq: 1 MESSAGE\r\n"
	"Max-Forwards: 70\r\n"
	"Content-Length: 0\r\n"
	"\r\n";


static int reqfilt_send(struct reqfilt_test *rt)
{
	struct mbuf mb;

	mb.buf  = (uint8_t *)reqfilt_req;
	mb.size = sizeof(reqfilt_req) - 1;
	mb.pos  = 0;
	mb.end  = mb.size;

	return tcp_send(rt->tc, &mb);
}


/* drops every request; the first one has the peer send a second */
static bool reqfilt_filter(const struct sip_msg *msg, void *arg)
{
	struct reqfilt_test *rt = arg;
	(void)msg;

	if (++rt->filtered == 1)
		rt->err = reqfilt_send(rt);
	else
		re_cancel();

	return true;
}


static void reqfilt_estab_handler(void *arg)
{
	struct reqfilt_test *rt = arg;

	rt->sent = true;
	rt->err = reqfilt_send(rt);
	if (rt->err)
		re_cancel();
}


/* the peer's first request goes out once the stack's own arrived */
static void reqfilt_recv_handler(struct mbuf *mb, void *arg)
{
	struct reqfilt_test *rt = arg;
	(void)mb;

	if (rt->sent)
		return;

	rt->sent = true;
	rt->err = reqfilt_send(rt);
	if (rt->err)
		re_cancel();
}


static void reqfilt_close_handler(int err, void *arg)
{
	struct reqfilt_test *rt = arg;
	(void)err;

	rt->closed = true;
	re_cancel();
}


static void reqfilt_conn_handler(const struct sa *peer, void *arg)
{
	struct reqfilt_test *rt = arg;
	(void)peer;

	rt->err = tcp_accept(&rt->tc, rt->ts, NULL, reqfilt_recv_handler,
			     reqfilt_close_handler, rt);
	if (rt->err)
		re_cancel();
}


/* A request the filter drops on a connection the stack opened leaves the
 * connection open: it may carry the registration and other requests. */
int test_sip_transp_reqfilter_outbound(void)
{
	struct reqfilt_test rt = {0};
	struct sip *sip = NULL;
	struct sip_request *req = NULL;
	struct sa laddr, srv;
	char uri[64];
	int err;

	err = sa_set_str(&laddr, "127.0.0.1", 0);
	TEST_ERR(err);

	err = tcp_listen(&rt.ts, &laddr, reqfilt_conn_handler, &rt);
	TEST_ERR(err);
	err = tcp_local_get(rt.ts, &srv);
	TEST_ERR(err);

	err = sip_alloc(&sip, NULL, 32, 32, 32, "retest", NULL, NULL);
	TEST_ERR(err);
	err = sip_transp_add(sip, SIP_TRANSP_TCP, &laddr);
	TEST_ERR(err);
	sip_set_reqfilter(sip, reqfilt_filter, &rt);

	re_snprintf(uri, sizeof(uri), "sip:test@%J;transport=tcp", &srv);

	/* opens the connection the peer then sends its requests on */
	err = sip_requestf(&req, sip, true, "OPTIONS", uri, NULL, NULL,
			   NULL, NULL, NULL, "Content-Length: 0\r\n\r\n");
	TEST_ERR(err);

	err = re_main_timeout(5000);
	TEST_ERR(err);
	TEST_ERR(rt.err);

	ASSERT_EQ(2, rt.filtered);
	ASSERT_TRUE(!rt.closed);

out:
	mem_deref(req);
	if (sip) {
		sip_close(sip, false);
		mem_deref(sip);
	}
	mem_deref(rt.tc);
	mem_deref(rt.ts);

	return err;
}


/* A request the filter drops on a connection the peer opened closes the
 * connection. */
int test_sip_transp_reqfilter_inbound(void)
{
	struct reqfilt_test rt = {0};
	struct sip *sip = NULL;
	struct sa laddr, srv;
	int err;

	err = sa_set_str(&laddr, "127.0.0.1", 0);
	TEST_ERR(err);

	err = sip_alloc(&sip, NULL, 32, 32, 32, "retest", NULL, NULL);
	TEST_ERR(err);
	err = sip_transp_add(sip, SIP_TRANSP_TCP, &laddr);
	TEST_ERR(err);
	sip_set_reqfilter(sip, reqfilt_filter, &rt);

	err = sip_transp_laddr(sip, &srv, SIP_TRANSP_TCP, &laddr);
	TEST_ERR(err);

	err = tcp_connect(&rt.tc, &srv, reqfilt_estab_handler,
			  reqfilt_recv_handler, reqfilt_close_handler, &rt);
	TEST_ERR(err);

	err = re_main_timeout(5000);
	TEST_ERR(err);
	TEST_ERR(rt.err);

	ASSERT_EQ(1, rt.filtered);
	ASSERT_TRUE(rt.closed);

out:
	if (sip) {
		sip_close(sip, false);
		mem_deref(sip);
	}
	mem_deref(rt.tc);

	return err;
}


#ifdef USE_TLS
struct tlshost_test {
	struct tcp_sock *ts;
	struct tcp_conn *tc[4];
	unsigned accepted;
	unsigned answered;
	int resp_err;
};


/* the server side of a TLS connection: accepted, never answered */
static void tlshost_conn_handler(const struct sa *peer, void *arg)
{
	struct tlshost_test *t = arg;
	(void)peer;

	if (t->accepted >= RE_ARRAY_SIZE(t->tc)) {
		tcp_reject(t->ts);
		return;
	}

	if (tcp_accept(&t->tc[t->accepted], t->ts, NULL, NULL, NULL, t))
		return;

	++t->accepted;
}


static void tlshost_resp_handler(int err, const struct sip_msg *msg,
				 void *arg)
{
	struct tlshost_test *t = arg;
	(void)msg;

	++t->answered;
	t->resp_err = err;
	re_cancel();
}


static int tlshost_send(struct sip_request **reqp, struct sip *sip,
			const char *host, uint16_t port,
			struct tlshost_test *t)
{
	char uri[64];

	re_snprintf(uri, sizeof(uri), "sip:test@%s:%u;transport=tls",
		    host, port);

	return sip_requestf(reqp, sip, true, "OPTIONS", uri, NULL, NULL,
			    NULL, tlshost_resp_handler, t,
			    "Content-Length: 0\r\n\r\n");
}


static int tlshost_dns(struct dns_server **dnssrvp, struct dnsc **dnscp)
{
	static const char *names[] = {"a.example", "A.EXAMPLE",
				      "b.example"};
	uint32_t lo = 0x7f000001;
	size_t i;
	int err;

	err = dns_server_alloc(dnssrvp, "127.0.0.1");
	if (err)
		return err;

	for (i = 0; i < RE_ARRAY_SIZE(names); i++) {
		err = dns_server_add_a(*dnssrvp, names[i], lo, 1);
		if (err)
			return err;
	}

	return dnsc_alloc(dnscp, NULL, &(*dnssrvp)->addr, 1);
}


/* A TLS connection is reused for a request to the name it verifies,
 * whatever the case, but not for another name at the same address,
 * whose certificate and trust may differ; a request to the address
 * itself takes any connection to it. */
int test_sip_transp_tls_host(void)
{
	struct tlshost_test t;
	struct dns_server *dnssrv = NULL;
	struct dnsc *dnsc = NULL;
	struct sip *sip = NULL;
	struct tls *tls = NULL;
	struct sip_request *req[4] = {NULL, NULL, NULL, NULL};
	struct sa laddr, srv;
	size_t i;
	int err;

	memset(&t, 0, sizeof(t));

	err = sa_set_str(&laddr, "127.0.0.1", 0);
	TEST_ERR(err);
	err = tcp_listen(&t.ts, &laddr, tlshost_conn_handler, &t);
	TEST_ERR(err);
	err = tcp_local_get(t.ts, &srv);
	TEST_ERR(err);

	err = tlshost_dns(&dnssrv, &dnsc);
	TEST_ERR(err);

	err = tls_alloc(&tls, TLS_METHOD_TLS, NULL, NULL);
	TEST_ERR(err);
	err = sip_alloc(&sip, dnsc, 32, 32, 32, "retest", NULL, NULL);
	TEST_ERR(err);
	err = sip_transp_add(sip, SIP_TRANSP_TLS, &laddr, tls);
	TEST_ERR(err);

	err = tlshost_send(&req[0], sip, "a.example", sa_port(&srv), &t);
	TEST_ERR(err);
	(void)re_main_timeout(200);
	ASSERT_EQ(1, t.accepted);

	/* the same name in another case: the same connection */
	err = tlshost_send(&req[1], sip, "A.EXAMPLE", sa_port(&srv), &t);
	TEST_ERR(err);
	(void)re_main_timeout(200);
	ASSERT_EQ(1, t.accepted);

	/* another name at the same address: a connection of its own */
	err = tlshost_send(&req[2], sip, "b.example", sa_port(&srv), &t);
	TEST_ERR(err);
	(void)re_main_timeout(200);
	ASSERT_EQ(2, t.accepted);
	ASSERT_EQ(0, t.answered);

	/* the address itself, as a dialog's remote target may give it:
	 * no name to verify, so a connection to the address serves */
	err = tlshost_send(&req[3], sip, "127.0.0.1", sa_port(&srv), &t);
	TEST_ERR(err);
	(void)re_main_timeout(200);
	ASSERT_EQ(2, t.accepted);
	ASSERT_EQ(0, t.answered);

out:
	for (i = 0; i < RE_ARRAY_SIZE(req); i++)
		mem_deref(req[i]);
	if (sip) {
		sip_close(sip, true);
		mem_deref(sip);
	}
	for (i = 0; i < RE_ARRAY_SIZE(t.tc); i++)
		mem_deref(t.tc[i]);
	mem_deref(t.ts);
	mem_deref(tls);
	mem_deref(dnsc);
	mem_deref(dnssrv);

	return err;
}


static void tlshost_estab_handler(void *arg)
{
	(void)arg;
	re_cancel();
}


/* A TLS connection the peer opened has verified no name: a request to a
 * name at the peer's address doesn't go over it but opens its own
 * connection (refused here, as nothing listens there). */
int test_sip_transp_tls_inbound_host(void)
{
	struct tlshost_test t;
	struct dns_server *dnssrv = NULL;
	struct dnsc *dnsc = NULL;
	struct sip *sip = NULL;
	struct tls *tls = NULL;
	struct sip_request *req = NULL;
	struct tcp_conn *peer = NULL;
	struct sa laddr, srv, paddr;
	char keyfile[256];
	int err;

	memset(&t, 0, sizeof(t));

	err = sa_set_str(&laddr, "127.0.0.1", 0);
	TEST_ERR(err);

	err = tlshost_dns(&dnssrv, &dnsc);
	TEST_ERR(err);

	re_snprintf(keyfile, sizeof(keyfile), "%s/server-ecdsa.pem",
		    test_datapath());
	err = tls_alloc(&tls, TLS_METHOD_TLS, keyfile, NULL);
	TEST_ERR(err);
	err = sip_alloc(&sip, dnsc, 32, 32, 32, "retest", NULL, NULL);
	TEST_ERR(err);
	err = sip_transp_add(sip, SIP_TRANSP_TLS, &laddr, tls);
	TEST_ERR(err);
	err = sip_transp_laddr(sip, &srv, SIP_TRANSP_TLS, &laddr);
	TEST_ERR(err);

	/* the peer opens a connection to the stack's TLS listener */
	err = tcp_connect(&peer, &srv, tlshost_estab_handler, NULL, NULL,
			  &t);
	TEST_ERR(err);
	err = re_main_timeout(1000);
	TEST_ERR(err);
	err = tcp_conn_local_get(peer, &paddr);
	TEST_ERR(err);
	(void)re_main_timeout(100);

	/* a request to a name at the peer's address and port */
	err = tlshost_send(&req, sip, "a.example", sa_port(&paddr), &t);
	TEST_ERR(err);
	err = re_main_timeout(2000);
	TEST_ERR(err);

	ASSERT_EQ(1, t.answered);
	ASSERT_TRUE(t.resp_err != 0);

out:
	mem_deref(req);
	if (sip) {
		sip_close(sip, true);
		mem_deref(sip);
	}
	mem_deref(peer);
	mem_deref(tls);
	mem_deref(dnsc);
	mem_deref(dnssrv);

	return err;
}
#endif



struct flush_recv {
	struct sip *sip;
	struct tcp_conn *tc;
	unsigned handled;
	bool closed;
	int err;
};


/* two requests in one segment: the second is still unread when the
 * handler of the first returns */
static const char flush_recv_reqs[] =
	"OPTIONS sip:retest@127.0.0.1 SIP/2.0\r\n"
	"Via: SIP/2.0/TCP 127.0.0.1:5060;branch=z9hG4bKflush1\r\n"
	"From: <sip:peer@127.0.0.1>;tag=1\r\n"
	"To: <sip:retest@127.0.0.1>\r\n"
	"Call-ID: flushrecv1\r\n"
	"CSeq: 1 OPTIONS\r\n"
	"Max-Forwards: 70\r\n"
	"Content-Length: 0\r\n"
	"\r\n"
	"OPTIONS sip:retest@127.0.0.1 SIP/2.0\r\n"
	"Via: SIP/2.0/TCP 127.0.0.1:5060;branch=z9hG4bKflush2\r\n"
	"From: <sip:peer@127.0.0.1>;tag=1\r\n"
	"To: <sip:retest@127.0.0.1>\r\n"
	"Call-ID: flushrecv2\r\n"
	"CSeq: 1 OPTIONS\r\n"
	"Max-Forwards: 70\r\n"
	"Content-Length: 0\r\n"
	"\r\n";


static bool flush_recv_req_handler(const struct sip_msg *msg, void *arg)
{
	struct flush_recv *fr = arg;
	(void)msg;

	++fr->handled;
	sip_transp_flush(fr->sip);

	return true;
}


static void flush_recv_estab_handler(void *arg)
{
	struct flush_recv *fr = arg;
	struct mbuf mb;

	mb.buf  = (uint8_t *)flush_recv_reqs;
	mb.size = sizeof(flush_recv_reqs) - 1;
	mb.pos  = 0;
	mb.end  = mb.size;

	fr->err = tcp_send(fr->tc, &mb);
	if (fr->err)
		re_cancel();
}


static void flush_recv_close_handler(int err, void *arg)
{
	struct flush_recv *fr = arg;
	(void)err;

	fr->closed = true;
	re_cancel();
}


/* A request handler that flushes the transports and keeps nothing of
 * the request drops the last references to the connection it came on,
 * while the TCP receive handler still runs on it. The connection is
 * held until the handler returns, the request after it isn't delivered,
 * and the connection then closes. */
int test_sip_transp_flush_in_recv(void)
{
	struct flush_recv fr = {0};
	struct sip *sip = NULL;
	struct sip_lsnr *lsnr = NULL;
	struct sa laddr, srv;
	int err;

	err = sa_set_str(&laddr, "127.0.0.1", 0);
	TEST_ERR(err);

	err = sip_alloc(&sip, NULL, 32, 32, 32, "retest", NULL, NULL);
	TEST_ERR(err);
	err = sip_transp_add(sip, SIP_TRANSP_TCP, &laddr);
	TEST_ERR(err);
	fr.sip = sip;
	err = sip_listen(&lsnr, sip, true, flush_recv_req_handler, &fr);
	TEST_ERR(err);

	err = sip_transp_laddr(sip, &srv, SIP_TRANSP_TCP, &laddr);
	TEST_ERR(err);

	err = tcp_connect(&fr.tc, &srv, flush_recv_estab_handler, NULL,
			  flush_recv_close_handler, &fr);
	TEST_ERR(err);

	err = re_main_timeout(5000);
	TEST_ERR(err);
	TEST_ERR(fr.err);

	ASSERT_EQ(1, fr.handled);
	ASSERT_TRUE(fr.closed);

out:
	mem_deref(lsnr);
	if (sip) {
		sip_close(sip, false);
		mem_deref(sip);
	}
	mem_deref(fr.tc);

	return err;
}

#ifdef USE_TLS
struct sip_transp_tls {
	struct sip *sip;
	struct tls *tls;
	struct uri uri;
	const char *ccert_cn;
};


int test_sip_transp_add_client_cert(void)
{
	struct sip_transp_tls *stt;
	struct sa laddr;
	int err;
	char clientcert[256];
	char cafile[256];

	const char *user    = "abcd";
	const char *scheme  = "sip";
	const char *host    = "localhost";
	const uint16_t port = 5061;

	memset(clientcert, 0, sizeof(clientcert));
	(void)re_snprintf(clientcert, sizeof(clientcert), "%s/client.pem",
		test_datapath());

	stt = mem_zalloc(sizeof(*stt), NULL);
	if (!stt)
		return ENOMEM;

	pl_set_str(&stt->uri.user, user);
	pl_set_str(&stt->uri.scheme, scheme);
	pl_set_str(&stt->uri.host, host);
	stt->uri.port = port;


	err = sa_set_str(&laddr, "127.0.0.1", 0);
	TEST_ERR(err);

	err = tls_alloc(&stt->tls, TLS_METHOD_TLS, NULL, NULL);
	TEST_ERR(err);

	(void)re_snprintf(cafile, sizeof(cafile), "%s/server-ecdsa.pem",
		test_datapath());

	err = tls_add_ca(stt->tls, cafile);
	TEST_ERR(err);

	err = sip_alloc(&stt->sip, NULL, 32, 32, 32, "retest", NULL, NULL);
	TEST_ERR(err);

	err = sip_transp_add(stt->sip, SIP_TRANSP_TLS, &laddr, stt->tls);
	TEST_ERR(err);

	/* actual test cases */
	err = sip_transp_add_ccert(NULL, &stt->uri, clientcert);
	if (err == EINVAL) {
		err = 0;
		goto out;
	}
	TEST_ERR(err);

	err = sip_transp_add_ccert(stt->sip, NULL, clientcert);
	if (err == EINVAL) {
		err = 0;
		goto out;
	}
	TEST_ERR(err);

	err = sip_transp_add_ccert(stt->sip, &stt->uri, NULL);
	if (err == EINVAL) {
		err = 0;
		goto out;
	}
	TEST_ERR(err);

	err = sip_transp_add_ccert(stt->sip, &stt->uri, clientcert);
	TEST_EQUALS(0, err);

 out:
	mem_deref(stt->sip);
	mem_deref(stt->tls);
	mem_deref(stt);

	return err;
}
#endif


struct sip_dns {
	int req1_err;
	int req2_err;
	int req3_err;
	bool req1_done;
	bool req2_done;
	bool req3_done;
};


static void req1_handler(int err, const struct sip_msg *msg, void *arg)
{
	struct sip_dns *sipdns = arg;
	(void)msg;

	DEBUG_INFO("req1_handler: err=%m\n", err);
	sipdns->req1_err = err;
	sipdns->req1_done = true;
	re_cancel();
}


static void req2_handler(int err, const struct sip_msg *msg, void *arg)
{
	struct sip_dns *sipdns = arg;
	(void)msg;

	DEBUG_INFO("req2_handler: err=%m\n", err);
	sipdns->req2_err = err;
	sipdns->req2_done = true;
	if (sipdns->req3_done)
		re_cancel();
}


static void req3_handler(int err, const struct sip_msg *msg, void *arg)
{
	struct sip_dns *sipdns = arg;
	(void)msg;

	DEBUG_INFO("req3_handler: err=%m\n", err);
	sipdns->req3_err = err;
	sipdns->req3_done = true;
	if (sipdns->req2_done)
		re_cancel();
}


/* Send a SIP request to example.com with mock DNS server and mock SIP server.
 * After response has been received, send two SIP reqeusts to example.com
 * simultanesously. Both requests must work. Tests DNS and DNS caching.
 */
int test_sip_dns(void)
{
	char from_uri[256];
	char to_uri[256];
	struct sip_server *sipsrv = NULL;
	struct dns_server *dnssrv = NULL;
	struct dnsc *dnsc = NULL;
	struct sip *sip = NULL;
	struct sip_auth *auth = NULL;
	struct sip_dialog *dlg = NULL;
	struct sip_request *req1 = NULL;
	struct sip_request *req2 = NULL;
	struct sip_request *req3 = NULL;
	struct sa laddr, sipsrv_addr;
	int err = 0;
	struct sip_dns sipdns;

	memset(&sipdns, 0, sizeof(sipdns));

	/* Set up mock SIP server */
	err = sip_server_alloc(&sipsrv);
	TEST_ERR(err);

	/* Get SIP server address */
	err = sip_transp_laddr(sipsrv->sip, &sipsrv_addr, SIP_TRANSP_UDP,
			       NULL);
	TEST_ERR(err);

	DEBUG_INFO("SIP server listening on %J\n", &sipsrv_addr);

	/* Set up mock DNS server */
	err = dns_server_alloc(&dnssrv, "127.0.0.1");
	TEST_ERR(err);

	/* Add A record pointing to SIP server  */
	err = dns_server_add_a(dnssrv, "example.com",
	                       sa_in(&sipsrv_addr), 1);
	TEST_ERR(err);

	DEBUG_INFO("DNS resolves example.com to %J\n", &sipsrv_addr);

	/* Create DNS client */
	err = dnsc_alloc(&dnsc, NULL, &dnssrv->addr, 1);
	TEST_ERR(err);

	/* Set up SIP stack with both IPv4 and IPv6 support */
	err = sip_alloc(&sip, dnsc, 32, 32, 32, "retest", NULL, NULL);
	TEST_ERR(err);

	/* Create SIP auth object */
	err = sip_auth_alloc(&auth, NULL, NULL, false);
	TEST_ERR(err);

	/* Add IPv4 transport */
	err = sa_set_str(&laddr, "127.0.0.1", 0);
	TEST_ERR(err);
	err = sip_transp_add(sip, SIP_TRANSP_UDP, &laddr);
	TEST_ERR(err);

	/* Add IPv6 transport */
	err = sa_set_str(&laddr, "::1", 0);
	TEST_ERR(err);
	err = sip_transp_add(sip, SIP_TRANSP_UDP, &laddr);
	TEST_ERR(err);

	/* Build From and To URIs */
	re_snprintf(from_uri, sizeof(from_uri), "sip:test@127.0.0.1");
	re_snprintf(to_uri, sizeof(to_uri), "sip:user@example.com:%u",
	            sa_port(&sipsrv_addr));

	err = sip_dialog_alloc(&dlg, to_uri, to_uri, NULL, from_uri, NULL, 0);
	TEST_ERR(err);

	err = sip_drequestf(&req1, sip, true, "OPTIONS", dlg, 0, auth, NULL,
			    req1_handler, &sipdns,
	                    "Content-Length: 0\r\n\r\n");
	TEST_ERR(err);

	err = re_main_timeout(500);
	TEST_ERR(err);

	ASSERT_TRUE(sipdns.req1_done);

	err = sip_drequestf(&req2, sip, true, "OPTIONS", dlg, 0, auth, NULL,
			    req2_handler, &sipdns,
	                    "Content-Length: 0\r\n\r\n");
	TEST_ERR(err);

	/* Send third request immediately */
	err = sip_drequestf(&req3, sip, true, "OPTIONS", dlg, 0, auth, NULL,
	                    req3_handler, &sipdns,
	                    "Content-Length: 0\r\n\r\n");
	TEST_ERR(err);

	err = re_main_timeout(500);
	TEST_ERR(err);

	/* Verify handlers were called */
	ASSERT_TRUE(sipdns.req2_done);
	ASSERT_TRUE(sipdns.req3_done);

	/* Verify requests reached the transport layer */
	ASSERT_EQ(0, sipdns.req2_err);
	ASSERT_EQ(0, sipdns.req3_err);

	/* Verify all three OPTIONS were received */
	ASSERT_EQ(3, sipsrv->n_options_req);

out:
	mem_deref(req3);
	mem_deref(req2);
	mem_deref(req1);
	mem_deref(dlg);
	mem_deref(auth);
	if (sip) {
		sip_close(sip, false);
		mem_deref(sip);
	}
	mem_deref(dnsc);
	mem_deref(dnssrv);
	mem_deref(sipsrv);

	return err;
}


/* A request canceled while its target is being resolved is not sent. */
int test_sip_dns_cancel(void)
{
	char uri[256];
	struct sip_server *sipsrv = NULL;
	struct dns_server *dnssrv = NULL;
	struct dnsc *dnsc = NULL;
	struct sip *sip = NULL;
	struct sip_dialog *dlg = NULL;
	struct sip_request *req = NULL;
	struct sa laddr, sipsrv_addr;
	struct sip_dns sipdns;
	int err;

	memset(&sipdns, 0, sizeof(sipdns));

	err = sip_server_alloc(&sipsrv);
	TEST_ERR(err);

	err = sip_transp_laddr(sipsrv->sip, &sipsrv_addr, SIP_TRANSP_UDP,
			       NULL);
	TEST_ERR(err);

	err = dns_server_alloc(&dnssrv, "127.0.0.1");
	TEST_ERR(err);

	err = dns_server_add_a(dnssrv, "example.com",
			       sa_in(&sipsrv_addr), 1);
	TEST_ERR(err);

	err = dnsc_alloc(&dnsc, NULL, &dnssrv->addr, 1);
	TEST_ERR(err);

	err = sip_alloc(&sip, dnsc, 32, 32, 32, "retest", NULL, NULL);
	TEST_ERR(err);

	err = sa_set_str(&laddr, "127.0.0.1", 0);
	TEST_ERR(err);
	err = sip_transp_add(sip, SIP_TRANSP_UDP, &laddr);
	TEST_ERR(err);

	re_snprintf(uri, sizeof(uri), "sip:user@example.com:%u",
		    sa_port(&sipsrv_addr));

	err = sip_dialog_alloc(&dlg, uri, uri, NULL, "sip:test@127.0.0.1",
			       NULL, 0);
	TEST_ERR(err);

	err = sip_drequestf(&req, sip, true, "OPTIONS", dlg, 0, NULL, NULL,
			    req1_handler, &sipdns,
			    "Content-Length: 0\r\n\r\n");
	TEST_ERR(err);

	sip_request_cancel(req);
	sip_request_cancel(req);

	err = re_main_timeout(500);
	TEST_ERR(err);

	ASSERT_TRUE(sipdns.req1_done);
	ASSERT_EQ(ECANCELED, sipdns.req1_err);
	ASSERT_EQ(0, sipsrv->n_options_req);

out:
	mem_deref(req);
	mem_deref(dlg);
	if (sip) {
		sip_close(sip, false);
		mem_deref(sip);
	}
	mem_deref(dnsc);
	mem_deref(dnssrv);
	mem_deref(sipsrv);

	return err;
}


/* CNAME loops in DNS replies, for test_sip_dns_cname_loop() */
enum cname_loop_case {
	LOOP_SRV_ADDITIONAL,	/* in the SRV reply's additional section */
	LOOP_ADDR_ANSWER,	/* in the answer to the A query */
	LOOP_NAPTR_ADDITIONAL,	/* in the NAPTR reply's additional section */
	CHAIN_LONGEST,		/* a chain of distinct CNAMEs to the A record,
				 * as long as it may be, in the A answer */
	CHAIN_TOO_LONG,		/* the same, one link longer */
};

/* 31 CNAMEs and one record fill the 32 records the client takes from
 * a section */
enum { LOOP_CNAMES = 31 };

/* The CNAME links the request follows */
enum { CHAIN_LINKS = 16 };

struct cname_loop {
	enum cname_loop_case lcase;
	struct udp_sock *dns_us;
	struct sip *peer;
	struct sip_lsnr *lsnr;
	struct sa peer_addr;
	unsigned int n_req;
	bool done;
	int err;
	uint16_t scode;
};


static int loop_rr(struct list *l, const char *name, uint16_t type,
		   struct dnsrr **rrp)
{
	struct dnsrr *rr = dns_rr_alloc();
	int err;

	if (!rr)
		return ENOMEM;

	rr->type = type;
	rr->dnsclass = DNS_CLASS_IN;
	rr->ttl = 60;
	list_append(l, &rr->le, rr);

	err = str_dup(&rr->name, name);
	if (rrp)
		*rrp = rr;

	return err;
}


/* n CNAMEs that point name at itself */
static int loop_cnames(struct list *l, const char *name, unsigned int n)
{
	struct dnsrr *rr;
	int err = 0;

	while (n-- && !err) {
		err = loop_rr(l, name, DNS_TYPE_CNAME, &rr);
		if (!err)
			err = str_dup(&rr->rdata.cname.cname, name);
	}

	return err;
}


static int loop_a(struct list *l, const char *name, const struct sa *addr)
{
	struct dnsrr *rr;
	int err = loop_rr(l, name, DNS_TYPE_A, &rr);

	if (!err)
		rr->rdata.a.addr = sa_in(addr);

	return err;
}


/* n CNAMEs from name through c1.example.com to cn.example.com, which
 * owns the A record */
static int loop_chain(struct list *l, const char *name, unsigned int n,
		      const struct sa *addr)
{
	char *owner = NULL, *target = NULL;
	struct dnsrr *rr;
	unsigned int i;
	int err;

	err = str_dup(&owner, name);

	for (i = 1; i <= n && !err; i++) {

		err = re_sdprintf(&target, "c%u.example.com", i);
		if (!err)
			err = loop_rr(l, owner, DNS_TYPE_CNAME, &rr);
		if (!err)
			err = str_dup(&rr->rdata.cname.cname, target);

		mem_deref(owner);
		owner = target;
		target = NULL;
	}

	if (!err)
		err = loop_a(l, owner, addr);

	mem_deref(owner);

	return err;
}


static int loop_srv(struct list *l, const char *name, const char *target,
		    uint16_t port)
{
	struct dnsrr *rr;
	int err = loop_rr(l, name, DNS_TYPE_SRV, &rr);

	if (err)
		return err;

	rr->rdata.srv.pri = 10;
	rr->rdata.srv.weight = 10;
	rr->rdata.srv.port = port;

	return str_dup(&rr->rdata.srv.target, target);
}


static int loop_answer(const struct cname_loop *cl, const char *qname,
		       uint16_t type, struct list *ansl, struct list *addl)
{
	const uint16_t port = sa_port(&cl->peer_addr);
	struct dnsrr *rr;
	int err = 0;

	if (type == DNS_TYPE_NAPTR && !str_casecmp(qname, "example.com")) {

		err = loop_rr(ansl, qname, DNS_TYPE_NAPTR, &rr);
		if (err)
			return err;

		rr->rdata.naptr.order = 10;
		rr->rdata.naptr.pref = 10;
		err  = str_dup(&rr->rdata.naptr.flags, "s");
		err |= str_dup(&rr->rdata.naptr.services, "SIP+D2U");
		err |= str_dup(&rr->rdata.naptr.regexp, "");
		err |= str_dup(&rr->rdata.naptr.replace,
			       "_sip._udp.example.com");
		if (err)
			return err;

		err = loop_cnames(addl, "_sip._udp.example.com", LOOP_CNAMES);
		if (!err)
			err = loop_srv(addl, "_sip._udp.example.com",
				       "host.example.com", port);
	}
	else if (type == DNS_TYPE_SRV &&
		 !str_casecmp(qname, "_sip._udp.example.com")) {

		err = loop_srv(ansl, qname, "loop.example.com", port);
		if (!err && cl->lcase == LOOP_SRV_ADDITIONAL) {
			err = loop_cnames(addl, "loop.example.com",
					  LOOP_CNAMES);
			if (!err)
				err = loop_a(addl, "loop.example.com",
					     &cl->peer_addr);
		}
	}
	else if (type == DNS_TYPE_A &&
		 !str_casecmp(qname, "loop.example.com")) {

		if (cl->lcase == CHAIN_LONGEST)
			err = loop_chain(ansl, qname, CHAIN_LINKS,
					 &cl->peer_addr);
		else if (cl->lcase == CHAIN_TOO_LONG)
			err = loop_chain(ansl, qname, CHAIN_LINKS + 1,
					 &cl->peer_addr);
		else {
			err = loop_cnames(ansl, qname, LOOP_CNAMES);
			if (!err)
				err = loop_a(ansl, qname, &cl->peer_addr);
		}
	}
	else if (type == DNS_TYPE_A &&
		 !str_casecmp(qname, "host.example.com")) {

		err = loop_a(ansl, qname, &cl->peer_addr);
	}

	return err;
}


static void loop_dns_recv(const struct sa *src, struct mbuf *mb, void *arg)
{
	struct cname_loop *cl = arg;
	struct list ansl = LIST_INIT;
	struct list addl = LIST_INIT;
	struct mbuf *rep = NULL;
	struct dnshdr hdr;
	char *qname = NULL;
	size_t start = mb->pos;
	uint16_t type;
	struct le *le;
	int err;

	if (dns_hdr_decode(mb, &hdr) || hdr.qr || hdr.nq != 1)
		return;

	if (dns_dname_decode(mb, &qname, start) || mbuf_get_left(mb) < 4)
		goto out;

	type = ntohs(mbuf_read_u16(mb));
	(void)mbuf_read_u16(mb);

	err = loop_answer(cl, qname, type, &ansl, &addl);
	if (err)
		goto out;

	rep = mbuf_alloc(2048);
	if (!rep)
		goto out;

	hdr.qr    = true;
	hdr.rcode = DNS_RCODE_OK;
	hdr.nq    = 1;
	hdr.nans  = (uint16_t)list_count(&ansl);
	hdr.nauth = 0;
	hdr.nadd  = (uint16_t)list_count(&addl);

	err  = dns_hdr_encode(rep, &hdr);
	err |= dns_dname_encode(rep, qname, NULL, 0, false);
	err |= mbuf_write_u16(rep, htons(type));
	err |= mbuf_write_u16(rep, htons(DNS_CLASS_IN));

	LIST_FOREACH(&ansl, le)
		err |= dns_rr_encode(rep, le->data, 0, NULL, 0);
	LIST_FOREACH(&addl, le)
		err |= dns_rr_encode(rep, le->data, 0, NULL, 0);

	if (err)
		goto out;

	rep->pos = 0;
	(void)udp_send(cl->dns_us, src, rep);

 out:
	list_flush(&ansl);
	list_flush(&addl);
	mem_deref(rep);
	mem_deref(qname);
}


/* The peer answers every request with 503, which makes the client try
 * the next address it has */
static bool loop_peer_req(const struct sip_msg *msg, void *arg)
{
	struct cname_loop *cl = arg;

	++cl->n_req;
	(void)sip_reply(cl->peer, msg, 503, "Service Unavailable");

	return true;
}


static void loop_resp_handler(int err, const struct sip_msg *msg,
			      void *arg)
{
	struct cname_loop *cl = arg;

	cl->err = err;
	cl->scode = msg ? msg->scode : 0;
	cl->done = true;
	re_cancel();
}


static int do_sip_dns_cname_loop(enum cname_loop_case lcase)
{
	struct cname_loop cl;
	struct dnsc *dnsc = NULL;
	struct sip *sip = NULL;
	struct sip_request *req = NULL;
	struct sa laddr, dns_addr;
	const char *uri;
	int err;

	memset(&cl, 0, sizeof(cl));
	cl.lcase = lcase;

	err = sa_set_str(&laddr, "127.0.0.1", 0);
	TEST_ERR(err);

	/* The peer: a SIP stack that answers 503 */
	err = sip_alloc(&cl.peer, NULL, 32, 32, 32, "retest", NULL, NULL);
	TEST_ERR(err);
	err = sip_transp_add(cl.peer, SIP_TRANSP_UDP, &laddr);
	TEST_ERR(err);
	err = sip_transp_laddr(cl.peer, &cl.peer_addr, SIP_TRANSP_UDP, NULL);
	TEST_ERR(err);
	err = sip_listen(&cl.lsnr, cl.peer, true, loop_peer_req, &cl);
	TEST_ERR(err);

	/* The DNS server */
	err = udp_listen(&cl.dns_us, &laddr, loop_dns_recv, &cl);
	TEST_ERR(err);
	err = udp_local_get(cl.dns_us, &dns_addr);
	TEST_ERR(err);

	err = dnsc_alloc(&dnsc, NULL, &dns_addr, 1);
	TEST_ERR(err);

	err = sip_alloc(&sip, dnsc, 32, 32, 32, "retest", NULL, NULL);
	TEST_ERR(err);
	err = sip_transp_add(sip, SIP_TRANSP_UDP, &laddr);
	TEST_ERR(err);

	/* without a transport, the request starts with a NAPTR query */
	uri = (lcase == LOOP_NAPTR_ADDITIONAL) ? "sip:example.com"
		: "sip:example.com;transport=udp";

	err = sip_requestf(&req, sip, true, "OPTIONS", uri, NULL, NULL,
			   NULL, loop_resp_handler, &cl,
			   "To: <sip:example.com>\r\n"
			   "From: <sip:test@127.0.0.1>;tag=cl1\r\n"
			   "Call-ID: cname-loop@127.0.0.1\r\n"
			   "CSeq: 1 OPTIONS\r\n"
			   "Max-Forwards: 70\r\n"
			   "Content-Length: 0\r\n\r\n");
	TEST_ERR(err);

	err = re_main_timeout(2000);
	TEST_ERR(err);

	ASSERT_TRUE(cl.done);

	if (lcase == CHAIN_TOO_LONG) {
		/* No address: the request ends without being sent */
		ASSERT_EQ(EDESTADDRREQ, cl.err);
		ASSERT_EQ(0, cl.n_req);
	}
	else {
		/* One address, tried once: the 503 ends the request */
		ASSERT_EQ(0, cl.err);
		ASSERT_EQ(503, cl.scode);
		ASSERT_EQ(1, cl.n_req);
	}

 out:
	mem_deref(req);
	if (sip) {
		sip_close(sip, true);
		mem_deref(sip);
	}
	mem_deref(dnsc);
	mem_deref(cl.dns_us);
	mem_deref(cl.lsnr);
	if (cl.peer) {
		sip_close(cl.peer, true);
		mem_deref(cl.peer);
	}

	return err;
}


/* CNAMEs that point a name at itself, in the reply to each of the
 * request's three lookups: the record they lead to is taken once. A walk
 * that recursed into every matching CNAME took it once per path, 2^21
 * times for 31 CNAMEs. An ordinary chain of 16 CNAMEs still leads to
 * the address; one of 17 leads to none. */
int test_sip_dns_cname_loop(void)
{
	int err;

	err = do_sip_dns_cname_loop(LOOP_SRV_ADDITIONAL);
	TEST_ERR(err);

	err = do_sip_dns_cname_loop(LOOP_ADDR_ANSWER);
	TEST_ERR(err);

	err = do_sip_dns_cname_loop(LOOP_NAPTR_ADDITIONAL);
	TEST_ERR(err);

	err = do_sip_dns_cname_loop(CHAIN_LONGEST);
	TEST_ERR(err);

	err = do_sip_dns_cname_loop(CHAIN_TOO_LONG);
	TEST_ERR(err);

 out:
	return err;
}

#ifdef USE_TLS
struct wss_test {
	struct sip *cli;
	struct dnsc *dnsc;
	struct tls *tls;
	struct tmr tmr;
	unsigned n_recv;
};


static bool wss_msg_handler(const struct sip_msg *msg, void *arg)
{
	struct wss_test *wt = arg;
	(void)msg;

	++wt->n_recv;
	re_cancel();

	return true;
}


static void wss_timeout_handler(void *arg)
{
	(void)arg;

	re_cancel();
}


static int wss_client_alloc(struct wss_test *wt)
{
	struct sa laddr;
	int err;

	err = sa_set_str(&laddr, "127.0.0.1", 0);
	if (err)
		return err;

	err = sip_alloc(&wt->cli, wt->dnsc, 32, 32, 32, "retest", NULL,
			NULL);
	if (err)
		return err;

	return sip_transp_add_websock(wt->cli, SIP_TRANSP_WSS, &laddr,
				      false, NULL, wt->tls);
}


static int wss_send(struct wss_test *wt, const struct sa *dst, char *host)
{
	struct mbuf *mb;
	int err;

	mb = mbuf_alloc(512);
	if (!mb)
		return ENOMEM;

	err = mbuf_printf(mb,
			  "OPTIONS sip:retest.server.org SIP/2.0\r\n"
			  "Via: SIP/2.0/WSS 127.0.0.1;branch=z9hG4bKretest\r\n"
			  "Max-Forwards: 70\r\n"
			  "To: <sip:retest.server.org>\r\n"
			  "From: <sip:retest@example.com>;tag=1234\r\n"
			  "Call-ID: 0123456789@retest\r\n"
			  "CSeq: 1 OPTIONS\r\n"
			  "Content-Length: 0\r\n"
			  "\r\n");
	if (err)
		goto out;

	mb->pos = 0;

	err = sip_send_conn(wt->cli, NULL, SIP_TRANSP_WSS, dst, host, mb,
			    NULL, NULL);

 out:
	mem_deref(mb);

	return err;
}


/*
 * Verify that the SIP/WSS transport validates the server identity against
 * the target hostname, and not against the resolved address which is used
 * to build the websock URI.
 */
int test_sip_transp_wss_verify_host(void)
{
	struct sip *srv = NULL;
	struct sip_lsnr *lsnr = NULL;
	struct wss_test wt;
	struct sa laddr, dst, dns;
	char cert[256], cafile[256];
	char hostname[] = "retest.server.org";
	char wrongname[] = "retest.attacker.org";
	int err;

	memset(&wt, 0, sizeof(wt));
	tmr_init(&wt.tmr);

	/* self-signed cert for 'retest.server.org' that also carries an
	 * IP:127.0.0.1 subjectAltName, so that case 3 below (no explicit
	 * hostname, verified against the numeric peer address) succeeds */
	(void)re_snprintf(cert, sizeof(cert),
			  "%s/sni/server-verifyhost.pem", test_datapath());
	(void)re_snprintf(cafile, sizeof(cafile),
			  "%s/sni/server-verifyhost.pem", test_datapath());

	err = sa_set_str(&laddr, "127.0.0.1", 0);
	TEST_ERR(err);

	err = sa_set_str(&dns, "127.0.0.1", 53);    /* note: unused */
	TEST_ERR(err);

	err = dnsc_alloc(&wt.dnsc, NULL, &dns, 1);
	TEST_ERR(err);

	/* SIP/WSS server with a certificate for 'retest.server.org' */
	err = sip_alloc(&srv, NULL, 32, 32, 32, "retest srv", NULL, NULL);
	TEST_ERR(err);

	err = sip_transp_add_websock(srv, SIP_TRANSP_WSS, &laddr, true,
				     cert, NULL);
	TEST_ERR(err);

	err = sip_listen(&lsnr, srv, true, wss_msg_handler, &wt);
	TEST_ERR(err);

	err = sip_transp_laddr(srv, &dst, SIP_TRANSP_WSS, &laddr);
	TEST_ERR(err);

	err = tls_alloc(&wt.tls, TLS_METHOD_TLS, NULL, NULL);
	TEST_ERR(err);

	err = tls_add_ca(wt.tls, cafile);
	TEST_ERR(err);

	/* 1. matching hostname: the connection must be established */
	err = wss_client_alloc(&wt);
	TEST_ERR(err);

	err = wss_send(&wt, &dst, hostname);
	TEST_ERR(err);

	err = re_main_timeout(5000);
	TEST_ERR(err);
	TEST_EQUALS(1, wt.n_recv);

	sip_close(wt.cli, true);
	wt.cli = mem_deref(wt.cli);

	/* 2. hostname not covered by the certificate: must be rejected */
	err = wss_client_alloc(&wt);
	TEST_ERR(err);

	err = wss_send(&wt, &dst, wrongname);
	TEST_ERR(err);

	tmr_start(&wt.tmr, 500, wss_timeout_handler, &wt);
	err = re_main_timeout(5000);
	TEST_ERR(err);
	TEST_EQUALS(1, wt.n_recv);

	/* 3. no hostname, on the transport (and HTTP client) used above:
	 *    the previous hostname must not be inherited */
	err = wss_send(&wt, &dst, NULL);
	TEST_ERR(err);

	err = re_main_timeout(5000);
	TEST_ERR(err);
	TEST_EQUALS(2, wt.n_recv);

 out:
	tmr_cancel(&wt.tmr);

	sip_close(wt.cli, true);
	wt.cli = mem_deref(wt.cli);

	mem_deref(lsnr);
	sip_close(srv, true);
	mem_deref(srv);

	/* let the pending websock connections close down */
	tmr_start(&wt.tmr, 100, wss_timeout_handler, &wt);
	(void)re_main_timeout(1000);
	tmr_cancel(&wt.tmr);

	mem_deref(wt.tls);
	mem_deref(wt.dnsc);

	return err;
}
#endif


/*
 * Start-line bounds in sip_msg_decode(). A start line with no LF within
 * STARTLINE_MAX must be rejected before it is matched, and a short start
 * line without LF must be reported as incomplete. The worst-case input for
 * the old unanchored match is "A...A B...B\r" at TCP_BUFSIZE_MAX (64 KiB).
 */
int test_sip_startline_dos(void)
{
	static const char req[] =
		"OPTIONS sip:alice@example.com SIP/2.0\r\n"
		"Content-Length: 0\r\n"
		"\r\n";
	const size_t len = 65536;
	struct mbuf *mb = NULL;
	struct sip_msg *msg = NULL;
	int derr;
	int err = 0;

	mb = mbuf_alloc(len);
	if (!mb)
		return ENOMEM;

	/* "A...A B...B\r": two greedy tokens, a space, a bare CR, no LF */
	memset(mb->buf, 'A', len);
	mb->buf[len / 2] = ' ';
	mb->buf[len - 1] = '\r';
	mb->pos = 0;
	mb->end = len;

	/* no line end within STARTLINE_MAX: rejected, no partial message */
	derr = sip_msg_decode(&msg, mb);
	TEST_EQUALS(EBADMSG, derr);
	TEST_ASSERT(msg == NULL);

	/* a short start line without LF is incomplete, not malformed */
	mb->end = 64;
	derr = sip_msg_decode(&msg, mb);
	TEST_EQUALS(ENODATA, derr);
	TEST_ASSERT(msg == NULL);

	/* a valid start line still decodes */
	mbuf_rewind(mb);
	err = mbuf_write_str(mb, req);
	TEST_ERR(err);
	mb->pos = 0;

	err = sip_msg_decode(&msg, mb);
	TEST_ERR(err);
	TEST_STRCMP("OPTIONS", 7, msg->met.p, msg->met.l);

 out:
	mem_deref(msg);
	mem_deref(mb);
	return err;
}
