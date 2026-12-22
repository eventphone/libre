/**
 * @file tls.c  TLS testcode
 *
 * Copyright (C) 2010 Creytiv.com
 */
#include <openssl/ssl.h>
#include <openssl/err.h>
#include <string.h>
#include <re.h>
#include "test.h"


#define DEBUG_MODULE "tlstest"
#define DEBUG_LEVEL 5
#include <re_dbg.h>


struct tls_test {
	struct tls *tls;
	struct tls *tls2;
	struct tls_conn *sc_cli;
	struct tls_conn *sc_srv;
	struct tcp_sock *ts;
	struct tcp_conn *tc_cli;
	struct tcp_conn *tc_srv;
	enum tls_keytype keytype;
	bool estab_cli;
	bool estab_srv;
	bool send_done_cli;
	size_t recv_cli;
	size_t recv_srv;
	int err;
};


static const char *payload = "0123456789";


static void check(struct tls_test *tt, int err)
{
	if (tt->err == 0)
		tt->err = err;

	if (tt->err)
		re_cancel();
}


static void can_send(struct tls_test *tt)
{
	struct mbuf *mb;
	int err = 0;

	if (!tt->estab_cli || !tt->estab_srv || tt->send_done_cli)
		return;

	mb = mbuf_alloc(256);
	if (!mb) {
		err = ENOMEM;
		goto out;
	}

	err = mbuf_write_str(mb, payload);
	if (err)
		goto out;

	mb->pos = 0;
	err = tcp_send(tt->tc_cli, mb);

	if (!err)
		tt->send_done_cli = true;

 out:
	mem_deref(mb);

	check(tt, err);
}


static void client_estab_handler(void *arg)
{
	struct tls_test *tt = arg;
	int err = 0;

	tt->estab_cli = true;
	can_send(tt);

	check(tt, err);
}


static void client_recv_handler(struct mbuf *mb, void *arg)
{
	struct tls_test *tt = arg;
	int err = 0;

	if (!tt->estab_cli) {
		(void)re_fprintf(stderr, "unexpected data received"
				 " on client [%02w]\n",
				 mbuf_buf(mb), mbuf_get_left(mb));
		check(tt, EPROTO);
	}

	++tt->recv_cli;

	TEST_MEMCMP(payload, strlen(payload),
			mbuf_buf(mb), mbuf_get_left(mb));

 out:
	check(tt, err);

	/* We are done */
	re_cancel();
}


static void client_close_handler(int err, void *arg)
{
	struct tls_test *tt = arg;

	if (!tt->estab_cli)
		check(tt, err);
}


static void server_estab_handler(void *arg)
{
	struct tls_test *tt = arg;
	tt->estab_srv = true;
	can_send(tt);
}


static void server_recv_handler(struct mbuf *mb, void *arg)
{
	struct tls_test *tt = arg;
	int err = 0;

	if (!tt->estab_srv) {
		check(tt, EPROTO);
		return;
	}

	++tt->recv_srv;

	TEST_MEMCMP(payload, strlen(payload),
		    mbuf_buf(mb), mbuf_get_left(mb));

	/* echo */
	err = tcp_send(tt->tc_srv, mb);
	if (err) {
		DEBUG_WARNING("server: tcp_send error (%m)\n", err);
	}

 out:
	check(tt, err);
}


static void server_close_handler(int err, void *arg)
{
	struct tls_test *tt = arg;

	if (!tt->estab_cli)
		check(tt, err);
}


static void server_conn_handler(const struct sa *peer, void *arg)
{
	struct tls_test *tt = arg;
	int err;
	(void)peer;

	err = tcp_accept(&tt->tc_srv, tt->ts, server_estab_handler,
			 server_recv_handler, server_close_handler, tt);
	check(tt, err);

	err = tls_start_tcp(&tt->sc_srv, tt->tls, tt->tc_srv, 0);
	check(tt, err);
}


static int test_tls_base(enum tls_keytype keytype, bool add_ca, int exp_verr,
	bool test_sess_reuse, int forced_version)
{
	struct tls_test tt;
	struct sa srv;
	int err, verr;
	unsigned long int i, rounds = 1 + (unsigned long int) test_sess_reuse;

	memset(&tt, 0, sizeof(tt));

	tt.keytype = keytype;

	err = sa_set_str(&srv, "127.0.0.1", 0);
	if (err)
		goto out;

	err = tls_alloc(&tt.tls, TLS_METHOD_TLS, NULL, NULL);
	if (err)
		goto out;

	if (forced_version >= 0) {
		TEST_EQUALS(0,
			tls_set_min_proto_version(tt.tls, forced_version));
		TEST_EQUALS(0,
			tls_set_max_proto_version(tt.tls, forced_version));
	}

	switch (keytype) {

	case TLS_KEYTYPE_EC:
		err = tls_set_certificate(tt.tls, test_certificate_ecdsa,
					  strlen(test_certificate_ecdsa));
		if (err)
			goto out;
		break;

	default:
		err = EINVAL;
		goto out;
	}

	if (add_ca) {
		char cafile[256];

		re_snprintf(cafile, sizeof(cafile), "%s/server-ecdsa.pem",
			    test_datapath());

		err = tls_add_ca(tt.tls, cafile);
		if (err)
			goto out;
	}

	err = tcp_listen(&tt.ts, &srv, server_conn_handler, &tt);
	if (err)
		goto out;

	err = tcp_sock_local_get(tt.ts, &srv);
	if (err)
		goto out;

	err = tls_set_session_reuse(tt.tls, test_sess_reuse);
	if (err)
		goto out;

	for (i = 0; i < rounds; i++) {
		tt.send_done_cli = false;
		err = tcp_connect(&tt.tc_cli, &srv, client_estab_handler,
			client_recv_handler, client_close_handler, &tt);
		if (err)
			goto out;

		err = tls_start_tcp(&tt.sc_cli, tt.tls, tt.tc_cli, 0);
		if (err)
			goto out;

		if (exp_verr == 0) {

			err = tls_set_verify_server(tt.sc_cli, "127.0.0.1");
			if (err)
				goto out;
		}

		err = re_main_timeout(800);
		if (err)
			goto out;

		if (tt.err) {
			err = tt.err;
			goto out;
		}

		TEST_EQUALS(true, tt.estab_cli);
		TEST_EQUALS(true, tt.estab_srv);
		TEST_EQUALS(1, tt.recv_cli);
		TEST_EQUALS(1+i, tt.recv_srv);

		verr = tls_peer_verify(tt.sc_cli);
		TEST_EQUALS(exp_verr, verr);

		if (test_sess_reuse) {
			TEST_EQUALS(i == 0 ? false : true,
				tls_session_reused(tt.sc_cli));
		}

		tt.sc_cli = mem_deref(tt.sc_cli);
		tt.sc_srv = mem_deref(tt.sc_srv);
		tt.tc_cli = mem_deref(tt.tc_cli);
		tt.tc_srv = mem_deref(tt.tc_srv);
		tt.estab_cli = false;
		tt.estab_srv = false;
		tt.recv_cli = 0;
	}

 out:
	/* NOTE: close context first */
	mem_deref(tt.tls);

	mem_deref(tt.sc_cli);
	mem_deref(tt.sc_srv);
	mem_deref(tt.tc_cli);
	mem_deref(tt.tc_srv);
	mem_deref(tt.ts);

	return err;
}


int test_tls_session_reuse_tls_v12(void)
{
	return test_tls_base(TLS_KEYTYPE_EC, false, EAUTH, true,
		TLS1_2_VERSION);
}


/* TLS v1.3 session reuse is not yet supported by libre */
int test_tls_session_reuse(void)
{
	return test_tls_base(TLS_KEYTYPE_EC, false, EAUTH, true, -1);
}


int test_tls(void)
{
	return test_tls_base(TLS_KEYTYPE_EC, false, EAUTH, false, -1);
}


int test_tls_ec(void)
{
	int err;

	err = test_tls_base(TLS_KEYTYPE_EC, false, EAUTH, false, -1);
	TEST_ERR(err);

	err = test_tls_base(TLS_KEYTYPE_EC, true, 0, false, -1);
	TEST_ERR(err);

out:
	return err;
}


int test_tls_selfsigned(void)
{
	struct tls *tls = NULL;
	uint8_t fp[32];
	int err;

	err = tls_alloc(&tls, TLS_METHOD_TLS, NULL, NULL);
	if (err)
		goto out;

	err = tls_set_selfsigned_ec(tls, "re_ec@test", "unknown");
	TEST_EQUALS(err, ENOTSUP);

	err = tls_set_selfsigned_ec(tls, "re_ec@test", "prime256v1");
	TEST_ERR(err);

	/* verify fingerprint of the self-signed certificate */
	err = tls_fingerprint(tls, TLS_FINGERPRINT_SHA256, fp, sizeof(fp));
	TEST_ERR(err);

 out:
	mem_deref(tls);
	return err;
}


int test_tls_certificate(void)
{
	struct tls *tls = NULL;
	re_nonstring static const uint8_t test_fingerprint[32] =
		"\xe2\x18\x4d\xf9\xf1\x7f\xa0\x18"
		"\x16\xb3\x40\x3e\x7d\x47\xa4\x02"
		"\x61\x9c\xec\x1b\xa7\x76\xac\xa1"
		"\x4b\x70\xa5\x3d\x55\x1c\x52\xc7";
	uint8_t fp[32];
	struct mbuf *mb = NULL;
	int err;

	err = tls_alloc(&tls, TLS_METHOD_TLS, NULL, NULL);
	if (err)
		goto out;

	mb = mbuf_alloc(20);
	if (!mb) {
		err = ENOMEM;
		goto out;
	}

	err = tls_get_subject(tls, mb);
	TEST_EQUALS(ENOENT, err);

	err = tls_set_certificate(tls, test_certificate_ecdsa,
				  strlen(test_certificate_ecdsa));
	TEST_EQUALS(0, err);

	/* verify fingerprint of the certificate */
	err = tls_fingerprint(tls, TLS_FINGERPRINT_SHA256, fp, sizeof(fp));
	TEST_ERR(err);

	TEST_MEMCMP(test_fingerprint, sizeof(test_fingerprint),
		    fp, sizeof(fp));

	err = tls_get_subject(tls, mb);
	TEST_ERR(err);

 out:
	mem_deref(tls);
	mem_deref(mb);
	return err;
}


int test_tls_false_cafile_path(void)
{
	int err = 0;
	struct tls *tls = NULL;
	const char *cafile_wrong = "/some/path/to/wrong/file.crt";
	const char *capath_wrong = "/some/path/to/nothing";

	err = tls_alloc(&tls, TLS_METHOD_TLS, NULL, NULL);
	if (err)
		goto out;

	err = tls_add_cafile_path(tls, NULL, NULL);
	TEST_EQUALS(EINVAL, err);

	err = tls_add_cafile_path(tls, cafile_wrong, NULL);
	TEST_EQUALS(ENOENT, err);

	err = tls_add_cafile_path(tls, NULL, capath_wrong);
	TEST_EQUALS(ENOTDIR, err);

	err = tls_add_cafile_path(tls, cafile_wrong, capath_wrong);
	TEST_EQUALS(ENOTDIR, err);

	err = 0;

  out:
	mem_deref(tls);
	return err;
}


int test_tls_cli_conn_change_cert(void)
{
	struct tls_test tt;
	struct sa srv;
	int err;
	char clientcert[256];
	char clientcert_cn[256];
	char *exp_clientcert_cn = "Mr Retest Client Cert";

	memset(&tt, 0, sizeof(tt));

	tt.keytype = TLS_KEYTYPE_EC;

	err = sa_set_str(&srv, "127.0.0.1", 0);
	if (err)
		goto out;

	err = tls_alloc(&tt.tls, TLS_METHOD_TLS, NULL, NULL);
	if (err)
		goto out;

	tls_set_verify_client_trust_all(tt.tls);

	err = tls_set_certificate(tt.tls, test_certificate_ecdsa,
		strlen(test_certificate_ecdsa));
	if (err)
		goto out;

	err = tcp_listen(&tt.ts, &srv, server_conn_handler, &tt);
	if (err)
		goto out;

	err = tcp_sock_local_get(tt.ts, &srv);
	if (err)
		goto out;

	err = tcp_connect(&tt.tc_cli, &srv, client_estab_handler,
			  client_recv_handler, client_close_handler, &tt);
	if (err)
		goto out;

	err = tls_start_tcp(&tt.sc_cli, tt.tls, tt.tc_cli, 0);
	if (err)
		goto out;

	/* actual test cases*/
	err = tls_conn_change_cert(tt.sc_cli, NULL);
	TEST_EQUALS(EINVAL, err);

	err = tls_conn_change_cert(NULL, clientcert);
	TEST_EQUALS(EINVAL, err);

	memset(clientcert, 0, sizeof(clientcert));
	(void)re_snprintf(clientcert, sizeof(clientcert),
		"%s/not_a_file.pem", test_datapath());

	int ret = tls_conn_change_cert(tt.sc_cli, clientcert);
	ASSERT_TRUE(ret==EINVAL || ret==ENOENT || ret==ENOSYS);

	if (ret == ENOSYS) {
		err = 0;
		goto out;
	}

	memset(clientcert, 0, sizeof(clientcert));
	(void)re_snprintf(clientcert, sizeof(clientcert),
		"%s/client_wrongkey.pem", test_datapath());

	err = tls_conn_change_cert(tt.sc_cli, clientcert);
	TEST_EQUALS(EKEYREJECTED, err);

	memset(clientcert, 0, sizeof(clientcert));
	(void)re_snprintf(clientcert, sizeof(clientcert), "%s/client.pem",
		test_datapath());

	err = tls_conn_change_cert(tt.sc_cli, clientcert);
	if (err)
		goto out;

	err = re_main_timeout(800);
	if (err)
		goto out;

	err = tls_peer_common_name(tt.sc_srv, clientcert_cn,
		sizeof(clientcert_cn));
	if (err) {
		if (!tt.sc_srv) {
			TEST_EQUALS(EINVAL, err);
			err = 0;
			goto out;
		}
	}

	TEST_STRCMP(exp_clientcert_cn, strlen(exp_clientcert_cn),
		clientcert_cn, strlen(clientcert_cn));

	if (tt.err) {
		err = tt.err;
		goto out;
	}

 out:
	/* NOTE: close context first */
	mem_deref(tt.tls);

	mem_deref(tt.sc_cli);
	mem_deref(tt.sc_srv);
	mem_deref(tt.tc_cli);
	mem_deref(tt.tc_srv);
	mem_deref(tt.ts);

	return err;
}


/**
 * SNI Test
 *
 * - UAS opens a TLS connection to UAC by sending a client hello with SNI
 * - UAC chooses a certificate with matching SNI
 * - UAC verifies the chain and common name of the UAS
 * - UAS verifies the chain and common name of the UAC
 *
 * @return 0 if success, otherwise errorcode
 */
int test_tls_sni(void)
{
	struct tls_test tt;
	struct sa srv;
	int err;
	const char *dp = test_datapath();
	char path[256];

	memset(&tt, 0, sizeof(tt));

	err = sa_set_str(&srv, "127.0.0.1", 0);
	TEST_ERR(err);

	/* UAC global not matching cert (test checks that it is not used) */
	re_snprintf(path, sizeof(path), "%s/client.pem", dp);
	err = tls_alloc(&tt.tls, TLS_METHOD_TLS, path, NULL);
	TEST_ERR(err);

	/* UAS cert + intermediate CA */
	re_snprintf(path, sizeof(path), "%s/sni/server-interm.pem", dp);
	err = tls_alloc(&tt.tls2, TLS_METHOD_TLS, path, NULL);
	TEST_ERR(err);

	/* set root CA at UAC and UAS */
	re_snprintf(path, sizeof(path), "%s/sni/root-ca.pem", dp);
	err  = tls_add_ca(tt.tls, path);
	err |= tls_add_ca(tt.tls2, path);
	TEST_ERR(err);

	/* UAC cert + intermediate CA */
	re_snprintf(path, sizeof(path), "%s/sni/client-interm.pem", dp);
	err = tls_add_certf(tt.tls, path, "retest.server.org");
	TEST_ERR(err);

	/* UAC listens (as TLS server)*/
	err = tcp_listen(&tt.ts, &srv, server_conn_handler, &tt);
	TEST_ERR(err);

	err = tcp_sock_local_get(tt.ts, &srv);
	TEST_ERR(err);

	/* UAS connects to UAC (as TLS client) */
	err = tcp_connect(&tt.tc_cli, &srv, client_estab_handler,
			  client_recv_handler, client_close_handler, &tt);
	TEST_ERR(err);

	err = tls_start_tcp(&tt.sc_cli, tt.tls2, tt.tc_cli, 0);
	TEST_ERR(err);

	err = tls_set_verify_server(tt.sc_cli, "retest.client.org");
	TEST_ERR(err);

	err = re_main_timeout(800);
	TEST_ERR(err);

	if (tt.err) {
		err = tt.err;
		goto out;
	}

	ASSERT_TRUE(tt.estab_cli);
	ASSERT_TRUE(tt.estab_srv);
	ASSERT_EQ(1, tt.recv_cli);
	ASSERT_EQ(1, tt.recv_srv);

	err = tls_peer_verify(tt.sc_cli);
	ASSERT_EQ(0, err);

 out:
	/* NOTE: close context first */
	mem_deref(tt.tls);
	mem_deref(tt.tls2);
	mem_deref(tt.sc_cli);
	mem_deref(tt.sc_srv);
	mem_deref(tt.tc_cli);
	mem_deref(tt.tc_srv);
	mem_deref(tt.ts);

	return err;
}


static int sni_handshake(struct tls *srv_tls, struct tls *cli_tls,
			 const char *sni, char *cn, size_t cn_sz,
			 uint32_t timeout_ms)
{
	struct tls_test tt;
	struct sa srv;
	int err;

	memset(&tt, 0, sizeof(tt));
	tt.tls = srv_tls;

	err = sa_set_str(&srv, "127.0.0.1", 0);
	TEST_ERR(err);

	err = tcp_listen(&tt.ts, &srv, server_conn_handler, &tt);
	TEST_ERR(err);

	err = tcp_sock_local_get(tt.ts, &srv);
	TEST_ERR(err);

	err = tcp_connect(&tt.tc_cli, &srv, client_estab_handler,
			  client_recv_handler, client_close_handler, &tt);
	TEST_ERR(err);

	err = tls_start_tcp(&tt.sc_cli, cli_tls, tt.tc_cli, 0);
	TEST_ERR(err);

	err = tls_set_verify_server(tt.sc_cli, sni);
	TEST_ERR(err);

	err = re_main_timeout(timeout_ms);
	TEST_ERR(err);

	if (tt.err)
		err = tt.err;
	else if (!tt.estab_cli || !tt.estab_srv)
		err = EPROTO;
	else
		err = tls_peer_common_name(tt.sc_cli, cn, cn_sz);

 out:
	mem_deref(tt.sc_cli);
	mem_deref(tt.sc_srv);
	mem_deref(tt.tc_cli);
	mem_deref(tt.tc_srv);
	mem_deref(tt.ts);

	return err;
}


int test_tls_sni_alt_name(void)
{
	static const struct {
		const char *sni;
		const char *host;  /* NULL: no match */
	} testv[] = {
		{NULL,                 "nosan"},  /* no SNI: first cert */
		{"",                   "nosan"},
		{"retest.client.org",  "client"},
		{"alt1.retest.org",    "altname"},  /* after an IP SAN */
		{"alt2.retest.org",    "altname"},  /* second DNS SAN */
		{"127.0.0.1",          "altname"},  /* second IP SAN */
		{"192.0.2.1",          NULL},
		{"unknown.retest.org", NULL},
		{"Mr Retest Alt Nam",  NULL},
	};
	struct tls *srv_tls = NULL;
	struct tls *cli_tls = NULL;
	char path[256];
	char cn[64];
	int err;

	err = tls_alloc(&srv_tls, TLS_METHOD_TLS, NULL, NULL);
	TEST_ERR(err);

	ASSERT_TRUE(!tls_sni_cert_host(NULL, "alt1.retest.org"));
	ASSERT_TRUE(!tls_sni_cert_host(srv_tls, "retest.client.org"));

	/* client.pem has no subjectAltName extension at all */
	err  = tls_add_certf(srv_tls, test_datafile(path, sizeof(path),
				"client.pem"), "nosan");
	err |= tls_add_certf(srv_tls, test_datafile(path, sizeof(path),
				"sni/client-interm.pem"), "client");
	err |= tls_add_certf(srv_tls, test_datafile(path, sizeof(path),
				"sni/server-altname.pem"), "altname");
	TEST_ERR(err);

	for (size_t i = 0; i < RE_ARRAY_SIZE(testv); i++) {
		const char *host = tls_sni_cert_host(srv_tls, testv[i].sni);

		if (testv[i].host) {
			ASSERT_EQ(0, str_cmp(testv[i].host, host));
		}
		else {
			ASSERT_TRUE(!host);
		}
	}

#ifdef USE_WOLFSSL
	/* wolfSSL refuses to accept on a server without a certificate and
	 * key of its own before the SNI callback could pick one
	 * (NO_PRIVATE_KEY), and srv_tls has none: only the lookup above
	 * applies. */
	goto out;
#endif

	/* handshake: the server presents the SAN-matched certificate */
	err = tls_alloc(&cli_tls, TLS_METHOD_TLS, NULL, NULL);
	TEST_ERR(err);

	err = tls_add_ca(cli_tls, test_datafile(path, sizeof(path),
			 "sni/server-altname.pem"));
	TEST_ERR(err);

	err = sni_handshake(srv_tls, cli_tls, "alt2.retest.org",
			    cn, sizeof(cn), 800);
	TEST_ERR(err);
	ASSERT_EQ(0, str_cmp("Mr Retest Alt Name", cn));

	/* handshake: the server rejects an SNI without a match */
	err = sni_handshake(srv_tls, cli_tls, "unknown.retest.org",
			    cn, sizeof(cn), 800);
	ASSERT_TRUE(err != 0);
	err = 0;

 out:
	mem_deref(cli_tls);
	mem_deref(srv_tls);

	return err;
}


/**
 * Verify that tls_set_verify_server() rejects an IP-literal host when the
 * peer certificate has no matching iPAddress subjectAltName -- a CN of
 * "127.0.0.1" alone must not be accepted (OpenSSL never falls back to the
 * CN for IP address checks, unlike hostname checks).
 */
int test_tls_verify_server_ip(void)
{
	struct tls_test tt;
	struct sa srv;
	const char *dp = test_datapath();
	char path[256];
	int err;

	memset(&tt, 0, sizeof(tt));

	err = sa_set_str(&srv, "127.0.0.1", 0);
	TEST_ERR(err);

	/* server cert for CN=retest.server.org, no IP SAN */
	re_snprintf(path, sizeof(path), "%s/sni/server-interm.pem", dp);
	err = tls_alloc(&tt.tls, TLS_METHOD_TLS, path, NULL);
	TEST_ERR(err);

	err = tls_alloc(&tt.tls2, TLS_METHOD_TLS, NULL, NULL);
	TEST_ERR(err);

	re_snprintf(path, sizeof(path), "%s/sni/root-ca.pem", dp);
	err = tls_add_ca(tt.tls2, path);
	TEST_ERR(err);

	err = tcp_listen(&tt.ts, &srv, server_conn_handler, &tt);
	TEST_ERR(err);

	err = tcp_sock_local_get(tt.ts, &srv);
	TEST_ERR(err);

	err = tcp_connect(&tt.tc_cli, &srv, client_estab_handler,
			  client_recv_handler, client_close_handler, &tt);
	TEST_ERR(err);

	err = tls_start_tcp(&tt.sc_cli, tt.tls2, tt.tc_cli, 0);
	TEST_ERR(err);

	err = tls_set_verify_server(tt.sc_cli, "127.0.0.1");
	TEST_ERR(err);

	err = re_main_timeout(800);
	TEST_ERR(err);

	if (tt.err == ENOMEM) {
		err = ENOMEM;
		goto out;
	}
	/* the handshake must fail; connect must never be established */
	ASSERT_EQ(EPROTO, tt.err);
	ASSERT_TRUE(!tt.estab_cli);

	err = 0;

 out:
	/* NOTE: close context first */
	mem_deref(tt.tls);
	mem_deref(tt.tls2);
	mem_deref(tt.sc_cli);
	mem_deref(tt.sc_srv);
	mem_deref(tt.tc_cli);
	mem_deref(tt.tc_srv);
	mem_deref(tt.ts);

	return err;
}


static int groups_handshake(const char *srv_groups, const char *cli_groups,
			    uint32_t timeout_ms)
{
	struct tls *srv_tls = NULL, *cli_tls = NULL;
	char cn[64];
	int err;

	err = tls_alloc(&srv_tls, TLS_METHOD_TLS, NULL, NULL);
	TEST_ERR(err);
	err = tls_set_certificate(srv_tls, test_certificate_ecdsa,
				  strlen(test_certificate_ecdsa));
	TEST_ERR(err);
	err = tls_alloc(&cli_tls, TLS_METHOD_TLS, NULL, NULL);
	TEST_ERR(err);

	tls_disable_verify_server(cli_tls);

	err = tls_set_groups(srv_tls, srv_groups);
	TEST_ERR(err);
	err = tls_set_groups(cli_tls, cli_groups);
	TEST_ERR(err);

	err = sni_handshake(srv_tls, cli_tls, "retest.org", cn, sizeof(cn),
			    timeout_ms);

 out:
	mem_deref(cli_tls);
	mem_deref(srv_tls);
	return err;
}


int test_tls_set_groups(void)
{
	struct tls *tls = NULL;
	bool hybrid;
	uint64_t t0;
	int err;

	err = tls_alloc(&tls, TLS_METHOD_TLS, NULL, NULL);
	TEST_ERR(err);

	TEST_EQUALS(EINVAL, tls_set_groups(NULL, "P-256"));
	TEST_EQUALS(EINVAL, tls_set_groups(tls, NULL));
	TEST_EQUALS(ENOTSUP, tls_set_groups(tls, "nonsense"));
	TEST_EQUALS(ENOTSUP, tls_set_groups(tls, "P-256:nonsense"));
	TEST_EQUALS(0, tls_set_groups(tls, "X25519:P-256"));

	/* OpenSSL < 3.5 or wolfSSL without ML-KEM refuse the hybrid: skip
	 * the hybrid parts only */
	err = tls_set_groups(tls, "X25519MLKEM768:X25519:P-256");
	hybrid = (err == 0);
	if (!hybrid) {
		TEST_EQUALS(ENOTSUP, err);
		(void)re_printf("no hybrid group in this TLS library, "
				"skipping the hybrid checks\n");
	}

	/* OpenSSL takes an empty list, so libre refuses it for all libraries */
	TEST_EQUALS(EINVAL, tls_set_groups(tls, ""));

	/* a common group: the handshake completes */
	err = groups_handshake("X25519:P-256", "P-256", 800);
	TEST_ERR(err);

	/* This shows that the hybrid list is accepted and that a handshake
	 * succeeds with it, not that ML-KEM was negotiated: the negotiated
	 * group cannot be read back through libre's API. */
	if (hybrid) {
		err = groups_handshake("X25519MLKEM768:X25519:P-256",
				       "X25519MLKEM768:X25519:P-256", 800);
		TEST_ERR(err);
	}

	/* No common group: the handshake must fail, and fail by the
	 * handshake itself (the failed connection ends the main loop at
	 * once), not by the 10 s timeout given to the helper. The first part
	 * cannot tell the library's alert apart from other errors, so the
	 * duration is what shows the failure came from the handshake. */
	t0 = tmr_jiffies();
	err = groups_handshake("X25519", "P-256", 10000);
	TEST_ASSERT(err != 0);
	TEST_ASSERT(tmr_jiffies() - t0 < 5000);
	err = 0;

 out:
	mem_deref(tls);
	return err;
}


static int verify_ca_load(struct mbuf *mb, const char *file)
{
	char path[256];

	return test_load_file(mb, test_datafile(path, sizeof(path), file));
}


/* Connect a client, which checks for host, to a server with certfile */
static int verify_handshake(struct tls *cli_tls, const char *certfile,
			    const char *host)
{
	struct tls *srv_tls = NULL;
	char path[256];
	char cn[64];
	int err;

	err = tls_alloc(&srv_tls, TLS_METHOD_TLS,
			test_datafile(path, sizeof(path), certfile), NULL);
	if (err)
		return err;

	err = sni_handshake(srv_tls, cli_tls, host, cn, sizeof(cn), 5000);

	mem_deref(srv_tls);

	return err;
}


/* With wolfSSL it is easy to trust a certificate for more than it is meant
 * for: whoever has its key could issue certificates for any host. */
int test_tls_add_ca_der_no_ca(void)
{
	static const struct {
		const char *ca;
		const char *server;  /* signed by the key of ca */
		int err;
	} testv[] = {
		{"verify/ca-false.der",  "verify/server-cafalse.pem", EINVAL},
		{"verify/ca-nosign.der", "verify/server-nosign.pem",  EINVAL},
		{"verify/ca-v1.der",     NULL,                        EINVAL},
		{"verify/ca-noku.der",   "verify/server-noku.pem",    0},
		{"verify/ca.der",        "verify/server.pem",         0},
	};
	struct tls *tls = NULL;
	struct mbuf *mb = NULL;
	int err;

	/* one context for all: a refusal must leave it usable */
	err = tls_alloc(&tls, TLS_METHOD_TLS, NULL, NULL);
	TEST_ERR(err);

	for (size_t i = 0; i < RE_ARRAY_SIZE(testv); i++) {

		mb = mbuf_alloc(1024);
		if (!mb) {
			err = ENOMEM;
			goto out;
		}

		err = verify_ca_load(mb, testv[i].ca);
		TEST_ERR(err);

		err = tls_add_ca_der(tls, mb->buf, mb->end);
		TEST_EQUALS(testv[i].err, err);
		TEST_ASSERT(ERR_peek_error() == 0);
		mb = mem_deref(mb);

		if (!testv[i].server)
			continue;

		err = verify_handshake(tls, testv[i].server,
				       "retest.server.org");
		TEST_EQUALS(testv[i].err ? EPROTO : 0, err);
		TEST_EQUALS(testv[i].err ? TLS_VERR_UNTRUSTED : TLS_VERR_NONE,
			    tls_verify_error(tls));
	}

	err = 0;

 out:
	mem_deref(mb);
	mem_deref(tls);
	return err;
}


int test_tls_add_ca_der(void)
{
	struct tls *tls = NULL;
	struct mbuf *mb, *expired;
	size_t len;
	int err;

	mb = mbuf_alloc(1024);
	expired = mbuf_alloc(1024);
	if (!mb || !expired) {
		err = ENOMEM;
		goto out;
	}

	err = verify_ca_load(mb, "verify/ca.der");
	TEST_ERR(err);
	len = mb->end;

	err = tls_alloc(&tls, TLS_METHOD_TLS, NULL, NULL);
	TEST_ERR(err);

	TEST_EQUALS(EINVAL, tls_add_ca_der(NULL, mb->buf, len));
	TEST_EQUALS(EINVAL, tls_add_ca_der(tls, NULL, len));
	TEST_EQUALS(EINVAL, tls_add_ca_der(tls, mb->buf, 0));

	/* truncated */
	TEST_EQUALS(EINVAL, tls_add_ca_der(tls, mb->buf, 1));
	TEST_EQUALS(EINVAL, tls_add_ca_der(tls, mb->buf, len / 2));
	TEST_EQUALS(EINVAL, tls_add_ca_der(tls, mb->buf, len - 1));

	/* trailing bytes */
	mb->pos = mb->end;
	err = mbuf_write_u8(mb, 0x00);
	TEST_ERR(err);
	TEST_EQUALS(EINVAL, tls_add_ca_der(tls, mb->buf, len + 1));

	/* not a certificate */
	TEST_EQUALS(EINVAL, tls_add_ca_der(tls, (const uint8_t *)payload,
					   strlen(payload)));

#ifdef USE_WOLFSSL
	/* a well-formed one that only wolfSSL refuses to add */
	err = verify_ca_load(expired, "verify/ca-expired.der");
	TEST_ERR(err);
	TEST_EQUALS(EINVAL, tls_add_ca_der(tls, expired->buf, expired->end));
#endif

	/* no stale entry in the error queue */
	TEST_ASSERT(ERR_peek_error() == 0);

	/* none of these was added */
	err = verify_handshake(tls, "verify/server.pem", "retest.server.org");
	TEST_EQUALS(EPROTO, err);

	/* the context can still be used */
	err = tls_add_ca_der(tls, mb->buf, len);
	TEST_ERR(err);
	TEST_ASSERT(ERR_peek_error() == 0);

	err = verify_handshake(tls, "verify/server.pem", "retest.server.org");
	TEST_ERR(err);

	/* a second time does no harm */
	err = tls_add_ca_der(tls, mb->buf, len);
	TEST_ERR(err);

 out:
	mem_deref(tls);
	mem_deref(expired);
	mem_deref(mb);
	return err;
}


int test_tls_verify_error(void)
{
	static const struct {
		const char *certfile;
		const char *host;
		enum tls_verr verr;
	} testv[] = {
		{"verify/server.pem", "retest.server.org", TLS_VERR_NONE},
		{"verify/server.pem", "127.0.0.1", TLS_VERR_NONE},
		{"sni/server-interm.pem", "retest.server.org",
			TLS_VERR_UNTRUSTED},
		{"sni/server-altname.pem", "alt1.retest.org",
			TLS_VERR_UNTRUSTED},
		{"verify/server-expired.pem", "retest.server.org",
			TLS_VERR_EXPIRED},
		{"verify/interm-expired.pem", "retest.server.org",
			TLS_VERR_EXPIRED},
		{"verify/server-notyet.pem", "retest.server.org",
			TLS_VERR_NOT_YET},
		{"verify/interm-notyet.pem", "retest.server.org",
			TLS_VERR_NOT_YET},
		{"verify/server.pem", "retest.client.org", TLS_VERR_NAME},
		{"verify/server.pem", "127.0.0.2", TLS_VERR_NAME},
		{"verify/server-client.pem", "retest.server.org",
			TLS_VERR_OTHER},
#ifdef USE_WOLFSSL
		/* OpenSSL cannot load this one for the server */
		{"verify/interm-broken.pem", "retest.server.org",
			TLS_VERR_OTHER},
#endif
		/* a good handshake resets the reason */
		{"verify/server.pem", "retest.server.org", TLS_VERR_NONE},
	};
	static const int versionv[] = {TLS1_2_VERSION, TLS1_3_VERSION};
	struct tls *tls = NULL, *srv_tls = NULL;
	struct mbuf *mb;
	char path[256];
	char cn[64];
	int err;

	mb = mbuf_alloc(1024);
	if (!mb)
		return ENOMEM;

	err = verify_ca_load(mb, "verify/ca.der");
	TEST_ERR(err);

	TEST_EQUALS(TLS_VERR_NONE, tls_verify_error(NULL));

	for (size_t v = 0; v < RE_ARRAY_SIZE(versionv); v++) {

		tls = mem_deref(tls);
		err = tls_alloc(&tls, TLS_METHOD_TLS, NULL, NULL);
		TEST_ERR(err);
		err  = tls_set_min_proto_version(tls, versionv[v]);
		err |= tls_set_max_proto_version(tls, versionv[v]);
		TEST_ERR(err);
		err = tls_add_ca_der(tls, mb->buf, mb->end);
		TEST_ERR(err);

		TEST_EQUALS(TLS_VERR_NONE, tls_verify_error(tls));

		for (size_t i = 0; i < RE_ARRAY_SIZE(testv); i++) {
			const enum tls_verr verr = testv[i].verr;

			err = verify_handshake(tls, testv[i].certfile,
					       testv[i].host);
			TEST_EQUALS(verr ? EPROTO : 0, err);
			TEST_EQUALS(verr, tls_verify_error(tls));
		}
	}

	/* A handshake that fails without a word about the certificate, right
	 * after a refused one: no group in common */
	err = verify_handshake(tls, "verify/server.pem", "retest.client.org");
	TEST_EQUALS(EPROTO, err);
	TEST_EQUALS(TLS_VERR_NAME, tls_verify_error(tls));

	err = tls_alloc(&srv_tls, TLS_METHOD_TLS,
			test_datafile(path, sizeof(path),
				      "verify/server-expired.pem"), NULL);
	TEST_ERR(err);
	err  = tls_set_groups(srv_tls, "X25519");
	err |= tls_set_groups(tls, "P-256");
	TEST_ERR(err);

	err = sni_handshake(srv_tls, tls, "retest.server.org", cn, sizeof(cn),
			    5000);
	TEST_ASSERT(err != 0);
	TEST_EQUALS(TLS_VERR_NONE, tls_verify_error(tls));

	/* Without a check of the server nothing is refused */
	srv_tls = mem_deref(srv_tls);
	tls = mem_deref(tls);
	err = tls_alloc(&tls, TLS_METHOD_TLS, NULL, NULL);
	TEST_ERR(err);
	tls_disable_verify_server(tls);

	err = verify_handshake(tls, "verify/server-expired.pem",
			       "retest.client.org");
	TEST_ERR(err);
	TEST_EQUALS(TLS_VERR_NONE, tls_verify_error(tls));

 out:
	mem_deref(srv_tls);
	mem_deref(tls);
	mem_deref(mb);
	return err;
}


/* The caller may drop its reference to the TLS context while a handshake is
 * still running. A failure then must not write to freed memory. */
int test_tls_verify_error_release(void)
{
	struct tls_test tt;
	struct sa srv;
	char path[256];
	int err;

	memset(&tt, 0, sizeof(tt));

	err = tls_alloc(&tt.tls, TLS_METHOD_TLS,
			test_datafile(path, sizeof(path),
				      "verify/server.pem"), NULL);
	TEST_ERR(err);
	err = tls_alloc(&tt.tls2, TLS_METHOD_TLS, NULL, NULL);
	TEST_ERR(err);

	err = sa_set_str(&srv, "127.0.0.1", 0);
	TEST_ERR(err);
	err = tcp_listen(&tt.ts, &srv, server_conn_handler, &tt);
	TEST_ERR(err);
	err = tcp_sock_local_get(tt.ts, &srv);
	TEST_ERR(err);

	err = tcp_connect(&tt.tc_cli, &srv, client_estab_handler,
			  client_recv_handler, client_close_handler, &tt);
	TEST_ERR(err);
	err = tls_start_tcp(&tt.sc_cli, tt.tls2, tt.tc_cli, 0);
	TEST_ERR(err);
	err = tls_set_verify_server(tt.sc_cli, "retest.server.org");
	TEST_ERR(err);

	tt.tls2 = mem_deref(tt.tls2);

	err = re_main_timeout(5000);
	TEST_ERR(err);

	TEST_EQUALS(EPROTO, tt.err);
	TEST_ASSERT(!tt.estab_cli);

 out:
	mem_deref(tt.tls);
	mem_deref(tt.tls2);
	mem_deref(tt.sc_cli);
	mem_deref(tt.sc_srv);
	mem_deref(tt.tc_cli);
	mem_deref(tt.tc_srv);
	mem_deref(tt.ts);

	return err;
}
