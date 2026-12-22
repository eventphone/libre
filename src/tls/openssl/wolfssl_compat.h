/**
 * @file wolfssl_compat.h  OpenSSL API gaps of wolfSSL's compatibility layer
 *
 * Copyright (C) 2026 The snom-3xx-oss authors
 *
 * Only included with USE_WOLFSSL (wolfSSL built with --enable-opensslall
 * --enable-opensslextra; <wolfssl/options.h> is force-included first).
 */

#include <wolfssl/error-ssl.h>
#include <wolfssl/wolfcrypt/asn.h>
#include <wolfssl/wolfcrypt/error-crypt.h>

#ifndef SSL_verify_cb
typedef VerifyCallback SSL_verify_cb;
#endif

/* OpenSSL's SSL_set_hostflags() sets the flags on the connection's
 * verification parameters; wolfSSL has the parameter function only. */
#ifndef SSL_set_hostflags
#define SSL_set_hostflags(ssl, flags) \
	(void)X509_VERIFY_PARAM_set_hostflags(SSL_get0_param(ssl), (flags))
#endif
