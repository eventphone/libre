/**
 * @file http.h  HTTP Private Interface
 *
 * Copyright (C) 2010 Creytiv.com
 */


struct http_chunk {
	size_t size;
	unsigned lf;
	bool trailer;
	bool digit;
	bool blank;
	bool param;
};


int http_chunk_decode(struct http_chunk *chunk, struct mbuf *mb, size_t *size);


bool http_is_token(const char *str, size_t len);
bool http_hdr_valid(const struct pl *hdr);
bool http_str_clean(const struct pl *pl);


int http_request_addr_tls(struct http_req **reqp, struct http_cli *cli,
			  const char *met, const char *uri,
			  const struct sa *addr, const char *tlshn,
			  http_resp_h *resph, http_data_h *datah,
			  http_bodyh *bodyh, void *arg, const char *fmt, ...);
