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
