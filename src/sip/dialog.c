/**
 * @file dialog.c  SIP Dialog
 *
 * Copyright (C) 2010 Creytiv.com
 */
#include <string.h>
#include <re_types.h>
#include <re_mem.h>
#include <re_mbuf.h>
#include <re_sa.h>
#include <re_list.h>
#include <re_hash.h>
#include <re_fmt.h>
#include <re_uri.h>
#include <re_sys.h>
#include <re_tmr.h>
#include <re_udp.h>
#include <re_msg.h>
#include <re_sip.h>
#include "sip.h"


struct sip_dialog {
	struct uri route;
	struct sa tls_dst;
	char *tls_host;
	struct mbuf *mb;
	char *callid;
	char *ltag;
	char *rtag;
	char *uri;
	uint32_t hash;
	uint32_t lseq;
	uint32_t rseq;
	uint32_t lseqinv;
	size_t cpos;
	size_t rpos;
	size_t rend;
	enum sip_transp tp;
	uint32_t srcport;
};


struct route_enc {
	struct mbuf *mb;
	size_t *end;
};


static void destructor(void *arg)
{
	struct sip_dialog *dlg = arg;

	mem_deref(dlg->tls_host);
	mem_deref(dlg->callid);
	mem_deref(dlg->ltag);
	mem_deref(dlg->rtag);
	mem_deref(dlg->uri);
	mem_deref(dlg->mb);
}


/* The whole address URI becomes the Request-URI, even when a Route
 * supplies the next hop. uri_decode() can skip a prefix or include
 * whitespace in the scheme. Check before replacing a usable target. */
static int target_decode(struct sip_addr *addr, const struct pl *val)
{
	if (sip_addr_decode(addr, val) || addr->uri.scheme.p != addr->auri.p ||
	    (pl_strcasecmp(&addr->uri.scheme, "sip") &&
	     pl_strcasecmp(&addr->uri.scheme, "sips")))
		return EBADMSG;

	return 0;
}


static int route_decode(struct uri *route, const struct mbuf *mb,
			size_t rend, const char *uri)
{
	struct sip_addr addr;
	struct uri tmp;
	struct pl pl;
	int err;

	if (rend) {
		err = pl_set_mbuf_range(&pl, mb, sizeof("Route: ") - 1, rend);
		if (err)
			return err;

		err = sip_addr_decode(&addr, &pl);
		tmp = addr.uri;
	}
	else {
		pl_set_str(&pl, uri);
		err = uri_decode(&tmp, &pl);
	}

	if (err)
		return err;

	*route = tmp;

	return 0;
}


/**
 * Allocate a SIP Dialog
 *
 * @param dlgp      Pointer to allocated SIP Dialog
 * @param uri       Target URI
 * @param to_uri    To URI
 * @param from_name From displayname (optional)
 * @param from_uri  From URI
 * @param routev    Route vector
 * @param routec    Route count
 *
 * @return 0 if success, otherwise errorcode
 */
int sip_dialog_alloc(struct sip_dialog **dlgp,
		     const char *uri, const char *to_uri,
		     const char *from_name, const char *from_uri,
		     const char *routev[], uint32_t routec)
{
	struct re_rid ltag, callid;
	struct sip_dialog *dlg;
	uint32_t i;
	int err;

	rand_rid(&ltag);

	if (!dlgp || !uri || !to_uri || !from_uri)
		return EINVAL;

	dlg = mem_zalloc(sizeof(*dlg), destructor);
	if (!dlg)
		return ENOMEM;

	dlg->hash = hash_fast_str(from_uri);
	/* Random below 2^31 (RFC 3261 8.1.1.5) */
	dlg->lseq = rand_u32() & 0x7fffffff;
	dlg->tp   = SIP_TRANSP_NONE;

	err = str_dup(&dlg->uri, uri);
	if (err)
		goto out;

	rand_rid(&callid);
	err = re_sdprintf(&dlg->callid, "%H", re_rid_print, &callid);
	if (err)
		goto out;

	err = re_sdprintf(&dlg->ltag, "%H", re_rid_print, &ltag);
	if (err)
		goto out;

	dlg->mb = mbuf_alloc(512);
	if (!dlg->mb) {
		err = ENOMEM;
		goto out;
	}

	for (i=0; i<routec; i++) {
		err |= mbuf_printf(dlg->mb, "Route: <%s;lr>\r\n", routev[i]);
		if (i == 0)
			dlg->rend = dlg->mb->pos - 2;
	}
	dlg->rpos = dlg->mb->pos;
	err |= mbuf_printf(dlg->mb, "To: <%s>\r\n", to_uri);
	dlg->cpos = dlg->mb->pos;
	err |= mbuf_printf(dlg->mb, "From: %s%s%s<%s>;tag=%H\r\n",
			   from_name ? "\"" : "", from_name,
			   from_name ? "\" " : "",
			   from_uri, re_rid_print, &ltag);
	if (err)
		goto out;

	dlg->mb->pos = 0;

	err = route_decode(&dlg->route, dlg->mb, dlg->rend, dlg->uri);

 out:
	if (err)
		mem_deref(dlg);
	else
		*dlgp = dlg;

	return err;
}


static bool record_route_handler(const struct sip_hdr *hdr,
				 const struct sip_msg *msg,
				 void *arg)
{
	struct route_enc *renc = arg;
	(void)msg;

	if (mbuf_printf(renc->mb, "Route: %r\r\n", &hdr->val))
		return true;

	if (!*renc->end)
		*renc->end = renc->mb->pos - 2;

	return false;
}


/**
 * Accept and create a SIP Dialog from an incoming SIP Message
 *
 * @param dlgp Pointer to allocated SIP Dialog
 * @param msg  SIP Message
 *
 * @return 0 if success, otherwise errorcode
 */
int sip_dialog_accept(struct sip_dialog **dlgp, const struct sip_msg *msg)
{
	const struct sip_hdr *contact;
	struct sip_dialog *dlg;
	struct route_enc renc;
	struct sip_addr addr;
	int err;

	if (!dlgp || !msg || !msg->req)
		return EINVAL;

	contact = sip_msg_hdr(msg, SIP_HDR_CONTACT);

	if (!contact || !msg->callid.p)
		return EBADMSG;

	if (target_decode(&addr, &contact->val))
		return EBADMSG;

	dlg = mem_zalloc(sizeof(*dlg), destructor);
	if (!dlg)
		return ENOMEM;

	dlg->hash = rand_u32();
	/* Random below 2^31 (RFC 3261 8.1.1.5) */
	dlg->lseq = rand_u32() & 0x7fffffff;
	dlg->rseq = msg->cseq.num;
	dlg->tp   = msg->tp;

	err = pl_strdup(&dlg->uri, &addr.auri);
	if (err)
		goto out;

	err = pl_strdup(&dlg->callid, &msg->callid);
	if (err)
		goto out;

	err = re_sdprintf(&dlg->ltag, "%H", re_rid_print, &msg->tag);
	if (err)
		goto out;

	err = pl_strdup(&dlg->rtag, &msg->from.tag);
	if (err)
		goto out;

	dlg->mb = mbuf_alloc(512);
	if (!dlg->mb) {
		err = ENOMEM;
		goto out;
	}

	renc.mb  = dlg->mb;
	renc.end = &dlg->rend;

	err |= sip_msg_hdr_apply(msg, true, SIP_HDR_RECORD_ROUTE,
				 record_route_handler, &renc) ? ENOMEM : 0;
	dlg->rpos = dlg->mb->pos;
	err |= mbuf_printf(dlg->mb, "To: %r\r\n", &msg->from.val);
	dlg->cpos = dlg->mb->pos;
	err |= mbuf_printf(dlg->mb, "From: %r;tag=%H\r\n", &msg->to.val,
			   re_rid_print, &msg->tag);
	if (err)
		goto out;

	dlg->mb->pos = 0;

	err = route_decode(&dlg->route, dlg->mb, dlg->rend, dlg->uri);

 out:
	if (err)
		mem_deref(dlg);
	else
		*dlgp = dlg;

	return err;
}


/**
 * Initialize a SIP Dialog from an incoming SIP Message
 *
 * @param dlg SIP Dialog to initialize
 * @param msg SIP Message
 *
 * @return 0 if success, otherwise errorcode
 */
int sip_dialog_create(struct sip_dialog *dlg, const struct sip_msg *msg)
{
	char *uri = NULL, *rtag = NULL;
	const struct sip_hdr *contact;
	struct route_enc renc;
	struct sip_addr addr;
	size_t rend = 0, rpos, cpos;
	int err;

	if (!dlg || dlg->rtag || !dlg->cpos || !msg)
		return EINVAL;

	contact = sip_msg_hdr(msg, SIP_HDR_CONTACT);

	if (!contact)
		return EBADMSG;

	if (target_decode(&addr, &contact->val))
		return EBADMSG;

	renc.mb = mbuf_alloc(512);
	if (!renc.mb)
		return ENOMEM;

	err = pl_strdup(&uri, &addr.auri);
	if (err)
		goto out;

	err = pl_strdup(&rtag, msg->req ? &msg->from.tag : &msg->to.tag);
	if (err)
		goto out;

	renc.end = &rend;

	err |= sip_msg_hdr_apply(msg, msg->req, SIP_HDR_RECORD_ROUTE,
				 record_route_handler, &renc) ? ENOMEM : 0;
	rpos = renc.mb->pos;
	err |= mbuf_printf(renc.mb, "To: %r\r\n",
			   msg->req ? &msg->from.val : &msg->to.val);

	dlg->mb->pos = dlg->cpos;
	cpos = renc.mb->pos;
	err |= mbuf_write_mem(renc.mb, mbuf_buf(dlg->mb),
			      mbuf_get_left(dlg->mb));
	dlg->mb->pos = 0;

	if (err)
		goto out;

	renc.mb->pos = 0;

	err = route_decode(&dlg->route, renc.mb, rend, uri);
	if (err)
		goto out;

	mem_deref(dlg->mb);
	mem_deref(dlg->uri);

	dlg->mb   = mem_ref(renc.mb);
	dlg->rend = rend;
	dlg->rpos = rpos;
	dlg->cpos = cpos;
	dlg->rtag = mem_ref(rtag);
	dlg->uri  = mem_ref(uri);
	dlg->rseq = msg->req ? msg->cseq.num : 0;
	dlg->tp   = msg->tp;

 out:
	mem_deref(renc.mb);
	mem_deref(rtag);
	mem_deref(uri);

	return err;
}


/**
 * Fork a SIP Dialog from an incoming SIP Message
 *
 * @param dlgp Pointer to allocated SIP Dialog
 * @param odlg Original SIP Dialog
 * @param msg  SIP Message
 *
 * @return 0 if success, otherwise errorcode
 */
int sip_dialog_fork(struct sip_dialog **dlgp, struct sip_dialog *odlg,
		    const struct sip_msg *msg)
{
	const struct sip_hdr *contact;
	struct sip_dialog *dlg;
	struct route_enc renc;
	struct sip_addr addr;
	int err;

	if (!dlgp || !odlg || !odlg->cpos || !msg)
		return EINVAL;

	contact = sip_msg_hdr(msg, SIP_HDR_CONTACT);

	if (!contact || !msg->callid.p)
		return EBADMSG;

	if (target_decode(&addr, &contact->val))
		return EBADMSG;

	dlg = mem_zalloc(sizeof(*dlg), destructor);
	if (!dlg)
		return ENOMEM;

	dlg->tls_dst = odlg->tls_dst;
	dlg->tls_host = mem_ref(odlg->tls_host);
	dlg->callid  = mem_ref(odlg->callid);
	dlg->ltag    = mem_ref(odlg->ltag);
	dlg->hash    = odlg->hash;
	dlg->lseq    = odlg->lseq;
	dlg->lseqinv = odlg->lseqinv;
	dlg->rseq    = msg->req ? msg->cseq.num : 0;
	dlg->tp      = msg->tp;

	err = pl_strdup(&dlg->uri, &addr.auri);
	if (err)
		goto out;

	err = pl_strdup(&dlg->rtag, msg->req ? &msg->from.tag : &msg->to.tag);
	if (err)
		goto out;

	dlg->mb = mbuf_alloc(512);
	if (!dlg->mb) {
		err = ENOMEM;
		goto out;
	}

	renc.mb  = dlg->mb;
	renc.end = &dlg->rend;

	err |= sip_msg_hdr_apply(msg, msg->req, SIP_HDR_RECORD_ROUTE,
				 record_route_handler, &renc) ? ENOMEM : 0;
	dlg->rpos = dlg->mb->pos;
	err |= mbuf_printf(dlg->mb, "To: %r\r\n",
			   msg->req ? &msg->from.val : &msg->to.val);
	dlg->cpos = dlg->mb->pos;

	odlg->mb->pos = odlg->cpos;
	err |= mbuf_write_mem(dlg->mb, mbuf_buf(odlg->mb),
			      mbuf_get_left(odlg->mb));
	odlg->mb->pos = 0;

	if (err)
		goto out;

	dlg->mb->pos = 0;

	err = route_decode(&dlg->route, dlg->mb, dlg->rend, dlg->uri);

 out:
	if (err)
		mem_deref(dlg);
	else
		*dlgp = dlg;

	return err;
}


/**
 * Update an existing SIP Dialog from a SIP Message
 *
 * @param dlg SIP Dialog to update
 * @param msg SIP Message
 *
 * @return 0 if success, otherwise errorcode
 */
int sip_dialog_update(struct sip_dialog *dlg, const struct sip_msg *msg)
{
	const struct sip_hdr *contact;
	struct sip_addr addr;
	char *uri, *rtag = NULL;
	struct uri route;
	struct mbuf *mb;
	struct pl pl;
	size_t cpos;
	int err;

	if (!dlg || !msg)
		return EINVAL;

	contact = sip_msg_hdr(msg, SIP_HDR_CONTACT);
	if (!contact)
		return EBADMSG;

	if (target_decode(&addr, &contact->val))
		return EBADMSG;

	err = pl_strdup(&uri, &addr.auri);
	if (err)
		return err;

	mb = mbuf_alloc(512);
	if (!mb) {
		err = ENOMEM;
		goto out;
	}

	/* Keep the route */
	err = pl_set_mbuf_range(&pl, dlg->mb, 0, dlg->rpos);
	if (err)
		goto out;

	err = mbuf_write_pl(mb, &pl);
	if (err)
		goto out;

	err = mbuf_printf(mb, "To: %r\r\n",
			  msg->req ? &msg->from.val : &msg->to.val);
	if (err)
		goto out;

	cpos = mb->pos;

	err = pl_set_mbuf_range(&pl, dlg->mb, dlg->cpos, dlg->mb->end);
	if (err)
		goto out;

	err = mbuf_write_pl(mb, &pl);
	if (err)
		goto out;

	mb->pos = 0;

	err = route_decode(&route, mb, dlg->rend, uri);
	if (err)
		goto out;

	err = pl_strdup(&rtag, msg->req ? &msg->from.tag : &msg->to.tag);
	if (err)
		goto out;

	mem_deref(dlg->mb);
	mem_deref(dlg->rtag);
	mem_deref(dlg->uri);

	dlg->mb    = mem_ref(mb);
	dlg->rtag  = mem_ref(rtag);
	dlg->uri   = mem_ref(uri);
	dlg->route = route;
	dlg->cpos  = cpos;
 out:
	mem_deref(mb);
	mem_deref(rtag);
	mem_deref(uri);

	return err;
}


/**
 * Check if a remote sequence number is valid
 *
 * @param dlg SIP Dialog
 * @param msg SIP Message
 *
 * @return True if valid, False if invalid
 */
bool sip_dialog_rseq_valid(struct sip_dialog *dlg, const struct sip_msg *msg)
{
	if (!dlg || !msg || !msg->req)
		return false;

	if (msg->cseq.num < dlg->rseq)
		return false;

	dlg->rseq = msg->cseq.num;

	return true;
}


int sip_dialog_encode(struct mbuf *mb, struct sip_dialog *dlg, uint32_t cseq,
		      const char *met)
{
	int err = 0;

	if (!mb || !dlg || !met)
		return EINVAL;

	if (!strcmp(met, "INVITE"))
		dlg->lseqinv = dlg->lseq;

	err |= mbuf_write_mem(mb, mbuf_buf(dlg->mb), mbuf_get_left(dlg->mb));
	err |= mbuf_printf(mb, "Call-ID: %s\r\n", dlg->callid);
	err |= mbuf_printf(mb, "CSeq: %lu %s\r\n",
			   (unsigned long)(strcmp(met, "ACK") ?
					   dlg->lseq++ : cseq), met);

	return err;
}


const char *sip_dialog_uri(const struct sip_dialog *dlg)
{
	return dlg ? dlg->uri : NULL;
}


const char *sip_dialog_ltag(const struct sip_dialog *dlg)
{
	return dlg ? dlg->ltag : NULL;
}


const char *sip_dialog_rtag(const struct sip_dialog *dlg)
{
	return dlg ? dlg->rtag : NULL;
}


const struct uri *sip_dialog_route(const struct sip_dialog *dlg)
{
	return dlg ? &dlg->route : NULL;
}


uint32_t sip_dialog_hash(const struct sip_dialog *dlg)
{
	return dlg ? dlg->hash : 0;
}


/**
 * Get the Call-ID from a SIP Dialog
 *
 * @param dlg SIP Dialog
 *
 * @return Call-ID string
 */
const char *sip_dialog_callid(const struct sip_dialog *dlg)
{
	return dlg ? dlg->callid : NULL;
}


int sip_dialog_set_callid(struct sip_dialog *dlg, const char *callid)
{
	dlg->callid = mem_deref(dlg->callid);
	return str_dup(&dlg->callid, callid);
}


/**
 * Set TCP source port for a SIP Dialog
 *
 * @param dlg  SIP Dialog
 * @param srcport The TCP source port to be used
 */
void sip_dialog_set_srcport(struct sip_dialog *dlg, uint16_t srcport)
{
	if (!dlg)
		return;

	dlg->srcport = srcport;
}


/**
 * Get TCP source port for a SIP Dialog
 *
 * @param dlg  SIP Dialog
 *
 * @return TCP source port
 */
uint16_t sip_dialog_srcport(struct sip_dialog *dlg)
{
	if (!dlg)
		return 0;

	return dlg->srcport;
}


/**
 * Get the local sequence number from a SIP Dialog
 *
 * @param dlg SIP Dialog
 *
 * @return Local sequence number
 */
uint32_t sip_dialog_lseq(const struct sip_dialog *dlg)
{
	return dlg ? dlg->lseq : 0;
}


/**
 * Get the local sequence number of the last sent INVITE
 *
 * @param dlg SIP Dialog
 *
 * @return Local sequence number
 */
uint32_t sip_dialog_lseqinv(const struct sip_dialog *dlg)
{
	return dlg ? dlg->lseqinv : 0;
}


/**
 * Check if a SIP Dialog is established
 *
 * @param dlg SIP Dialog
 *
 * @return True if established, False if not
 */
bool sip_dialog_established(const struct sip_dialog *dlg)
{
	return dlg && dlg->rtag;
}


/* Keep the account's TLS identity even if the line goes away before
 * the dialog's last request. host is a libre reference-counted string. */
void sip_dialog_set_tls_peer(struct sip_dialog *dlg, const struct sa *dst,
			     char *host)
{
	if (!dlg || !dst || !host)
		return;

	dlg->tls_dst = *dst;
	mem_ref(host);
	mem_deref(dlg->tls_host);
	dlg->tls_host = host;
}


char *sip_dialog_tls_peer(const struct sip_dialog *dlg, const struct sa *dst)
{
	if (dlg && dlg->tls_host && sa_cmp(&dlg->tls_dst, dst, SA_ALL))
		return dlg->tls_host;

	return NULL;
}


enum sip_transp sip_dialog_tp(const struct sip_dialog *dlg)
{
	return dlg ? dlg->tp : SIP_TRANSP_NONE;
}


/**
 * Compare a SIP Dialog against a SIP Message
 *
 * @param dlg SIP Dialog
 * @param msg SIP Message
 *
 * @return True if match, False if no match
 */
bool sip_dialog_cmp(const struct sip_dialog *dlg, const struct sip_msg *msg)
{
	if (!dlg || !msg)
		return false;

	if (pl_strcmp(&msg->callid, dlg->callid))
		return false;

	if (pl_strcmp(msg->req ? &msg->to.tag : &msg->from.tag, dlg->ltag))
		return false;

	if (pl_strcmp(msg->req ? &msg->from.tag : &msg->to.tag, dlg->rtag))
		return false;

	return true;
}


/**
 * Compare a half SIP Dialog against a SIP Message
 *
 * @param dlg SIP Dialog
 * @param msg SIP Message
 *
 * @return True if match, False if no match
 */
bool sip_dialog_cmp_half(const struct sip_dialog *dlg,
			 const struct sip_msg *msg)
{
	if (!dlg || !msg)
		return false;

	if (pl_strcmp(&msg->callid, dlg->callid))
		return false;

	if (pl_strcmp(msg->req ? &msg->to.tag : &msg->from.tag, dlg->ltag))
		return false;

	return true;
}
