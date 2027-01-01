/**
 * @file modify.c  SIP Session Modify
 *
 * Copyright (C) 2010 Creytiv.com
 */
#include <re_types.h>
#include <re_mem.h>
#include <re_mbuf.h>
#include <re_sa.h>
#include <re_list.h>
#include <re_hash.h>
#include <re_fmt.h>
#include <re_uri.h>
#include <re_tmr.h>
#include <re_msg.h>
#include <re_sip.h>
#include <re_sipsess.h>
#include "sipsess.h"


static void tmr_handler(void *arg)
{
	struct sipsess *sess = arg;

	sipsess_reinvite_due(sess);
}


/* Only 1xx for 64*T1: the re-INVITE is cancelled, and its 487, or the
 * silence after the CANCEL, settles the offer */
static void final_handler(void *arg)
{
	struct sipsess *sess = arg;

	sip_request_cancel(sess->req);
}


static void reinvite_resp_handler(int err, const struct sip_msg *msg,
				  void *arg)
{
	struct sipsess *sess = arg;
	const struct sip_hdr *hdr;
	struct mbuf *desc = NULL;
	bool sdp;
	bool taken = false;  /* for the refused handler */
	bool no_answer = false;

	if (msg && !err && msg->scode < 200) {
		if (!sess->terminated && !tmr_isrunning(&sess->tmr_final))
			tmr_start(&sess->tmr_final, 64 * SIP_T1,
				  final_handler, sess);
		return;
	}

	tmr_cancel(&sess->tmr_final);

	if (!msg || err || sip_request_loops(&sess->ls, msg->scode))
		goto out;

	sdp = mbuf_get_left(msg->mb) > 0;

	if (msg->scode < 300) {

		(void)sip_dialog_update(sess->dlg, msg);

		if (sdp) {
			if (sess->neg_state == SDP_NEG_LOCAL_OFFER) {
				sess->neg_state = SDP_NEG_DONE;
				if (!sess->terminated)
					err = sess->answerh(msg, sess->arg);
			}
			else if (sess->neg_state == SDP_NEG_DONE) {
				sess->neg_state = SDP_NEG_REMOTE_OFFER;
				if (sess->terminated)
					err = sipsess_reject_offer(&desc, msg);
				else
					err = sess->offerh(&desc, msg,
							   sess->arg);
			}

			if (err && !sess->terminated) {
				/* an answer we can't use: the 2xx is ACKed
				 * all the same (RFC 3261 13.2.2.4) */
				if (sess->neg_state == SDP_NEG_DONE)
					(void)sipsess_ack(sess->sock,
							  sess->dlg,
							  msg->cseq.num,
							  sess->auth,
							  sess->ctype, NULL);
				goto out;
			}
		}
		else if (sess->neg_state == SDP_NEG_LOCAL_OFFER) {
			/* no answer to our offer; it no longer counts
			 * as open, or every later offer were refused */
			sess->neg_state = SDP_NEG_DONE;
			no_answer = true;
		}

		err |= sipsess_ack(sess->sock, sess->dlg, msg->cseq.num,
				   sess->auth, sess->ctype, desc);
		if (err)
			goto out;

		if (sess->neg_state == SDP_NEG_REMOTE_OFFER
		    && mbuf_get_left(desc))
			sess->neg_state = SDP_NEG_DONE;

		taken = !no_answer;
	}
	else {
		sess->neg_state = SDP_NEG_DONE;

		if (sess->terminated)
			goto out;

		switch (msg->scode) {

		case 401:
		case 407:
			err = sip_auth_authenticate(sess->auth, msg);
			if (err) {
				err = (err == EAUTH) ? 0 : err;
				break;
			}

			err = sipsess_reinvite(sess, false);
			if (err)
				break;

			return;

		case 408:
		case 481:
			sipsess_terminate(sess, 0, msg);
			return;

		case 491:
			/* random, as RFC 3261 14.1 */
			tmr_start(&sess->tmr, sipsess_wait_491(sess),
				  tmr_handler, sess);
			return;

		case 500:
			hdr = sip_msg_hdr(msg, SIP_HDR_RETRY_AFTER);
			if (!hdr)
				break;

			/* capped at 32 s */
			tmr_start(&sess->tmr,
				  sipsess_wait_retry_after(&hdr->val),
				  tmr_handler, sess);
			return;
		}
	}
 out:
	mem_deref(desc);

	/* our offer ended without any response: it is no longer open, or
	 * every later one were refused, ours and the peer's. It is this
	 * request's, as the peer's INVITE gets a 491 while one is out */
	if (sess->neg_state == SDP_NEG_LOCAL_OFFER)
		sess->neg_state = SDP_NEG_DONE;

	if (sess->terminated)
		mem_deref(sess);
	else if (err == ETIMEDOUT)
		sipsess_terminate(sess, err, NULL);
	else {
		int perr = 0;

		if (sess->modify_pending)
			perr = sipsess_reinvite(sess, true);
		if (perr) {
			/* the offer held back can't go out: reported
			 * with this one */
			sess->modify_pending = false;
			taken = false;
			err = perr;
			msg = NULL;
		}
		if (!sess->req)
			sess->desc = mem_deref(sess->desc);

		/* the re-INVITE ended without an answer taken */
		if (!taken && sess->refusedh)
			sess->refusedh(err, msg, sess->arg);
	}
}


static int send_handler(enum sip_transp tp, struct sa *src,
			const struct sa *dst, struct mbuf *mb,
			struct mbuf **contp, void *arg)
{
	struct sip_contact contact;
	struct sipsess *sess = arg;
	(void)dst;
	(void)contp;

	sip_contact_set(&contact, sess->cuser, src, tp);

	return mbuf_printf(mb, "%H", sip_contact_print, &contact);
}


int sipsess_reinvite(struct sipsess *sess, bool reset_ls)
{
	int err;

	if (sess->req)
		return EPROTO;

	if (reset_ls)
		sip_loopstate_reset(&sess->ls);

	err = sip_drequestf(&sess->req, sess->sip, true, "INVITE",
			    sess->dlg, 0, sess->auth,
			    send_handler, reinvite_resp_handler, sess,
			    "%s%s%s"
			    "Content-Length: %zu\r\n"
			    "\r\n"
			    "%b",
			    sess->desc ? "Content-Type: " : "",
			    sess->desc ? sess->ctype : "",
			    sess->desc ? "\r\n" : "",
			    sess->desc ? mbuf_get_left(sess->desc) :(size_t)0,
			    sess->desc ? mbuf_buf(sess->desc) : NULL,
			    sess->desc ? mbuf_get_left(sess->desc):(size_t)0);

	if (!err) {
		sess->modify_pending = false;
		if (sess->desc)
			sess->neg_state = SDP_NEG_LOCAL_OFFER;
	}

	return err;
}


/* Sends an offer that waited; one that can't be sent is refused, or it
 * would stay open. Last in the caller, for the refused handler. */
void sipsess_reinvite_due(struct sipsess *sess)
{
	int err;

	if (sess->req)
		return;  /* its response sends the offer */

	err = sipsess_reinvite(sess, true);
	if (!err)
		return;

	sess->modify_pending = false;
	sess->desc = mem_deref(sess->desc);

	if (sess->refusedh)
		sess->refusedh(err, NULL, sess->arg);
}


/**
 * Modify an established SIP Session sending Re-INVITE or UPDATE
 *
 * @param sess      SIP Session
 * @param desc      Content description (e.g. SDP)
 *
 * @return 0 if success, otherwise errorcode
 */
int sipsess_modify(struct sipsess *sess, struct mbuf *desc)
{
	if (!sess || sess->terminated || !sip_dialog_established(sess->dlg))
		return EINVAL;

	if (mbuf_get_left(desc) && (sess->neg_state != SDP_NEG_DONE
	    && sess->neg_state != SDP_NEG_NONE))
		return EPROTO;

	mem_deref(sess->desc);
	sess->desc = mem_ref(desc);

	if (!sess->established)
		return sipsess_update(sess);

	if (sess->req || sess->tmr.th || sess->replyl.head) {
		sess->modify_pending = true;
		return 0;
	}

	return sipsess_reinvite(sess, true);
}
