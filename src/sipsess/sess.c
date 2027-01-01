/**
 * @file sipsess/sess.c  SIP Session Core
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
#include <re_sys.h>
#include <re_sipsess.h>
#include "sipsess.h"


static int internal_offer_handler(struct mbuf **descp,
				  const struct sip_msg *msg, void *arg)
{
	(void)descp;
	(void)msg;
	(void)arg;

	return ENOSYS;
}


static int internal_answer_handler(const struct sip_msg *msg, void *arg)
{
	(void)msg;
	(void)arg;

	return ENOSYS;
}


static void internal_progress_handler(const struct sip_msg *msg, void *arg)
{
	(void)msg;
	(void)arg;
}


static void internal_establish_handler(const struct sip_msg *msg, void *arg)
{
	(void)msg;
	(void)arg;
}


static void internal_close_handler(int err, const struct sip_msg *msg,
				   void *arg)
{
	(void)err;
	(void)msg;
	(void)arg;
}


static bool termwait(struct sipsess *sess)
{
	bool wait = false;

	sess->terminated = 1;
	sess->desch   = NULL;
	sess->offerh  = internal_offer_handler;
	sess->answerh = internal_answer_handler;
	sess->progrh  = internal_progress_handler;
	sess->estabh  = internal_establish_handler;
	sess->infoh   = NULL;
	sess->referh  = NULL;
	sess->closeh  = internal_close_handler;
	sess->refusedh = NULL;
	sess->arg     = sess;

	tmr_cancel(&sess->tmr);
	tmr_cancel(&sess->tmr_final);

	if (sess->st) {
		(void)sip_treply(&sess->st, sess->sip, sess->msg,
				 486, "Busy Here");
	}

	if (sess->req) {
		sip_request_cancel(sess->req);
		mem_ref(sess);
		wait = true;
	}

	if (sess->replyl.head) {
		mem_ref(sess);
		wait = true;
	}

	if (sess->requestl.head) {
		mem_ref(sess);
		wait = true;
	}

	return wait;
}


static bool terminate(struct sipsess *sess)
{
	sess->terminated = 2;

	if (!sess->established || sess->peerterm)
		return false;

	if (sipsess_bye(sess, true))
		return false;

	mem_ref(sess);
	return true;
}


static void destructor(void *arg)
{
	struct sipsess *sess = arg;

	switch (sess->terminated) {

	case 0:
		if (termwait(sess))
			return;

		/*@fallthrough@*/

	case 1:
		if (terminate(sess))
			return;
		break;
	}

	hash_unlink(&sess->he);
	tmr_cancel(&sess->tmr);
	tmr_cancel(&sess->tmr_final);
	list_flush(&sess->replyl);
	list_flush(&sess->requestl);
	mem_deref((void *)sess->msg);
	mem_deref(sess->req);
	mem_deref(sess->dlg);
	mem_deref(sess->auth);
	mem_deref(sess->cuser);
	mem_deref(sess->ctype);
	mem_deref(sess->close_hdrs);
	mem_deref(sess->hdrs);
	mem_deref(sess->desc);
	mem_deref(sess->sock);
	/* before the stack, whose end frees its transactions */
	mem_deref(sess->st);
	mem_deref(sess->sip);
}


int sipsess_alloc(struct sipsess **sessp, struct sipsess_sock *sock,
		  const char *cuser, const char *ctype, struct mbuf *desc,
		  sip_auth_h *authh, void *aarg, bool aref,
		  sipsess_desc_h *desch,
		  sipsess_offer_h *offerh, sipsess_answer_h *answerh,
		  sipsess_progr_h *progrh, sipsess_estab_h *estabh,
		  sipsess_info_h *infoh, sipsess_refer_h *referh,
		  sipsess_close_h *closeh, void *arg)
{
	struct sipsess *sess;
	int err;

	sess = mem_zalloc(sizeof(*sess), destructor);
	if (!sess)
		return ENOMEM;

	err = sip_auth_alloc(&sess->auth, authh, aarg, aref);
	if (err)
		goto out;

	err = str_dup(&sess->cuser, cuser);
	if (err)
		goto out;

	err = str_dup(&sess->ctype, ctype);
	if (err)
		goto out;

	sess->sock    = mem_ref(sock);
	sess->desc    = mem_ref(desc);
	sess->sip     = mem_ref(sock->sip);
	sess->desch   = desch;
	sess->offerh  = offerh  ? offerh  : internal_offer_handler;
	sess->answerh = answerh ? answerh : internal_answer_handler;
	sess->progrh  = progrh  ? progrh  : internal_progress_handler;
	sess->estabh  = estabh  ? estabh  : internal_establish_handler;
	sess->infoh   = infoh;
	sess->referh  = referh;
	sess->closeh  = closeh  ? closeh  : internal_close_handler;
	sess->arg     = arg;

 out:
	if (err)
		mem_deref(sess);
	else
		*sessp = sess;

	return err;
}


int  sipsess_set_redirect_handler(struct sipsess *sess,
				  sipsess_redirect_h *redirecth)
{
	if (!sess || !redirecth)
		return EINVAL;

	sess->redirecth = redirecth;

	return 0;
}


int sipsess_set_prack_handler(struct sipsess *sess, sipsess_prack_h *prackh)
{
	if (!sess || !prackh)
		return EINVAL;

	sess->prackh = prackh;

	return 0;
}


/**
 * Limit where the session's credentials go and which challenges it answers,
 * see sip_auth_set_guard(). Set right after sipsess_connect() or
 * sipsess_accept(), before any response is handled.
 *
 * @param sess   SIP Session
 * @param routeh Next hop handler
 * @param challh Challenge handler
 *
 * @return 0 if success, otherwise errorcode
 */
int sipsess_set_auth_guard(struct sipsess *sess, sip_auth_route_h *routeh,
			   sip_auth_chall_h *challh)
{
	if (!sess)
		return EINVAL;

	sip_auth_set_guard(sess->auth, routeh, challh);

	return 0;
}


/**
 * Set the handler for a re-INVITE of ours that ended without an
 * answer taken: a final response of 300 or more that isn't retried (401
 * or 407 answered with credentials, 491, 500 with Retry-After are), a
 * 2xx without a usable answer, or a transport error other than a
 * timeout; or, with ECANCELED and no message, an offer of ours still
 * waiting to go out (sipsess_modify() held back, or the wait after 491
 * or 500) that the peer's re-INVITE or UPDATE replaced. The handler
 * then runs last and may call sipsess_modify(), which sends at once or
 * after the ACK of the peer's 2xx. Not called when the session
 * terminates (408, 481, a timeout) or was terminated. The handler must
 * not dereference the session.
 *
 * @param sess      SIP Session
 * @param refusedh  Refused handler, NULL for none
 *
 * @return 0 if success, otherwise errorcode
 */
int sipsess_set_refused_handler(struct sipsess *sess,
				sipsess_refused_h *refusedh)
{
	if (!sess)
		return EINVAL;

	sess->refusedh = refusedh;

	return 0;
}


static bool cmp_handler(struct le *le, void *arg)
{
	struct sipsess *sess = le->data;
	const struct sip_msg *msg = arg;

	return sip_dialog_cmp(sess->dlg, msg);
}


struct sipsess *sipsess_find(struct sipsess_sock *sock,
			     const struct sip_msg *msg)
{
	return list_ledata(hash_lookup(sock->ht_sess,
				       hash_joaat_pl(&msg->callid),
				       cmp_handler, (void *)msg));
}


/**
 * The time to wait before a request answered with 491 is sent again
 * (RFC 3261 14.1): a random time from 2.1 to 4 s for the owner of the
 * Call-ID, from 0 to 2 s for the other side, in units of 10 ms.
 *
 * @param sess SIP Session
 *
 * @return Time to wait in [ms]
 */
uint32_t sipsess_wait_491(const struct sipsess *sess)
{
	if (sess->owner)
		return 2100 + 10 * (uint32_t)(rand_u16() % 191);

	return 10 * (uint32_t)(rand_u16() % 201);
}


/**
 * The time to wait before a request answered with 500 and
 * Retry-After is sent again: the header's seconds, from 1 to 32. In 32
 * bits a value above 4,294,967 wrapped when multiplied, and a large one
 * kept the session waiting for days; 0, or a value that isn't a number
 * (0 from pl_u32()), retried at once, so a peer could keep us sending.
 *
 * @param val Value of the Retry-After header
 *
 * @return Time to wait in [ms]
 */
uint32_t sipsess_wait_retry_after(const struct pl *val)
{
	uint32_t s = pl_u32(val);

	return MAX(MIN(s, 32), 1) * 1000;
}


void sipsess_terminate(struct sipsess *sess, int err,
		       const struct sip_msg *msg)
{
	sipsess_close_h *closeh;
	void *arg;

	if (sess->terminated)
		return;

	closeh = sess->closeh;
	arg    = sess->arg;

	if (!termwait(sess))
		(void)terminate(sess);

	closeh(err, msg, arg);
}


/**
 * Get the SIP dialog from a SIP Session
 *
 * @param sess      SIP Session
 *
 * @return SIP Dialog object
 */
struct sip_dialog *sipsess_dialog(const struct sipsess *sess)
{
	return sess ? sess->dlg : NULL;
}


/**
 * Check if our INVITE or re-INVITE still waits to be sent: for an address
 * lookup, or for its connection to come up
 *
 * @param sess      SIP Session
 *
 * @return True if one is out and nothing of it was sent yet
 */
bool sipsess_invite_waits(const struct sipsess *sess)
{
	return sess && sip_request_waits(sess->req);
}


/**
 * Set extra SIP headers for inclusion in Session "close" messages
 * like BYE and 200 OK. Multiple headers can be included.
 *
 * @param sess      SIP Session
 * @param hdrs      Formatted strings with extra SIP Headers
 *
 * @return 0 if success, otherwise errorcode
 */
int sipsess_set_close_headers(struct sipsess *sess, const char *hdrs, ...)
{
	int err = 0;
	va_list ap;

	if (!sess)
		return EINVAL;

	sess->close_hdrs = mem_deref(sess->close_hdrs);

	if (hdrs) {
		va_start(ap, hdrs);
		err = re_vsdprintf(&sess->close_hdrs, hdrs, ap);
		va_end(ap);
	}

	return err;
}


/**
 * Send BYE and terminate session (useful when ACK has not been received)
 *
 * @param sess      SIP Session
 */
void sipsess_abort(struct sipsess *sess)
{
	if (!sess)
		return;

	sipsess_bye(sess, true);
	sess->terminated = 2;
}


/**
 * Return true if session is waiting for a PRACK to a 1xx containing SDP
 *
 * @param sess      SIP Session
 *
 * @return true if session is waiting for a PRACK to a 1xx containing SDP,
 * 	   false otherwise
 */
bool sipsess_awaiting_prack(const struct sipsess *sess)
{
	return sess ? sess->prack_waiting_cnt > 0 : false;
}


/**
 * Return true if a target refresh (re-INVITE or UPDATE) is currently allowed
 *
 * @param sess      SIP Session
 *
 * @return True if a target refresh is currently allowed, otherwise false
 */
bool sipsess_refresh_allowed(const struct sipsess *sess)
{
	if (!sess)
		return false;

	return !sess->terminated && sess->neg_state == SDP_NEG_DONE;
}


/**
 * Return true if there is an open SIP Session Reply for which an ACK is
 * expected
 *
 * @param sess      SIP Session
 *
 * @return True if ACK is pending, otherwise false
 */
bool sipsess_ack_pending(const struct sipsess *sess)
{
	return sess && sess->replyl.head ? true : false;
}


/**
 * Get the SIP message of a SIP Session
 *
 * @param sess  SIP Session
 * @return SIP Message
 */
const struct sip_msg *sipsess_msg(const struct sipsess *sess)
{
	return sess ? sess->msg : NULL;
}

/**
 * Get the SDP negotiation state of a SIP Session
 *
 * @param sess  SIP Session
 *
 * @return SDP negotiation state
 */
enum sdp_neg_state sipsess_sdp_neg_state(const struct sipsess *sess)
{
	return sess ? sess->neg_state : SDP_NEG_NONE;
}
