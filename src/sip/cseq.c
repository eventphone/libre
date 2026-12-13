/**
 * @file cseq.c  SIP CSeq decode
 *
 * Copyright (C) 2010 Creytiv.com
 */
#include <re_types.h>
#include <re_fmt.h>
#include <re_mbuf.h>
#include <re_uri.h>
#include <re_list.h>
#include <re_sa.h>
#include <re_msg.h>
#include <re_sip.h>


/**
 * Decode a pointer-length string into a SIP CSeq header
 *
 * @param cseq SIP CSeq header
 * @param pl   Pointer-length string
 *
 * @return 0 for success, otherwise errorcode
 */
int sip_cseq_decode(struct sip_cseq *cseq, const struct pl *pl)
{
	struct pl num;
	int err;

	if (!cseq || !pl)
		return EINVAL;

	err = re_regex(pl->p, pl->l, "[0-9]+[ \t\r\n]+[^ \t\r\n]+",
		       &num, NULL, &cseq->met);
	if (err)
		return err;

	/* Up to 32 bits: pl_u32() is 0 beyond that, as for zeros */
	cseq->num = pl_u32(&num);
	if (!cseq->num) {
		size_t i;

		for (i = 0; i < num.l; i++) {
			if (num.p[i] != '0')
				return EBADMSG;
		}
	}

	return 0;
}
