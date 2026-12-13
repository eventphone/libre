/**
 * @file regex.c Implements basic regular expressions
 *
 * Copyright (C) 2010 Creytiv.com
 */
#include <ctype.h>
#include <re_types.h>
#include <re_fmt.h>


/** Defines a character range */
struct chr {
	uint8_t min;  /**< Minimum value */
	uint8_t max;  /**< Maximum value */
};


/*
 * Memo of failed scans.
 * re_regex() tries the expression at each offset in turn, and its classes
 * match greedily and never give octets back, so what follows a class
 * depends only on where the class's scan stopped. When an attempt fails
 * after a repeated class ('*' or '+') that scanned from s to e, a later
 * attempt that enters the class where that scan was would stop at e as
 * well and fail the same way: it fails at once instead of scanning again.
 * For a plain class that is anywhere from s to e. A quote-escaping class
 * ([~...]) stops only outside quotes and escapes, so two of its scans are
 * the same from an offset on only if they are in the same state there:
 * up to MEMO_PATHS scans are kept with their state at an offset that only
 * moves forward. Results and captures are the same as without the memo;
 * the time is linear in the length, where it was quadratic in a run of
 * matching octets.
 */

/** Plain repeated classes with a memo, by position in the expression */
#define MEMO_RUNS 12

/** Scans kept for the first repeated quote-escaping class */
#define MEMO_PATHS 4

/** No quote-escaping class seen yet */
#define MEMO_NONE ((unsigned)-1)

/** Scan states of a quote-escaping class: inside quotes, after '\' */
#define QS_QUOTE 1u
#define QS_ESC   2u


/** A scan of a plain repeated class, in an attempt that failed */
struct memo_run {
	size_t s;  /**< Offset where it started */
	size_t e;  /**< Offset where it stopped */
};


/** A scan of the quote-escaping class, in an attempt that failed */
struct memo_path {
	size_t e;     /**< Offset where it stopped */
	size_t c;     /**< Offset at which its state is st */
	unsigned st;  /**< QS_QUOTE, QS_ESC */
};


/** Failed scans of one re_regex() call */
struct memo {
	struct memo_run runv[MEMO_RUNS];     /**< By class index */
	struct memo_path pathv[MEMO_PATHS];  /**< Of class qci */
	unsigned runs;                       /**< Bit i: runv[i] set */
	unsigned paths;                      /**< Bit i: pathv[i] set */
	unsigned qci;                        /**< Its class index */
};


static bool expr_match(const struct chr *chrv, uint32_t n, uint8_t c,
		       bool neg)
{
	uint32_t i;

	for (i=0; i<n; i++) {

		if (c < chrv[i].min)
			continue;

		if (c > chrv[i].max)
			continue;

		break;
	}

	return neg ? (i == n) : (i != n);
}


/* The state of a quote-escaping scan after c, where it doesn't stop */
static unsigned qs_next(unsigned st, char c)
{
	if (st & QS_ESC)
		return st & ~QS_ESC;

	if ('\\' == c)
		return st | QS_ESC;

	if ('"' == c)
		return st ^ QS_QUOTE;

	return st;
}


/*
 * The quote-escaping class entered at offset q: brings the kept scans up
 * to q. True if one of them was there outside quotes and escapes, so that
 * a scan from q would follow it and fail. Otherwise *live gets the kept
 * scans known at q, with their states there in stv.
 */
static bool memo_path_enter(struct memo *m, const char *ptr, size_t q,
			    unsigned *stv, unsigned *live)
{
	unsigned i, j;

	*live = 0;

	for (i=0; i<MEMO_PATHS; i++) {

		struct memo_path *mp = &m->pathv[i];

		if (!(m->paths & (1u << i)))
			continue;

		if (mp->e < q) {
			m->paths &= ~(1u << i);
			continue;
		}

		/* Entered behind it: its state at q isn't known */
		if (mp->c > q)
			continue;

		for (; mp->c < q; mp->c++)
			mp->st = qs_next(mp->st, ptr[mp->c]);

		if (!mp->st)
			return true;

		/* Two in the same state are one scan from here on */
		for (j=0; j<i; j++) {

			if ((*live & (1u << j)) && stv[j] == mp->st)
				break;
		}

		if (j < i) {
			m->paths &= ~(1u << i);
			continue;
		}

		stv[i] = mp->st;
		*live |= 1u << i;
	}

	return false;
}


/*
 * The new scan, in state st at offset x, before octet c: true if it is in
 * the same state as a kept scan there, which stopped at *e. Otherwise the
 * kept scans follow it past c.
 */
static bool memo_path_join(const struct memo *m, unsigned *stv,
			   unsigned *live, size_t x, unsigned st, char c,
			   size_t *e)
{
	unsigned i;

	for (i=0; i<MEMO_PATHS; i++) {

		if (!(*live & (1u << i)))
			continue;

		if (stv[i] == st) {
			*e = m->pathv[i].e;
			return true;
		}

		if (x < m->pathv[i].e)
			stv[i] = qs_next(stv[i], c);
		else
			*live &= ~(1u << i);
	}

	return false;
}


/* Keeps a scan of the quote-escaping class from s to e */
static void memo_path_add(struct memo *m, size_t s, size_t e)
{
	unsigned i, k = 0;

	for (i=0; i<MEMO_PATHS; i++) {

		if (!(m->paths & (1u << i)))
			break;

		if (m->pathv[i].e < m->pathv[k].e)
			k = i;
	}

	if (i == MEMO_PATHS)
		i = k;

	m->pathv[i].e  = e;
	m->pathv[i].c  = s;
	m->pathv[i].st = 0;
	m->paths |= 1u << i;
}


/**
 * Parse a string using basic regular expressions. Any number of matching
 * expressions can be given, and each match will be stored in a "struct pl"
 * pointer-length type.
 *
 * @param ptr  String to parse
 * @param len  Length of string
 * @param expr Regular expressions string
 *
 * @return 0 if success, otherwise errorcode
 *
 * A leading '^' anchors the match to the start of the string, and a
 * trailing '$' anchors it to the end. Use "\\^" and "\\$" to match the
 * literal characters.
 *
 * A character class consumes as many characters as it can and never
 * gives any back, so e.g. "[a-z]+b" does not match "ab".
 *
 * Example:
 *
 *   We parse the buffer for any numerical values, to get a match we must have
 *   1 or more occurrences of the digits 0-9. The result is stored in 'num',
 *   which is of pointer-length type and will point to the first location in
 *   the buffer that contains "42".
 *
 * <pre>
 const char buf[] = "foo 42 bar";
 struct pl num;
 int err = re_regex(buf, strlen(buf), "[0-9]+", &num);

 here num contains a pointer to '42'
 * </pre>
 */
int re_regex(const char *ptr, size_t len, const char *expr, ...)
{
	struct chr chrv[64];
	struct memo memo;
	const char *p, *ep, *ex;
	bool fm, range = false, ec = false, neg = false, qesc = false;
	uint32_t n = 0;
	va_list ap;
	bool eesc;
	size_t l, off = 0;
	unsigned ci, stv[MEMO_PATHS], live = 0;
	const char *joinp = NULL;
	bool anchor;

	if (!ptr || !expr)
		return EINVAL;

	anchor = ('^' == *expr);
	ex = anchor ? expr + 1 : expr;

	memo.runs  = 0;
	memo.paths = 0;
	memo.qci   = MEMO_NONE;

 again:
	eesc = false;
	fm = false;
	ci = 0;
	l  = len - off;
	p  = ptr + off;
	ep = ex;

	va_start(ap, expr);

	if (!l)
		goto out;

	for (; *ep; ep++) {

		if ('\\' == *ep && !eesc) {
			eesc = true;
			continue;
		}

		if (!fm) {

			/* Start of character class */
			if ('[' == *ep && !eesc) {

				const size_t q = (size_t)(p - ptr);

				n     = 0;
				fm    = true;
				ec    = false;
				neg   = false;
				range = false;
				qesc  = false;
				joinp = NULL;
				live  = 0;

				/* Where a failed scan of it was: fail again */
				if (ci < MEMO_RUNS &&
				    (memo.runs & (1u << ci))) {

					const size_t s = memo.runv[ci].s;

					if (s <= q && q <= memo.runv[ci].e)
						goto fail;

					if (q < s)
						joinp = ptr + s;
				}
				else if (ci == memo.qci &&
					 memo_path_enter(&memo, ptr, q,
							 stv, &live))
					goto fail;

				continue;
			}

			/* End anchor */
			if ('$' == *ep && !eesc && !ep[1]) {
				if (l)
					goto fail;
				continue;
			}

			if (!l)
				break;

			if (tolower(*ep) != tolower(*p))
				goto fail;

			eesc = false;
			++p;
			--l;
			continue;
		}
		/* End of character class */
		else if (ec) {

			uint32_t nm, nmin, nmax;
			struct pl lpl, *pl = va_arg(ap, struct pl *);
			bool quote = false, esc = false;
			const size_t q = (size_t)(p - ptr);
			struct memo_run *mr = NULL;
			bool mq = false;
			size_t je;

			/* Match 0 or more times */
			if ('*' == *ep) {
				nmin = 0;
				nmax = UINT32_MAX;
			}
			/* Match 1 or more times */
			else if ('+' == *ep) {
				nmin = 1;
				nmax = UINT32_MAX;
			}
			/* Match exactly n times */
			else if ('1' <= *ep && *ep <= '9') {
				nmin = *ep - '0';
				nmax = *ep - '0';
			}
			else
				break;

			fm = false;

			lpl.p = p;
			lpl.l = 0;

			/* Repeated: its scan is kept if the rest fails */
			if (nmax == UINT32_MAX && !qesc && ci < MEMO_RUNS) {
				mr = &memo.runv[ci];
			}
			else if (nmax == UINT32_MAX && qesc &&
				 (memo.qci == ci || memo.qci == MEMO_NONE)) {
				memo.qci = ci;
				mq = true;
			}

			for (nm = 0; l && nm < nmax; nm++, p++, l--, lpl.l++) {

				/* Reaching a failed scan, it stops there too */
				if (p == joinp) {
					mr->s = q;
					goto fail;
				}

				if (live && memo_path_join(&memo, stv, &live,
						(size_t)(p - ptr),
						(quote ? QS_QUOTE : 0) |
						(esc ? QS_ESC : 0), *p, &je)) {
					memo_path_add(&memo, q, je);
					goto fail;
				}

				if (qesc) {

					if (esc) {
						esc = false;
						continue;
					}

					switch (*p) {

					case '\\':
						esc = true;
						continue;

					case '"':
						quote = !quote;
						continue;
					}

					if (quote)
						continue;
				}

				if (!expr_match(chrv, n, tolower(*p), neg))
					break;
			}

			/* Strip quotes */
			if (qesc && lpl.l > 1 &&
			    lpl.p[0] == '"' && lpl.p[lpl.l - 1] == '"') {

				lpl.p += 1;
				lpl.l -= 2;
				nm    -= 2;
			}

			if ((nm < nmin) || (nm > nmax))
				goto fail;

			if (pl)
				*pl = lpl;

			/* Kept for the case that the rest fails */
			if (mr) {
				mr->s = q;
				mr->e = (size_t)(p - ptr);
				memo.runs |= 1u << ci;
			}
			else if (mq) {
				memo_path_add(&memo, q, (size_t)(p - ptr));
			}

			++ci;
			eesc = false;
			continue;
		}

		if (eesc) {
			eesc = false;
			goto chr;
		}

		switch (*ep) {

			/* End of character class */
		case ']':
			ec = true;
			continue;

			/* Negate with quote escape */
		case '~':
			if (n)
				break;

			qesc = true;
			neg  = true;
			continue;

			/* Negate */
		case '^':
			if (n)
				break;

			neg = true;
			continue;

			/* Range */
		case '-':
			if (!n || range)
				break;

			range = true;
			--n;
			continue;
		}

	chr:
		if (n >= RE_ARRAY_SIZE(chrv))
			break;

		chrv[n].max = tolower(*ep);

		if (range)
			range = false;
		else
			chrv[n].min = tolower(*ep);

		++n;
	}
 out:
	va_end(ap);

	if (fm)
		return EINVAL;

	return *ep ? ENOENT : 0;

 fail:
	va_end(ap);

	if (anchor)
		return ENOENT;

	/* The next offset, past those a leading class failed for */
	++off;

	if ('[' == *ex && (memo.runs & 1u) &&
	    memo.runv[0].s <= off && off <= memo.runv[0].e)
		off = memo.runv[0].e + 1;

	if (off > len)
		off = len;

	goto again;
}
