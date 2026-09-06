/*
 * widget.h — INVENTED fixture header for the self-test of
 * tools/no-deprecated-openssl.sh / tools/lib/openssl-deprecation-scan.pl.
 *
 * This is not a real OpenSSL header and WIDGET_/GADGET_ are not real OpenSSL
 * symbols. Real symbol names do not belong in a test corpus that must be
 * safe to publish and cheap to keep passing regardless of what OpenSSL ships
 * next.
 */

#ifndef WIDGET_H
#define WIDGET_H

/* A same-line deprecation, the common case. */
OSSL_DEPRECATEDIN_3_0 int WIDGET_legacy_init(void);

/* A same-line deprecation with a pointer return type. */
OSSL_DEPRECATEDIN_3_0 struct widget_st *WIDGET_legacy_free(struct widget_st *w);

/* A macro-on-its-own-line, declaration-on-the-next-line deprecation. */
OSSL_DEPRECATEDIN_3_1
int WIDGET_legacy_multiline(struct widget_st *w,
                             int flag);

/* A macro used as an ARGUMENT to a declaration-generating macro, not as a
 * prefix. The engine must not resolve a symbol name from this: doing so
 * would require knowing DECLARE_WIDGET_DUP's own expansion. */
DECLARE_WIDGET_DUP(OSSL_DEPRECATEDIN_3_0, widget, WIDGET_something)

/* Not deprecated at all — must never appear in the extracted set. */
int WIDGET_modern_init(void);

#endif
