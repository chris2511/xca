/* vi: set sw=4 ts=4:
 *
 * Copyright (C) 2026 bardimnik
 *
 * An OpenSSL provider that routes Ed25519 signature operations to a
 * PKCS#11 token (C_Sign with CKM_EDDSA).
 *
 * The provider is registered in-process with OSSL_PROVIDER_add_builtin()
 * and carries no global state: every provider key embeds the PKCS#11
 * context (function list, session, object handle) it belongs to, passed
 * through a private OSSL_PARAM at key import time.
 *
 * Used by pkcs11::getPrivateKey() instead of the deprecated ENGINE /
 * EVP_PKEY_METHOD mechanism on OpenSSL >= 3.0.
 */
#include "base.h"
#include "pkcs11_provider.h"

#if XCA_HAS_PROVIDERS

#include <openssl/core_dispatch.h>
#include <openssl/core_names.h>
#include <openssl/params.h>
#include <openssl/provider.h>
#include <openssl/evp.h>
#include <openssl/bn.h>
#include <openssl/rsa.h>
#include <openssl/ecdsa.h>
#include <cstdio>
#include <openssl/err.h>
#include <cstring>
#include <cstdint>
#include "opensc-pkcs11.h"

/* Private OSSL_PARAM carrying the PKCS#11 context at key import */
#define XCA_P11_CTX_PARAM "xca-pkcs11-ctx"

/* DER AlgorithmIdentifier of id-Ed25519: SEQUENCE { OID 1.3.101.112 } */
static const unsigned char xca_ed25519_algor[] = {
	0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x70
};

namespace {

struct p11tok {
	CK_FUNCTION_LIST_PTR fl;
	CK_SESSION_HANDLE session;
	CK_OBJECT_HANDLE object;
	/* Close the session in p11_key_free() */
	int own_session;
};

enum p11key_type { P11_ED25519, P11_RSA, P11_EC };

struct p11key {
	p11key_type type;
	/* Ed25519 raw public key or uncompressed EC point */
	unsigned char pub[256];
	size_t publen;
	/* RSA public parameters */
	BIGNUM *n;
	BIGNUM *e;
	/* EC group name */
	char group[64];
	p11tok tok;
};

struct p11sigctx {
	p11key *key;
	/* Message accumulated by digest_sign_update(), signed by
	 * digest_sign_final() with a single C_Sign call. */
	unsigned char *msg;
	size_t len;
	size_t cap;
	/* RSA: digest state and PSS parameters */
	char *mdname;
	EVP_MD_CTX *mdctx;
	int padding;
	int saltlen;
	char mgf1[32];
};

/* PKCS#11 PSS parameter block (not present in the bundled header). */
typedef struct {
	CK_MECHANISM_TYPE hashAlg;
	CK_MECHANISM_TYPE mgfAlg;
	CK_ULONG sLen;
} CK_RSA_PKCS_PSS_PARAMS;

#ifndef CKM_SHA224
# define CKM_SHA224 0x240UL
#endif
/* CK_GENERAL_KEY_DERIVATION_TYPE for MGF1, as required by
 * CK_RSA_PKCS_PSS_PARAMS.mgfAlg (not a mechanism type) */
#ifndef CKG_MGF1_SHA1
# define CKG_MGF1_SHA1 0x1UL
# define CKG_MGF1_SHA224 0x5UL
# define CKG_MGF1_SHA256 0x2UL
# define CKG_MGF1_SHA384 0x3UL
# define CKG_MGF1_SHA512 0x4UL
#endif

/* ---------------- keymgmt ---------------- */


static void *p11_key_new(void *)
{
	p11key *k = (p11key *)OPENSSL_zalloc(sizeof *k);
	return k;
}


static void p11_key_free(void *keydata)
{
	p11key *k = (p11key *)keydata;

	if (k->tok.own_session && k->tok.fl &&
			k->tok.session != CK_INVALID_HANDLE)
		k->tok.fl->C_CloseSession(k->tok.session);
	BN_free(k->n);
	BN_free(k->e);
	OPENSSL_free(k);
}


static int p11_key_import(void *keydata, int selection, const OSSL_PARAM params[])
{
	p11key *k = (p11key *)keydata;
	const OSSL_PARAM *p;

	if (!(selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY))
		return 0;
	p = OSSL_PARAM_locate_const(params, XCA_P11_CTX_PARAM);
	if (p == NULL || p->data_size != sizeof k->tok)
		return 0;
	memcpy(&k->tok, p->data, sizeof k->tok);

	if (OSSL_PARAM_locate_const(params, OSSL_PKEY_PARAM_RSA_N) != NULL) {
		/* RSA: n and e as big-endian byte strings. Read them
		 * directly: OSSL_PARAM_get_BN() mishandles the
		 * OSSL_PARAM_BN byte representation on OpenSSL 4. */
		p = OSSL_PARAM_locate_const(params, OSSL_PKEY_PARAM_RSA_N);
		if (p == NULL || p->data == NULL || p->data_size == 0)
			return 0;
		k->n = BN_bin2bn((const unsigned char *)p->data, (int)p->data_size, NULL);
		p = OSSL_PARAM_locate_const(params, OSSL_PKEY_PARAM_RSA_E);
		if (p == NULL || p->data == NULL || p->data_size == 0) {
			BN_free(k->n);
			k->n = NULL;
			return 0;
		}
		k->e = BN_bin2bn((const unsigned char *)p->data, (int)p->data_size, NULL);
		if (k->n == NULL || k->e == NULL)
			return 0;
		k->type = P11_RSA;
		return 1;
	}
	if (OSSL_PARAM_locate_const(params, OSSL_PKEY_PARAM_GROUP_NAME) != NULL) {
		/* EC: group name + uncompressed point */
		p = OSSL_PARAM_locate_const(params, OSSL_PKEY_PARAM_PUB_KEY);
		if (p == NULL || p->data_size == 0 ||
				p->data_size > sizeof k->pub)
			return 0;
		memcpy(k->pub, p->data, p->data_size);
		k->publen = p->data_size;
		{
			char *grp = NULL;
			if (!OSSL_PARAM_get_utf8_string(
						OSSL_PARAM_locate_const(params,
								OSSL_PKEY_PARAM_GROUP_NAME),
						&grp, sizeof k->group) || grp == NULL)
				return 0;
			strncpy(k->group, grp, sizeof k->group - 1);
			k->group[sizeof k->group - 1] = '\0';
		}
		k->type = P11_EC;
		return 1;
	}
	/* Ed25519: 32-byte raw public key */
	p = OSSL_PARAM_locate_const(params, OSSL_PKEY_PARAM_PUB_KEY);
	if (p == NULL || p->data_size != 32)
		return 0;
	memcpy(k->pub, p->data, p->data_size);
	k->publen = p->data_size;
	k->type = P11_ED25519;
	return 1;
}


static const OSSL_PARAM *p11_key_import_types(int selection)
{
	static OSSL_PARAM types[] = {
		OSSL_PARAM_DEFN(OSSL_PKEY_PARAM_PUB_KEY,
				OSSL_PARAM_OCTET_STRING, NULL, 0),
		OSSL_PARAM_BN(OSSL_PKEY_PARAM_RSA_N, NULL, 0),
		OSSL_PARAM_BN(OSSL_PKEY_PARAM_RSA_E, NULL, 0),
		OSSL_PARAM_DEFN(OSSL_PKEY_PARAM_GROUP_NAME,
				OSSL_PARAM_UTF8_STRING, NULL, 0),
		OSSL_PARAM_DEFN(XCA_P11_CTX_PARAM,
				OSSL_PARAM_OCTET_STRING, NULL, 0),
		OSSL_PARAM_END
	};
	if (!(selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY))
		return NULL;
	return types;
}


static int p11_key_has(void *keydata, int selection)
{
	p11key *k = (p11key *)keydata;

	if (!(selection & (OSSL_KEYMGMT_SELECT_PUBLIC_KEY |
			OSSL_KEYMGMT_SELECT_PRIVATE_KEY)))
		return 1;
	switch (k->type) {
	case P11_RSA: return k->n != NULL && k->e != NULL;
	case P11_EC: return k->publen != 0 && k->group[0] != '\0';
	default: return k->publen != 0;
	}
}


static int p11_key_get_params(void *keydata, OSSL_PARAM out[])
{
	p11key *k = (p11key *)keydata;
	OSSL_PARAM *p;
	int ok = 1;
	int bits = 0, secbits = 0, maxsize = 0;

	switch (k->type) {
	case P11_RSA:
		if (k->n == NULL)
			return 0;
		bits = BN_num_bits(k->n);
		secbits = bits / 2;
		maxsize = (bits + 7) / 8;
		break;
	case P11_EC:
		/* uncompressed point: 04 || x || y */
		bits = k->publen > 1 ? (int)((k->publen - 1) / 2 * 8) : 0;
		secbits = bits / 2;
		maxsize = 2 * ((bits + 7) / 8) + 9;
		break;
	default:
		bits = 256;
		secbits = 128;
		maxsize = 64;
		break;
	}
	for (p = out; p != NULL && p->key != NULL; p++) {
		if (OPENSSL_strcasecmp(p->key, OSSL_PKEY_PARAM_BITS) == 0) {
			ok &= OSSL_PARAM_set_int(p, bits);
		} else if (OPENSSL_strcasecmp(p->key,
					OSSL_PKEY_PARAM_SECURITY_BITS) == 0) {
			ok &= OSSL_PARAM_set_int(p, secbits);
		} else if (OPENSSL_strcasecmp(p->key,
					OSSL_PKEY_PARAM_MAX_SIZE) == 0) {
			ok &= OSSL_PARAM_set_int(p, maxsize);
		} else if (OPENSSL_strcasecmp(p->key,
					OSSL_PKEY_PARAM_PUB_KEY) == 0) {
			ok &= OSSL_PARAM_set_octet_string(p, k->pub,
					k->publen);
		} else if (OPENSSL_strcasecmp(p->key,
					OSSL_PKEY_PARAM_RSA_N) == 0) {
			ok &= OSSL_PARAM_set_BN(p, k->n);
		} else if (OPENSSL_strcasecmp(p->key,
					OSSL_PKEY_PARAM_RSA_E) == 0) {
			ok &= OSSL_PARAM_set_BN(p, k->e);
		} else if (OPENSSL_strcasecmp(p->key,
					OSSL_PKEY_PARAM_GROUP_NAME) == 0) {
			ok &= OSSL_PARAM_set_utf8_string(p, k->group);
		}
	}
	return ok;
}


static const OSSL_PARAM *p11_key_gettable_params(void *)
{
	static OSSL_PARAM tbl[] = {
		OSSL_PARAM_DEFN(OSSL_PKEY_PARAM_BITS,
				OSSL_PARAM_INTEGER, NULL, 0),
		OSSL_PARAM_DEFN(OSSL_PKEY_PARAM_SECURITY_BITS,
				OSSL_PARAM_INTEGER, NULL, 0),
		OSSL_PARAM_DEFN(OSSL_PKEY_PARAM_MAX_SIZE,
				OSSL_PARAM_INTEGER, NULL, 0),
		OSSL_PARAM_DEFN(OSSL_PKEY_PARAM_PUB_KEY,
				OSSL_PARAM_OCTET_STRING, NULL, 0),
		OSSL_PARAM_BN(OSSL_PKEY_PARAM_RSA_N, NULL, 0),
		OSSL_PARAM_BN(OSSL_PKEY_PARAM_RSA_E, NULL, 0),
		OSSL_PARAM_DEFN(OSSL_PKEY_PARAM_GROUP_NAME,
				OSSL_PARAM_UTF8_STRING, NULL, 0),
		OSSL_PARAM_END
	};
	return tbl;
}

/* Fill p with a byte representation of bn (big-endian, padded to
 * BN_num_bytes). The buffer is owned by the caller. */
static int bn_to_param(OSSL_PARAM *p, const char *key, const BIGNUM *bn,
			unsigned char **buf)
{
	int len = BN_num_bytes(bn);
	*buf = (unsigned char *)OPENSSL_malloc(len > 0 ? len : 1);
	if (*buf == NULL)
		return 0;
	if (BN_bn2binpad(bn, *buf, len) != len) {
		OPENSSL_free(*buf);
		*buf = NULL;
		return 0;
	}
	*p = OSSL_PARAM_BN(key, *buf, (size_t)len);
	return 1;
}

static int p11_key_export(void *keydata, int selection,
			OSSL_CALLBACK *param_cb, void *cbarg)
{
	p11key *k = (p11key *)keydata;
	OSSL_PARAM params[3];
	int ok;

	/* The token's private key is non-exportable. Rejecting an export
	 * that includes the private key part is essential: otherwise EVP
	 * imports a public-only key into a foreign provider (e.g. the
	 * default provider's ED25519 signature implementation) and
	 * signing fails there with "not a private key". */
	if (selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY)
		return 0;
	if (!(selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY))
		return 0;
	switch (k->type) {
	case P11_RSA: {
		unsigned char *nbuf = NULL, *ebuf = NULL;
		if (!bn_to_param(&params[0], OSSL_PKEY_PARAM_RSA_N, k->n, &nbuf) ||
				!bn_to_param(&params[1], OSSL_PKEY_PARAM_RSA_E,
						k->e, &ebuf))
			return 0;
		params[2] = OSSL_PARAM_construct_end();
		ok = param_cb(params, cbarg);
		OPENSSL_free(nbuf);
		OPENSSL_free(ebuf);
		return ok;
	}
	case P11_EC:
		params[0] = OSSL_PARAM_construct_utf8_string(
				OSSL_PKEY_PARAM_GROUP_NAME, k->group, 0);
		params[1] = OSSL_PARAM_construct_octet_string(
				OSSL_PKEY_PARAM_PUB_KEY, k->pub, k->publen);
		params[2] = OSSL_PARAM_construct_end();
		break;
	default:
		params[0] = OSSL_PARAM_construct_octet_string(
				OSSL_PKEY_PARAM_PUB_KEY, k->pub, k->publen);
		params[1] = OSSL_PARAM_construct_end();
		break;
	}
	ok = param_cb(params, cbarg);
	return ok;
}

static const OSSL_PARAM *p11_key_export_types(int selection)
{
	static OSSL_PARAM types[] = {
		OSSL_PARAM_DEFN(OSSL_PKEY_PARAM_PUB_KEY,
				OSSL_PARAM_OCTET_STRING, NULL, 0),
		OSSL_PARAM_BN(OSSL_PKEY_PARAM_RSA_N, NULL, 0),
		OSSL_PARAM_BN(OSSL_PKEY_PARAM_RSA_E, NULL, 0),
		OSSL_PARAM_DEFN(OSSL_PKEY_PARAM_GROUP_NAME,
				OSSL_PARAM_UTF8_STRING, NULL, 0),
		OSSL_PARAM_END
	};
	if (!(selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY))
		return NULL;
	return types;
}

static const OSSL_DISPATCH p11_keymgmt_functions[] = {
	{ OSSL_FUNC_KEYMGMT_NEW, (void (*)(void))p11_key_new },
	{ OSSL_FUNC_KEYMGMT_FREE, (void (*)(void))p11_key_free },
	{ OSSL_FUNC_KEYMGMT_HAS, (void (*)(void))p11_key_has },
	{ OSSL_FUNC_KEYMGMT_IMPORT, (void (*)(void))p11_key_import },
	{ OSSL_FUNC_KEYMGMT_IMPORT_TYPES, (void (*)(void))p11_key_import_types },
	{ OSSL_FUNC_KEYMGMT_EXPORT, (void (*)(void))p11_key_export },
	{ OSSL_FUNC_KEYMGMT_EXPORT_TYPES, (void (*)(void))p11_key_export_types },
	{ OSSL_FUNC_KEYMGMT_GET_PARAMS, (void (*)(void))p11_key_get_params },
	{ OSSL_FUNC_KEYMGMT_GETTABLE_PARAMS,
		(void (*)(void))p11_key_gettable_params },
	{ 0, NULL }
};

/* ---------------- signature ---------------- */


static void *p11_sig_newctx(void *, const char *)
{
	p11sigctx *ctx = (p11sigctx *)OPENSSL_zalloc(sizeof *ctx);
	return ctx;
}


static void p11_sig_freectx(void *sigctx)
{
	p11sigctx *ctx = (p11sigctx *)sigctx;

	OPENSSL_free(ctx->msg);
	OPENSSL_free(ctx->mdname);
	EVP_MD_CTX_free(ctx->mdctx);
	OPENSSL_free(ctx);
}


static void *p11_sig_dupctx(void *sigctx)
{
	p11sigctx *src = (p11sigctx *)sigctx;
	p11sigctx *dst = (p11sigctx *)OPENSSL_zalloc(sizeof *dst);

	if (!dst)
		return NULL;
	*dst = *src;
	dst->msg = NULL;
	dst->cap = 0;
	dst->mdname = src->mdname ? OPENSSL_strdup(src->mdname) : NULL;
#if OPENSSL_VERSION_NUMBER >= 0x30200000L
	dst->mdctx = src->mdctx ? EVP_MD_CTX_dup(src->mdctx) : NULL;
#else
	/* EVP_MD_CTX_dup() needs OpenSSL >= 3.2: refuse duplication on
	 * older releases instead of corrupting the digest state. */
	if (src->mdctx != NULL) {
		OPENSSL_free(dst);
		return NULL;
	}
	dst->mdctx = NULL;
#endif
	if (src->len) {
		dst->msg = (unsigned char *)OPENSSL_memdup(src->msg,
					src->len);
		if (!dst->msg) {
			OPENSSL_free(dst);
			return NULL;
		}
		dst->cap = src->len;
	}
	return dst;
}


static int p11_sig_digest_sign_init(void *sigctx, const char *mdname,
				void *provkey, const OSSL_PARAM params[])
{
	p11sigctx *ctx = (p11sigctx *)sigctx;

	(void)params;
	/* Ed25519 is a pure signature algorithm: only the NULL digest
	 * (as md_null) is accepted. */
	if (mdname != NULL && OPENSSL_strcasecmp(mdname, "NULL") != 0 &&
			OPENSSL_strcasecmp(mdname, "MD_NULL") != 0) {
		ERR_raise_data(ERR_LIB_PROV, ERR_R_UNSUPPORTED,
				"Ed25519 does not accept a digest (%s)",
				mdname);
		return 0;
	}
	ctx->key = (p11key *)provkey;
	ctx->len = 0;
	return ctx->key != NULL && ctx->key->publen != 0;
}


static int p11_sig_digest_sign(void *sigctx, unsigned char *sig,
			size_t *siglen, size_t sigsize,
			const unsigned char *tbs, size_t tbslen)
{
	p11sigctx *ctx = (p11sigctx *)sigctx;
	p11tok *t;
	CK_MECHANISM mech;
	CK_BYTE buf[128];
	CK_ULONG size = sizeof buf;
	CK_RV rv;

	if (ctx == NULL || ctx->key == NULL) {
		ERR_raise(ERR_LIB_PROV, ERR_R_PASSED_NULL_PARAMETER);
		return 0;
	}
	t = &ctx->key->tok;
	memset(&mech, 0, sizeof mech);
	mech.mechanism = CKM_EDDSA;

	if (sig == NULL) {
		/* size query: an Ed25519 signature is always exactly
		 * 64 bytes, no need to bother the token. */
		*siglen = 64;
		return 1;
	}
	rv = t->fl->C_SignInit(t->session, &mech, t->object);
	if (rv != CKR_OK) {
		ERR_raise_data(ERR_LIB_PROV, ERR_R_INTERNAL_ERROR,
				"C_SignInit failed, rv=%lu",
				(unsigned long)rv);
		return 0;
	}
	/* Some tokens (SoftHSM 2.7) reject a NULL data pointer even for a
	 * zero-length message; always pass a valid pointer. */
	if (tbslen == 0)
		tbs = (const unsigned char *)"";
	rv = t->fl->C_Sign(t->session, (CK_BYTE *)tbs, (CK_ULONG)tbslen,
				buf, &size);
	if (rv != CKR_OK) {
		ERR_raise_data(ERR_LIB_PROV, ERR_R_INTERNAL_ERROR,
				"C_Sign failed, rv=%lu",
				(unsigned long)rv);
		return 0;
	}
	if (sigsize < size) {
		ERR_raise(ERR_LIB_PROV, ERR_R_INTERNAL_ERROR);
		return 0;
	}
	memcpy(sig, buf, size);
	*siglen = size;
	return 1;
}


static int p11_accumulate(p11sigctx *ctx, const unsigned char *data,
		size_t datalen)
{
	unsigned char *buf;
	size_t cap;

	if (ctx == NULL || (data == NULL && datalen != 0)) {
		ERR_raise(ERR_LIB_PROV, ERR_R_PASSED_NULL_PARAMETER);
		return 0;
	}
	if (datalen > SIZE_MAX - ctx->len) {
		ERR_raise(ERR_LIB_PROV, ERR_R_INTERNAL_ERROR);
		return 0;
	}
	if (datalen == 0)
		return 1;
	if (ctx->len + datalen > ctx->cap) {
		cap = ctx->cap ? ctx->cap : 256;
		while (cap < ctx->len + datalen) {
			if (cap > SIZE_MAX / 2) {
				cap = ctx->len + datalen;
				break;
			}
			cap *= 2;
		}
		buf = (unsigned char *)OPENSSL_realloc(ctx->msg, cap);
		if (buf == NULL) {
			ERR_raise(ERR_LIB_PROV, ERR_R_MALLOC_FAILURE);
			return 0;
		}
		ctx->msg = buf;
		ctx->cap = cap;
	}
	memcpy(ctx->msg + ctx->len, data, datalen);
	ctx->len += datalen;
	return 1;
}


static int p11_sig_digest_sign_update(void *sigctx,
			const unsigned char *data, size_t datalen)
{
	return p11_accumulate((p11sigctx *)sigctx, data, datalen);
}

static int p11_sig_digest_sign_final(void *sigctx, unsigned char *sig,
			size_t *siglen, size_t sigsize)
{
	p11sigctx *ctx = (p11sigctx *)sigctx;

	if (ctx == NULL) {
		ERR_raise(ERR_LIB_PROV, ERR_R_PASSED_NULL_PARAMETER);
		return 0;
	}
	return p11_sig_digest_sign(ctx, sig, siglen, sigsize,
				ctx->msg, ctx->len);
}


static int p11_sig_get_ctx_params(void *sigctx, OSSL_PARAM out[])
{
	OSSL_PARAM *p;
	int ok = 1;

	(void)sigctx;
	for (p = out; p != NULL && p->key != NULL; p++) {
		if (OPENSSL_strcasecmp(p->key,
				OSSL_SIGNATURE_PARAM_ALGORITHM_ID) == 0) {
			ok &= OSSL_PARAM_set_octet_string(p,
					xca_ed25519_algor,
					sizeof xca_ed25519_algor);
		}
	}
	return ok;
}


static const OSSL_PARAM *p11_sig_gettable_ctx_params(void *, void *)
{
	static OSSL_PARAM tbl[] = {
		OSSL_PARAM_DEFN(OSSL_SIGNATURE_PARAM_ALGORITHM_ID,
				OSSL_PARAM_OCTET_STRING, NULL, 0),
		OSSL_PARAM_END
	};
	return tbl;
}

/* ---------------- RSA signature ---------------- */

static CK_MECHANISM_TYPE hash_ckm(const char *mdname)
{
	if (OPENSSL_strcasecmp(mdname, "SHA1") == 0)
		return CKM_SHA_1;
	if (OPENSSL_strcasecmp(mdname, "SHA224") == 0)
		return CKM_SHA224;
	if (OPENSSL_strcasecmp(mdname, "SHA256") == 0)
		return CKM_SHA256;
	if (OPENSSL_strcasecmp(mdname, "SHA384") == 0)
		return CKM_SHA384;
	if (OPENSSL_strcasecmp(mdname, "SHA512") == 0)
		return CKM_SHA512;
	return 0;
}

static int hash_nid(const char *mdname)
{
	return OBJ_txt2nid(mdname);
}

/* DER-encode a length */
static size_t der_len(unsigned char *out, size_t len)
{
	if (len < 0x80) {
		out[0] = (unsigned char)len;
		return 1;
	}
	if (len < 0x100) {
		out[0] = 0x81;
		out[1] = (unsigned char)len;
		return 2;
	}
	out[0] = 0x82;
	out[1] = (unsigned char)(len >> 8);
	out[2] = (unsigned char)len;
	return 3;
}

/* Encode a DER length into scratch, return its byte count */
static size_t der_len_scratch(unsigned char scratch[4], size_t len)
{
	if (len < 0x80) {
		scratch[0] = (unsigned char)len;
		return 1;
	}
	if (len < 0x100) {
		scratch[0] = 0x81;
		scratch[1] = (unsigned char)len;
		return 2;
	}
	scratch[0] = 0x82;
	scratch[1] = (unsigned char)(len >> 8);
	scratch[2] = (unsigned char)len;
	return 3;
}

/* Build DigestInfo: SEQUENCE { SEQUENCE { OID nid, NULL },
 * OCTET STRING digest } into out (must hold 512 bytes). */
static size_t build_digest_info(unsigned char *out, int nid,
		const unsigned char *digest, size_t dlen)
{
	unsigned char alg[128], oct[512];
	unsigned char *p = alg;
	ASN1_OBJECT *obj = OBJ_nid2obj(nid);
	int olen;
	size_t algll, octll;

	if (obj == NULL)
		return 0;
	olen = i2d_ASN1_OBJECT(obj, &p);
	(void)olen;
	*p++ = 0x05;
	*p++ = 0x00;
	/* alg SEQUENCE: content is the OID bytes plus the NULL */
	{
		size_t clen = (size_t)(p - alg);
		unsigned char scratch[4];
		algll = der_len_scratch(scratch, clen);
		memmove(alg + 1 + algll, alg, clen);
		alg[0] = 0x30;
		memcpy(alg + 1, scratch, algll);
		/* octet string */
		unsigned char scratch2[4];
		oct[0] = 0x04;
		octll = der_len_scratch(scratch2, dlen);
		memcpy(oct + 1 + octll, digest, dlen);
		memcpy(oct + 1, scratch2, octll);
		{
			size_t alglen = 1 + algll + clen;
			size_t octlen = 1 + octll + dlen;
			unsigned char scratch3[4];
			size_t ll = der_len_scratch(scratch3, alglen + octlen);
			out[0] = 0x30;
			memcpy(out + 1, scratch3, ll);
			memcpy(out + 1 + ll, alg, alglen);
			memcpy(out + 1 + ll + alglen, oct, octlen);
			return 1 + ll + alglen + octlen;
		}
	}
}

/* Sign a digest with the token and copy the result to sig. */
static int rsa_sign_digest(p11sigctx *ctx, unsigned char *sig,
		size_t *siglen, size_t sigsize,
		const unsigned char *digest, size_t dlen)
{
	p11tok *t = &ctx->key->tok;
	CK_MECHANISM mech;
	CK_RSA_PKCS_PSS_PARAMS pss;
	CK_BYTE *buf;
	CK_ULONG size;
	CK_RV rv;
	const unsigned char *data = digest;
	CK_ULONG datalen = (CK_ULONG)dlen;
	unsigned char di[512];

	if (sig == NULL) {
		*siglen = (size_t)BN_num_bytes(ctx->key->n);
		return 1;
	}
	buf = (CK_BYTE *)OPENSSL_malloc(sigsize > 0 ? sigsize : 1);
	if (buf == NULL)
		return 0;
	memset(&mech, 0, sizeof mech);
	if (ctx->padding == RSA_PKCS1_PSS_PADDING) {
		CK_MECHANISM_TYPE h = hash_ckm(ctx->mdname);
		if (h == 0) {
			ERR_raise_data(ERR_LIB_PROV, ERR_R_UNSUPPORTED,
					"PSS not supported for %s", ctx->mdname);
			OPENSSL_free(buf);
			return 0;
		}
		memset(&pss, 0, sizeof pss);
		pss.hashAlg = h;
		pss.mgfAlg = (h == CKM_SHA_1) ? CKG_MGF1_SHA1 :
			(h == CKM_SHA224) ? CKG_MGF1_SHA224 :
			(h == CKM_SHA256) ? CKG_MGF1_SHA256 :
			(h == CKM_SHA384) ? CKG_MGF1_SHA384 : CKG_MGF1_SHA512;
		if (ctx->saltlen == -1)
			pss.sLen = (CK_ULONG)dlen;
		else if (ctx->saltlen == -2)
			pss.sLen = (CK_ULONG)(BN_num_bytes(ctx->key->n) -
					(int)dlen - 2);
		else
			pss.sLen = (CK_ULONG)ctx->saltlen;
		mech.mechanism = CKM_RSA_PKCS_PSS;
		mech.pParameter = &pss;
		mech.ulParameterLen = sizeof pss;
	} else {
		size_t dilen = build_digest_info(di, hash_nid(ctx->mdname),
				digest, dlen);
		if (dilen == 0) {
			ERR_raise(ERR_LIB_PROV, ERR_R_UNSUPPORTED);
			OPENSSL_free(buf);
			return 0;
		}
		data = di;
		datalen = (CK_ULONG)dilen;
		mech.mechanism = CKM_RSA_PKCS;
	}
	size = (CK_ULONG)sigsize;
	rv = t->fl->C_SignInit(t->session, &mech, t->object);
	if (rv != CKR_OK) {
		ERR_raise_data(ERR_LIB_PROV, ERR_R_INTERNAL_ERROR,
				"C_SignInit failed, rv=%lu", (unsigned long)rv);
		OPENSSL_free(buf);
		return 0;
	}
	rv = t->fl->C_Sign(t->session, (CK_BYTE *)data, datalen, buf, &size);
	if (rv != CKR_OK) {
		ERR_raise_data(ERR_LIB_PROV, ERR_R_INTERNAL_ERROR,
				"C_Sign failed, rv=%lu", (unsigned long)rv);
		OPENSSL_free(buf);
		return 0;
	}
	if ((size_t)size > sigsize) {
		ERR_raise(ERR_LIB_PROV, ERR_R_INTERNAL_ERROR);
		OPENSSL_free(buf);
		return 0;
	}
	memcpy(sig, buf, size);
	*siglen = size;
	OPENSSL_free(buf);
	return 1;
}

/* Parse RSA signature parameters (pad-mode, saltlen, mgf1-digest).
 * saltlen: -1 = digest length, -2 = maximum. */
static void parse_rsa_params(p11sigctx *ctx, const OSSL_PARAM params[])
{
	const OSSL_PARAM *p;
	const char *mode = NULL;
	int v;

	if (params == NULL)
		return;
	p = OSSL_PARAM_locate_const(params, OSSL_SIGNATURE_PARAM_PAD_MODE);
	if (p != NULL && OSSL_PARAM_get_utf8_string_ptr(p, &mode) && mode != NULL) {
		if (OPENSSL_strcasecmp(mode, OSSL_PKEY_RSA_PAD_MODE_PSS) == 0)
			ctx->padding = RSA_PKCS1_PSS_PADDING;
		else if (OPENSSL_strcasecmp(mode, OSSL_PKEY_RSA_PAD_MODE_PKCSV15) == 0)
			ctx->padding = RSA_PKCS1_PADDING;
	}
	p = OSSL_PARAM_locate_const(params,
			OSSL_SIGNATURE_PARAM_PSS_SALTLEN);
	if (p != NULL) {
		if (OSSL_PARAM_get_int(p, &v))
			ctx->saltlen = v;
		else if (OSSL_PARAM_get_utf8_string_ptr(p, &mode) && mode != NULL) {
			if (OPENSSL_strcasecmp(mode,
						OSSL_PKEY_RSA_PSS_SALT_LEN_DIGEST) == 0)
				ctx->saltlen = -1;
			else if (OPENSSL_strcasecmp(mode,
						OSSL_PKEY_RSA_PSS_SALT_LEN_MAX) == 0 ||
					OPENSSL_strcasecmp(mode,
						OSSL_PKEY_RSA_PSS_SALT_LEN_AUTO) == 0)
				ctx->saltlen = -2;
		}
	}
	p = OSSL_PARAM_locate_const(params,
			OSSL_SIGNATURE_PARAM_MGF1_DIGEST);
	if (p != NULL && OSSL_PARAM_get_utf8_string_ptr(p, &mode) &&
			mode != NULL)
		snprintf(ctx->mgf1, sizeof ctx->mgf1, "%s", mode);
}

static int p11_rsa_digest_sign_init(void *sigctx, const char *mdname,
			void *provkey, const OSSL_PARAM params[])
{
	p11sigctx *ctx = (p11sigctx *)sigctx;
	EVP_MD *md;

	if (provkey == NULL || ((p11key *)provkey)->type != P11_RSA ||
			mdname == NULL)
		return 0;
	ctx->key = (p11key *)provkey;
	ctx->mdname = OPENSSL_strdup(mdname);
	if (ctx->mdname == NULL)
		return 0;
	ctx->padding = RSA_PKCS1_PADDING;
	ctx->saltlen = -1;
	snprintf(ctx->mgf1, sizeof ctx->mgf1, "%s", mdname);
	parse_rsa_params(ctx, params);
	/* Validate the digest name now; hashing happens in final. */
	md = EVP_MD_fetch(OSSL_LIB_CTX_get0_global_default(), mdname, NULL);
	if (md == NULL)
		return 0;
	EVP_MD_free(md);
	return 1;
}

static int p11_rsa_digest_sign_update(void *sigctx,
			const unsigned char *data, size_t datalen)
{
	return p11_accumulate((p11sigctx *)sigctx, data, datalen);
}

static int p11_rsa_digest_sign_final(void *sigctx, unsigned char *sig,
			size_t *siglen, size_t sigsize)
{
	p11sigctx *ctx = (p11sigctx *)sigctx;
	unsigned char digest[64];
	unsigned int dlen = 0;
	EVP_MD *md;
	EVP_MD_CTX *mdctx;
	int ok;

	if (ctx == NULL)
		return 0;
	if (sig == NULL) {
		*siglen = (size_t)BN_num_bytes(ctx->key->n);
		return 1;
	}
	/* Re-hash the buffered message on every final call: some
	 * OpenSSL versions finalize the EVP_MD_CTX on a size query
	 * and never call digest_sign_final again with a buffer. */
	md = EVP_MD_fetch(OSSL_LIB_CTX_get0_global_default(), ctx->mdname, NULL);
	if (md == NULL)
		return 0;
	mdctx = EVP_MD_CTX_new();
	ok = mdctx != NULL && EVP_DigestInit_ex(mdctx, md, NULL) > 0 &&
		EVP_DigestUpdate(mdctx, ctx->msg, ctx->len) > 0 &&
		EVP_DigestFinal_ex(mdctx, digest, &dlen) > 0;
	EVP_MD_free(md);
	EVP_MD_CTX_free(mdctx);
	if (!ok)
		return 0;
	return rsa_sign_digest(ctx, sig, siglen, sigsize, digest, dlen);
}

static int p11_rsa_digest_sign(void *sigctx, unsigned char *sig,
			size_t *siglen, size_t sigsize,
			const unsigned char *tbs, size_t tbslen)
{
	p11sigctx *ctx = (p11sigctx *)sigctx;
	EVP_MD_CTX *mdctx;
	EVP_MD *md;
	unsigned char digest[64];
	unsigned int dlen = 0;
	int ok;

	if (ctx == NULL || ctx->key == NULL)
		return 0;
	if (sig == NULL) {
		*siglen = (size_t)BN_num_bytes(ctx->key->n);
		return 1;
	}
	md = EVP_MD_fetch(OSSL_LIB_CTX_get0_global_default(), ctx->mdname, NULL);
	if (md == NULL)
		return 0;
	mdctx = EVP_MD_CTX_new();
	ok = mdctx != NULL && EVP_DigestInit_ex(mdctx, md, NULL) > 0 &&
		EVP_DigestUpdate(mdctx, tbs, tbslen) > 0 &&
		EVP_DigestFinal_ex(mdctx, digest, &dlen) > 0;
	EVP_MD_free(md);
	EVP_MD_CTX_free(mdctx);
	if (!ok)
		return 0;
	return rsa_sign_digest(ctx, sig, siglen, sigsize, digest, dlen);
}

/* DER AlgorithmIdentifier for PKCS#1 v1.5: SEQUENCE { OID digest, NULL } */
static size_t rsa_alg_pkcs1(unsigned char *out, int nid)
{
	unsigned char alg[128];
	unsigned char *p = alg;
	ASN1_OBJECT *obj = OBJ_nid2obj(nid);
	size_t ll;
	int olen;

	if (obj == NULL)
		return 0;
	olen = i2d_ASN1_OBJECT(obj, &p);
	(void)olen;
	*p++ = 0x05;
	*p++ = 0x00;
	{
		unsigned char scratch[4];
		ll = der_len_scratch(scratch, (size_t)(p - alg));
		out[0] = 0x30;
		memcpy(out + 1, scratch, ll);
		memmove(out + 1 + ll, alg, (size_t)(p - alg));
	}
	return 1 + ll + (size_t)(p - alg);
}

/* Write tag + length + content into out, return total length. */
static size_t tlv(unsigned char *out, unsigned char tag,
		const unsigned char *content, size_t clen)
{
	unsigned char scratch[4];
	size_t ll = der_len_scratch(scratch, clen);
	out[0] = tag;
	memcpy(out + 1, scratch, ll);
	memcpy(out + 1 + ll, content, clen);
	return 1 + ll + clen;
}

/* SEQUENCE { OID nid, NULL } into out */
static size_t alg_oid_buf(unsigned char *out, int nid)
{
	unsigned char tmp[64];
	unsigned char *q = tmp;
	ASN1_OBJECT *obj = OBJ_nid2obj(nid);
	int olen;

	if (obj == NULL)
		return 0;
	olen = i2d_ASN1_OBJECT(obj, &q);
	(void)olen;
	*q++ = 0x05;
	*q++ = 0x00;
	return tlv(out, 0x30, tmp, (size_t)(q - tmp));
}

/* DER AlgorithmIdentifier for PSS: SEQUENCE { OID id-RSASSA-PSS,
 * SEQUENCE { hash, mgf1, saltLength } } */
static size_t rsa_alg_pss(unsigned char *out, int nid, int saltlen)
{
	unsigned char hash[128], mgfdig[128], mgf[256], params[512], oid[32];
	size_t hlen, mlen, plen, olen;
	unsigned char sl[4];
	size_t slen;
	unsigned char mgfoid[64];
	unsigned char *q;

	hlen = alg_oid_buf(hash, nid);
	if (hlen == 0)
		return 0;
	/* mgf1 params: SEQUENCE { OID digest, NULL } */
	olen = alg_oid_buf(mgfdig, nid);
	if (olen == 0)
		return 0;
	/* mgf1 OID bytes */
	q = mgfoid;
	{
		ASN1_OBJECT *o = OBJ_nid2obj(NID_mgf1);
		int n;
		if (o == NULL)
			return 0;
		n = i2d_ASN1_OBJECT(o, &q);
		(void)n;
	}
	mlen = tlv(mgf, 0x30, mgfoid, (size_t)(q - mgfoid));
	{
		/* append mgf params after mgf OID */
		size_t off = mlen;
		mlen += tlv(mgf + off, 0x00, NULL, 0) * 0; /* no-op */
		memcpy(mgf + off, mgfdig, olen);
		mlen = off + olen;
	}
	/* saltLength INTEGER */
	sl[0] = 0x02;
	if (saltlen >= 0x80) {
		sl[1] = 0x02;
		sl[2] = (unsigned char)(saltlen >> 8);
		sl[3] = (unsigned char)saltlen;
		slen = 4;
	} else {
		sl[1] = 0x01;
		sl[2] = (unsigned char)saltlen;
		slen = 3;
	}
	/* params SEQUENCE { hash, mgf1, saltLength } */
	plen = tlv(params, 0x30, NULL, 0) * 0;
	{
		unsigned char body[512];
		size_t off = 0;
		memcpy(body + off, hash, hlen); off += hlen;
		memcpy(body + off, mgf, mlen); off += mlen;
		memcpy(body + off, sl, slen); off += slen;
		plen = tlv(params, 0x30, body, off);
	}
	/* outer SEQUENCE { OID id-RSASSA-PSS, params } */
	{
		ASN1_OBJECT *o = OBJ_nid2obj(NID_rsassaPss);
		unsigned char *r = oid;
		int n;
		if (o == NULL)
			return 0;
		n = i2d_ASN1_OBJECT(o, &r);
		(void)n;
		{
			unsigned char body[512];
			size_t off = 0;
			memcpy(body + off, oid, (size_t)(r - oid)); off += (size_t)(r - oid);
			memcpy(body + off, params, plen);
			return tlv(out, 0x30, body, off);
		}
	}
}

static int p11_rsa_get_ctx_params(void *sigctx, OSSL_PARAM out[])
{
	p11sigctx *ctx = (p11sigctx *)sigctx;
	OSSL_PARAM *p;
	int ok = 1;

	for (p = out; p != NULL && p->key != NULL; p++) {
		if (OPENSSL_strcasecmp(p->key,
				OSSL_SIGNATURE_PARAM_ALGORITHM_ID) == 0) {
			unsigned char alg[512];
			size_t alen = 0;
			if (ctx == NULL)
				return 0;
			if (ctx->padding == RSA_PKCS1_PSS_PADDING) {
				int sl = ctx->saltlen;
				if (sl == -1) {
					EVP_MD *md = EVP_MD_fetch(
							OSSL_LIB_CTX_get0_global_default(),
							ctx->mdname, NULL);
					if (md != NULL) {
						sl = EVP_MD_get_size(md);
						EVP_MD_free(md);
					}
				} else if (sl == -2) {
					sl = BN_num_bytes(ctx->key->n);
				}
				alen = rsa_alg_pss(alg, hash_nid(ctx->mdname), sl);
			}
			else
				alen = rsa_alg_pkcs1(alg, hash_nid(ctx->mdname));
			if (alen == 0)
				return 0;
			ok &= OSSL_PARAM_set_octet_string(p, alg, alen);
		}
	}
	return ok;
}

static int p11_rsa_set_ctx_params(void *sigctx, const OSSL_PARAM params[])
{
	p11sigctx *ctx = (p11sigctx *)sigctx;

	if (ctx == NULL || params == NULL)
		return 0;
	parse_rsa_params(ctx, params);
	return 1;
}

static const OSSL_PARAM *p11_rsa_settable_ctx_params(void *, void *)
{
	static OSSL_PARAM tbl[] = {
		OSSL_PARAM_DEFN(OSSL_SIGNATURE_PARAM_PAD_MODE,
				OSSL_PARAM_UTF8_STRING, NULL, 0),
		OSSL_PARAM_DEFN(OSSL_SIGNATURE_PARAM_PSS_SALTLEN,
				OSSL_PARAM_INTEGER, NULL, 0),
		OSSL_PARAM_DEFN(OSSL_SIGNATURE_PARAM_MGF1_DIGEST,
				OSSL_PARAM_UTF8_STRING, NULL, 0),
		OSSL_PARAM_END
	};
	return tbl;
}

static const OSSL_DISPATCH p11_sig_rsa_functions[] = {
	{ OSSL_FUNC_SIGNATURE_NEWCTX, (void (*)(void))p11_sig_newctx },
	{ OSSL_FUNC_SIGNATURE_FREECTX, (void (*)(void))p11_sig_freectx },
	{ OSSL_FUNC_SIGNATURE_DUPCTX, (void (*)(void))p11_sig_dupctx },
	{ OSSL_FUNC_SIGNATURE_SET_CTX_PARAMS,
		(void (*)(void))p11_rsa_set_ctx_params },
	{ OSSL_FUNC_SIGNATURE_SETTABLE_CTX_PARAMS,
		(void (*)(void))p11_rsa_settable_ctx_params },
	{ OSSL_FUNC_SIGNATURE_DIGEST_SIGN_INIT,
		(void (*)(void))p11_rsa_digest_sign_init },
	{ OSSL_FUNC_SIGNATURE_DIGEST_SIGN,
		(void (*)(void))p11_rsa_digest_sign },
	{ OSSL_FUNC_SIGNATURE_DIGEST_SIGN_UPDATE,
		(void (*)(void))p11_rsa_digest_sign_update },
	{ OSSL_FUNC_SIGNATURE_DIGEST_SIGN_FINAL,
		(void (*)(void))p11_rsa_digest_sign_final },
	{ OSSL_FUNC_SIGNATURE_GET_CTX_PARAMS,
		(void (*)(void))p11_rsa_get_ctx_params },
	{ OSSL_FUNC_SIGNATURE_GETTABLE_CTX_PARAMS,
		(void (*)(void))p11_sig_gettable_ctx_params },
	{ 0, NULL }
};

/* ---------------- EC (ECDSA) signature ---------------- */

static int p11_ec_digest_sign_init(void *sigctx, const char *mdname,
			void *provkey, const OSSL_PARAM params[])
{
	p11sigctx *ctx = (p11sigctx *)sigctx;
	EVP_MD *md;

	(void)params;
	if (provkey == NULL || ((p11key *)provkey)->type != P11_EC ||
			mdname == NULL)
		return 0;
	ctx->key = (p11key *)provkey;
	ctx->mdname = OPENSSL_strdup(mdname);
	if (ctx->mdname == NULL)
		return 0;
	md = EVP_MD_fetch(OSSL_LIB_CTX_get0_global_default(), mdname, NULL);
	if (md == NULL)
		return 0;
	EVP_MD_free(md);
	return 1;
}

static int p11_ec_digest_sign_update(void *sigctx,
			const unsigned char *data, size_t datalen)
{
	return p11_accumulate((p11sigctx *)sigctx, data, datalen);
}

/* Sign a digest with CKM_ECDSA; token returns r || s, convert to DER. */
static int ec_sign_digest(p11sigctx *ctx, unsigned char *sig,
		size_t *siglen, size_t sigsize,
		const unsigned char *digest, size_t dlen)
{
	p11tok *t = &ctx->key->tok;
	CK_MECHANISM mech;
	CK_BYTE buf[128];
	CK_ULONG size = sizeof buf;
	CK_RV rv;
	BIGNUM *r, *s;
	ECDSA_SIG *esig;
	unsigned char *der = NULL;
	int derlen;

	if (sig == NULL) {
		/* upper bound: two coordinates + DER overhead */
		*siglen = (size_t)((ctx->key->publen > 1 ? (ctx->key->publen - 1) / 2 : 32) * 2 + 9);
		return 1;
	}
	memset(&mech, 0, sizeof mech);
	mech.mechanism = CKM_ECDSA;
	rv = t->fl->C_SignInit(t->session, &mech, t->object);
	if (rv != CKR_OK) {
		ERR_raise_data(ERR_LIB_PROV, ERR_R_INTERNAL_ERROR,
				"C_SignInit failed, rv=%lu", (unsigned long)rv);
		return 0;
	}
	rv = t->fl->C_Sign(t->session, (CK_BYTE *)digest, (CK_ULONG)dlen,
			buf, &size);
	if (rv != CKR_OK) {
		ERR_raise_data(ERR_LIB_PROV, ERR_R_INTERNAL_ERROR,
				"C_Sign failed, rv=%lu", (unsigned long)rv);
		return 0;
	}
	/* r || s: each coordinate is (publen-1)/2 bytes */
	{
		size_t coord = ctx->key->publen > 1 ? (ctx->key->publen - 1) / 2 : 0;
		if (coord == 0 || size != coord * 2) {
			ERR_raise(ERR_LIB_PROV, ERR_R_INTERNAL_ERROR);
			return 0;
		}
		r = BN_bin2bn(buf, (int)coord, NULL);
		s = BN_bin2bn(buf + coord, (int)coord, NULL);
		if (r == NULL || s == NULL) {
			BN_free(r);
			BN_free(s);
			return 0;
		}
		esig = ECDSA_SIG_new();
		if (esig == NULL || !ECDSA_SIG_set0(esig, r, s)) {
			BN_free(r);
			BN_free(s);
			ECDSA_SIG_free(esig);
			return 0;
		}
		derlen = i2d_ECDSA_SIG(esig, &der);
		ECDSA_SIG_free(esig);
		if (derlen <= 0)
			return 0;
		if ((size_t)derlen > sigsize) {
			OPENSSL_free(der);
			ERR_raise(ERR_LIB_PROV, ERR_R_INTERNAL_ERROR);
			return 0;
		}
		memcpy(sig, der, (size_t)derlen);
		OPENSSL_free(der);
		*siglen = (size_t)derlen;
		return 1;
	}
}

static int p11_ec_digest_sign_final(void *sigctx, unsigned char *sig,
			size_t *siglen, size_t sigsize)
{
	p11sigctx *ctx = (p11sigctx *)sigctx;
	unsigned char digest[64];
	unsigned int dlen = 0;
	EVP_MD *md;
	EVP_MD_CTX *mdctx;
	int ok;

	if (ctx == NULL)
		return 0;
	if (sig == NULL) {
		*siglen = (size_t)((ctx->key->publen > 1 ?
				(ctx->key->publen - 1) / 2 : 32) * 2 + 9);
		return 1;
	}
	md = EVP_MD_fetch(OSSL_LIB_CTX_get0_global_default(), ctx->mdname, NULL);
	if (md == NULL)
		return 0;
	mdctx = EVP_MD_CTX_new();
	ok = mdctx != NULL && EVP_DigestInit_ex(mdctx, md, NULL) > 0 &&
		EVP_DigestUpdate(mdctx, ctx->msg, ctx->len) > 0 &&
		EVP_DigestFinal_ex(mdctx, digest, &dlen) > 0;
	EVP_MD_free(md);
	EVP_MD_CTX_free(mdctx);
	if (!ok)
		return 0;
	return ec_sign_digest(ctx, sig, siglen, sigsize, digest, dlen);
}

static int p11_ec_digest_sign(void *sigctx, unsigned char *sig,
			size_t *siglen, size_t sigsize,
			const unsigned char *tbs, size_t tbslen)
{
	p11sigctx *ctx = (p11sigctx *)sigctx;
	EVP_MD_CTX *mdctx;
	EVP_MD *md;
	unsigned char digest[64];
	unsigned int dlen = 0;
	int ok;

	if (ctx == NULL || ctx->key == NULL)
		return 0;
	if (sig == NULL) {
		*siglen = (size_t)((ctx->key->publen > 1 ?
				(ctx->key->publen - 1) / 2 : 32) * 2 + 9);
		return 1;
	}
	md = EVP_MD_fetch(OSSL_LIB_CTX_get0_global_default(), ctx->mdname, NULL);
	if (md == NULL)
		return 0;
	mdctx = EVP_MD_CTX_new();
	ok = mdctx != NULL && EVP_DigestInit_ex(mdctx, md, NULL) > 0 &&
		EVP_DigestUpdate(mdctx, tbs, tbslen) > 0 &&
		EVP_DigestFinal_ex(mdctx, digest, &dlen) > 0;
	EVP_MD_free(md);
	EVP_MD_CTX_free(mdctx);
	if (!ok)
		return 0;
	return ec_sign_digest(ctx, sig, siglen, sigsize, digest, dlen);
}

static int p11_ec_get_ctx_params(void *sigctx, OSSL_PARAM out[])
{
	p11sigctx *ctx = (p11sigctx *)sigctx;
	OSSL_PARAM *p;
	int ok = 1;

	for (p = out; p != NULL && p->key != NULL; p++) {
		if (OPENSSL_strcasecmp(p->key,
				OSSL_SIGNATURE_PARAM_ALGORITHM_ID) == 0) {
			/* ecdsa-with-<digest>: SEQUENCE { OID, V_ASN1_UNDEF } */
			unsigned char alg[32];
			unsigned char *q = alg;
			ASN1_OBJECT *obj;
			int olen;
			size_t ll;
			unsigned char scratch[4];

			if (ctx == NULL)
				return 0;
			{
				char sigtxt[64];
				snprintf(sigtxt, sizeof sigtxt, "ecdsa-with-%s",
						ctx->mdname);
				obj = OBJ_nid2obj(OBJ_txt2nid(sigtxt));
			}
			if (obj == NULL)
				return 0;
			olen = i2d_ASN1_OBJECT(obj, &q);
			(void)olen;
			/* parameters: V_ASN1_UNDEF (0x80 00) */
			q[0] = 0x80;
			q[1] = 0x00;
			q += 2;
			if ((size_t)(q - alg) < 0x80) {
				scratch[0] = (unsigned char)(q - alg); ll = 1;
			} else {
				scratch[0] = 0x81;
				scratch[1] = (unsigned char)(q - alg); ll = 2;
			}
			memmove(alg + 1 + ll, alg, (size_t)(q - alg));
			alg[0] = 0x30;
			memcpy(alg + 1, scratch, ll);
			ok &= OSSL_PARAM_set_octet_string(p, alg,
					1 + ll + (size_t)(q - alg));
		}
	}
	return ok;
}

static const OSSL_DISPATCH p11_sig_ec_functions[] = {
	{ OSSL_FUNC_SIGNATURE_NEWCTX, (void (*)(void))p11_sig_newctx },
	{ OSSL_FUNC_SIGNATURE_FREECTX, (void (*)(void))p11_sig_freectx },
	{ OSSL_FUNC_SIGNATURE_DUPCTX, (void (*)(void))p11_sig_dupctx },
	{ OSSL_FUNC_SIGNATURE_DIGEST_SIGN_INIT,
		(void (*)(void))p11_ec_digest_sign_init },
	{ OSSL_FUNC_SIGNATURE_DIGEST_SIGN,
		(void (*)(void))p11_ec_digest_sign },
	{ OSSL_FUNC_SIGNATURE_DIGEST_SIGN_UPDATE,
		(void (*)(void))p11_ec_digest_sign_update },
	{ OSSL_FUNC_SIGNATURE_DIGEST_SIGN_FINAL,
		(void (*)(void))p11_ec_digest_sign_final },
	{ OSSL_FUNC_SIGNATURE_GET_CTX_PARAMS,
		(void (*)(void))p11_ec_get_ctx_params },
	{ OSSL_FUNC_SIGNATURE_GETTABLE_CTX_PARAMS,
		(void (*)(void))p11_sig_gettable_ctx_params },
	{ 0, NULL }
};

static const OSSL_DISPATCH p11_sig_functions[] = {
	{ OSSL_FUNC_SIGNATURE_NEWCTX, (void (*)(void))p11_sig_newctx },
	{ OSSL_FUNC_SIGNATURE_FREECTX, (void (*)(void))p11_sig_freectx },
	{ OSSL_FUNC_SIGNATURE_DUPCTX, (void (*)(void))p11_sig_dupctx },
	{ OSSL_FUNC_SIGNATURE_DIGEST_SIGN_INIT,
		(void (*)(void))p11_sig_digest_sign_init },
	{ OSSL_FUNC_SIGNATURE_DIGEST_SIGN, (void (*)(void))p11_sig_digest_sign },
	{ OSSL_FUNC_SIGNATURE_DIGEST_SIGN_UPDATE,
		(void (*)(void))p11_sig_digest_sign_update },
	{ OSSL_FUNC_SIGNATURE_DIGEST_SIGN_FINAL,
		(void (*)(void))p11_sig_digest_sign_final },
	{ OSSL_FUNC_SIGNATURE_GET_CTX_PARAMS,
		(void (*)(void))p11_sig_get_ctx_params },
	{ OSSL_FUNC_SIGNATURE_GETTABLE_CTX_PARAMS,
		(void (*)(void))p11_sig_gettable_ctx_params },
	{ 0, NULL }
};

static const OSSL_ALGORITHM p11_keymgmt_algorithm[] = {
	{ "ED25519", NULL, p11_keymgmt_functions,
		"XCA PKCS#11 Ed25519 key management" },
	{ "RSA", NULL, p11_keymgmt_functions,
		"XCA PKCS#11 RSA key management" },
	{ "EC", NULL, p11_keymgmt_functions,
		"XCA PKCS#11 EC key management" },
	{ NULL, NULL, NULL, NULL }
};

static const OSSL_ALGORITHM p11_signature_algorithm[] = {
	{ "ED25519", NULL, p11_sig_functions,
		"XCA PKCS#11 Ed25519 signature" },
	{ "RSA", NULL, p11_sig_rsa_functions,
		"XCA PKCS#11 RSA signature" },
	{ "ECDSA", NULL, p11_sig_ec_functions,
		"XCA PKCS#11 ECDSA signature" },
	{ "EC", NULL, p11_sig_ec_functions,
		"XCA PKCS#11 ECDSA signature" },
	{ NULL, NULL, NULL, NULL }
};


static const OSSL_ALGORITHM *p11_query_operation(void *, int operation_id,
						int *no_cache)
{
	*no_cache = 0;
	switch (operation_id) {
	case OSSL_OP_KEYMGMT:
		return p11_keymgmt_algorithm;
	case OSSL_OP_SIGNATURE:
		return p11_signature_algorithm;
	}
	return NULL;
}


static void p11_teardown(void *)
{
}

static const OSSL_DISPATCH p11_provider_functions[] = {
	{ OSSL_FUNC_PROVIDER_QUERY_OPERATION,
		(void (*)(void))p11_query_operation },
	{ OSSL_FUNC_PROVIDER_TEARDOWN, (void (*)(void))p11_teardown },
	{ 0, NULL }
};

} // namespace

static int xca_p11_provider_init(const OSSL_CORE_HANDLE *handle,
			const OSSL_DISPATCH *in, const OSSL_DISPATCH **out,
			void **provctx)
{
	(void)handle;
	(void)in;
	*provctx = NULL;
	*out = p11_provider_functions;
	return 1;
}

/* The provider lives in its own OSSL_LIB_CTX so that its ED25519
 * implementation cannot conflict with the default provider's software
 * ED25519 in the default library context. The lazy initialization is
 * not thread safe; XCA only reaches this from the main thread. */
static OSSL_LIB_CTX *p11_libctx()
{
	static OSSL_LIB_CTX *ctx = NULL;

	if (ctx == NULL) {
		ctx = OSSL_LIB_CTX_new();
		if (ctx == NULL)
			return NULL;
		if (!OSSL_PROVIDER_add_builtin(ctx, "xca-pkcs11",
						xca_p11_provider_init) ||
				OSSL_PROVIDER_load(ctx, "xca-pkcs11")
					== NULL) {
			OSSL_LIB_CTX_free(ctx);
			ctx = NULL;
		}
	}
	return ctx;
}

/* Create a provider-native EVP_PKEY bound to a PKCS#11 object. The
 * caller fills params[0..n-1] with the public parameters; the
 * XCA_P11_CTX_PARAM entry is appended here. */
static EVP_PKEY *p11_provider_key(const char *alg, OSSL_PARAM *params,
			size_t nparams, CK_FUNCTION_LIST_PTR fl,
			CK_SESSION_HANDLE session, CK_OBJECT_HANDLE object,
			bool own_session)
{
	EVP_PKEY *evp = NULL;
	EVP_PKEY_CTX *kctx = NULL;
	p11tok tok;
	OSSL_LIB_CTX *libctx = p11_libctx();

	if (libctx == NULL) {
		ERR_raise(ERR_LIB_PROV, ERR_R_INTERNAL_ERROR);
		return NULL;
	}
	memset(&tok, 0, sizeof tok);
	tok.fl = fl;
	tok.session = session;
	tok.object = object;
	tok.own_session = own_session;
	params[nparams] = OSSL_PARAM_construct_octet_string(XCA_P11_CTX_PARAM,
				&tok, sizeof tok);
	params[nparams + 1] = OSSL_PARAM_construct_end();

	kctx = EVP_PKEY_CTX_new_from_name(libctx, alg, NULL);
	if (kctx == NULL)
		return NULL;
	if (EVP_PKEY_fromdata_init(kctx) <= 0)
		goto out;
	if (EVP_PKEY_fromdata(kctx, &evp, OSSL_KEYMGMT_SELECT_PUBLIC_KEY,
				params) <= 0)
		evp = NULL;
out:
	EVP_PKEY_CTX_free(kctx);
	return evp;
}

EVP_PKEY *pkcs11_provider_key(const unsigned char *pub, size_t publen,
			CK_FUNCTION_LIST_PTR fl, CK_SESSION_HANDLE session,
			CK_OBJECT_HANDLE object, bool own_session)
{
	OSSL_PARAM params[3];

	params[0] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY,
				(void *)pub, publen);
	return p11_provider_key("ED25519", params, 1, fl, session, object,
				own_session);
}

EVP_PKEY *pkcs11_provider_rsa_key(const BIGNUM *n, const BIGNUM *e,
			CK_FUNCTION_LIST_PTR fl, CK_SESSION_HANDLE session,
			CK_OBJECT_HANDLE object, bool own_session)
{
	OSSL_PARAM params[4];
	unsigned char *nbuf = NULL, *ebuf = NULL;
	EVP_PKEY *evp = NULL;

	if (!bn_to_param(&params[0], OSSL_PKEY_PARAM_RSA_N, n, &nbuf) ||
			!bn_to_param(&params[1], OSSL_PKEY_PARAM_RSA_E, e, &ebuf))
		goto out;
	evp = p11_provider_key("RSA", params, 2, fl, session, object,
				own_session);
out:
	OPENSSL_free(nbuf);
	OPENSSL_free(ebuf);
	return evp ? evp : NULL;
}

EVP_PKEY *pkcs11_provider_ec_key(const char *group,
			const unsigned char *pub, size_t publen,
			CK_FUNCTION_LIST_PTR fl, CK_SESSION_HANDLE session,
			CK_OBJECT_HANDLE object, bool own_session)
{
	OSSL_PARAM params[4];

	params[0] = OSSL_PARAM_construct_utf8_string(
			OSSL_PKEY_PARAM_GROUP_NAME, (char *)group, 0);
	params[1] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY,
				(void *)pub, publen);
	return p11_provider_key("EC", params, 2, fl, session, object,
				own_session);
}

#endif /* XCA_HAS_PROVIDERS */
