/* Standalone runtime test for the XCA PKCS#11 Ed25519 provider (xca-pkcs11).
 *
 * Build (adjust the Qt6 include path to your distribution):
 *   g++ -std=c++17 -I lib -I <build-dir> -I /usr/include/qt6 -I /usr/include/qt6/QtCore \
 *       test/pkcs11-provider-test.cpp lib/pkcs11_provider.cpp \
 *       -o provtest -ldl -lcrypto -lQt6Core
 *
 * Needs a PKCS#11 token with an Ed25519 key pair (label ed25519-test),
 * e.g. SoftHSM2: softhsm2-util --init-token --slot 0 --label xca-test
 * --pin 4321 --so-pin 5678, then generate the key pair (EC_EDWARDS,
 * EC_PARAMS 06 03 2B 65 70) with any PKCS#11 tool.
 * Expects a softhsm2 token initialized with user PIN 4321 containing
 * an Ed25519 key pair labeled 'ed25519-test'. */
#include <dlfcn.h>
#include <stdio.h>
#include <string.h>

#include <openssl/evp.h>
#include <openssl/err.h>
#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/params.h>
#include <openssl/param_build.h>
#include <openssl/asn1.h>
#include <openssl/objects.h>
#include <openssl/bio.h>
#include <openssl/ec.h>

#include "pkcs11_provider.h"
#include "opensc-pkcs11.h"

static void ckfail(const char *what, CK_RV rv)
{
	fprintf(stderr, "%s failed: rv=0x%08lX\n", what, (unsigned long)rv);
	exit(1);
}

/* Find the single private key with the given label on the session. */
static CK_OBJECT_HANDLE find_private_key(CK_FUNCTION_LIST_PTR fl,
		CK_SESSION_HANDLE sess, const char *label)
{
	CK_OBJECT_CLASS cls = CKO_PRIVATE_KEY;
	CK_ATTRIBUTE tmpl[] = {
		{ CKA_CLASS, &cls, sizeof cls },
		{ CKA_LABEL, (void *)label, strlen(label) },
	};
	CK_OBJECT_HANDLE objs[4];
	CK_ULONG nobj = 0;
	if (fl->C_FindObjectsInit(sess, tmpl, 2) != CKR_OK ||
			fl->C_FindObjects(sess, objs, 4, &nobj) != CKR_OK ||
			nobj != 1)
		ckfail("find private key", CKR_GENERAL_ERROR);
	fl->C_FindObjectsFinal(sess);
	return objs[0];
}

/* Read a byte-string attribute into buf (capacity cap); returns length. */
static unsigned long get_attr(CK_FUNCTION_LIST_PTR fl,
		CK_SESSION_HANDLE sess, CK_OBJECT_HANDLE obj, CK_ATTRIBUTE_TYPE type,
		unsigned char *buf, unsigned long cap)
{
	CK_ATTRIBUTE att = { type, buf, cap };
	if (fl->C_GetAttributeValue(sess, obj, &att, 1) != CKR_OK)
		ckfail("C_GetAttributeValue", CKR_GENERAL_ERROR);
	if (att.ulValueLen == (CK_ULONG)-1 || (unsigned long)att.ulValueLen > cap)
		ckfail("attribute length", CKR_GENERAL_ERROR);
	return (unsigned long)att.ulValueLen;
}

/* Build DigestInfo DER for (nid, digest) into out; return length. */
static size_t rsa_digest_info(unsigned char *out, int nid,
		const unsigned char *digest, size_t dlen)
{
	unsigned char alg[128], oct[512], scratch[4];
	unsigned char *q = alg;
	ASN1_OBJECT *obj = OBJ_nid2obj(nid);
	size_t algll, octll, ll, alglen, octlen;
	int olen;

	if (!obj)
		return 0;
	olen = i2d_ASN1_OBJECT(obj, &q);
	(void)olen;
	*q++ = 0x05; *q++ = 0x00;
	/* alg SEQUENCE */
	if ((size_t)(q - alg) < 0x80) {
		scratch[0] = (unsigned char)(q - alg); algll = 1;
	} else {
		scratch[0] = 0x81; scratch[1] = (unsigned char)(q - alg); algll = 2;
	}
	memmove(alg + 1 + algll, alg, (size_t)(q - alg));
	alg[0] = 0x30; memcpy(alg + 1, scratch, algll);
	alglen = 1 + algll + (size_t)(q - alg);
	/* octet string */
	if (dlen < 0x80) {
		scratch[0] = (unsigned char)dlen; octll = 1;
	} else {
		scratch[0] = 0x81; scratch[1] = (unsigned char)dlen; octll = 2;
	}
	oct[0] = 0x04; memcpy(oct + 1, scratch, octll);
	memcpy(oct + 1 + octll, digest, dlen);
	octlen = 1 + octll + dlen;
	/* outer SEQUENCE */
	if (alglen + octlen < 0x80) {
		scratch[0] = (unsigned char)(alglen + octlen); ll = 1;
	} else {
		scratch[0] = 0x81; scratch[1] = (unsigned char)(alglen + octlen);
		ll = 2;
	}
	out[0] = 0x30; memcpy(out + 1, scratch, ll);
	memcpy(out + 1 + ll, alg, alglen);
	memcpy(out + 1 + ll + alglen, oct, octlen);
	return 1 + ll + alglen + octlen;
}

/* Verify an RSA PKCS#1 v1.5 signature by public exponentiation. */
static int rsa_verify_raw(const BIGNUM *n, const BIGNUM *e,
		const unsigned char *sig, size_t slen, const char *dname,
		const unsigned char *msg, size_t mlen)
{
	unsigned char digest[64];
	unsigned int dlen = 0;
	EVP_MD *md = EVP_MD_fetch(NULL, dname, NULL);
	EVP_MD_CTX *mc = EVP_MD_CTX_new();
	int nid, ok = 0;
	unsigned char di[512];
	size_t dilen, klen;
	BIGNUM *s, *m = NULL;
	unsigned char *em;

	if (!md || !mc || EVP_DigestInit_ex(mc, md, NULL) <= 0 ||
			EVP_DigestUpdate(mc, msg, mlen) <= 0 ||
			EVP_DigestFinal_ex(mc, digest, &dlen) <= 0)
		return 0;
	EVP_MD_free(md);
	EVP_MD_CTX_free(mc);
	nid = OBJ_txt2nid(dname);
	if (nid == NID_undef)
		return 0;
	dilen = rsa_digest_info(di, nid, digest, dlen);
	if (dilen == 0)
		return 0;
	s = BN_bin2bn(sig, (int)slen, NULL);
	if (!s || BN_cmp(s, n) >= 0)
		goto out;
	{
		BN_CTX *ctx = BN_CTX_new();
		m = BN_new();
		ok = ctx != NULL && m != NULL && BN_mod_exp(m, s, e, n, ctx) == 1;
		BN_CTX_free(ctx);
		if (!ok)
			goto out;
	}
	klen = (size_t)BN_num_bytes(n);
	em = (unsigned char *)OPENSSL_malloc(klen);
	if (!em)
		goto out;
	BN_bn2binpad(m, em, (int)klen);
	/* EM = 00 01 FF... 00 || DigestInfo */
	ok = klen >= dilen + 11 && em[0] == 0x00 && em[1] == 0x01 &&
		memcmp(em + klen - dilen, di, dilen) == 0;
	OPENSSL_free(em);
out:
	BN_free(s);
	BN_free(m);
	return ok;
}

/* Verify an RSA-PSS signature by public exponentiation + EMSA check. */
static int rsa_verify_pss_raw(const BIGNUM *n, const BIGNUM *e,
		const unsigned char *sig, size_t slen, const char *dname,
		int saltlen, const unsigned char *msg, size_t mlen)
{
	unsigned char digest[64];
	unsigned int dlen = 0;
	EVP_MD *md = EVP_MD_fetch(NULL, dname, NULL);
	EVP_MD_CTX *mc = EVP_MD_CTX_new();
	BIGNUM *s = NULL, *m = NULL;
	BN_CTX *ctx = NULL;
	unsigned char *em = NULL;
	size_t klen, emBits;
	int ok = 0;

	if (!md || !mc || EVP_DigestInit_ex(mc, md, NULL) <= 0 ||
			EVP_DigestUpdate(mc, msg, mlen) <= 0 ||
			EVP_DigestFinal_ex(mc, digest, &dlen) <= 0)
		return 0;
	EVP_MD_CTX_free(mc);
	s = BN_bin2bn(sig, (int)slen, NULL);
	if (!s || BN_cmp(s, n) >= 0)
		goto out;
	ctx = BN_CTX_new();
	m = BN_new();
	if (!ctx || !m || BN_mod_exp(m, s, e, n, ctx) != 1)
		goto out;
	klen = (size_t)BN_num_bytes(n);
	em = (unsigned char *)OPENSSL_malloc(klen);
	if (!em)
		goto out;
	BN_bn2binpad(m, em, (int)klen);
	emBits = (klen * 8) - 1;
	/* EM = maskedDB || H || 0xbc, maskedDB = DB xor MGF1(H),
	 * DB = 0x00... 0x01 || salt */
	if (klen < (size_t)saltlen + dlen + 2 || em[klen - 1] != 0xbc ||
			(em[0] & 0x80) != 0)
		goto out;
	{
		unsigned char *maskedDB = em;
		size_t dbLen = klen - dlen - 1;
		unsigned char *h = em + dbLen;
		/* MGF1(H, dbLen) */
		unsigned char *mgf = (unsigned char *)OPENSSL_malloc(dbLen);
		size_t off = 0;
		if (!mgf)
			goto out;
		for (unsigned int counter = 0; off < dbLen; counter++) {
			unsigned char ctr[4] = {
				(unsigned char)(counter >> 24),
				(unsigned char)(counter >> 16),
				(unsigned char)(counter >> 8),
				(unsigned char)counter };
			unsigned char block[64];
			unsigned int blen = 0;
			EVP_MD_CTX *dc = EVP_MD_CTX_new();
			if (!dc || EVP_DigestInit_ex(dc, md, NULL) <= 0 ||
					EVP_DigestUpdate(dc, h, dlen) <= 0 ||
					EVP_DigestUpdate(dc, ctr, 4) <= 0 ||
					EVP_DigestFinal_ex(dc, block, &blen) <= 0) {
				OPENSSL_free(mgf);
				goto out;
			}
			EVP_MD_CTX_free(dc);
			size_t take = dbLen - off < blen ? dbLen - off : blen;
			memcpy(mgf + off, block, take);
			off += take;
		}
		for (size_t i = 0; i < dbLen; i++)
			maskedDB[i] ^= mgf[i];
		OPENSSL_free(mgf);
		/* top bits of DB are zero (one bit for 2048-bit modulus) */
		maskedDB[0] &= 0x7f;
		/* find 0x01 separator: all bytes before it must be zero */
		size_t idx = 0;
		while (idx < dbLen && maskedDB[idx] == 0x00)
			idx++;
		if (idx >= dbLen || maskedDB[idx] != 0x01 ||
				(int)(dbLen - idx - 1) != saltlen)
			goto out;
		/* H == Hash(0x00 * 8 || mHash || salt) */
		{
			unsigned char zeros[8] = { 0 };
			unsigned char hcheck[64];
			unsigned int hlen = 0;
			const unsigned char *salt = maskedDB + idx + 1;
			EVP_MD_CTX *dc = EVP_MD_CTX_new();
			int hv = dc != NULL &&
				EVP_DigestInit_ex(dc, md, NULL) > 0 &&
				EVP_DigestUpdate(dc, zeros, sizeof zeros) > 0 &&
				EVP_DigestUpdate(dc, digest, dlen) > 0 &&
				EVP_DigestUpdate(dc, salt, (size_t)saltlen) > 0 &&
				EVP_DigestFinal_ex(dc, hcheck, &hlen) > 0;
			EVP_MD_CTX_free(dc);
			ok = hv && hlen == dlen &&
				memcmp(h, hcheck, dlen) == 0;
		}
	}
out:
	BN_free(s);
	BN_free(m);
	BN_CTX_free(ctx);
	OPENSSL_free(em);
	EVP_MD_free(md);
	return ok;
}

int main()
{
#if !XCA_HAS_PROVIDERS
	fprintf(stderr, "provider support not compiled in\n");
	return 1;
#else
	void *dl = dlopen("/usr/lib/softhsm/libsofthsm2.so", RTLD_NOW);
	if (!dl) {
		fprintf(stderr, "dlopen: %s\n", dlerror());
		return 1;
	}
	auto getfl = (CK_C_GetFunctionList)dlsym(dl, "C_GetFunctionList");
	CK_FUNCTION_LIST_PTR fl;
	if (getfl(&fl) != CKR_OK)
		ckfail("C_GetFunctionList", CKR_GENERAL_ERROR);
	if (fl->C_Initialize(NULL) != CKR_OK)
		ckfail("C_Initialize", CKR_GENERAL_ERROR);

	CK_SLOT_ID slots[16];
	CK_ULONG nslots = 16;
	if (fl->C_GetSlotList(CK_TRUE, slots, &nslots) != CKR_OK || nslots == 0)
		ckfail("C_GetSlotList", CKR_GENERAL_ERROR);

	CK_SESSION_HANDLE sess;
	if (fl->C_OpenSession(slots[0],
			CKF_SERIAL_SESSION | CKF_RW_SESSION,
			NULL, NULL, &sess) != CKR_OK)
		ckfail("C_OpenSession", CKR_GENERAL_ERROR);
	if (fl->C_Login(sess, CKU_USER, (CK_BYTE *)"4321", 4) != CKR_OK)
		ckfail("C_Login", CKR_GENERAL_ERROR);

	const char *label = "ed25519-test";
	CK_OBJECT_CLASS cls_priv = CKO_PRIVATE_KEY;
	CK_OBJECT_CLASS cls_pub = CKO_PUBLIC_KEY;
	CK_ATTRIBUTE tpri[] = {
		{ CKA_CLASS, &cls_priv, sizeof cls_priv },
		{ CKA_LABEL, (void *)label, strlen(label) },
	};
	CK_ATTRIBUTE tpub[] = {
		{ CKA_CLASS, &cls_pub, sizeof cls_pub },
		{ CKA_LABEL, (void *)label, strlen(label) },
	};
	CK_OBJECT_HANDLE obj, objs[8];
	CK_ULONG nobj = 0;

	fl->C_FindObjectsInit(sess, tpri, 2);
	if (fl->C_FindObjects(sess, objs, 8, &nobj) != CKR_OK || nobj != 1)
		ckfail("find private key", CKR_GENERAL_ERROR);
	obj = objs[0];
	fl->C_FindObjectsFinal(sess);

	CK_OBJECT_HANDLE pubobj = CK_INVALID_HANDLE;
	fl->C_FindObjectsInit(sess, tpub, 2);
	if (fl->C_FindObjects(sess, objs, 8, &nobj) != CKR_OK || nobj != 1)
		ckfail("find public key", CKR_GENERAL_ERROR);
	pubobj = objs[0];
	fl->C_FindObjectsFinal(sess);

	CK_BYTE ecpoint[128];
	CK_ATTRIBUTE gatt[] = { { CKA_EC_POINT, ecpoint, sizeof ecpoint } };
	if (fl->C_GetAttributeValue(sess, pubobj, gatt, 1) != CKR_OK)
		ckfail("CKA_EC_POINT", CKR_GENERAL_ERROR);
	/* CKA_EC_POINT is DER OCTET STRING: 04 <len> <raw key> */
	if (gatt[0].ulValueLen < 3 || ecpoint[0] != 0x04)
		ckfail("CKA_EC_POINT format", CKR_GENERAL_ERROR);
	const unsigned char *raw = ecpoint + 2;
	const unsigned long rawlen = gatt[0].ulValueLen - 2;
	printf("public key: %lu bytes\n", rawlen);

	/* --- the actual provider test --- */
	EVP_PKEY *pk = pkcs11_provider_key(raw, rawlen, fl, sess, obj);
	if (pk == NULL) {
		fprintf(stderr, "provider key creation FAILED\n");
		ERR_print_errors_fp(stderr);
		return 1;
	}
	printf("provider key created\n");

	/* export path: keymgmt get_params must return the public key */
	unsigned char pubbuf[64];
	size_t pubout = sizeof pubbuf;
	int rr = EVP_PKEY_get_raw_public_key(pk, pubbuf, &pubout);
	if (rr <= 0 || pubout != rawlen || memcmp(pubbuf, raw, rawlen) != 0) {
		fprintf(stderr, "raw public key export FAILED (ret=%d len=%zu)\n",
			rr, pubout);
		ERR_print_errors_fp(stderr);
		return 1;
	}
	printf("raw public key export via provider: OK (%zu bytes)\n", pubout);

	const char *msg = "hello provider";
	EVP_MD_CTX *sctx = EVP_MD_CTX_new();
	size_t siglen = 0;
	if (EVP_DigestSignInit(sctx, NULL, NULL, NULL, pk) <= 0) {
		fprintf(stderr, "DigestSignInit FAILED\n");
		ERR_print_errors_fp(stderr);
		return 1;
	}
	if (EVP_DigestSign(sctx, NULL, &siglen, (const unsigned char *)msg,
				strlen(msg)) <= 0) {
		fprintf(stderr, "DigestSign(size) FAILED\n");
		ERR_print_errors_fp(stderr);
		return 1;
	}
	printf("signature size query: %zu\n", siglen);
	unsigned char sig[64];
	if (EVP_DigestSign(sctx, sig, &siglen, (const unsigned char *)msg,
				strlen(msg)) <= 0) {
		fprintf(stderr, "DigestSign FAILED\n");
		ERR_print_errors_fp(stderr);
		return 1;
	}
	printf("signed via provider (C_Sign): %zu bytes\n", siglen);
	EVP_MD_CTX_free(sctx);

	EVP_PKEY *spk = EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519, NULL,
						raw, rawlen);
	EVP_MD_CTX *vctx = EVP_MD_CTX_new();
	EVP_DigestVerifyInit(vctx, NULL, NULL, NULL, spk);
	int v = EVP_DigestVerify(vctx, sig, siglen, (const unsigned char *)msg,
				strlen(msg));
	printf("verify with software key: %s\n",
		v == 1 ? "OK" : (v == 0 ? "MISMATCH" : "ERROR"));
	EVP_MD_CTX_free(vctx);

	/* streaming signing, as used by PKCS7_sign(): EVP_DigestSignUpdate()
	 * + EVP_DigestSignFinal() must give the same signature as the
	 * one-shot EVP_DigestSign() over the same message. */
	{
		EVP_MD_CTX *uctx = EVP_MD_CTX_new();
		unsigned char usig[64];
		size_t ulen = 0;
		int ok = EVP_DigestSignInit(uctx, NULL, NULL, NULL, pk) > 0 &&
			EVP_DigestSignUpdate(uctx, msg, 6) > 0 &&
			EVP_DigestSignUpdate(uctx, msg + 6, strlen(msg) - 6) > 0 &&
			EVP_DigestSignFinal(uctx, NULL, &ulen) > 0 &&
			EVP_DigestSignFinal(uctx, usig, &ulen) > 0;
		EVP_MD_CTX_free(uctx);
		if (!ok) {
			fprintf(stderr, "streaming DigestSign FAILED\n");
			ERR_print_errors_fp(stderr);
			return 1;
		}
		if (ulen != siglen || memcmp(usig, sig, siglen) != 0) {
			fprintf(stderr, "streaming signature DIFFERS from one-shot\n");
			return 1;
		}
		printf("streaming sign (Update/Final) matches one-shot: OK\n");
	}

	/* an empty message must sign and verify through both paths: some
	 * tokens (SoftHSM 2.7) reject a NULL data pointer even with a zero
	 * length, which is what a streamed empty message produces. */
	{
		unsigned char esig[64], fsig[64];
		size_t elen = 0, flen = 0;
		EVP_MD_CTX *ectx = EVP_MD_CTX_new();
		int ok = EVP_DigestSignInit(ectx, NULL, NULL, NULL, pk) > 0 &&
			EVP_DigestSign(ectx, NULL, &elen,
				(const unsigned char *)"", 0) > 0 &&
			EVP_DigestSign(ectx, esig, &elen,
				(const unsigned char *)"", 0) > 0;
		EVP_MD_CTX_free(ectx);
		if (!ok) {
			fprintf(stderr, "empty one-shot signing FAILED\n");
			ERR_print_errors_fp(stderr);
			return 1;
		}
		ectx = EVP_MD_CTX_new();
		int fok = EVP_DigestSignInit(ectx, NULL, NULL, NULL, pk) > 0 &&
			EVP_DigestSignFinal(ectx, NULL, &flen) > 0 &&
			EVP_DigestSignFinal(ectx, fsig, &flen) > 0;
		EVP_MD_CTX_free(ectx);
		if (!fok) {
			fprintf(stderr, "empty streaming signing FAILED\n");
			ERR_print_errors_fp(stderr);
			return 1;
		}
		if (elen != 64 || flen != 64) {
			fprintf(stderr, "empty message signature lengths %zu/%zu\n",
				elen, flen);
			return 1;
		}
		EVP_DigestVerifyInit(vctx = EVP_MD_CTX_new(), NULL, NULL, NULL, spk);
		int ev = EVP_DigestVerify(vctx, esig, elen,
				(const unsigned char *)"", 0);
		EVP_DigestVerifyInit(vctx, NULL, NULL, NULL, spk);
		int fv = EVP_DigestVerify(vctx, fsig, flen,
				(const unsigned char *)"", 0);
		EVP_MD_CTX_free(vctx);
		if (ev != 1 || fv != 1) {
			fprintf(stderr, "empty message signatures do not verify\n");
			return 1;
		}
		printf("empty message signs and verifies on both paths: OK\n");
	}

	/* session ownership: a key created with own_session = true closes
	 * the token session when it is freed; the plain key must leave its
	 * shared session open. */
	{
		CK_SESSION_HANDLE osess;
		CK_SESSION_INFO sinfo;
		CK_RV rv;

		if (fl->C_OpenSession(slots[0],
				CKF_SERIAL_SESSION | CKF_RW_SESSION,
				NULL, NULL, &osess) != CKR_OK)
			ckfail("C_OpenSession(owned)", CKR_GENERAL_ERROR);
		EVP_PKEY *opk = pkcs11_provider_key(raw, rawlen, fl, osess,
					obj, true);
		if (!opk) {
			fprintf(stderr, "owned provider key creation FAILED\n");
			return 1;
		}
		if (fl->C_GetSessionInfo(osess, &sinfo) != CKR_OK) {
			fprintf(stderr, "owned session is not open\n");
			return 1;
		}
		EVP_PKEY_free(opk);
		rv = fl->C_GetSessionInfo(osess, &sinfo);
		if (rv != CKR_SESSION_HANDLE_INVALID) {
			fprintf(stderr,
				"owned session NOT closed on free (rv=0x%lX)\n",
				(unsigned long)rv);
			return 1;
		}
		if (fl->C_GetSessionInfo(sess, &sinfo) != CKR_OK) {
			fprintf(stderr, "shared session was closed\n");
			return 1;
		}
		printf("owned key closes its session on free, shared session stays open: OK\n");
	}

	/* RSA token signing: PKCS#1 v1.5 via CKM_RSA_PKCS. The provider
	 * key is built from CKA_MODULUS / CKA_PUBLIC_EXPONENT; signatures
	 * are verified by raw RSA public exponentiation against the
	 * expected DigestInfo. */
	{
		CK_OBJECT_HANDLE robj = find_private_key(fl, sess, "rsa-test");
		unsigned char nbuf[512], ebuf[16];
		unsigned long nlen = get_attr(fl, sess, robj, CKA_MODULUS, nbuf,
				sizeof nbuf);
		unsigned long elen = get_attr(fl, sess, robj,
				CKA_PUBLIC_EXPONENT, ebuf, sizeof ebuf);
		BIGNUM *n = BN_bin2bn(nbuf, (int)nlen, NULL);
		BIGNUM *e = BN_bin2bn(ebuf, (int)elen, NULL);
		EVP_PKEY *rp = pkcs11_provider_rsa_key(n, e, fl, sess, robj);
		if (!rp) {
			fprintf(stderr, "provider RSA token key creation FAILED\n");
			ERR_print_errors_fp(stderr);
			return 1;
		}
		const char *digests[] = { "SHA256", "SHA512" };
		for (int di = 0; di < 2; di++) {
			EVP_MD_CTX *sctx = EVP_MD_CTX_new();
			size_t slen = 0;
			if (EVP_DigestSignInit_ex(sctx, NULL, digests[di], NULL,
						NULL, rp, NULL) <= 0) {
				fprintf(stderr, "RSA DigestSignInit %s FAILED\n",
						digests[di]);
				ERR_print_errors_fp(stderr);
				return 1;
			}
			if (EVP_DigestSign(sctx, NULL, &slen,
						(const unsigned char *)"hello rsa",
						strlen("hello rsa")) <= 0) {
				fprintf(stderr, "RSA size query FAILED\n");
				ERR_print_errors_fp(stderr);
				return 1;
			}
			unsigned char sig[512];
			if (EVP_DigestSign(sctx, sig, &slen,
						(const unsigned char *)"hello rsa",
						strlen("hello rsa")) <= 0) {
				fprintf(stderr, "RSA DigestSign %s FAILED\n",
						digests[di]);
				ERR_print_errors_fp(stderr);
				return 1;
			}
			EVP_MD_CTX_free(sctx);
			if (!rsa_verify_raw(n, e, sig, slen, digests[di],
						(const unsigned char *)"hello rsa",
						strlen("hello rsa"))) {
				fprintf(stderr, "RSA %s signature does not verify\n",
						digests[di]);
				return 1;
			}
			printf("RSA token signing (%s, %zu bytes): OK\n",
					digests[di], slen);
		}
		/* streaming in two chunks must equal the one-shot form */
		{
			EVP_MD_CTX *uctx = EVP_MD_CTX_new();
			unsigned char usig[512];
			size_t ulen = 0;
			int ok = EVP_DigestSignInit_ex(uctx, NULL, "SHA256", NULL,
						NULL, rp, NULL) > 0 &&
				EVP_DigestSignUpdate(uctx, "hello ", 6) > 0 &&
				EVP_DigestSignUpdate(uctx, "rsa", 3) > 0 &&
				EVP_DigestSignFinal(uctx, NULL, &ulen) > 0 &&
				EVP_DigestSignFinal(uctx, usig, &ulen) > 0;
			EVP_MD_CTX_free(uctx);
			if (!ok) {
				fprintf(stderr, "RSA streaming FAILED\n");
				ERR_print_errors_fp(stderr);
				return 1;
			}
			if (!rsa_verify_raw(n, e, usig, ulen, "SHA256",
						(const unsigned char *)"hello rsa", 9)) {
				fprintf(stderr, "RSA streaming signature "
						"does not verify\n");
				return 1;
			}
			printf("RSA streaming (two chunks): OK\n");
		}
		/* PSS: SHA256, salt length 32, MGF1-SHA256 */
		{
			int saltlen32 = 32;
			OSSL_PARAM pparams[] = {
				OSSL_PARAM_construct_utf8_string(
						OSSL_SIGNATURE_PARAM_PAD_MODE, "pss", 4),
				OSSL_PARAM_construct_int(
						OSSL_SIGNATURE_PARAM_PSS_SALTLEN, &saltlen32),
				OSSL_PARAM_construct_utf8_string(
						OSSL_SIGNATURE_PARAM_MGF1_DIGEST,
						"SHA256", 7),
				OSSL_PARAM_construct_end()
			};
			EVP_MD_CTX *sctx = EVP_MD_CTX_new();
			size_t slen = 0;
			if (EVP_DigestSignInit_ex(sctx, NULL, "SHA256", NULL,
						NULL, rp, pparams) <= 0) {
				/* PSS signing is a token capability, not a
				 * provider one. Skip on tokens without it
				 * instead of failing the whole harness. */
				ERR_clear_error();
				fprintf(stderr, "RSA PSS: token does not support "
						"PSS signing, skipping\n");
				EVP_MD_CTX_free(sctx);
				goto pss_done;
			}
			unsigned char sig[512];
			if (EVP_DigestSign(sctx, NULL, &slen,
						(const unsigned char *)"hello pss",
						strlen("hello pss")) <= 0) {
				fprintf(stderr, "RSA PSS size query FAILED\n");
				ERR_print_errors_fp(stderr);
				return 1;
			}
			if (EVP_DigestSign(sctx, sig, &slen,
						(const unsigned char *)"hello pss",
						strlen("hello pss")) <= 0) {
				ERR_clear_error();
				fprintf(stderr, "RSA PSS: token does not support "
						"PSS signing, skipping\n");
				EVP_MD_CTX_free(sctx);
				goto pss_done;
			}
			EVP_MD_CTX_free(sctx);
			if (!rsa_verify_pss_raw(n, e, sig, slen, "SHA256", 32,
						(const unsigned char *)"hello pss",
						strlen("hello pss"))) {
				fprintf(stderr, "RSA PSS signature does not verify\n");
				return 1;
			}
			printf("RSA PSS token signing (SHA256, salt 32): OK\n");
		pss_done:;
		}
		/* empty message, streaming */
		{
			EVP_MD_CTX *uctx = EVP_MD_CTX_new();
			unsigned char usig[512];
			size_t ulen = 0;
			int ok = EVP_DigestSignInit_ex(uctx, NULL, "SHA256", NULL,
						NULL, rp, NULL) > 0 &&
				EVP_DigestSignFinal(uctx, NULL, &ulen) > 0 &&
				EVP_DigestSignFinal(uctx, usig, &ulen) > 0;
			EVP_MD_CTX_free(uctx);
			if (!ok) {
				fprintf(stderr, "RSA empty streaming FAILED\n");
				ERR_print_errors_fp(stderr);
				return 1;
			}
			if (!rsa_verify_raw(n, e, usig, ulen, "SHA256",
						(const unsigned char *)"", 0)) {
				fprintf(stderr,
						"RSA empty signature does not verify\n");
				return 1;
			}
			printf("RSA empty message (streaming): OK\n");
		}
		EVP_PKEY_free(rp);
		BN_free(n); BN_free(e);
	}

	/* EC token signing: ECDSA via CKM_ECDSA. The provider key is
	 * built from the CKA_EC_POINT of the public key object. */
	{
		CK_OBJECT_HANDLE epriv = find_private_key(fl, sess, "ec-test");
		CK_OBJECT_CLASS pcls = CKO_PUBLIC_KEY;
		CK_ATTRIBUTE tpub[] = {
			{ CKA_CLASS, &pcls, sizeof pcls },
			{ CKA_LABEL, (void *)"ec-test", strlen("ec-test") },
		};
		CK_OBJECT_HANDLE objs[4];
		CK_ULONG nobj = 0;
		if (fl->C_FindObjectsInit(sess, tpub, 2) != CKR_OK ||
				fl->C_FindObjects(sess, objs, 4, &nobj) != CKR_OK ||
				nobj != 1)
			ckfail("find EC public key", CKR_GENERAL_ERROR);
		fl->C_FindObjectsFinal(sess);
		unsigned char point[128];
		unsigned long plen = get_attr(fl, sess, objs[0], CKA_EC_POINT,
				point, sizeof point);
		/* CKA_EC_POINT is DER OCTET STRING: 04 <len> <raw point> */
		if (plen < 3 || point[0] != 0x04)
			ckfail("CKA_EC_POINT format", CKR_GENERAL_ERROR);
		unsigned char *pub = point + 2;
		size_t publen = plen - 2;
		EVP_PKEY *ep = pkcs11_provider_ec_key("prime256v1", pub, publen,
				fl, sess, epriv);
		if (!ep) {
			fprintf(stderr, "provider EC token key creation FAILED\n");
			ERR_print_errors_fp(stderr);
			return 1;
		}
		/* software verification key: group + uncompressed point */
		EVP_PKEY *sp = NULL;
		{
			EC_KEY *ec = EC_KEY_new_by_curve_name(
					NID_X9_62_prime256v1);
			EC_POINT *pt = EC_KEY_get0_group(ec) ?
					EC_POINT_new(EC_KEY_get0_group(ec)) : NULL;
			if (!ec || !pt ||
					EC_POINT_oct2point(EC_KEY_get0_group(ec), pt,
							pub, publen, NULL) != 1 ||
					EC_KEY_set_public_key(ec, pt) != 1) {
				fprintf(stderr, "software EC verify key FAILED\n");
				ERR_print_errors_fp(stderr);
				return 1;
			}
			EC_POINT_free(pt);
			sp = EVP_PKEY_new();
			if (!sp || EVP_PKEY_assign(sp, EVP_PKEY_EC, ec) != 1) {
				fprintf(stderr, "software EC verify key FAILED\n");
				ERR_print_errors_fp(stderr);
				return 1;
			}
		}
		const char *digests[] = { "SHA256", "SHA384" };
		for (int di = 0; di < 2; di++) {
			EVP_MD_CTX *sctx = EVP_MD_CTX_new();
			size_t slen = 0;
			if (EVP_DigestSignInit_ex(sctx, NULL, digests[di], NULL,
						NULL, ep, NULL) <= 0) {
				fprintf(stderr, "EC DigestSignInit %s FAILED\n",
						digests[di]);
				ERR_print_errors_fp(stderr);
				return 1;
			}
			if (EVP_DigestSign(sctx, NULL, &slen,
						(const unsigned char *)"hello ec",
						strlen("hello ec")) <= 0) {
				fprintf(stderr, "EC size query FAILED\n");
				ERR_print_errors_fp(stderr);
				return 1;
			}
			unsigned char sig[256];
			if (EVP_DigestSign(sctx, sig, &slen,
						(const unsigned char *)"hello ec",
						strlen("hello ec")) <= 0) {
				fprintf(stderr, "EC DigestSign %s FAILED\n",
						digests[di]);
				ERR_print_errors_fp(stderr);
				return 1;
			}
			EVP_MD_CTX_free(sctx);
			EVP_MD_CTX *vctx = EVP_MD_CTX_new();
			EVP_DigestVerifyInit_ex(vctx, NULL, digests[di], NULL,
					NULL, sp, NULL);
			int v = EVP_DigestVerify(vctx, sig, slen,
					(const unsigned char *)"hello ec",
					strlen("hello ec"));
			EVP_MD_CTX_free(vctx);
			if (v != 1) {
				fprintf(stderr, "EC %s signature does not verify\n",
						digests[di]);
				return 1;
			}
			printf("EC token signing (%s, %zu bytes): OK\n",
					digests[di], slen);
		}
		/* streaming in two chunks, empty message */
		{
			EVP_MD_CTX *uctx = EVP_MD_CTX_new();
			unsigned char usig[256];
			size_t ulen = 0;
			int ok = EVP_DigestSignInit_ex(uctx, NULL, "SHA256", NULL,
						NULL, ep, NULL) > 0 &&
				EVP_DigestSignUpdate(uctx, "hello ", 6) > 0 &&
				EVP_DigestSignUpdate(uctx, "ec", 2) > 0 &&
				EVP_DigestSignFinal(uctx, NULL, &ulen) > 0 &&
				EVP_DigestSignFinal(uctx, usig, &ulen) > 0;
			EVP_MD_CTX_free(uctx);
			if (!ok) {
				fprintf(stderr, "EC streaming FAILED\n");
				ERR_print_errors_fp(stderr);
				return 1;
			}
			EVP_MD_CTX *vctx = EVP_MD_CTX_new();
			EVP_DigestVerifyInit_ex(vctx, NULL, "SHA256", NULL,
					NULL, sp, NULL);
			int v = EVP_DigestVerify(vctx, usig, ulen,
					(const unsigned char *)"hello ec", 8);
			EVP_MD_CTX_free(vctx);
			if (v != 1) {
				fprintf(stderr, "EC streaming signature "
						"does not verify\n");
				return 1;
			}
			EVP_MD_CTX *ectx = EVP_MD_CTX_new();
			unsigned char esig[256];
			size_t elen = 0;
			int eok = EVP_DigestSignInit_ex(ectx, NULL, "SHA256", NULL,
						NULL, ep, NULL) > 0 &&
				EVP_DigestSignFinal(ectx, NULL, &elen) > 0 &&
				EVP_DigestSignFinal(ectx, esig, &elen) > 0;
			EVP_MD_CTX_free(ectx);
			if (!eok) {
				fprintf(stderr, "EC empty streaming FAILED\n");
				ERR_print_errors_fp(stderr);
				return 1;
			}
			EVP_MD_CTX *evctx = EVP_MD_CTX_new();
			EVP_DigestVerifyInit_ex(evctx, NULL, "SHA256", NULL,
					NULL, sp, NULL);
			int ev = EVP_DigestVerify(evctx, esig, elen,
					(const unsigned char *)"", 0);
			EVP_MD_CTX_free(evctx);
			if (ev != 1) {
				fprintf(stderr, "EC empty signature does not verify\n");
				return 1;
			}
			printf("EC streaming + empty message: OK\n");
		}
		EVP_PKEY_free(ep);
		EVP_PKEY_free(sp);
	}

	/* RSA / EC keymgmt only (no token signing yet): build a provider key
	 * from the public parameters of a software key and check the
	 * keymgmt get_params / export behaviour. */
	{
		EVP_PKEY_CTX *gctx = EVP_PKEY_CTX_new_from_name(NULL, "RSA", NULL);
		int bits = 2048;
		OSSL_PARAM gparams[] = {
			OSSL_PARAM_construct_int(OSSL_PKEY_PARAM_BITS, &bits),
			OSSL_PARAM_construct_end()
		};
		EVP_PKEY *soft = NULL;
		if (!gctx || EVP_PKEY_keygen_init(gctx) <= 0 ||
				EVP_PKEY_CTX_set_params(gctx, gparams) <= 0 ||
				EVP_PKEY_keygen(gctx, &soft) <= 0) {
			fprintf(stderr, "software RSA generation FAILED\n");
			ERR_print_errors_fp(stderr);
			return 1;
		}
		EVP_PKEY_CTX_free(gctx);
		OSSL_PARAM *todata = NULL;
		BIGNUM *n = NULL, *e = NULL;
		if (EVP_PKEY_todata(soft, OSSL_KEYMGMT_SELECT_PUBLIC_KEY,
				&todata) <= 0 ||
				!OSSL_PARAM_get_BN(OSSL_PARAM_locate_const(todata,
						OSSL_PKEY_PARAM_RSA_N), &n) ||
				!OSSL_PARAM_get_BN(OSSL_PARAM_locate_const(todata,
						OSSL_PKEY_PARAM_RSA_E), &e)) {
			fprintf(stderr, "RSA n/e extraction FAILED\n");
			ERR_print_errors_fp(stderr);
			return 1;
		}
		OSSL_PARAM_free(todata);
		int nbits = BN_num_bits(n);
		EVP_PKEY *pkrsa = pkcs11_provider_rsa_key(n, e, NULL,
				CK_INVALID_HANDLE, CK_INVALID_HANDLE);
		BN_free(n); BN_free(e);
		if (!pkrsa) {
			fprintf(stderr, "provider RSA key creation FAILED\n");
			ERR_print_errors_fp(stderr);
			return 1;
		}
		if (EVP_PKEY_get_bits(pkrsa) != nbits ||
				EVP_PKEY_id(pkrsa) != EVP_PKEY_RSA) {
			fprintf(stderr, "provider RSA bits/type wrong: bits=%d id=%d\n",
					EVP_PKEY_get_bits(pkrsa), EVP_PKEY_id(pkrsa));
			return 1;
		}
		/* private export must be rejected: the token key is
		 * non-exportable */
		if (EVP_PKEY_export(pkrsa, OSSL_KEYMGMT_SELECT_PRIVATE_KEY,
				NULL, NULL) > 0) {
			fprintf(stderr, "private RSA export unexpectedly succeeded\n");
			return 1;
		}
		printf("RSA keymgmt (%d bits, private export rejected): OK\n",
				EVP_PKEY_get_bits(pkrsa));
		EVP_PKEY_free(pkrsa);
		EVP_PKEY_free(soft);
	}
	{
		EVP_PKEY_CTX *gctx = EVP_PKEY_CTX_new_from_name(NULL, "EC", NULL);
		char group[] = "prime256v1";
		OSSL_PARAM gparams[] = {
			OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME,
					group, strlen(group) + 1),
			OSSL_PARAM_construct_end()
		};
		EVP_PKEY *soft = NULL;
		if (!gctx || EVP_PKEY_keygen_init(gctx) <= 0 ||
				EVP_PKEY_CTX_set_params(gctx, gparams) <= 0 ||
				EVP_PKEY_keygen(gctx, &soft) <= 0) {
			fprintf(stderr, "software EC generation FAILED\n");
			ERR_print_errors_fp(stderr);
			return 1;
		}
		EVP_PKEY_CTX_free(gctx);
		char gname[64] = {};
		unsigned char pub[128];
		size_t publen = sizeof pub;
		OSSL_PARAM qparams[] = {
			OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME,
					gname, sizeof gname),
			OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY,
					pub, sizeof pub),
			OSSL_PARAM_construct_end()
		};
		if (EVP_PKEY_get_params(soft, qparams) <= 0 || gname[0] == '\0' ||
				pub[0] != 0x04) {
			fprintf(stderr, "EC group/pub extraction FAILED\n");
			ERR_print_errors_fp(stderr);
			return 1;
		}
		/* get_params does not shrink data_size: P-256 uncompressed
		 * point is 65 bytes */
		publen = 65;
		EVP_PKEY *pkec = pkcs11_provider_ec_key(gname, pub, publen, NULL,
				CK_INVALID_HANDLE, CK_INVALID_HANDLE);
		if (!pkec) {
			fprintf(stderr, "provider EC key creation FAILED\n");
			ERR_print_errors_fp(stderr);
			return 1;
		}
		char pgname[64] = {};
		unsigned char ppub[128];
		size_t ppublen = sizeof ppub;
		OSSL_PARAM pqparams[] = {
			OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME,
					pgname, sizeof pgname),
			OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY,
					ppub, sizeof ppub),
			OSSL_PARAM_construct_end()
		};
		ppublen = 65;
		if (EVP_PKEY_get_bits(pkec) != 256 ||
				EVP_PKEY_id(pkec) != EVP_PKEY_EC ||
				EVP_PKEY_get_params(pkec, pqparams) <= 0 ||
				strcmp(pgname, gname) != 0 ||
				ppub[0] != 0x04 ||
				memcmp(ppub, pub, publen) != 0) {
			fprintf(stderr, "provider EC params wrong\n");
			return 1;
		}
		printf("EC keymgmt (P-256, group and public point round-trip): OK\n");
		EVP_PKEY_free(pkec);
		EVP_PKEY_free(soft);
	}

	/* tamper check */
	sig[0] ^= 0xff;
	EVP_DigestVerifyInit(vctx = EVP_MD_CTX_new(), NULL, NULL, NULL, spk);
	v = EVP_DigestVerify(vctx, sig, siglen, (const unsigned char *)msg,
				strlen(msg));
	printf("tampered signature rejected: %s\n", v == 0 ? "OK" : "NO");
	EVP_MD_CTX_free(vctx);
	return v == 0 ? 0 : 1;
#endif
}
