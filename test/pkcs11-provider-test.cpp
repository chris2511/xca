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

#include "pkcs11_provider.h"
#include "opensc-pkcs11.h"

static void ckfail(const char *what, CK_RV rv)
{
	fprintf(stderr, "%s failed: rv=0x%08lX\n", what, (unsigned long)rv);
	exit(1);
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
