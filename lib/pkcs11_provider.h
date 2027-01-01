/* vi: set sw=4 ts=4:
 *
 * Copyright (C) 2026 bardimnik
 *
 * OpenSSL provider for Ed25519, RSA and EC signatures on PKCS#11
 * tokens. Available on OpenSSL >= 3.0 only (XCA_HAS_PROVIDERS).
 */
#ifndef __PKCS11_PROVIDER_H
#define __PKCS11_PROVIDER_H

#include <openssl/opensslv.h>

/* OpenSSL >= 3.0 supports the provider API (LibreSSL does not). */
#if OPENSSL_VERSION_NUMBER >= 0x30000000L && !defined(LIBRESSL_VERSION_NUMBER)
# define XCA_HAS_PROVIDERS 1
#else
# define XCA_HAS_PROVIDERS 0
#endif

#if XCA_HAS_PROVIDERS

#include <openssl/evp.h>
#include <openssl/bn.h>
#include "opensc-pkcs11.h"

/* Create a provider-native ED25519 EVP_PKEY whose signature operations
 * are performed by the token (C_Sign with CKM_EDDSA). Returns NULL on
 * failure; the caller owns the returned key.
 *
 * Both the one-shot EVP_DigestSign() (used by X509_sign()) and the
 * streaming EVP_DigestSignUpdate()/EVP_DigestSignFinal() pair (used by
 * PKCS7_sign()) are supported; streamed input is buffered and signed
 * with a single C_Sign call. The provider key keeps the PKCS#11
 * session and object handles it was created with.
 *
 * With own_session = true the key owns the session and closes it
 * (C_CloseSession) when it is freed; the caller must not close or reuse
 * it afterwards. On failure NULL is returned and the session is left
 * untouched. Without the flag the session must outlive the key. */
EVP_PKEY *pkcs11_provider_key(const unsigned char *pub, size_t publen,
			CK_FUNCTION_LIST_PTR fl, CK_SESSION_HANDLE session,
			CK_OBJECT_HANDLE object, bool own_session = false);

/* RSA / EC variants: n and e (BIGNUM) or group name + uncompressed
 * public point. Same session-ownership rules as above. */
EVP_PKEY *pkcs11_provider_rsa_key(const BIGNUM *n, const BIGNUM *e,
			CK_FUNCTION_LIST_PTR fl, CK_SESSION_HANDLE session,
			CK_OBJECT_HANDLE object, bool own_session = false);
EVP_PKEY *pkcs11_provider_ec_key(const char *group,
			const unsigned char *pub, size_t publen,
			CK_FUNCTION_LIST_PTR fl, CK_SESSION_HANDLE session,
			CK_OBJECT_HANDLE object, bool own_session = false);

#endif /* XCA_HAS_PROVIDERS */
#endif
