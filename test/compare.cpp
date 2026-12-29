/* vi: set sw=4 ts=4:
 *
 * Regression test: comparing keys of different provider based
 * (post quantum) types must just return false. It used to fall
 * through to EVP_PKEY_cmp(), which raised "different key types"
 * on the OpenSSL error stack and made pki_openssl_error() throw
 * an exception instead of returning false.
 */

#include <QTest>

#include <openssl/obj_mac.h>

#include "widgets/MainWindow.h"
#include "ui_MainWindow.h"
#include "lib/db_key.h"
#include "lib/exception.h"
#include "lib/pki_evp.h"

#include "main.h"

#if defined(EVP_PKEY_ML_DSA_44) && defined(EVP_PKEY_ML_DSA_65)
/* compare() must return its result and must not throw errorEx */
static bool compare_no_throw(const pki_key *a, const pki_key *b, bool *equal)
{
	try {
		*equal = a->compare(b);
	} catch (errorEx &) {
		return false;
	}
	return true;
}
#endif

void test_main::compareKeys()
{
#if !defined(EVP_PKEY_ML_DSA_44) || !defined(EVP_PKEY_ML_DSA_65) || \
	!defined(NID_ML_KEM_512)
	QSKIP("ML-DSA/ML-KEM is not supported by this OpenSSL version");
#else
	ign_openssl_error();
	openDB();
	db_key *keys = Database.model<db_key>();

	pki_evp *d44a = dynamic_cast<pki_evp*>
		(keys->newKey(keyjob("ML-DSA-44"), "ml-dsa-44a"));
	pki_evp *d44b = dynamic_cast<pki_evp*>
		(keys->newKey(keyjob("ML-DSA-44"), "ml-dsa-44b"));
	pki_evp *d65 = dynamic_cast<pki_evp*>
		(keys->newKey(keyjob("ML-DSA-65"), "ml-dsa-65"));
	pki_evp *k512 = dynamic_cast<pki_evp*>
		(keys->newKey(keyjob("ML-KEM-512"), "ml-kem-512"));
	pki_evp *rsa = dynamic_cast<pki_evp*>
		(keys->newKey(keyjob("RSA:2048"), "rsa"));
	QVERIFY(d44a && d44b && d65 && k512 && rsa);

	bool equal;

	/* Different parameter sets and families: false without exception */
	QVERIFY(compare_no_throw(d44a, d65, &equal));
	QCOMPARE(equal, false);
	QVERIFY(compare_no_throw(d44a, k512, &equal));
	QCOMPARE(equal, false);
	QVERIFY(compare_no_throw(k512, d65, &equal));
	QCOMPARE(equal, false);

	/* Provider key vs. legacy key: false without exception */
	QVERIFY(compare_no_throw(d44a, rsa, &equal));
	QCOMPARE(equal, false);
	QVERIFY(compare_no_throw(rsa, d44a, &equal));
	QCOMPARE(equal, false);

	/* Same parameter set, different keys: false without exception */
	QVERIFY(compare_no_throw(d44a, d44b, &equal));
	QCOMPARE(equal, false);

	/* A private key equals the public part of the same key */
	pki_evp pub(d44a);
	QVERIFY(compare_no_throw(d44a, &pub, &equal));
	QCOMPARE(equal, true);
	QVERIFY(compare_no_throw(&pub, d44a, &equal));
	QCOMPARE(equal, true);

	/* A key equals itself */
	QVERIFY(compare_no_throw(d44a, d44a, &equal));
	QCOMPARE(equal, true);
#endif
}
