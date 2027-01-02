/* Regression test for the subject key identifier preview of a PKCS#10 request. */

#include <memory>
#include <QTest>
#include <openssl/x509v3.h>

#include "lib/db_key.h"
#include "lib/db_x509req.h"
#include "lib/pki_evp.h"
#include "widgets/NewX509.h"
#include "main.h"

void test_main::certificatePreview_data()
{
	QTest::addColumn<bool>("linkedKey");
	QTest::addColumn<bool>("advancedTab");
	QTest::newRow("external-checkbox") << false << false;
	QTest::newRow("external-advanced") << false << true;
	QTest::newRow("linked-checkbox") << true << false;
}

void test_main::certificatePreview()
{
	QFETCH(bool, linkedKey);
	QFETCH(bool, advancedTab);
	openDB();

	auto key = std::make_unique<pki_evp>("Preview test key");
	key->generate(keyjob("RSA:2048"));
	x509name subject;
	subject.addEntryByNid(NID_commonName, "preview.xca.test");
	auto request = std::make_unique<pki_x509req>("Preview request");
	request->createReq(key.get(), subject, digest::getDefault(), extList());
	QVERIFY(request->verify());
	if (linkedKey) {
		QVERIFY(Database.insert(key.get()));
		request->setRefKey(key.release());
	}
	QVERIFY(Database.insert(request.get()));
	pki_x509req *storedRequest = request.release();
	if (!linkedKey)
		key.reset();
	QCOMPARE(storedRequest->getRefKey() != nullptr, linkedKey);
	const QByteArray originalRequest = storedRequest->i2d();

	/* Calculate the expected identifier from the CSR public key directly. */
	std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> publicKey(
		X509_REQ_get_pubkey(storedRequest->getReq()), EVP_PKEY_free);
	std::unique_ptr<X509, decltype(&X509_free)> reference(X509_new(), X509_free);
	QVERIFY(publicKey && reference);
	QVERIFY(X509_set_pubkey(reference.get(), publicKey.get()));
	unsigned char digestBytes[EVP_MAX_MD_SIZE]{};
	unsigned int digestLength = 0;
	QVERIFY(X509_pubkey_digest(reference.get(), EVP_sha1(),
				digestBytes, &digestLength));
	const QString expected = QString::fromLatin1(QByteArray(
		reinterpret_cast<const char *>(digestBytes), int(digestLength))
				.toHex(':').toUpper());

	NewX509 wizard;
	wizard.setCert();
	wizard.defineRequest(storedRequest);
	wizard.copyReqExtCB->setChecked(false);
	if (advancedTab)
		wizard.nconf_data->setPlainText("subjectKeyIdentifier = hash");
	else
		wizard.subKey->setChecked(true);
	QCOMPARE(wizard.getSelectedReq(), storedRequest);
	QString preview;
	QCOMPARE(int(wizard.validateExtensions(preview)), 0);
	QVERIFY2(preview.contains(expected), qPrintable(preview));
	QCOMPARE(storedRequest->i2d(), originalRequest);
	QCOMPARE(storedRequest->getRefKey() != nullptr, linkedKey);
}
