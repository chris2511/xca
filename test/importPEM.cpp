/* vi: set sw=4 ts=4:
 *
 * Copyright (C) 2023 Christian Hohnstaedt.
 *
 * All rights reserved.
 */

#include <QTest>

#include "widgets/MainWindow.h"
#include "ui_MainWindow.h"
#include "widgets/ImportMulti.h"
#include "ui_ImportMulti.h"

#include "lib/pki_multi.h"
#include "lib/BioByteArray.h"

#include <openssl/core_names.h>

#include "main.h"

void test_main::importExplicitEC_data()
{
	QTest::addColumn<QString>("curve");
	QTest::addColumn<bool>("privateKey");
	QTest::addColumn<bool>("explicitParams");
	QTest::newRow("explicit-private-p256") << QString("prime256v1") << true << true;
	QTest::newRow("explicit-public-p256") << QString("prime256v1") << false << true;
	QTest::newRow("explicit-private-brainpool") << QString("brainpoolP256r1") << true << true;
	QTest::newRow("explicit-public-brainpool") << QString("brainpoolP256r1") << false << true;
	QTest::newRow("named-private") << QString("prime256v1") << true << false;
	QTest::newRow("named-public") << QString("prime256v1") << false << false;
}

void test_main::importExplicitEC()
{
#ifndef OPENSSL_NO_EC
	QFETCH(QString, curve);
	QFETCH(bool, privateKey);
	QFETCH(bool, explicitParams);
	QSharedPointer<EVP_PKEY> original(EVP_EC_gen(curve.toLatin1().constData()),
		EVP_PKEY_free);
	QVERIFY(original);
	if (explicitParams)
		QVERIFY(EVP_PKEY_set_utf8_string_param(original.get(),
			OSSL_PKEY_PARAM_EC_ENCODING, OSSL_PKEY_EC_ENCODING_EXPLICIT));

	BioByteArray pem;
	if (privateKey)
		QVERIFY(PEM_write_bio_PrivateKey(pem, original.get(), nullptr,
			nullptr, 0, nullptr, nullptr));
	else
		QVERIFY(PEM_write_bio_PUBKEY(pem, original.get()));

	pki_evp imported;
	imported.fromPEMbyteArray(pem, "explicit EC");
	QSharedPointer<EVP_PKEY> result(imported.decryptKey(), EVP_PKEY_free);
	QVERIFY(result);
	char encoding[32];
	QVERIFY(EVP_PKEY_get_utf8_string_param(result.get(),
		OSSL_PKEY_PARAM_EC_ENCODING, encoding, sizeof encoding, nullptr));
	QCOMPARE(QString::fromLatin1(encoding), QString(OSSL_PKEY_EC_ENCODING_GROUP));
	QCOMPARE(EVP_PKEY_eq(original.get(), result.get()), 1);
	QSharedPointer<EVP_PKEY_CTX> ctx(
		EVP_PKEY_CTX_new_from_pkey(nullptr, result.get(), nullptr),
		EVP_PKEY_CTX_free);
	QVERIFY(ctx);
	QCOMPARE(EVP_PKEY_public_check(ctx.get()), 1);
	QCOMPARE(EVP_PKEY_private_check(ctx.get()) > 0, privateKey);
	ign_openssl_error();
#else
	QSKIP("EC support disabled");
#endif
}

void test_main::importPEM()
{
	try {

	ign_openssl_error();
	openDB();
	dbstatus();
	pki_multi *pem = new pki_multi();

	pem->fromPEMbyteArray(pemdata["Inter CA 1"].toUtf8(), QString());
	pem->fromPEMbyteArray(pemdata["Root CA"].toUtf8(), QString());

	// Enter a wrong password and then abort
	pwdialog->setExpectations(QList<pw_expect*>{
		new pw_expect("wrongPassword", pw_ok),
	});
	QVERIFY_EXCEPTION_THROWN(pem->fromPEMbyteArray(
				pemdata["Inter CA 1 EncKey"].toUtf8(), QString()), errorEx);


	// Enter a wrong password and then the correct one
	pwdialog->setExpectations(QList<pw_expect*>{
		new pw_expect("BadPassword", pw_ok),
		new pw_expect("pass", pw_ok),
	});
	pem->fromPEMbyteArray(pemdata["Inter CA 1 Key"].toUtf8(), QString());

	QCOMPARE(pem->failed_files.count(), 0);
	ImportMulti *dlg = new ImportMulti(mainwin);
	dlg->addItem(pem);

	dlg->show();
	Q_ASSERT(QTest::qWaitForWindowActive(dlg));
	dlg->on_butOk_clicked();

	delete dlg;
	QList<pki_base*> allitems = Store.getAll<pki_base>();
	QCOMPARE(allitems.count() , 3);
	} catch (...) {
		QVERIFY2(false, "Exception thrown");
	}
	dbstatus();
}
