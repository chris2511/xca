/* vi: set sw=4 ts=4:
 *
 * Copyright (C) 2026 bardimnik
 *
 * All rights reserved.
 */

#include <QTest>
#include <QFile>

#include <openssl/obj_mac.h>

#include "widgets/MainWindow.h"
#include "lib/db_key.h"
#include "lib/pki_evp.h"
#include "lib/xfile.h"

#include "main.h"

#ifndef OPENSSL_NO_EC

static QByteArray exportedSSH(pki_key *key, const QString &fname)
{
	XFile file(fname);
	file.open_write();
	key->writeSSH2public(file);
	file.close();
	QFile in(fname);
	if (!in.open(QIODevice::ReadOnly))
		return QByteArray();
	QByteArray data = in.readAll();
	in.close();
	QFile::remove(fname);
	return data;
}

void test_main::sshP384()
{
	openDB();
	db_key *keys = Database.model<db_key>();

	pki_evp *key = dynamic_cast<pki_evp*>(
			keys->newKey(keyjob("EC:secp384r1"), "p384"));
	QVERIFY(key);
	QCOMPARE(key->ecParamNid(), NID_secp384r1);

	/* Export: ecdsa-sha2-nistp384 */
	QByteArray ssh = exportedSSH(key, "sshp384.pub");
	QVERIFY2(!ssh.isEmpty(), "P-384 SSH export is empty");
	QVERIFY(ssh.startsWith("ecdsa-sha2-nistp384 "));

	/* Import: the string must round-trip to a secp384r1 key */
	EVP_PKEY *imported = key->load_ssh2_key(ssh);
	QVERIFY(imported);
	pki_evp imp(imported);
	QCOMPARE(imp.ecParamNid(), NID_secp384r1);

	/* P-256 keeps working */
	pki_evp *key256 = dynamic_cast<pki_evp*>(
			keys->newKey(keyjob("EC:prime256v1"), "p256"));
	QVERIFY(key256);
	QVERIFY(exportedSSH(key256, "sshp256.pub")
			.startsWith("ecdsa-sha2-nistp256 "));
}

#endif /* OPENSSL_NO_EC */
