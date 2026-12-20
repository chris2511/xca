/* Exercise token cancellation without a smart card or a real provider. */
#include <QApplication>
#include <QInputDialog>
#include <QTemporaryDir>
#include <QTest>
#include <QTimer>
#include <openssl/evp.h>

#include "lib/database_model.h"
#include "lib/db_key.h"
#include "lib/pki_scard.h"
#include "lib/XcaWarningCore.h"
#include "PwDialogMock.h"

char segv_data[1024];

enum SlotChoice { AutomaticId, RejectSlot, Confirm9a, Confirm82 };
Q_DECLARE_METATYPE(SlotChoice)

static struct {
	int sessions, loginChecks, login, generate, create;
	bool fixedIds, authorized;
	QByteArray publicId, privateId;
} calls;

static QByteArray keyId(CK_ATTRIBUTE_PTR attrs, CK_ULONG count)
{
	for (CK_ULONG i = 0; i < count; ++i)
		if (attrs[i].type == CKA_ID)
			return QByteArray(static_cast<const char *>(attrs[i].pValue),
						attrs[i].ulValueLen);
	return {};
}

static void installMock(CK_FUNCTION_LIST *f)
{
	f->C_GetTokenInfo = [](CK_SLOT_ID, CK_TOKEN_INFO *info) -> CK_RV {
		*info = {};
		if (!calls.fixedIds)
			return CKR_OK;
		qstrncpy((char *)info->manufacturerID, "Yubico (www.yubico.com)",
				sizeof(info->manufacturerID));
		qstrncpy((char *)info->model, "YubiKey YK5", sizeof(info->model));
		return CKR_OK;
	};
	f->C_OpenSession = [](CK_SLOT_ID, CK_FLAGS, void *, CK_NOTIFY,
				CK_SESSION_HANDLE *session) -> CK_RV {
		*session = 1;
		calls.sessions++;
		return CKR_OK;
	};
	f->C_CloseSession = [](CK_SESSION_HANDLE) -> CK_RV {
		calls.sessions--;
		return CKR_OK;
	};
	f->C_SeedRandom = [](CK_SESSION_HANDLE, CK_BYTE_PTR, CK_ULONG) -> CK_RV {
		return CKR_RANDOM_SEED_NOT_SUPPORTED;
	};
	f->C_GenerateRandom = [](CK_SESSION_HANDLE, CK_BYTE_PTR, CK_ULONG) -> CK_RV {
		return CKR_RANDOM_NO_RNG;
	};
	f->C_GetSessionInfo = [](CK_SESSION_HANDLE, CK_SESSION_INFO *info) -> CK_RV {
		calls.loginChecks++;
		*info = {};
		info->state = calls.authorized ? CKS_RW_SO_FUNCTIONS : CKS_RW_PUBLIC_SESSION;
		return CKR_OK;
	};
	f->C_Login = [](CK_SESSION_HANDLE, CK_USER_TYPE, CK_UTF8CHAR_PTR, CK_ULONG) -> CK_RV {
		calls.login++;
		return CKR_FUNCTION_FAILED;
	};
	f->C_FindObjectsInit = [](CK_SESSION_HANDLE, CK_ATTRIBUTE_PTR, CK_ULONG) -> CK_RV {
		return CKR_OK;
	};
	f->C_FindObjects = [](CK_SESSION_HANDLE, CK_OBJECT_HANDLE_PTR,
				CK_ULONG, CK_ULONG_PTR count) -> CK_RV {
		*count = 0;
		return CKR_OK;
	};
	f->C_FindObjectsFinal = [](CK_SESSION_HANDLE) -> CK_RV { return CKR_OK; };
	f->C_CreateObject = [](CK_SESSION_HANDLE, CK_ATTRIBUTE_PTR,
				CK_ULONG, CK_OBJECT_HANDLE_PTR) -> CK_RV {
		calls.create++;
		return CKR_FUNCTION_FAILED;
	};
	f->C_GenerateKeyPair = [](CK_SESSION_HANDLE, CK_MECHANISM_PTR,
				CK_ATTRIBUTE_PTR pub, CK_ULONG nPub,
				CK_ATTRIBUTE_PTR priv, CK_ULONG nPriv,
				CK_OBJECT_HANDLE_PTR, CK_OBJECT_HANDLE_PTR) -> CK_RV {
		calls.generate++;
		calls.publicId = keyId(pub, nPub);
		calls.privateId = keyId(priv, nPriv);
		return CKR_FUNCTION_FAILED;
	};
}

class Notifications : public xcaWarningCore
{
public:
	QStringList errors, notices;
	void error(const QString &msg) override { errors << msg; }
	void information(const QString &msg) override { notices << msg; }
	void warning(const QString &msg) override { notices << msg; }
};

class CopyFixture : public pki_scard
{
public:
	CopyFixture() : pki_scard("copy")
	{
		/* store_token reads the RSA parameters from the member key. */
		EVP_PKEY_free(key);
		key = EVP_PKEY_Q_keygen(nullptr, nullptr, "RSA", size_t(2048));
	}
};

class test_token : public QObject
{
	Q_OBJECT
	QTemporaryDir dir;
	PwDialogMock *passwords = new PwDialogMock;
	Notifications *messages = new Notifications;

private slots:
	void initTestCase()
	{
		QVERIFY(dir.isValid());
		xcaWarning::setGui(messages);
		PwDialogCore::setGui(passwords);
		passwords->setExpectations({new pw_expect("", pw_ok)});
		Database.open(dir.filePath("test.xdb"));
		QVERIFY(Database.isOpen());
	}

	void cleanupTestCase()
	{
		Database.close();
		PwDialogCore::setGui(nullptr);
		xcaWarning::setGui(nullptr);
	}

	void operation_data()
	{
		QTest::addColumn<bool>("copy");
		QTest::addColumn<bool>("authorized");
		QTest::addColumn<SlotChoice>("choice");
		QTest::newRow("cancel-slot") << false << false << RejectSlot;
		QTest::newRow("cancel-slot-so") << false << true << RejectSlot;
		QTest::newRow("cancel-login") << false << false << Confirm82;
		QTest::newRow("auto-id-cancel-login") << false << false << AutomaticId;
		QTest::newRow("copy-cancel-slot") << true << false << RejectSlot;
		QTest::newRow("copy-cancel-slot-so") << true << true << RejectSlot;
		QTest::newRow("copy-cancel-login") << true << false << Confirm82;
		QTest::newRow("copy-auto-id-cancel-login") << true << false << AutomaticId;
		QTest::newRow("confirm-9a") << false << true << Confirm9a;
		QTest::newRow("confirm-82") << false << true << Confirm82;
	}

	void operation()
	{
		QFETCH(bool, copy);
		QFETCH(bool, authorized);
		QFETCH(SlotChoice, choice);
		pkcs11_lib module(MOCK_PKCS11);
		QVERIFY(module.isLoaded());
		installMock(module.ptr());
		calls = {};
		calls.authorized = authorized;
		calls.fixedIds = choice != AutomaticId;
		messages->errors.clear();
		messages->notices.clear();
		passwords->setExpectations({new pw_expect("", pw_cancel)});
		keyjob job("RSA:3072");
		job.slot = slotid(&module, 1);
		db_key *keys = Database.model<db_key>();
		int done = 0;
		QObject observer;
		connect(keys, &db_key::keyDone, &observer, [&done]() { done++; });
		bool shown = false;
		QTimer::singleShot(0, &observer, [&]() {
			auto *dlg = qobject_cast<QInputDialog *>(QApplication::activeModalWidget());
			if (!dlg)
				return;
			// Highlight a non-default slot before rejecting the dialog.
			const QString label = choice == Confirm9a ? "9a:" : "82:";
			const auto item = dlg->comboBoxItems().filter(label).value(0);
			dlg->setTextValue(item);
			shown = !item.isEmpty() && dlg->textValue() == item;
			if (choice == RejectSlot || !shown)
				dlg->reject();
			else
				dlg->accept();
		});
		if (copy) {
			CopyFixture card;
			QVERIFY(card.getPubKey());
			try {
				card.store_token(job.slot, card.getPubKey());
				QFAIL("Cancelled copy returned successfully");
			} catch (const errorEx &err) {
				QVERIFY(err.isEmpty());
			}
		} else {
			QVERIFY(!keys->newKey(job, "test"));
		}
		QCOMPARE(shown, calls.fixedIds);
		QCOMPARE(calls.sessions, 0);
		QCOMPARE(calls.loginChecks, int(choice != RejectSlot));
		QCOMPARE(passwords->expect_idx, int(choice != RejectSlot && !authorized));
		QCOMPARE(calls.login, 0);
		QCOMPARE(calls.create, 0);
		QCOMPARE(done, 0);
		QVERIFY(keys->getAllKeys().isEmpty());
		QVERIFY(messages->notices.isEmpty());
		if (choice != RejectSlot && authorized) {
			QCOMPARE(calls.generate, 1);
			QCOMPARE(calls.publicId, QByteArray(1, choice == Confirm9a ? 1 : 5));
			QCOMPARE(calls.privateId, calls.publicId);
			QVERIFY(messages->errors.join(" ").contains("C_GenerateKeyPair"));
		} else {
			QCOMPARE(calls.generate, 0);
			QVERIFY(messages->errors.isEmpty());
		}
	}
};

QTEST_MAIN(test_token)
#include "test_token.moc"
