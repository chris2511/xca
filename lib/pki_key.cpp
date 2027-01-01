/* vi: set sw=4 ts=4:
 *
 * Copyright (C) 2009 - 2020 Christian Hohnstaedt.
 *
 * All rights reserved.
 */

#include <QJsonDocument>

#include "pki_key.h"
#include "pki_x509super.h"
#include "func.h"
#include "pkcs11.h"
#include "pki_export.h"
#include "XcaWarningCore.h"

#include <openssl/rand.h>
#include <openssl/pem.h>
#include <openssl/params.h>
#include <openssl/core_names.h>
#include <openssl/param_build.h>

builtin_curves builtinCurves;
keyjob keyjob::defaultjob;

pki_key::pki_key(const QString &name)
        :pki_base(name)
{
	key = EVP_PKEY_new();
	key_size = 0;
	isPub = true;
	useCount = -1;
}

pki_key::pki_key(const pki_key *pk)
	:pki_base(pk)
{
	if (pk->key) {
		QByteArray ba = i2d_bytearray(I2D_VOID(i2d_PUBKEY), pk->key);
		key = NULL;
		d2i(ba);
		sqlItemId = pk->sqlItemId;
	} else {
		key = EVP_PKEY_new();
	}
	key_size = pk->key_size;
	useCount = -1;
}

pki_key::~pki_key()
{
	if (key)
		EVP_PKEY_free(key);
}

void pki_key::autoIntName(const QString &file)
{
	pki_base::autoIntName(file);
	if (!getIntName().isEmpty())
		return;
	setIntName(QString("%1 %2%3").arg(length(), getTypeString(),
		isPubKey() ? QString(" ") + tr("Public key") : QString()));
}

void pki_key::d2i(QByteArray &ba)
{
	EVP_PKEY *k = (EVP_PKEY*)d2i_bytearray(D2I_VOID(d2i_PUBKEY), ba);
	pki_openssl_error();
	if (k) {
		if (key)
			EVP_PKEY_free(key);
		key = k;
	}
}

void pki_key::d2i_old(QByteArray &ba, int type)
{
	const unsigned char *p, *p1;
	p = p1 = (const unsigned char *)ba.constData();
	EVP_PKEY *k = d2i_PublicKey(type, NULL, &p1, ba.size());

	pki_openssl_error();

	if (k) {
		if (key)
			EVP_PKEY_free(key);
		key = k;
	}
	ba = ba.mid(p1-p);
}

QByteArray pki_key::i2d() const
{
	return i2d_bytearray(I2D_VOID(i2d_PUBKEY), key);
}

bool pki_key::pem(BioByteArray &b)
{
	return pem(b, pki_export::by_id(Settings["KeyFormat"]));
}

bool pki_key::pem(BioByteArray &b, const pki_export *xport)
{
	if (xport->match_all(F_PRIVATE))
		return false;
	if (xport->match_all(F_SSH2))
		b += SSH2publicQByteArray();
	else if (xport->match_all(F_PEM))
		PEM_write_bio_PUBKEY(b, key);

	return true;
}

QString pki_key::getJWKcrv() const
{
	const char *name = nullptr;
#ifndef OPENSSL_NO_EC
	if (getKeyType() == EVP_PKEY_EC) {
		int nid = ecParamNid();
		switch (nid) {
		case NID_X9_62_prime256v1:
		case NID_secp384r1:
		case NID_secp521r1:
		case NID_secp256k1:
			name = EC_curve_nid2nist(nid);
			if (!name)
				name = OBJ_nid2sn(nid);
		}
		qDebug() << name << OBJ_nid2sn(nid) << nid;
	}
#endif
	return QString(name);
}

QString pki_key::base64UrlEncodeParam(const EVP_PKEY *pkey,
			const char *param, int bits) const
{
	BIGNUM *bn = nullptr;
	QString ret;
	if (EVP_PKEY_get_bn_param(pkey, param, &bn) > 0)
		ret = base64UrlEncode(bn, bits);
	if(bn)
		BN_free(bn);
	return ret;
}

void pki_key::fillJWK(QJsonObject &json, const pki_export *) const
{
	json["kid"] = getIntName();

	switch (getKeyType()) {
	case EVP_PKEY_RSA: {
		json["n"] = base64UrlEncodeParam(key, OSSL_PKEY_PARAM_RSA_N);
		json["e"] = base64UrlEncodeParam(key, OSSL_PKEY_PARAM_RSA_E);
		json["kty"] = "RSA";
		break;
		}
#ifndef OPENSSL_NO_EC
	case EVP_PKEY_EC: {
		int bits = EVP_PKEY_bits(key);
		json["x"] = base64UrlEncodeParam(key, OSSL_PKEY_PARAM_EC_PUB_X, bits);
		json["y"] = base64UrlEncodeParam(key, OSSL_PKEY_PARAM_EC_PUB_Y, bits);
		json["kty"] = "EC";
		json["crv"] = getJWKcrv();
		break;
		}
#endif
	}
};

QString pki_key::length() const
{
	return QString("%1 bit").arg(EVP_PKEY_bits(key));
}

/* Provider based keys (ML-DSA, ML-KEM, SLH-DSA) carry their algorithm
 * name, but no legacy EVP_PKEY_id */
static QString pkey_type_name(const EVP_PKEY *key)
{
#if OPENSSL_VERSION_NUMBER >= 0x30000000L && !defined(LIBRESSL_VERSION_NUMBER)
	const char *alg = key ? EVP_PKEY_get0_type_name(key) : NULL;
	return alg ? QString::fromLatin1(alg) : QString();
#else
	(void)key;
	return QString();
#endif
}

/* getKeyTypeString() returns RSA
 * getTypeString() returns RSA or "Token RSA" for tokens
 */
QString pki_key::getKeyTypeString() const
{
	QString name = keytype::byPKEY(key).name;

	if (name.isEmpty())
		name = pkey_type_name(key);
	return name;
}

bool pki_key::isPostQuantum() const
{
	return isPqcAlgName(pkey_type_name(key));
}

/* The seed based PKCS#8 encodings only exist for ML-DSA and ML-KEM
 * private keys. They are not available for ML-KEM public keys and not
 * for SLH-DSA keys at all. */
bool pki_key::hasSeedFormat() const
{
	return !isPub && isPqcSeedName(pkey_type_name(key));
}

/* ML-KEM is a key encapsulation mechanism and has no signature
 * operation at all. OpenSSL refuses to sign with it:
 * "operation not supported for this keytype". Such a key must never
 * be offered or accepted as a signing key. */
bool pki_key::supportsSigning() const
{
	return !isPqcKemName(pkey_type_name(key));
}

/* Post quantum signatures are "pure" signatures without a pre-hash.
 * Passing a digest to X509_sign() fails with "invalid digest". */
bool pki_key::requiresNullDigest() const
{
	return isPqcSignatureName(pkey_type_name(key));
}

const EVP_MD *pki_key::signingDigest(const EVP_MD *md) const
{
	return requiresNullDigest() ? NULL : md;
}

EVP_MD_CTX *pki_key::pssSignCtx(EVP_PKEY *key, const EVP_MD *md, int saltlen)
{
	EVP_PKEY_CTX *pctx = NULL;
	EVP_MD_CTX *mdctx;

	if (EVP_PKEY_id(key) != EVP_PKEY_RSA || md == NULL)
		throw errorEx(QObject::tr(
			"RSA-PSS is only supported for RSA keys"));
	if (saltlen >= 0 &&
			saltlen > (EVP_PKEY_get_bits(key) + 7) / 8 -
				EVP_MD_get_size(md) - 2)
		throw errorEx(QObject::tr(
			"RSA-PSS salt length %1 does not fit the key and digest")
				.arg(saltlen));
	mdctx = EVP_MD_CTX_new();
	if (mdctx == NULL ||
			EVP_DigestSignInit_ex(mdctx, &pctx, EVP_MD_get0_name(md),
					NULL, NULL, key, NULL) <= 0 ||
			EVP_PKEY_CTX_set_rsa_padding(pctx,
					RSA_PKCS1_PSS_PADDING) <= 0 ||
			EVP_PKEY_CTX_set_rsa_pss_saltlen(pctx, saltlen) <= 0 ||
			EVP_PKEY_CTX_set_rsa_mgf1_md(pctx, md) <= 0) {
		EVP_MD_CTX_free(mdctx);
		openssl_error();
		throw errorEx(QObject::tr("Failed to set up RSA-PSS signing"));
	}
	return mdctx;
}

QString pki_key::getTypeString() const
{
	return getKeyTypeString();
}

QString pki_key::getMsg(msg_type msg, int n) const
{
	/*
	 * We do not construct english sentences (just a little bit)
	 * from fragments to allow proper translations.
	 * The drawback are all the slightly different duplicated messages
	 */
	QString ktype = getTypeString();
	if (isPubKey()) {
		switch (msg) {
		case msg_import: return tr("Successfully imported the %1 public key '%2'",
				"%1 will be replaced by 'RSA', 'DSA', 'EC'. %2 is the internal name of the key").arg(ktype);
		case msg_delete: return tr("Delete the %n %1 public key(s) '%2'?",
				"%1 will be replaced by 'RSA', 'DSA', 'EC'. %2 is/are the internal name(s) of the key(s)", n).arg(ktype);
		default: break;
		}
	} else {
		switch (msg) {
		case msg_import: return tr("Successfully imported the %1 private key '%2'",
				"%1 will be replaced by 'RSA', 'DSA', 'EC'. %2 is the internal name of the key").arg(ktype);
		case msg_delete: return tr("Delete the %n %1 private key(s) '%2'?",
				"%1 will be replaced by 'RSA', 'DSA', 'EC'. %2 is/are the internal name(s) of the key(s)", n).arg(ktype);
		case msg_create: return tr("Successfully created the %1 private key '%2'",
				"%1 will be replaced by 'RSA', 'DSA', 'EC'. %2 is the internal name of the key").arg(ktype);
		default: break;
		}
	}
	return pki_base::getMsg(msg);
}

QString pki_key::comboText() const
{
	return QString("%1 (%2:%3%4)").arg(getIntName()).arg(getTypeString()).
		arg(length()).arg(isPubKey() ?
			QString(" ") + tr("Public key") : QString(""));
}

bool pki_key::isToken()
{
	return false;
}

bool pki_key::isPrivKey() const
{
	return !isPubKey();
}

int pki_key::getUcount() const
{
	XSqlQuery q;
	if (useCount != -1)
		return useCount;
	int size = -1;
	SQL_PREPARE(q, "SELECT COUNT(*) FROM x509super WHERE pkey=?");
	q.bindValue(0, sqlItemId);
	q.exec();
	if (q.first())
		size = q.value(0).toInt();
	else
		qDebug("Failed to get key count for %s", CCHAR(getIntName()));
	XCA_SQLERROR(q.lastError());
	useCount = size;
	return size;
}

int pki_key::getKeyType() const
{
	return EVP_PKEY_id(key);
}

#ifndef OPENSSL_NO_EC
int pki_key::ecParamNid() const
{
	char gname[80];
	if (EVP_PKEY_get_group_name(key, gname, sizeof gname, nullptr) <= 0)
		return NID_undef;
	return OBJ_txt2nid(gname);
}

#ifdef EVP_PKEY_ED25519
static QByteArray ed25519Key(int(*EVP_PKEY_get_raw)
			(const EVP_PKEY*, unsigned char *, size_t *),
			const EVP_PKEY *pkey)
{
	unsigned char k[ED25519_KEYLEN];
	size_t len = sizeof k;

	if (EVP_PKEY_id(pkey) == EVP_PKEY_ED25519 &&
	    EVP_PKEY_get_raw(pkey, k, &len))
		return QByteArray((char*)k, len);
	return QByteArray();
}

QByteArray pki_key::ed25519PubKey() const
{
	return ed25519Key(EVP_PKEY_get_raw_public_key, key);
}

QByteArray pki_key::ed25519PrivKey(const EVP_PKEY *pkey) const
{
	return ed25519Key(EVP_PKEY_get_raw_private_key, pkey);
}
#else

QByteArray pki_key::ed25519PubKey() const
{
	return QByteArray();
}

QByteArray pki_key::ed25519PrivKey(const EVP_PKEY *) const
{
	return QByteArray();
}

#endif
#endif

QByteArray pki_key::rawPubKey() const
{
	size_t len = 0;

	if (!key || EVP_PKEY_get_raw_public_key(key, NULL, &len) != 1 ||
			len == 0 || len > 0x7fffffffUL) {
		pki_ign_openssl_error();
		return QByteArray();
	}
	QByteArray raw((int)len, '\0');
	if (EVP_PKEY_get_raw_public_key(key,
			(unsigned char *)raw.data(), &len) != 1) {
		pki_ign_openssl_error();
		return QByteArray();
	}
	return raw;
}

QList<int> pki_key::possibleHashNids()
{
	QList<int> nids;
	QList<int> allSha2 = { NID_sha224, NID_sha256, NID_sha384, NID_sha512 };
#ifndef LIBRESSL_VERSION_NUMBER
	QList<int> allSha3 = { NID_sha3_224, NID_sha3_256, NID_sha3_384, NID_sha3_512 };
#else
	QList<int> allSha3;
#endif

	switch (EVP_PKEY_type(getKeyType())) {
		case EVP_PKEY_RSA:
			nids << NID_md5 << NID_ripemd160 << NID_sha1;
			nids += allSha2 + allSha3;
			break;
		case EVP_PKEY_DSA:
			nids << NID_sha1 << NID_sha224 << NID_sha256;
			break;
#ifndef OPENSSL_NO_EC
		case EVP_PKEY_EC:
			nids << NID_sha1;
			nids += allSha2 + allSha3;
			break;
#ifdef EVP_PKEY_ED25519
		case EVP_PKEY_ED25519:
			nids << NID_undef;
			break;
#endif
#endif
		default:
			/* ML-DSA and SLH-DSA are signed without a digest.
			 * The NID_undef entry is mandatory, because callers
			 * (digest::adjust()) require a non-empty result. */
			if (requiresNullDigest())
				nids << NID_undef;
			break;
	}
	return nids;
};

bool pki_key::compare(const pki_base *ref) const
{
	const pki_key *kref = (const pki_key *)ref;

	if (!kref || !kref->key || !key)
		return false;
	if (kref->getKeyType() != getKeyType())
		return false;
	/* Provider based keys (ML-DSA, ML-KEM, SLH-DSA) have no
	 * legacy EVP_PKEY_id and all report EVP_PKEY_KEYMGMT.
	 * Distinguish them by their algorithm name, otherwise
	 * EVP_PKEY_cmp() raises "different key types" and
	 * pki_openssl_error() throws an exception. */
	if (getKeyType() <= 0 &&
	    kref->getKeyTypeString().compare(getKeyTypeString(),
					     Qt::CaseInsensitive))
		return false;

	int r = EVP_PKEY_eq(key, kref->key);
	pki_openssl_error();
	return r == 1;
}

void pki_key::writePublic(XFile &file, bool pem) const
{
	BioByteArray b;
	if (pem) {
		b += PEM_comment();
		PEM_write_bio_PUBKEY(b, key);
	} else {
		i2d_PUBKEY_bio(b, key);
	}
	pki_openssl_error();
	file.write(b);
}

QString pki_key::BignumParamQString(const char *param_name) const
{
	BIGNUM *bn = BignumParam(param_name);
	QString ret = toHexBlock(BioByteArray(bn));
	if(bn)
		BN_free(bn);
	return ret;
}

BIGNUM *pki_key::BignumParam(const char *param_name) const
{
	BIGNUM *bn = nullptr;
	EVP_PKEY_get_bn_param(key, param_name, &bn);
	if (pki_ign_openssl_error())
		qWarning() << QString("BignumParam %1 failed").arg(param_name);
	pki_openssl_error();
	return bn;
}

QByteArray pki_key::QByteArrayParam(const char *param) const
{
		QByteArray ba;
		size_t buflen = 0;
		EVP_PKEY_get_octet_string_param(key, param, nullptr, 0, &buflen);
		ba.resize(buflen);
		EVP_PKEY_get_octet_string_param(key, param,
			(unsigned char*)ba.data(), ba.size(), nullptr);
		return ba;
}

QVariant pki_key::column_data(const dbheader *hd) const
{
	QStringList sl;
	sl << tr("Common") << tr("Private") << tr("Bogus") << tr("PIN");
	switch (hd->id) {
		case HD_key_type:
			return QVariant(getTypeString());
		case HD_key_size:
			return QVariant(length());
		case HD_key_use:
			return QVariant(getUcount());
		case HD_key_passwd:
			if (isPubKey())
				return QVariant(tr("No password"));
			if (ownPass<0 || ownPass>3)
				return QVariant("Holla die Waldfee");
			return QVariant(sl[ownPass]);
		case HD_key_curve:
			QString r;
#ifndef OPENSSL_NO_EC
			if (getKeyType() == EVP_PKEY_EC)
				r = OBJ_nid2sn(ecParamNid());
#endif
			return QVariant(r);
	}
	return pki_base::column_data(hd);
}

QSqlError pki_key::insertSqlData()
{
	unsigned myhash = hash();
	XSqlQuery q;
	QList<pki_x509super*> list;

	SQL_PREPARE(q, "SELECT item FROM x509super WHERE key_hash=? AND "
			"pkey IS NULL");
	q.bindValue(0, myhash);
	q.exec();
	if (q.lastError().isValid())
		return q.lastError();

	while (q.next()) {
		pki_x509super *x;
		x = Store.lookupPki<pki_x509super>(q.value(0));
		if (!x) {
			qDebug("X509 Super class with id %d not found",
				q.value(0).toInt());
			continue;
		}
		if (x->compareRefKey(this)) {
			x->setRefKey(this);
			list << x;
		}
	}
	q.finish();

	SQL_PREPARE(q, "UPDATE x509super SET pkey=? WHERE item=?");
	q.bindValue(0, sqlItemId);
	foreach(pki_x509super* x, list) {
		q.bindValue(1, x->getSqlItemId());
		q.exec();
		AffectedItems(x->getSqlItemId());
		if (q.lastError().isValid())
			return q.lastError();
	}
	q.finish();

	SQL_PREPARE(q, "INSERT INTO public_keys (item, type, hash, len, \"public\") "
		  "VALUES (?, ?, ?, ?, ?)");
	q.bindValue(0, sqlItemId);
	q.bindValue(1, getKeyTypeString().left(4));
	q.bindValue(2, myhash);
	q.bindValue(3, EVP_PKEY_bits(key));
	q.bindValue(4, i2d_b64());
	q.exec();
	return q.lastError();
}

void pki_key::restoreSql(const QSqlRecord &rec)
{
	pki_base::restoreSql(rec);
	QByteArray ba = QByteArray::fromBase64(
			rec.value(VIEW_public_keys_public).toByteArray());
	d2i(ba);
	key_size = rec.value(VIEW_public_keys_len).toInt();
}

QSqlError pki_key::deleteSqlData()
{
	XSqlQuery q;
	QSqlError e;

	SQL_PREPARE(q, "DELETE FROM public_keys WHERE item=?");
	q.bindValue(0, sqlItemId);
	q.exec();
	e = q.lastError();
	if (e.isValid())
		return e;
	SQL_PREPARE(q, "UPDATE x509super SET pkey=NULL WHERE pkey=?");
	q.bindValue(0, sqlItemId);
	AffectedItems(sqlItemId);
	q.exec();
	return q.lastError();
}

void pki_key::ssh_key_check_chunk(QByteArray *ba, const char *expect) const
{
	QByteArray chunk = ssh_key_next_chunk(ba);

	if (chunk != expect)
		throw errorEx(tr("Unexpected SSH2 content: '%1'")
				.arg(QString(chunk)));
}

BIGNUM *pki_key::ssh_key_data2bn(QByteArray *ba) const
{
	QByteArray chunk = ssh_key_next_chunk(ba);
	BIGNUM *bn = BN_bin2bn((const unsigned char *)chunk.constData(),
				chunk.size(), NULL);
	Q_CHECK_PTR(bn);
	return bn;
}

QByteArray pki_key::ssh_key_next_chunk(QByteArray *ba) const
{
	QByteArray chunk;
	const char *d;
	int len;

	if (!ba || ba->size() < 4)
		throw errorEx(tr("Invalid SSH2 public key"));

	d = ba->constData();
	len = (d[0] << 24) + (d[1] << 16) + (d[2] << 8) + d[3];

	if (ba->size() < len + 4)
		throw errorEx(tr("Invalid SSH2 public key"));
	chunk = ba->mid(4, len);
	ba->remove(0, len +4);
	return chunk;
}

EVP_PKEY *pki_key::load_ssh2_key(const QByteArray &b)
{
	/* See RFC 4253 Section 6.6 */
	QStringList sl;
	EVP_PKEY *pk = NULL;
	QByteArray ba(b);
	int keytype = -1;

#if (QT_VERSION >= QT_VERSION_CHECK(5, 14, 0))
	sl = QString(ba).split(" ", Qt::SkipEmptyParts);
#else
	sl = QString(ba).split(" ", QString::SkipEmptyParts);
#endif
	if (sl.size() < 2)
		return NULL;

	// OSSL_PARAM_BLD references the data until the params are built
	QByteArray point;
	QMap<const char *, BIGNUM*> params;
	QSharedPointer<OSSL_PARAM_BLD> bld(OSSL_PARAM_BLD_new(),
				OSSL_PARAM_BLD_free);
	Q_CHECK_PTR(bld.get());

	ba = QByteArray::fromBase64(sl[1].toLatin1());
	if (sl[0].startsWith("ssh-rsa")) {
		keytype = EVP_PKEY_RSA;
		ssh_key_check_chunk(&ba, "ssh-rsa");

		params[OSSL_PKEY_PARAM_RSA_E] = ssh_key_data2bn(&ba);
		params[OSSL_PKEY_PARAM_RSA_N] = ssh_key_data2bn(&ba);
	} else if (sl[0].startsWith("ssh-dss")) {
		keytype = EVP_PKEY_DSA;
		ssh_key_check_chunk(&ba, "ssh-dss");

		params[OSSL_PKEY_PARAM_FFC_P] = ssh_key_data2bn(&ba);
		params[OSSL_PKEY_PARAM_FFC_Q] = ssh_key_data2bn(&ba);
		params[OSSL_PKEY_PARAM_FFC_G] = ssh_key_data2bn(&ba);
		params[OSSL_PKEY_PARAM_PUB_KEY] = ssh_key_data2bn(&ba);

#ifndef OPENSSL_NO_EC
	} else if (sl[0].startsWith("ecdsa-sha2-nistp256") ||
			sl[0].startsWith("ecdsa-sha2-nistp384")) {
		keytype = EVP_PKEY_EC;
		int curve_nid = sl[0].endsWith("nistp384") ?
				NID_secp384r1 : NID_X9_62_prime256v1;
		QString curve_name = curve_nid == NID_secp384r1 ?
				"nistp384" : "nistp256";

		/* Skip "ecdsa-sha2..." */
		ssh_key_check_chunk(&ba, sl[0].toLatin1());
		ssh_key_check_chunk(&ba, curve_name.toLatin1());

		point = ssh_key_next_chunk(&ba);
		OSSL_PARAM_BLD_push_octet_string(bld.get(), OSSL_PKEY_PARAM_PUB_KEY,
					point.constData(), point.size());
		OSSL_PARAM_BLD_push_utf8_string(bld.get(), OSSL_PKEY_PARAM_GROUP_NAME,
					OBJ_nid2sn(curve_nid), 0);

#ifdef EVP_PKEY_ED25519
	} else if (sl[0].startsWith("ssh-ed25519")) {
		ssh_key_check_chunk(&ba, "ssh-ed25519");
		QByteArray pub = ssh_key_next_chunk(&ba);
		pk = EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519, NULL,
			(const unsigned char *)pub.constData(), pub.size());
		pki_openssl_error();
#endif
#endif
	} else {
		throw errorEx(tr("Unexpected SSH2 content: '%1'").arg(sl[0]));
	}
	if (!pk)
		pk = fromParamData(bld, params, keytype);

	if (sl.size() > 2 && pk)
		setComment(sl[2].section('\n', 0, 0));

	return pk;
}

EVP_PKEY *pki_key::fromParamData(QSharedPointer<OSSL_PARAM_BLD> bld,
		const QMap<const char *, BIGNUM*> &params, int keytype) const
{
	EVP_PKEY *pk = nullptr;
	EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_id(keytype, nullptr);
	Q_CHECK_PTR(ctx);
	pki_openssl_error();
	if (EVP_PKEY_fromdata_init(ctx) <= 0)
		return nullptr;
	for (auto i = params.cbegin(), end = params.cend(); i != end; ++i) {
		OSSL_PARAM_BLD_push_BN(bld.get(), i.key(), i.value());
		qDebug() << qPrintable(i.key()) << ": "
				<< BioByteArray(i.value()).qstring();
	}
	OSSL_PARAM *pa = OSSL_PARAM_BLD_to_param(bld.get());
	EVP_PKEY_fromdata(ctx, &pk, EVP_PKEY_KEYPAIR, pa);
	OSSL_PARAM_free(pa);
	for (auto i = params.cbegin(), end = params.cend(); i != end; ++i)
		BN_free(i.value());
	pki_openssl_error();
	return pk;
}

void pki_key::ssh_key_QBA2data(const QByteArray &ba, QByteArray *data) const
{
	int size = ba.size();
	unsigned char p[4];

	p[0] = (size >> 24) & 0xff;
	p[1] = (size >> 16) & 0xff;
	p[2] = (size >>  8) & 0xff;
	p[3] = size & 0xff;
	data->append((char*)p, sizeof p);
	data->append(ba);
}

void pki_key::ssh_key_bn2data(const BIGNUM *bn, QByteArray *data) const
{
	ssh_key_QBA2data(BioByteArray(bn), data);
}

void pki_key::ssh_key_bn2dataParam(const EVP_PKEY *pkey, const char *param,
				QByteArray *data) const
{
	BIGNUM *bn = nullptr;
	if (EVP_PKEY_get_bn_param(pkey, param, &bn) > 0)
		ssh_key_QBA2data(BioByteArray(bn), data);
	if (bn)
		BN_free(bn);
	pki_openssl_error();
}

bool pki_key::SSH2_compatible() const
{
	switch (getKeyType()) {
#ifndef OPENSSL_NO_EC
	case EVP_PKEY_EC:
		return ecParamNid() == NID_X9_62_prime256v1 ||
			ecParamNid() == NID_secp384r1;
#ifdef EVP_PKEY_ED25519
	case EVP_PKEY_ED25519:
#endif
#endif
	case EVP_PKEY_RSA:
	case EVP_PKEY_DSA:
		return true;
	}
	return false;
}

QByteArray pki_key::SSH2publicQByteArray(bool raw) const
{
	QByteArray txt, data;
	switch (getKeyType()) {
	case EVP_PKEY_RSA:
		txt = "ssh-rsa";
		ssh_key_QBA2data(txt, &data);
		ssh_key_bn2dataParam(key, OSSL_PKEY_PARAM_RSA_E, &data);
		ssh_key_bn2dataParam(key, OSSL_PKEY_PARAM_RSA_N, &data);
		break;
	case EVP_PKEY_DSA:
		txt = "ssh-dss";
		ssh_key_QBA2data(txt, &data);
		ssh_key_bn2dataParam(key, OSSL_PKEY_PARAM_FFC_P, &data);
		ssh_key_bn2dataParam(key, OSSL_PKEY_PARAM_FFC_Q, &data);
		ssh_key_bn2dataParam(key, OSSL_PKEY_PARAM_FFC_G, &data);
		ssh_key_bn2dataParam(key, OSSL_PKEY_PARAM_PUB_KEY, &data);
		break;
#ifndef OPENSSL_NO_EC
	case EVP_PKEY_EC: {
		const char *curve_name;
		switch (ecParamNid()) {
		case NID_X9_62_prime256v1:
			txt = "ecdsa-sha2-nistp256";
			curve_name = "nistp256";
			break;
		case NID_secp384r1:
			txt = "ecdsa-sha2-nistp384";
			curve_name = "nistp384";
			break;
		default:
			return QByteArray();
		}
		ssh_key_QBA2data(txt, &data);
		ssh_key_QBA2data(curve_name, &data);
		ssh_key_QBA2data(QByteArrayParam(OSSL_PKEY_PARAM_PUB_KEY), &data);
		break;
	}
#ifdef EVP_PKEY_ED25519
	case EVP_PKEY_ED25519:
		txt = "ssh-ed25519";
		ssh_key_QBA2data(txt, &data);
		ssh_key_QBA2data(ed25519PubKey(), &data);
		break;
#endif
#endif
	default:
		return QByteArray();
	}
	if (raw)
		return data;

	txt += " " + data.toBase64();
	QString comm = comment.section('\n', 0, 0).simplified();
	if (comm.size() > 0)
		txt += " " + comm.toUtf8();
	return txt + "\n";
}

void pki_key::writeSSH2public(XFile &file) const
{
	QByteArray txt = SSH2publicQByteArray();
	if (file.write(txt) != txt.size())
		throw errorEx(tr("Failed writing to %1").arg(file.fileName()));
}

bool pki_key::verify(EVP_PKEY *pkey) const
{
#ifndef LIBRESSL_VERSION_NUMBER
	EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_pkey(nullptr, pkey, nullptr);
	Q_CHECK_PTR(ctx);
	int verify = EVP_PKEY_public_check(ctx);
	EVP_PKEY_CTX_free(ctx);
	if (verify == -2) {
		// Operation not supported assume true
		pki_ign_openssl_error();
	}
	pki_openssl_error();
	return verify != 0;
#else
	(void)pkey;
	return true;
#endif
}

QString pki_key::fingerprint(const QString &format) const
{
	const EVP_MD *md;
	QByteArray data;
	QStringList sl = format.toLower().split(" ");

	if (sl.size() < 2)
		return QString("Invalid format: %1").arg(format);
	if (sl[0] == "ssh")
		data = SSH2publicQByteArray(true);
	else if (sl[0] == "x509")
		data = X509_PUBKEY_public_key();
	else if (sl[0] == "der")
		data = i2d_bytearray(I2D_VOID(i2d_PUBKEY), key);
	else
		return QString("Invalid format: %1").arg(sl[0]);

	md = EVP_get_digestbyname(CCHAR(sl[1]));
	if (!md)
		return QString("Invalid hash: %1").arg(sl[1]);

	if (sl.size() > 2 && sl[2] == "b64") {
		QString s(Digest(data, md).toBase64());
		s.chop(1);
		return s;
	}
	return ::fingerprint(data, md);
}

QByteArray pki_key::X509_PUBKEY_public_key() const
{
	X509_PUBKEY *pk = NULL;
	const unsigned char *p;
	int len;

	X509_PUBKEY_set(&pk, key);
	X509_PUBKEY_get0_param(NULL, &p, &len, NULL, pk);

	QByteArray data((const char*)p, len);
	X509_PUBKEY_free(pk);
	return data;
}

QByteArray pki_key::PEM_comment() const
{
	if (!pem_comment)
		return QByteArray();
	return pki_base::PEM_comment() +
		QString("%1 %2\n").arg(length(), getTypeString()).toUtf8();
}

void pki_key::collect_properties(QMap<QString, QString> &prp) const
{
	QStringList sl;
	sl << getTypeString() << length();
	if (isPubKey())
		sl << tr("Public key");
#ifndef OPENSSL_NO_EC
	if (getKeyType() == EVP_PKEY_EC)
		sl << QString(OBJ_nid2ln(ecParamNid()));
#endif
	prp["Key"] = sl.join(" ");
	pki_base::collect_properties(prp);
}

void pki_key::print(BioByteArray &bba, enum print_opt opt) const
{
	pki_base::print(bba, opt);
	switch (opt) {
	case print_openssl_txt:
		EVP_PKEY_print_public(bba, key, 0, NULL);
		break;
	case print_pem:
		PEM_write_bio_PUBKEY(bba, key);
		break;
	case print_coloured:
		break;
	}
}
