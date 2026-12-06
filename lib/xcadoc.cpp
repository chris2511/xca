#include <QTextStream>
#include <QDebug>
#include <QByteArray>
#include <QFile>

#include "arguments.h"

int main(int argc, char *argv[])
{
	if (argc < 2) {
		qWarning() << "Need type argument: <man|rst|completion>";
		return EXIT_FAILURE;
	}
	QByteArray doc = arguments::doc(argv[1]).toUtf8();
	if (doc.isEmpty()) {
		qWarning() << QString("Doc was empty: %1").arg(argv[1]);
		return EXIT_FAILURE;
	}
	if (argc > 2) {
		QFile f(argv[2]);
		if (!f.open(QIODevice::WriteOnly)) {
			qWarning() << QString("Could not open %1: %2")
					.arg(argv[2], f.errorString());
			return EXIT_FAILURE;
		}
		if (f.write(doc) != doc.size()) {
			qWarning() << QString("Could not write %1: %2")
					.arg(argv[2], f.errorString());
			return EXIT_FAILURE;
		}
		f.close();
	} else {
		QTextStream out(stdout);
		out << doc;
	}
	return EXIT_SUCCESS;
}
