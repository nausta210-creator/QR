#include "auth.h"
#include "gui.h"
#include "storage.h"

#include <QApplication>
#include <QMessageBox>

#include <sys/stat.h>
#include <cerrno>
#include <string>

using namespace std;

int main(int argc, char* argv[]) {
    QApplication app(argc, argv);

    string dataDir = "data";

    if (mkdir(dataDir.c_str(), 0755) != 0 && errno != EEXIST) {
        QMessageBox::critical(nullptr, "Ошибка", "Не удалось создать каталог для хранения данных.");
        return 1;
    }

    AuthManager auth(dataDir + "/auth.dat");

    AuthDialog loginDlg(auth);

    if (loginDlg.exec() != QDialog::Accepted) {
        return 0;
    }

    RecordStorage storage(dataDir + "/records.bin", dataDir + "/selected.bin");

    MainWindow window(dataDir, storage);
    window.show();

    return app.exec();
}