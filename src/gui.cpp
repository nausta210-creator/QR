#include "gui.h"
#include "analysis.h"
#include "record.h"

#include <QDir>
#include <QFileInfo>

#include <cmath>
#include <iomanip>
#include <limits>
#include <memory>
#include <sstream>
#include <stdexcept>

using namespace std;

static QString ToQStr(const string& s) {
    return QString::fromUtf8(s.c_str());
}

static string FromQStr(const QString& qs) {
    return qs.toUtf8().toStdString();
}

static QString FmtNum(double val, int prec) {
    ostringstream oss;
    oss << fixed << setprecision(prec) << val;
    return ToQStr(oss.str());
}

static uint32_t ParseUInt(const QString& text, const string& field) {
    string s = Trim(FromQStr(text));

    if (s.empty()) {
        throw runtime_error("Поле «" + field + "» не может быть пустым.");
    }

    size_t pos = 0;
    unsigned long v = 0;

    try {
        v = stoul(s, &pos);
    } catch (...) {
        throw runtime_error("Поле «" + field + "»: ожидается целое неотрицательное число.");
    }

    if (pos != s.size()) {
        throw runtime_error("Поле «" + field + "»: недопустимые символы в числе.");
    }

    if (v > numeric_limits<uint32_t>::max()) {
        throw runtime_error("Поле «" + field + "»: число слишком большое.");
    }

    return static_cast<uint32_t>(v);
}

static double ParseDouble(const QString& text, const string& field) {
    string s = Trim(FromQStr(text));

    if (s.empty()) {
        throw runtime_error("Поле «" + field + "» не может быть пустым.");
    }

    for (char& ch : s) {
        if (ch == ',') {
            ch = '.';
        }
    }

    istringstream iss(s);
    iss.imbue(locale::classic());

    double v = 0.0;
    char extra = '\0';

    if (!(iss >> v) || (iss >> extra) || !isfinite(v)) {
        throw runtime_error("Поле «" + field + "»: недопустимые символы в числе.");
    }

    return v;
}

static bool TryNormalizeToDataDir(const QString& selectedPath, const string& dataDir, string& outRelPath, QString& outError) {
    QFileInfo fileInfo(selectedPath);
    QFileInfo dirInfo(ToQStr(dataDir));

    QString absFile = fileInfo.absoluteFilePath();
    QString absDir = dirInfo.canonicalFilePath();

    if (absDir.isEmpty()) {
        absDir = dirInfo.absoluteFilePath();
    }

    QDir targetDir(absDir);
    QString relToData = targetDir.relativeFilePath(absFile);

    if (relToData.isEmpty() || relToData.startsWith("..") || QDir::isAbsolutePath(relToData)) {
        outError = "Файл должен находиться внутри каталога данных:\n" + QDir::toNativeSeparators(absDir);
        return false;
    }

    QString relFromWorkDir = QDir::current().relativeFilePath(
        targetDir.filePath(relToData)
    );

    if (relFromWorkDir.startsWith("..")) {
        relFromWorkDir = ToQStr(dataDir) + "/" + relToData;
    }

    outRelPath = FromQStr(QDir::cleanPath(relFromWorkDir));
    return true;
}

AuthDialog::AuthDialog(AuthManager& authManager, QWidget* parent) : QDialog(parent), auth(authManager), setupMode(!authManager.HasCredentials()), confirmEdit(nullptr) {
    if (setupMode) {
        setWindowTitle("StegoShield LSB - Первичная настройка");
    } else {
        setWindowTitle("StegoShield LSB - Вход в систему");
    }

    setMinimumWidth(420);

    QVBoxLayout* mainLay = new QVBoxLayout(this);

    QLabel* title = new QLabel("<b>АС «StegoShield LSB»</b><br> Стеганографическая защита данных в изображениях (Linux)",this);

    title->setAlignment(Qt::AlignCenter);
    mainLay->addWidget(title);

    QString hintText;

    if (setupMode) {
        hintText = "Первичная настройка учётных данных (логин от 3, пароль от 4 символов):";
    } else {
        hintText = "Введите логин и пароль для доступа к реестру и стегоанализу:";
    }

    QLabel* hint = new QLabel(hintText, this);
    hint->setWordWrap(true);
    mainLay->addWidget(hint);

    QFormLayout* form = new QFormLayout();

    userEdit = new QLineEdit(this);
    passEdit = new QLineEdit(this);

    passEdit->setEchoMode(QLineEdit::Password);

    form->addRow("Логин:", userEdit);
    form->addRow("Пароль:", passEdit);

    if (setupMode) {
        confirmEdit = new QLineEdit(this);
        confirmEdit->setEchoMode(QLineEdit::Password);
        form->addRow("Подтверждение:", confirmEdit);
    }

    mainLay->addLayout(form);

    QHBoxLayout* btnLay = new QHBoxLayout();

    QString okText;

    if (setupMode) {
        okText = "Сохранить и войти";
    } else {
        okText = "Войти";
    }

    QPushButton* okBtn = new QPushButton(okText, this);
    QPushButton* exitBtn = new QPushButton("Выход", this);

    okBtn->setDefault(true);

    btnLay->addStretch();
    btnLay->addWidget(okBtn);
    btnLay->addWidget(exitBtn);

    mainLay->addLayout(btnLay);

    connect(okBtn, &QPushButton::clicked, [this]() {
        OnSubmit();
    });

    connect(exitBtn, &QPushButton::clicked, [this]() {
        reject();
    });
}

void AuthDialog::OnSubmit() {
    try {
        string user = FromQStr(userEdit->text());
        string pass = FromQStr(passEdit->text());

        if (setupMode) {
            string confirm = FromQStr(confirmEdit->text());

            if (pass != confirm) {
                QMessageBox::warning(this, "Ошибка настройки", "Пароль и подтверждение не совпадают.");
                return;
            }

            auth.SetupCredentials(user, pass);

            QMessageBox::information(this, "Первичная настройка", "Учётные данные сохранены в защищённом виде (SHA-256 с солью).");

            accept();
        } else {
            if (auth.VerifyCredentials(user, pass)) {
                accept();
            } else {
                QMessageBox::critical(this, "Ошибка входа", "Неверные учётные данные. Доступ к записям закрыт.\n Повторите ввод или нажмите «Выход».");

                passEdit->clear();
                passEdit->setFocus();
            }
        }
    } catch (const runtime_error& e) {
        QMessageBox::critical(this, "Ошибка", ToQStr(e.what()));
    }
}

RecordDialog::RecordDialog(StegoRecord& rec, bool isEdit, QWidget* parent) : QDialog(parent), record(rec), editMode(isEdit) {
    if (editMode) {
        setWindowTitle("Изменение записи реестра");
    } else {
        setWindowTitle("Добавление новой записи");
    }

    setMinimumWidth(460);

    QVBoxLayout* mainLay = new QVBoxLayout(this);
    QFormLayout* form = new QFormLayout();

    idEdit = new QLineEdit(QString::number(rec.id), this);
    idEdit->setReadOnly(true);
    idEdit->setVisible(false);

    nameEdit = new QLineEdit(ToQStr(rec.containerName), this);
    srcEdit = new QLineEdit(ToQStr(rec.sourceImage), this);
    stegoEdit = new QLineEdit(ToQStr(rec.stegoImage), this);

    methodBox = new QComboBox(this);
    methodBox->addItem("1 - LSB-R (последовательный)");
    methodBox->addItem("2 - LSB-R (PRNG по ключу)");
    methodBox->addItem("3 - LSB-M (+-1 Matching)");

    int methodIndex = 0;

    if (rec.method >= 1 && rec.method <= 3) {
        methodIndex = rec.method - 1;
    }

    methodBox->setCurrentIndex(methodIndex);

    bitsBox = new QSpinBox(this);
    bitsBox->setRange(1, 4);

    int bitsValue = 1;

    if (rec.bitsPerChannel >= 1 && rec.bitsPerChannel <= 4) {
        bitsValue = rec.bitsPerChannel;
    }

    bitsBox->setValue(bitsValue);

    payloadEdit = new QLineEdit(QString::number(rec.payloadBytes), this);
    capacityEdit = new QLineEdit(QString::number(rec.capacityBytes), this);
    mseEdit = new QLineEdit(FmtNum(rec.mse, 6), this);
    psnrEdit = new QLineEdit(FmtNum(rec.psnr, 2), this);
    ssimEdit = new QLineEdit(FmtNum(rec.ssim, 5), this);
    chi2Edit = new QLineEdit(FmtNum(rec.chiSquarePValue, 4), this);
    rsEdit = new QLineEdit(FmtNum(rec.rsEstimate, 4), this);

    riskBox = new QComboBox(this);
    riskBox->addItem("Низкий");
    riskBox->addItem("Средний");
    riskBox->addItem("Высокий");

    int riskIndex = 0;

    if (rec.riskLevel <= 2) {
        riskIndex = rec.riskLevel;
    }

    riskBox->setCurrentIndex(riskIndex);

    form->addRow("Имя контейнера:", nameEdit);
    form->addRow("Исходное изображение:", srcEdit);
    form->addRow("Стегоконтейнер:", stegoEdit);
    form->addRow("Метод LSB:", methodBox);
    form->addRow("Бит на канал (1...4):", bitsBox);
    form->addRow("Сообщение (байт):", payloadEdit);
    form->addRow("Ёмкость (байт):", capacityEdit);
    form->addRow("MSE (>= 0):", mseEdit);
    form->addRow("PSNR (дБ):", psnrEdit);
    form->addRow("SSIM (-1...1):", ssimEdit);
    form->addRow("Chi2 p-value (0...1):", chi2Edit);
    form->addRow("RS-оценка (0...1):", rsEdit);
    form->addRow("Уровень риска:", riskBox);

    mainLay->addLayout(form);

    QHBoxLayout* btnLay = new QHBoxLayout();

    QString saveText;

    if (editMode) {
        saveText = "Сохранить изменения";
    } else {
        saveText = "Добавить запись";
    }

    QPushButton* saveBtn = new QPushButton(saveText, this);
    QPushButton* cancelBtn = new QPushButton("Отмена", this);

    saveBtn->setDefault(true);

    btnLay->addStretch();
    btnLay->addWidget(saveBtn);
    btnLay->addWidget(cancelBtn);

    mainLay->addLayout(btnLay);

    connect(saveBtn, &QPushButton::clicked, [this]() {
        OnSave();
    });

    connect(cancelBtn, &QPushButton::clicked, [this]() {
        reject();
    });
}

void RecordDialog::OnSave() {
    try {
        StegoRecord cand = record;

        CopyText(cand.containerName, sizeof(cand.containerName), Trim(FromQStr(nameEdit->text())));

        CopyText(cand.sourceImage, sizeof(cand.sourceImage), Trim(FromQStr(srcEdit->text())));

        CopyText(cand.stegoImage, sizeof(cand.stegoImage), Trim(FromQStr(stegoEdit->text())));

        cand.method = static_cast<uint8_t>(methodBox->currentIndex() + 1);
        cand.bitsPerChannel = static_cast<uint8_t>(bitsBox->value());

        cand.payloadBytes = ParseUInt(payloadEdit->text(), "Сообщение");
        cand.capacityBytes = ParseUInt(capacityEdit->text(), "Ёмкость");

        if (cand.capacityBytes > 0) {
            cand.fillRatio = static_cast<double>(cand.payloadBytes) / cand.capacityBytes;
        } else {
            cand.fillRatio = 0.0;
        }

        cand.mse = ParseDouble(mseEdit->text(), "MSE");
        cand.psnr = ParseDouble(psnrEdit->text(), "PSNR");
        cand.ssim = ParseDouble(ssimEdit->text(), "SSIM");
        cand.chiSquarePValue = ParseDouble(chi2Edit->text(), "Chi2 p-value");
        cand.rsEstimate = ParseDouble(rsEdit->text(), "RS-оценка");

        cand.riskLevel = static_cast<uint8_t>(riskBox->currentIndex());

        if (Trim(cand.timestamp).empty()) {
            CopyText(cand.timestamp, sizeof(cand.timestamp), CurrentDateTime());
        }

        ValidateRecord(cand);

        if (editMode) {
            QMessageBox::StandardButton ans = QMessageBox::question(this, "Подтверждение", "Подтвердить изменение выбранной записи в бинарном файле?", QMessageBox::Yes | QMessageBox::No);

            if (ans != QMessageBox::Yes) {
                return;
            }
        }

        record = cand;
        accept();

    } catch (const runtime_error& e) {
        QMessageBox::warning(this, "Ошибка ввода данных", ToQStr(e.what()));
    }
}

MainWindow::MainWindow(const string& dataFolder, RecordStorage& recStorage, QWidget* parent) : QMainWindow(parent), dataDir(dataFolder), storage(recStorage), viewingSecond(false), showLsbPlane(false), hasLastResult(false), lastResultRec(CreateEmptyRecord()) {
    setWindowTitle("АС «StegoShield LSB» - Стеганографическая защита данных (Linux)");

    resize(1240, 740);

    BuildMenus();

    tabs = new QTabWidget(this);
    tabs->addTab(BuildRegistryTab(), "Реестр стегоконтейнеров (бинарный файл)");
    tabs->addTab(BuildStegoTab(), "LSB-стеганография, оценка качества и стегоанализ");

    setCentralWidget(tabs);

    statusBar()->showMessage("Готово к работе.");

    if (storage.FileExists(storage.GetSourcePath())) {
        OnViewSourceFile();
    } else {
        statusBar()->showMessage("Исходный файл реестра ещё не создан. Нажмите «Создать файл» или добавьте запись.");
    }
}

void MainWindow::BuildMenus() {
    QMenu* helpMenu = menuBar()->addMenu("Справка");

    connect(
        helpMenu->addAction("О программе"),
        &QAction::triggered,
        [this]() {
            OnAbout();
        }
    );

    QAction* exitAction = menuBar()->addAction("Выход");
    connect(exitAction, &QAction::triggered, [this]() {
        close();
    });
}

QWidget* MainWindow::BuildRegistryTab() {
    QWidget* page = new QWidget(this);
    QVBoxLayout* lay = new QVBoxLayout(page);

    modeLabel = new QLabel("Текущий режим: Исходный бинарный файл (data/records.bin)", page);

    lay->addWidget(modeLabel);

    QVBoxLayout* barBox = new QVBoxLayout();
    QHBoxLayout* row1 = new QHBoxLayout();
    QHBoxLayout* row2 = new QHBoxLayout();

    auto addToRow = [&](QHBoxLayout* target, const QString& text, const QString& tip, auto handler) {
        QPushButton* b = new QPushButton(text, page);
        b->setToolTip(tip);
        connect(b, &QPushButton::clicked, handler);
        target->addWidget(b);
    };

    //Ряд 1: работа с записями и выборка
    addToRow(
        row1,
        "Добавить",
        "Добавить новую запись о стегоконтейнере в исходный реестр",
        [this]() { OnAddRecord(); }
    );

    addToRow(
        row1,
        "Изменить",
        "Изменить выбранную в таблице запись",
        [this]() { OnEditRecord(); }
    );

    addToRow(
        row1,
        "Удалить",
        "Удалить выбранную запись из исходного реестра",
        [this]() { OnDeleteRecord(); }
    );

    addToRow(
        row1,
        "Сортировка",
        "Отсортировать записи по выбранному полю",
        [this]() { OnSortRecords(); }
    );

    addToRow(
        row1,
        "Фильтр",
        "Отобрать записи по методу LSB или уровню риска",
        [this]() { OnFilterRecords(); }
    );

    //Ряд 2: файлы реестра
    addToRow(
        row2,
        "Создать файл",
        "Создать новый пустой исходный бинарный файл (data/records.bin)",
        [this]() { OnCreateSourceFile(); }
    );

    addToRow(
        row2,
        "Исходный файл",
        "Показать все записи из исходного файла (data/records.bin)",
        [this]() { OnViewSourceFile(); }
    );

    addToRow(
        row2,
        "2-й файл (надёжные)",
        "Сформировать 2-й файл с надёжными контейнерами (PSNR >= 40 дБ, SSIM >= 0.98, Риск = Низкий)",
        [this]() { OnBuildSecondFile(); }
    );

    addToRow(
        row2,
        "Просмотр 2-го файла",
        "Открыть сформированный файл надёжных контейнеров (data/selected.bin)",
        [this]() { OnViewSecondFile(); }
    );

    row1->addStretch();
    row2->addStretch();
    barBox->addLayout(row1);
    barBox->addLayout(row2);
    lay->addLayout(barBox);

    table = new QTableWidget(0, 11, page);

    QStringList headers = {
        "Контейнер", "Метод", "Бит", "Байт", "Зап.%", "MSE", "PSNR (дБ)", "SSIM", "Chi2 p", "RS-оц.", "Риск / Дата"
    };

    QStringList headerTips = {
        "Название стегоконтейнера / эксперимента",
        "Алгоритм встраивания: LSB-R (последовательный), LSB-R (PRNG по ключу) или LSB-M (+-1)",
        "Количество младших бит, используемых в каждом цветовом канале (1...4)",
        "Размер встроенного секретного сообщения в байтах",
        "Доля заполнения доступной ёмкости контейнера в процентах",
        "Среднеквадратическая ошибка между оригиналом и стегоконтейнером (меньше - лучше)",
        "Пиковое отношение сигнал/шум в децибелах (выше - меньше заметных искажений)",
        "Индекс структурного сходства с исходным изображением (ближе к 1 - выше сходство)",
        "p-value статистического теста хи-квадрат (PoV) для оценки распределения младших бит",
        "Оценка доли изменённых пикселей / объёма встраивания по RS-стегоанализу",
        "Итоговый уровень риска обнаружения и дата/время фиксации записи"
    };

    table->setHorizontalHeaderLabels(headers);

    for (int i = 0; i < headers.size() && i < headerTips.size(); ++i) {
        if (QTableWidgetItem* item = table->horizontalHeaderItem(i)) {
            item->setToolTip(headerTips[i]);
        }
    }

    table->setSelectionBehavior(QAbstractItemView::SelectRows);
    table->setSelectionMode(QAbstractItemView::SingleSelection);
    table->setEditTriggers(QAbstractItemView::NoEditTriggers);
    table->horizontalHeader()->setStretchLastSection(true);
    table->horizontalHeader()->setSectionResizeMode(QHeaderView::ResizeToContents);

    lay->addWidget(table);

    return page;
}

QWidget* MainWindow::BuildStegoTab() {
    QWidget* page = new QWidget(this);
    QVBoxLayout* root = new QVBoxLayout(page);

    QHBoxLayout* topHalf = new QHBoxLayout();

    //Левая колонка - параметры встраивания
    QVBoxLayout* leftCol = new QVBoxLayout();
    QFormLayout* form = new QFormLayout();

    QHBoxLayout* inRow = new QHBoxLayout();

    coverPathEdit = new QLineEdit(ToQStr(dataDir + "/test_cover.png"), page);

    QPushButton* browseInBtn = new QPushButton("Обзор...", page);
    QPushButton* genBtn = new QPushButton("Создать тест", page);

    inRow->addWidget(coverPathEdit);
    inRow->addWidget(browseInBtn);
    inRow->addWidget(genBtn);

    form->addRow("Исходное PNG/BMP:", inRow);

    QHBoxLayout* outRow = new QHBoxLayout();

    stegoPathEdit = new QLineEdit(ToQStr(dataDir + "/test_stego.png"), page);

    QPushButton* browseOutBtn = new QPushButton("Сохранить как...", page);

    outRow->addWidget(stegoPathEdit);
    outRow->addWidget(browseOutBtn);

    form->addRow("Стегоконтейнер:", outRow);

    QHBoxLayout* optRow = new QHBoxLayout();

    stegoMethodBox = new QComboBox(page);
    stegoMethodBox->addItem("1 - LSB-R (последовательный)");
    stegoMethodBox->addItem("2 - LSB-R (PRNG по ключу)");
    stegoMethodBox->addItem("3 - LSB-M (+-1 Matching)");

    stegoBitsBox = new QSpinBox(page);
    stegoBitsBox->setRange(1, 4);
    stegoBitsBox->setValue(1);

    prngKeyEdit = new QLineEdit("nstu-zi-2026", page);

    optRow->addWidget(stegoMethodBox, 2);
    optRow->addWidget(new QLabel("Бит:", page));
    optRow->addWidget(stegoBitsBox);
    optRow->addWidget(new QLabel("Ключ:", page));
    optRow->addWidget(prngKeyEdit, 1);

    form->addRow("Метод и параметры:", optRow);

    leftCol->addLayout(form);

    leftCol->addWidget(new QLabel("Секретное сообщение (для встраивания или извлечённый текст):", page));

    messageEdit = new QTextEdit(page);

    messageEdit->setPlainText("Конфиденциальное сообщение для проверки АС StegoShield LSB ");

    messageEdit->setMaximumHeight(95);
    leftCol->addWidget(messageEdit);

    QHBoxLayout* actions = new QHBoxLayout();

    QPushButton* embedBtn = new QPushButton("Встроить и оценить", page);
    QPushButton* extractBtn = new QPushButton("Извлечь сообщение", page);
    QPushButton* saveRecBtn = new QPushButton("Сохранить в реестр", page);

    togglePreviewBtn = new QPushButton("3-е превью: Карта разности ×64", page);

    actions->addWidget(embedBtn);
    actions->addWidget(extractBtn);
    actions->addWidget(saveRecBtn);
    actions->addWidget(togglePreviewBtn);

    leftCol->addLayout(actions);

    //Правая колонка - отчёт метрик
    QVBoxLayout* rightCol = new QVBoxLayout();

    rightCol->addWidget(new QLabel("Отчёт оценки качества и обнаруживаемости:", page));

    reportEdit = new QTextEdit(page);
    reportEdit->setReadOnly(true);
    reportEdit->setFont(QFont("Monospace", 9));

    reportEdit->setPlainText("Нажмите «Создать тест» (или выберите PNG/BMP) и затем «Встроить и оценить».");

    rightCol->addWidget(reportEdit);

    topHalf->addLayout(leftCol, 3);
    topHalf->addLayout(rightCol, 2);

    root->addLayout(topHalf, 2);

    //Нижняя область - три визуальных превью
    QHBoxLayout* previews = new QHBoxLayout();

    auto makePreviewCard = [&](const QString& title, QLabel*& imgLabel) {
        QVBoxLayout* box = new QVBoxLayout();

        QLabel* cap = new QLabel("<b>" + title + "</b>", page);
        cap->setAlignment(Qt::AlignCenter);

        imgLabel = new QLabel("Нет изображения", page);
        imgLabel->setAlignment(Qt::AlignCenter);
        imgLabel->setMinimumSize(280, 260);
        imgLabel->setFrameStyle(QFrame::Box | QFrame::Plain);

        box->addWidget(cap);
        box->addWidget(imgLabel, 1);

        previews->addLayout(box, 1);
    };

    makePreviewCard("1. Исходное изображение", previewOrigLabel);
    makePreviewCard("2. Стегоконтейнер (после LSB)", previewStegoLabel);
    makePreviewCard("3. Карта разности (×64) / LSB-плоскость", previewDiffLabel);

    root->addLayout(previews, 3);

    connect(browseInBtn, &QPushButton::clicked, [this]() {
        OnBrowseCover();
    });

    connect(browseOutBtn, &QPushButton::clicked, [this]() {
        OnBrowseStego();
    });

    connect(genBtn, &QPushButton::clicked, [this]() {
        OnGenerateTestCover();
    });

    connect(embedBtn, &QPushButton::clicked, [this]() {
        OnEmbedAndAnalyze();
    });

    connect(extractBtn, &QPushButton::clicked, [this]() {
        OnExtractMessage();
    });

    connect(saveRecBtn, &QPushButton::clicked, [this]() {
        OnSaveResultToRegistry();
    });

    connect(togglePreviewBtn, &QPushButton::clicked, [this]() {
        OnTogglePreview();
    });

    return page;
}

void MainWindow::AddRowToTable(const StegoRecord& r) {
    int row = table->rowCount();

    table->insertRow(row);

    QTableWidgetItem* nameItem = new QTableWidgetItem(ToQStr(r.containerName));
    nameItem->setData(Qt::UserRole, static_cast<qulonglong>(r.id));

    table->setItem(row, 0, nameItem);
    table->setItem(row, 1, new QTableWidgetItem(ToQStr(MethodToString(r.method))));
    table->setItem(row, 2, new QTableWidgetItem(QString::number(r.bitsPerChannel)));
    table->setItem(row, 3, new QTableWidgetItem(QString::number(r.payloadBytes)));
    table->setItem(row, 4, new QTableWidgetItem(FmtNum(r.fillRatio * 100.0, 2)));
    table->setItem(row, 5, new QTableWidgetItem(FmtNum(r.mse, 5)));
    table->setItem(row, 6, new QTableWidgetItem(FmtNum(r.psnr, 2)));
    table->setItem(row, 7, new QTableWidgetItem(FmtNum(r.ssim, 4)));
    table->setItem(row, 8, new QTableWidgetItem(FmtNum(r.chiSquarePValue, 4)));
    table->setItem(row, 9, new QTableWidgetItem(FmtNum(r.rsEstimate, 4)));
    table->setItem(row, 10, new QTableWidgetItem(ToQStr(RiskToString(r.riskLevel) + " | " + r.timestamp)));
}

void MainWindow::LoadTableFromFile(const string& path, const QString& title) {
    table->setRowCount(0);
    modeLabel->setText(title);

    //Потоковое чтение по одной записи без вспомогательного массива
    int total = storage.CountRecords(path);

    for (int i = 0; i < total; i++) {
        StegoRecord rec = {};

        if (storage.ReadRecordAt(path, i, rec)) {
            AddRowToTable(rec);
        }
    }

    if (total == 0) {
        statusBar()->showMessage("Файл пуст: записей не найдено.");

        QMessageBox::information(this, "Просмотр файла", "Выбранный бинарный файл не содержит записей (файл пуст).");
    } else {
        statusBar()->showMessage("Потоково загружено записей: " + QString::number(total));
    }
}

void MainWindow::ShowVectorInTable(const vector<StegoRecord>& list, const QString& title) {
    table->setRowCount(0);
    modeLabel->setText(title);

    for (size_t i = 0; i < list.size(); i++) {
        AddRowToTable(list[i]);
    }

    statusBar()->showMessage("Отображено записей: " + QString::number(list.size()));
}

bool MainWindow::GetSelectedId(uint32_t& outId) const {
    int row = table->currentRow();

    if (row >= 0 && table->item(row, 0)) {
        QVariant v = table->item(row, 0)->data(Qt::UserRole);
        if (v.isValid()) {
            outId = v.toUInt();
            return true;
        }
    }

    return false;
}

QPixmap MainWindow::ImageToPixmap(const Image& img, int maxW, int maxH) {
    if (img.IsEmpty()) {
        return QPixmap();
    }

    QImage qimg(img.pixels.data(), img.width, img.height, img.width * 3, QImage::Format_RGB888);

    return QPixmap::fromImage(qimg.copy()).scaled(maxW, maxH, Qt::KeepAspectRatio, Qt::SmoothTransformation);
}

void MainWindow::UpdatePreviews() {
    int w = 310;
    int h = 250;

    if (!coverImg.IsEmpty()) {
        previewOrigLabel->setPixmap(ImageToPixmap(coverImg, w, h));
    }

    if (!stegoImg.IsEmpty()) {
        previewStegoLabel->setPixmap(ImageToPixmap(stegoImg, w, h));
    }

    const Image* thirdPtr = &diffImg;
    if (showLsbPlane) {
        thirdPtr = &lsbImg;
    }
    const Image& third = *thirdPtr;

    if (!third.IsEmpty()) {
        previewDiffLabel->setPixmap(ImageToPixmap(third, w, h));
    }
}

void MainWindow::OnCreateSourceFile() {
    try {
        if (storage.FileExists(storage.GetSourcePath())) {
            QMessageBox::StandardButton ans = QMessageBox::warning(this, "Подтверждение", "Исходный файл уже существует. Пересоздать его пустым?", QMessageBox::Yes | QMessageBox::No);

            if (ans != QMessageBox::Yes) {
                return;
            }
        }

        storage.CreateEmptyFile(storage.GetSourcePath());

        viewingSecond = false;
        table->setRowCount(0);

        modeLabel->setText("Текущий режим: Исходный бинарный файл (data/records.bin)");

        statusBar()->showMessage("Исходный бинарный файл успешно создан (0 записей).");

        QMessageBox::information(this, "Создание файла", "Исходный бинарный файл успешно создан.");

    } catch (const runtime_error& e) {
        QMessageBox::critical(this, "Ошибка", ToQStr(e.what()));
    }
}

void MainWindow::OnViewSourceFile() {
    try {
        viewingSecond = false;
        tabs->setCurrentIndex(0);

        LoadTableFromFile(storage.GetSourcePath(), "Текущий режим: Исходный бинарный файл (data/records.bin)");

    } catch (const runtime_error& e) {
        QMessageBox::critical(this, "Ошибка чтения", ToQStr(e.what()));
    }
}

void MainWindow::OnAddRecord() {
    try {
        StegoRecord rec = CreateEmptyRecord();

        rec.id = storage.NextFreeId();

        CopyText(rec.containerName, sizeof(rec.containerName), "Container_" + to_string(rec.id));

        CopyText(rec.sourceImage, sizeof(rec.sourceImage), "data/cover.png");

        CopyText(rec.stegoImage, sizeof(rec.stegoImage), "data/stego.png");

        rec.capacityBytes = 24500;
        rec.payloadBytes = 1024;
        rec.fillRatio = 1024.0 / 24500.0;

        rec.mse = 0.02;
        rec.psnr = 65.12;
        rec.ssim = 0.9995;
        rec.chiSquarePValue = 0.12;
        rec.rsEstimate = 0.03;

        RecordDialog dlg(rec, false, this);

        if (dlg.exec() == QDialog::Accepted) {
            storage.AddRecord(rec);
            OnViewSourceFile();

            statusBar()->showMessage("Запись ID=" + QString::number(rec.id) + " добавлена.");
        }

    } catch (const runtime_error& e) {
        QMessageBox::critical(this, "Ошибка добавления", ToQStr(e.what()));
    }
}

void MainWindow::OnEditRecord() {
    try {
        uint32_t id = 0;

        if (!GetSelectedId(id)) {
            bool ok = false;

            int val = QInputDialog::getInt(this, "Выбор записи", "Введите ID записи для изменения:", 1, 1, 1000000, 1, &ok);

            if (!ok) {
                return;
            }

            id = static_cast<uint32_t>(val);
        }

        StegoRecord cur = {};

        if (!storage.FindById(id, cur)) {
            QMessageBox::warning(this, "Изменение записи", "Запись с указанным ID не найдена.");
            return;
        }

        StegoRecord edited = cur;

        RecordDialog dlg(edited, true, this);

        if (dlg.exec() == QDialog::Accepted) {
            storage.UpdateRecord(id, edited);
            OnViewSourceFile();

            statusBar()->showMessage("Запись ID=" + QString::number(edited.id) + " изменена.");
        } else {
            statusBar()->showMessage("Изменение отменено. Файл не изменён.");
        }

    } catch (const runtime_error& e) {
        QMessageBox::critical(this, "Ошибка изменения", ToQStr(e.what()));
    }
}

void MainWindow::OnDeleteRecord() {
    try {
        uint32_t id = 0;

        if (!GetSelectedId(id)) {
            bool ok = false;

            int val = QInputDialog::getInt(this, "Выбор записи", "Введите ID записи для удаления:", 1, 1, 1000000, 1, &ok);

            if (!ok) {
                return;
            }

            id = static_cast<uint32_t>(val);
        }

        StegoRecord cur = {};

        if (!storage.FindById(id, cur)) {
            QMessageBox::warning(this, "Удаление записи", "Запись с указанным ID не найдена.");
            return;
        }

        QMessageBox::StandardButton ans = QMessageBox::question(this, "Подтверждение удаления", "Удалить запись ID=" + QString::number(id) + " («" + ToQStr(cur.containerName) + "»)?", QMessageBox::Yes | QMessageBox::No);

        if (ans != QMessageBox::Yes) {
            statusBar()->showMessage("Удаление отменено. Файл не изменён.");
            return;
        }

        storage.DeleteRecord(id);
        OnViewSourceFile();

        statusBar()->showMessage("Запись ID=" + QString::number(id) + " удалена.");

    } catch (const runtime_error& e) {
        QMessageBox::critical(this, "Ошибка удаления", ToQStr(e.what()));
    }
}

void MainWindow::OnSortRecords() {
    try {
        QStringList fields = {
            "Контейнер",
            "Метод",
            "Размер (байт)",
            "PSNR",
            "SSIM",
            "Chi2 p-val",
            "RS-оценка",
            "Риск"
        };

        bool ok1 = false;

        QString fieldStr = QInputDialog::getItem(this, "Сортировка", "Выберите поле сортировки:", fields, 0, false, &ok1);

        if (!ok1) {
            return;
        }

        QStringList dirs = {
            "По возрастанию",
            "По убыванию"
        };

        bool ok2 = false;

        QString dirStr = QInputDialog::getItem(this, "Сортировка", "Выберите направление:", dirs, 0, false, &ok2);

        if (!ok2) {
            return;
        }

        string path = storage.GetSourcePath();
        if (viewingSecond) {
            path = storage.GetSecondPath();
        }

        vector<StegoRecord> sorted = storage.GetSorted(path, fields.indexOf(fieldStr), dirStr == "По возрастанию");

        ShowVectorInTable(sorted, "Отсортировано по полю «" + fieldStr + "» (" + dirStr + ")");

    } catch (const runtime_error& e) {
        QMessageBox::critical(this, "Ошибка сортировки", ToQStr(e.what()));
    }
}

void MainWindow::OnFilterRecords() {
    try {
        QDialog dlg(this);
        dlg.setWindowTitle("Фильтрация записей");
        dlg.setMinimumWidth(340);

        QVBoxLayout* lay = new QVBoxLayout(&dlg);
        QFormLayout* form = new QFormLayout(&dlg);

        QComboBox* cbMethod = new QComboBox(&dlg);
        cbMethod->addItems({
            "Все методы",
            "1 - LSB-R (посл.)",
            "2 - LSB-R (PRNG)",
            "3 - LSB-M (+-1)"
        });

        QComboBox* cbRisk = new QComboBox(&dlg);
        cbRisk->addItems({
            "Любой риск",
            "Низкий",
            "Средний",
            "Высокий"
        });

        form->addRow("Метод LSB:", cbMethod);
        form->addRow("Макс. уровень риска:", cbRisk);
        lay->addLayout(form);

        QDialogButtonBox* btns = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel, &dlg);

        connect(btns, &QDialogButtonBox::accepted, &dlg, &QDialog::accept);
        connect(btns, &QDialogButtonBox::rejected, &dlg, &QDialog::reject);

        lay->addWidget(btns);

        if (dlg.exec() != QDialog::Accepted) {
            return;
        }

        string path = storage.GetSourcePath();
        if (viewingSecond) {
            path = storage.GetSecondPath();
        }

        bool filterMethod = false;
        uint8_t methodVal = 1;
        if (cbMethod->currentIndex() > 0) {
            filterMethod = true;
            methodVal = static_cast<uint8_t>(cbMethod->currentIndex());
        }

        bool filterRisk = false;
        uint8_t riskVal = 0;
        if (cbRisk->currentIndex() > 0) {
            filterRisk = true;
            riskVal = static_cast<uint8_t>(cbRisk->currentIndex() - 1);
        }

        vector<StegoRecord> filtered = storage.GetFiltered(path, filterMethod, methodVal, false, 0.0, filterRisk, riskVal);

        ShowVectorInTable(filtered, "Результат фильтрации (найдено: " + QString::number(filtered.size()) + ")");

    } catch (const runtime_error& e) {
        QMessageBox::critical(this, "Ошибка фильтрации", ToQStr(e.what()));
    }
}

void MainWindow::OnBuildSecondFile() {
    try {
        int cnt = storage.BuildSecondFile();

        QMessageBox::information(
            this,
            "Второй файл сформирован",
            "Второй бинарный файл (data/selected.bin) успешно сформирован.\n"
            "Условие: PSNR >= 40.0 дБ, SSIM >= 0.98, Риск = Низкий.\n"
            "Отобрано записей: " + QString::number(cnt) +
            ".\nИсходный файл не изменён."
        );

        statusBar()->showMessage("Второй файл сформирован: " + QString::number(cnt) + " записей.");

    } catch (const runtime_error& e) {
        QMessageBox::critical(this, "Ошибка", ToQStr(e.what()));
    }
}

void MainWindow::OnViewSecondFile() {
    try {
        viewingSecond = true;
        tabs->setCurrentIndex(0);

        LoadTableFromFile(storage.GetSecondPath(), "Текущий режим: Второй файл - надёжные стегоконтейнеры (data/selected.bin)");

    } catch (const runtime_error& e) {
        QMessageBox::critical(this, "Ошибка чтения второго файла", ToQStr(e.what()));
    }
}

void MainWindow::OnBrowseCover() {
    QString path = QFileDialog::getOpenFileName(this, "Выбрать исходное изображение", ToQStr(dataDir), "PNG и BMP (*.png *.bmp)");

    if (path.isEmpty()) {
        return;
    }

    string relPath;
    QString errMsg;

    if (!TryNormalizeToDataDir(path, dataDir, relPath, errMsg)) {
        QMessageBox::warning(this, "Ограничение пути", errMsg);
        return;
    }

    coverPathEdit->setText(ToQStr(relPath));

    try {
        coverImg = LoadImageRgb(relPath);
        stegoImg = Image();
        diffImg = Image();
        lsbImg = MakeLsbPlane(coverImg);

        UpdatePreviews();

    } catch (const runtime_error& e) {
        QMessageBox::critical(this, "Ошибка загрузки", ToQStr(e.what()));
    }
}

void MainWindow::OnBrowseStego() {
    QString path = QFileDialog::getSaveFileName(this, "Сохранить стегоконтейнер", ToQStr(dataDir + "/stego_out.png"), "PNG (*.png);;BMP (*.bmp)");

    if (path.isEmpty()) {
        return;
    }

    string relPath;
    QString errMsg;

    if (!TryNormalizeToDataDir(path, dataDir, relPath, errMsg)) {
        QMessageBox::warning(this, "Ограничение пути", errMsg);
        return;
    }

    stegoPathEdit->setText(ToQStr(relPath));
}

void MainWindow::OnGenerateTestCover() {
    try {
        tabs->setCurrentIndex(1);

        string p = dataDir + "/test_cover.png";

        coverImg = GenerateTestCover(256, 256);

        SaveImageRgb(p, coverImg);

        coverPathEdit->setText(ToQStr(p));
        stegoPathEdit->setText(ToQStr(dataDir + "/test_stego.png"));

        lsbImg = MakeLsbPlane(coverImg);

        UpdatePreviews();

        statusBar()->showMessage(
            "Сгенерирован тестовый контейнер 256x256 PNG."
        );

    } catch (const runtime_error& e) {
        QMessageBox::critical(this, "Ошибка", ToQStr(e.what()));
    }
}

void MainWindow::OnEmbedAndAnalyze() {
    try {
        tabs->setCurrentIndex(1);

        string inPath = Trim(FromQStr(coverPathEdit->text()));
        string outPath = Trim(FromQStr(stegoPathEdit->text()));

        uint8_t method = static_cast<uint8_t>(
            stegoMethodBox->currentIndex() + 1
        );

        uint8_t bits = static_cast<uint8_t>(
            stegoBitsBox->value()
        );

        string key = FromQStr(prngKeyEdit->text());
        string msg = FromQStr(messageEdit->toPlainText());

        coverImg = LoadImageRgb(inPath);

        unique_ptr<LsbCoder> coder = CreateLsbCoder(method);

        Image embedded = coder->Embed(coverImg, msg, bits, key);

        SaveImageRgb(outPath, embedded);

        stegoImg = LoadImageRgb(outPath);

        QualityResult q = EvaluateQuality(coverImg, stegoImg);
        AnalysisResult a = RunSteganalysis(stegoImg);

        diffImg = MakeDifferenceMap(coverImg, stegoImg, 64);
        lsbImg = MakeLsbPlane(stegoImg);

        UpdatePreviews();

        uint32_t cap = CalcCapacityBytes(coverImg, bits);

        double fill = 0.0;

        if (cap > 0) {
            fill = static_cast<double>(msg.size()) / cap;
        }

        StegoRecord rec = CreateEmptyRecord();

        rec.id = storage.NextFreeId();

        CopyText(rec.containerName, sizeof(rec.containerName), "Stego_" + to_string(rec.id));

        CopyText(rec.sourceImage, sizeof(rec.sourceImage), inPath);

        CopyText(rec.stegoImage, sizeof(rec.stegoImage), outPath);

        rec.method = method;
        rec.bitsPerChannel = bits;
        rec.payloadBytes = static_cast<uint32_t>(msg.size());
        rec.capacityBytes = cap;
        rec.fillRatio = fill;

        rec.mse = q.mse;
        rec.psnr = q.psnr;
        rec.ssim = q.ssim;

        rec.chiSquarePValue = a.chiSquarePValue;
        rec.rsEstimate = a.rsEstimate;
        rec.riskLevel = a.riskLevel;

        lastResultRec = rec;
        hasLastResult = true;

        ostringstream oss;

        oss << fixed
            << "ПАРАМЕТРЫ\n"
            << "Размер:        "
            << coverImg.width << " x " << coverImg.height << " (RGB)\n"
            << "Метод:         "
            << MethodToString(method)
            << " (" << static_cast<int>(bits) << " бит/кан.)\n"
            << "Сообщение:     "
            << rec.payloadBytes << " / " << cap << " Б ("
            << setprecision(2) << fill * 100.0 << "%)\n\n"
            << "КАЧЕСТВО\n"
            << "MSE / RMSE:    "
            << setprecision(6) << q.mse << " / " << q.rmse << "\n"
            << "PSNR / SSIM:   "
            << setprecision(2) << q.psnr << " дБ / "
            << setprecision(5) << q.ssim << "\n"
            << "Макс. откл.:   "
            << q.maxDiff << "\n\n"
            << "СТЕГОАНАЛИЗ\n"
            << "Chi2 стат.:    "
            << setprecision(2) << a.chiSquareStat
            << " (df=" << a.chiSquareDf << ")\n"
            << "Chi2 p-value:  "
            << setprecision(4) << a.chiSquarePValue << "\n"
            << "RS-оценка:     "
            << setprecision(4) << a.rsEstimate
            << " (" << setprecision(1) << a.rsEstimate * 100.0 << "%)\n"
            << "Риск:          "
            << RiskToString(a.riskLevel) << "\n"
            << "Вывод:         "
            << a.verdict << "\n"
            << "Отбор во 2-й:  ";

        if (IsReliableContainer(rec)) {
            oss << "ДА (надёжный)";
        } else {
            oss << "НЕТ";
        }

        reportEdit->setPlainText(ToQStr(oss.str()));

        statusBar()->showMessage("Встраивание и оценка выполнены успешно.");

    } catch (const runtime_error& e) {
        QMessageBox::critical(this, "Ошибка стеганографии", ToQStr(e.what()));
    }
}

void MainWindow::OnExtractMessage() {
    try {
        tabs->setCurrentIndex(1);

        string path = Trim(FromQStr(stegoPathEdit->text()));

        uint8_t method = static_cast<uint8_t>(stegoMethodBox->currentIndex() + 1);

        uint8_t bits = static_cast<uint8_t>(stegoBitsBox->value());

        string key = FromQStr(prngKeyEdit->text());

        stegoImg = LoadImageRgb(path);

        unique_ptr<LsbCoder> coder = CreateLsbCoder(method);

        string text = coder->Extract(stegoImg, bits, key);

        messageEdit->setPlainText(ToQStr(text));

        lsbImg = MakeLsbPlane(stegoImg);

        UpdatePreviews();

        QMessageBox::information(this, "Извлечение сообщения", "Сообщение успешно извлечено (" + QString::number(text.size()) + " байт, CRC-32 корректен).");

    } catch (const runtime_error& e) {
        QMessageBox::critical(this, "Ошибка извлечения", ToQStr(e.what()));
    }
}

void MainWindow::OnSaveResultToRegistry() {
    if (!hasLastResult) {
        QMessageBox::warning(this, "Сохранение", "Сначала выполните «Встроить и оценить».");
        return;
    }

    try {
        lastResultRec.id = storage.NextFreeId();

        CopyText(lastResultRec.timestamp, sizeof(lastResultRec.timestamp), CurrentDateTime());

        storage.AddRecord(lastResultRec);

        OnViewSourceFile();

        statusBar()->showMessage("Результат сохранён в реестр с ID=" + QString::number(lastResultRec.id));

        QMessageBox::information(this, "Реестр", "Запись ID=" + QString::number(lastResultRec.id) + " добавлена в бинарный реестр.");

    } catch (const runtime_error& e) {
        QMessageBox::critical(this, "Ошибка сохранения", ToQStr(e.what()));
    }
}

void MainWindow::OnTogglePreview() {
    showLsbPlane = !showLsbPlane;

    if (showLsbPlane) {
        togglePreviewBtn->setText("3-е превью: LSB-плоскость");
    } else {
        togglePreviewBtn->setText("3-е превью: Карта разности ×64");
    }

    UpdatePreviews();
}

void MainWindow::OnAbout() {
    QMessageBox::information(
        this,
        "О программе StegoShield LSB",
        "АС «StegoShield LSB» (ОС Linux, C++17 + Qt Widgets)\n"
        "Курсовая работа по дисциплине «Программирование» "
        "(НГТУ, кафедра ЗИ).\n\n"
        "Методы: LSB-R (посл.), LSB-R (PRNG), LSB-M (+-1), CRC-32\n"
        "Качество: MSE, RMSE, PSNR, SSIM\n"
        "Стегоанализ: Хи-квадрат (PoV) и RS-анализ Фридрих\n"
        "Бинарное хранилище без вспомогательного массива, SHA-256 с солью."
    );
}