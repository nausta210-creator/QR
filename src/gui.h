#pragma once

#include "auth.h"
#include "stego.h"
#include "storage.h"

#include <QtWidgets>
#include <string>
#include <vector>

using namespace std;

//Окно первичной настройки или входа в систему
class AuthDialog : public QDialog {
private:
    AuthManager& auth;
    bool setupMode;

    QLineEdit* userEdit;
    QLineEdit* passEdit;
    QLineEdit* confirmEdit;

    void OnSubmit();

public:
    AuthDialog(AuthManager& authManager, QWidget* parent = nullptr);
};

//Диалог добавления или изменения записи реестра
class RecordDialog : public QDialog {
private:
    StegoRecord& record;
    bool editMode;

    QLineEdit* idEdit;
    QLineEdit* nameEdit;
    QLineEdit* srcEdit;
    QLineEdit* stegoEdit;

    QComboBox* methodBox;
    QSpinBox* bitsBox;

    QLineEdit* payloadEdit;
    QLineEdit* capacityEdit;
    QLineEdit* mseEdit;
    QLineEdit* psnrEdit;
    QLineEdit* ssimEdit;
    QLineEdit* chi2Edit;
    QLineEdit* rsEdit;

    QComboBox* riskBox;

    void OnSave();

public:
    RecordDialog(StegoRecord& rec, bool isEdit, QWidget* parent = nullptr);
};

//Главное окно приложения
class MainWindow : public QMainWindow {
private:
    string dataDir;
    RecordStorage& storage;

    QTabWidget* tabs;
    QLabel* modeLabel;
    QTableWidget* table;

    bool viewingSecond;

    //Элементы вкладки LSB-стеганографии и стегоанализа
    QLineEdit* coverPathEdit;
    QLineEdit* stegoPathEdit;

    QComboBox* stegoMethodBox;
    QSpinBox* stegoBitsBox;

    QLineEdit* prngKeyEdit;
    QTextEdit* messageEdit;
    QTextEdit* reportEdit;

    QPushButton* togglePreviewBtn;

    QLabel* previewOrigLabel;
    QLabel* previewStegoLabel;
    QLabel* previewDiffLabel;

    Image coverImg;
    Image stegoImg;
    Image diffImg;
    Image lsbImg;

    bool showLsbPlane;
    bool hasLastResult;

    StegoRecord lastResultRec;

    void BuildMenus();

    QWidget* BuildRegistryTab();
    QWidget* BuildStegoTab();

    void AddRowToTable(const StegoRecord& r);

    void LoadTableFromFile(const string& path, const QString& title);

    void ShowVectorInTable(const vector<StegoRecord>& list, const QString& title);

    bool GetSelectedId(uint32_t& outId) const;

    void UpdatePreviews();

    static QPixmap ImageToPixmap(const Image& img, int maxW, int maxH);

    //Действия вкладки «Реестр записей»
    void OnCreateSourceFile();
    void OnViewSourceFile();
    void OnAddRecord();
    void OnEditRecord();
    void OnDeleteRecord();
    void OnSortRecords();
    void OnFilterRecords();
    void OnBuildSecondFile();
    void OnViewSecondFile();

    //Действия вкладки «LSB-стеганография и стегоанализ»
    void OnBrowseCover();
    void OnBrowseStego();
    void OnGenerateTestCover();
    void OnEmbedAndAnalyze();
    void OnExtractMessage();
    void OnSaveResultToRegistry();
    void OnTogglePreview();
    void OnAbout();

public:
    MainWindow(const string& dataFolder, RecordStorage& recStorage, QWidget* parent = nullptr);
};