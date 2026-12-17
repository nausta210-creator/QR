#include "../src/analysis.h"
#include "../src/auth.h"
#include "../src/record.h"
#include "../src/stego.h"
#include "../src/storage.h"
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstdint>
#include <cerrno>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <iterator>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>
#include <memory>
#include <sys/stat.h>

using namespace std;

//Шаблон проверки и класс UnitClass
template <typename T, typename N>
void Check(const T& actual, const N& expected, const string& hint) {
    if (actual != expected) {
        ostringstream ss;
        ss << "Assertion failed! " << actual << " != " << expected << " (" << hint << ")";
        throw runtime_error(ss.str());
    }
}

void CheckTrue(bool condition, const string& hint) {
    if (!condition) {
        throw runtime_error("Assertion failed: " + hint);
    }
}

class UnitClass {
private:
    int failCount = 0;
    int passCount = 0;
public:
    template <typename Func>
    void UnitTestModule(Func testFunc, const string& testName) {
        try {
            testFunc();
            cout << "[OK]   " << testName << " - fine!" << endl;
            passCount++;
        } catch (const runtime_error& error) {
            cerr << "[FAIL] " << testName << ": " << error.what() << endl;
            failCount++;
        }
    }
    ~UnitClass() {
        cout << "\nИТОГО: пройдено " << passCount << ", ошибок " << failCount << endl;
        if (failCount > 0) {
            exit(1);
        }
    }
};

//Пути для тестовой песочницы
const string TEST_DIR = "data/test_sandbox";
const string AUTH_FILE = "data/test_sandbox/auth.dat";
const string SRC_FILE = "data/test_sandbox/records.bin";
const string SECOND_FILE = "data/test_sandbox/selected.bin";

//Создание тестовой записи
StegoRecord MakeSample(uint32_t id, const string& name, uint8_t method, uint8_t bits, uint32_t payload, double psnr, double ssim, double chi2, double rs, uint8_t risk) {
    StegoRecord r = CreateEmptyRecord();
    r.id = id;
    CopyText(r.containerName, sizeof(r.containerName), name);
    CopyText(r.sourceImage, sizeof(r.sourceImage), "cover.png");
    CopyText(r.stegoImage, sizeof(r.stegoImage), name + ".png");
    r.method = method;
    r.bitsPerChannel = bits;
    r.capacityBytes = 24500;
    r.payloadBytes = payload;
    r.fillRatio = static_cast<double>(payload) / static_cast<double>(r.capacityBytes);
    if (psnr >= 99.0) {
        r.mse = 0.0;
    } else {
        r.mse = (255.0 * 255.0) / pow(10.0, psnr / 10.0);
    }
    r.psnr = psnr;
    r.ssim = ssim;
    r.chiSquarePValue = chi2;
    r.rsEstimate = rs;
    r.riskLevel = risk;
    return r;
}

//К01. Первичная настройка и SHA-256
void TestK01_SetupAndSha256() {
    string hex = BytesToHex(ComputeSha256Text("abc"));
    Check(hex, string("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"), "SHA-256('abc')");
    remove(AUTH_FILE.c_str());
    AuthManager auth(AUTH_FILE);
    Check(auth.HasCredentials(), false, "auth.dat не должен существовать до настройки");
    auth.SetupCredentials("student_zi", "NstuPass#2026");
    Check(auth.HasCredentials(), true, "auth.dat должен существовать после настройки");
    ifstream in(AUTH_FILE, ios::binary);
    string content((istreambuf_iterator<char>(in)), istreambuf_iterator<char>());
    CheckTrue(content.find("NstuPass#2026") == string::npos, "Пароль не должен храниться в открытом виде");
}

//К02. Проверка авторизации
void TestK02_Login() {
    AuthManager auth(AUTH_FILE);
    Check(auth.VerifyCredentials("student_zi", "NstuPass#2026"), true, "Верный пароль");
    Check(auth.VerifyCredentials("student_zi", "WrongPass"), false, "Неверный пароль");
    Check(auth.VerifyCredentials("other", "NstuPass#2026"), false, "Неверный логин");
}

//К03. Создание бинарного файла и добавление записей
void TestK03_CreateAndWrite() {
    RecordStorage st(SRC_FILE, SECOND_FILE);
    st.CreateEmptyFile(SRC_FILE);
    Check(st.CountRecords(SRC_FILE), 0, "Новый файл должен быть пустым");
    st.AddRecord(MakeSample(1, "Exp_LSBM_Low", METHOD_LSBM_PM1, 1, 1200, 56.40, 0.9994, 0.14, 0.04, RISK_LOW));
    st.AddRecord(MakeSample(2, "Exp_LSBR_High", METHOD_LSBR_SEQ, 1, 12000, 51.10, 0.9960, 0.99, 0.49, RISK_HIGH));
    st.AddRecord(MakeSample(3, "Exp_PRNG_Low", METHOD_LSBR_PRNG, 1, 900, 58.20, 0.9997, 0.18, 0.05, RISK_LOW));
    st.AddRecord(MakeSample(4, "Exp_LSBR_4bit", METHOD_LSBR_SEQ, 4, 20000, 32.50, 0.9410, 0.98, 0.72, RISK_HIGH));
    Check(st.CountRecords(SRC_FILE), 4, "Должно быть 4 записи");
}

//К04. Чтение и подсчёт записей
void TestK04_ReadAndCount() {
    RecordStorage st(SRC_FILE, SECOND_FILE);
    Check(st.CountRecords(SRC_FILE), 4, "Чтение 4 записей");
}

//К05. Добавление, изменение и удаление записи
void TestK05_AddEditDelete() {
    RecordStorage st(SRC_FILE, SECOND_FILE);
    st.AddRecord(MakeSample(5, "Exp_Temp", METHOD_LSBR_PRNG, 2, 2000, 44.50, 0.9910, 0.55, 0.19, RISK_MEDIUM));
    StegoRecord r = {};
    Check(st.FindById(5, r), true, "Поиск добавленной записи ID=5");
    CopyText(r.containerName, sizeof(r.containerName), "Exp_Temp_Edited");
    st.UpdateRecord(5, r);
    StegoRecord after = {};
    Check(st.FindById(5, after), true, "Поиск изменённой записи ID=5");
    Check(string(after.containerName), string("Exp_Temp_Edited"), "Имя после изменения");
    Check(st.DeleteRecord(5), true, "Удаление ID=5");
    Check(st.FindById(5, after), false, "ID=5 не должен существовать");
    Check(st.CountRecords(SRC_FILE), 4, "Остальные 4 записи сохранены");
}

//К06. Поиск по ключу
void TestK06_Search() {
    RecordStorage st(SRC_FILE, SECOND_FILE);
    StegoRecord r = {};
    Check(st.FindById(3, r), true, "Существующий ключ ID=3");
    Check(string(r.containerName), string("Exp_PRNG_Low"), "Имя найденной записи");
    Check(st.FindById(999, r), false, "Отсутствующий ключ ID=999");
}

//К07–К08. Формирование второго файла
void TestK07_K08_SecondFile() {
    RecordStorage st(SRC_FILE, SECOND_FILE);
    int selected = st.BuildSecondFile();
    Check(selected, 2, "Во второй файл должны попасть 2 надёжные записи");
    Check(st.CountRecords(SRC_FILE), 4, "Исходный файл не изменён");
    Check(st.CountRecords(SECOND_FILE), 2, "Повторное чтение второго файла");
}

//К09. Сортировка и фильтрация
void TestK09_SortAndFilter() {
    RecordStorage st(SRC_FILE, SECOND_FILE);
    vector<StegoRecord> sorted = st.GetSorted(SRC_FILE, 4, false);
    Check(sorted.size(), static_cast<size_t>(4), "Размер сортировки");
    Check(sorted[0].id, static_cast<uint32_t>(3), "1-й по PSNR - ID=3");
    Check(sorted[3].id, static_cast<uint32_t>(4), "Последний по PSNR - ID=4");
    vector<StegoRecord> filt = st.GetFiltered(SRC_FILE, false, 0, true, 45.0, true, RISK_LOW);
    Check(filt.size(), static_cast<size_t>(2), "Фильтрация: PSNR >= 45 и Низкий риск");
}

//К10. Проверка обработки ошибок
void TestK10_Errors() {
    RecordStorage st(SRC_FILE, SECOND_FILE);
    bool badIdCaught = false;
    try {
        StegoRecord bad = CreateEmptyRecord();
        bad.id = 0;
        st.AddRecord(bad);
    } catch (const runtime_error&) {
        badIdCaught = true;
    }
    Check(badIdCaught, true, "Перехват ID=0");
    bool traversalCaught = false;
    try {
        CheckSafeDataPath("../secret.bin");
    } catch (const runtime_error&) {
        traversalCaught = true;
    }
    Check(traversalCaught, true, "Перехват path traversal '..'");
    string broken = TEST_DIR + "/broken.bin";
    ofstream out(broken, ios::binary);
    out << "INVALID_DATA";
    out.close();
    bool corruptCaught = false;
    try {
        st.CountRecords(broken);
    } catch (const runtime_error&) {
        corruptCaught = true;
    }
    Check(corruptCaught, true, "Перехват повреждённого бинарного файла");
}

//К11. Проверка сохранности данных после перезапуска
void TestK11_Persistence() {
    AuthManager authAgain(AUTH_FILE);
    Check(authAgain.VerifyCredentials("student_zi", "NstuPass#2026"), true, "Повторный вход после перезапуска");
    RecordStorage stAgain(SRC_FILE, SECOND_FILE);
    Check(stAgain.CountRecords(SRC_FILE), 4, "Сохранность 4 записей после перезапуска");
}

//К12. Проверка стеганографии и ручных расчётов
void TestK12_StegoAndManualCalc() {
    //1. Сверка с эталонным ручным расчётом.
    //Изображение 2x2, 12 байт.
    //Изменены 3 байта на +-1.
    //MSE = 0.25, PSNR = 54.1514 дБ.
    Image miniOrig;
    miniOrig.width = 2;
    miniOrig.height = 2;
    miniOrig.pixels.assign(12, 100);
    Image miniStego = miniOrig;
    miniStego.pixels[0] = 101;
    miniStego.pixels[1] = 101;
    miniStego.pixels[2] = 99;
    QualityResult mq = EvaluateQuality(miniOrig, miniStego);
    CheckTrue(fabs(mq.mse - 0.25) < 1e-9, "Эталонный MSE = 0.25");
    CheckTrue(fabs(mq.rmse - 0.50) < 1e-9, "Эталонный RMSE = 0.50");
    CheckTrue(fabs(mq.psnr - 54.1514035) < 1e-4, "Эталонный PSNR = 54.1514 дБ");
    //2. Проверка PNG и BMP для LSB-R и LSB-M.
    Image cover = GenerateTestCover(256, 256);
    string coverPng = TEST_DIR + "/cover_256.png";
    string lsbrPng = TEST_DIR + "/stego_lsbr.png";
    string lsbmBmp = TEST_DIR + "/stego_lsbm.bmp";
    SaveImageRgb(coverPng, cover);
    string payload;
    while (payload.size() < 12000) {
        payload += "NSTU-ZI-StegoShield-LSB-2026-SecretDataBlock|";
    }

    //LSB-R
    unique_ptr<LsbCoder> cLsbr = CreateLsbCoder(METHOD_LSBR_SEQ);
    SaveImageRgb(lsbrPng, cLsbr->Embed(cover, payload, 1, ""));
    Image loadedR = LoadImageRgb(lsbrPng);
    Check(cLsbr->Extract(loadedR, 1, ""), payload, "Точное извлечение LSB-R (PNG)");
    QualityResult qR = EvaluateQuality(cover, loadedR);
    AnalysisResult aR = RunSteganalysis(loadedR);

    //LSB-M
    unique_ptr<LsbCoder> cLsbm = CreateLsbCoder(METHOD_LSBM_PM1);
    SaveImageRgb(lsbmBmp, cLsbm->Embed(cover, payload, 1, "secret-key-pm1"));
    Image loadedM = LoadImageRgb(lsbmBmp);
    Check(cLsbm->Extract(loadedM, 1, "secret-key-pm1"), payload, "Точное извлечение LSB-M (BMP)");
    QualityResult qM = EvaluateQuality(cover, loadedM);
    AnalysisResult aM = RunSteganalysis(loadedM);

    //Вывод результатов
    cout << fixed
         << "       [LSB-R 50% PNG] PSNR=" << setprecision(2) << qR.psnr
         << " дБ, SSIM=" << setprecision(5) << qR.ssim
         << ", Chi2_p=" << setprecision(4) << aR.chiSquarePValue
         << ", RS=" << aR.rsEstimate
         << ", Риск=" << RiskToString(aR.riskLevel) << endl;
    cout << "       [LSB-M 50% BMP] PSNR=" << setprecision(2) << qM.psnr
         << " дБ, SSIM=" << setprecision(5) << qM.ssim
         << ", Chi2_p=" << setprecision(4) << aM.chiSquarePValue
         << ", RS=" << aM.rsEstimate
         << ", Риск=" << RiskToString(aM.riskLevel) << endl;
    CheckTrue(qR.psnr > 50.0 && qM.psnr > 50.0, "PSNR > 50 дБ для 1-битного LSB");
    CheckTrue(aR.chiSquarePValue > 0.5, "Хи-квадрат выявляет последовательный LSB-R");
}

//Создание тестовых директорий
bool EnsureTestDirectories() {
    if (mkdir("data", 0755) != 0 && errno != EEXIST) {
        cerr << "Не удалось создать директорию data" << endl;
        return false;
    }
    if (mkdir(TEST_DIR.c_str(), 0755) != 0 && errno != EEXIST) {
        cerr << "Не удалось создать директорию " << TEST_DIR << endl;
        return false;
    }
    return true;
}

//Точка входа тестового модуля
int main() {
    if (!EnsureTestDirectories()) {
        return 1;
    }
    cout << "  Автоматические тесты АС «StegoShield LSB» (К01 - К12)" << endl;
    UnitClass runner;
    runner.UnitTestModule(TestK01_SetupAndSha256, "К01 (SHA-256 и первичная настройка)");
    runner.UnitTestModule(TestK02_Login, "К02 (Вход в систему)");
    runner.UnitTestModule(TestK03_CreateAndWrite, "К03 (Создание бинарного файла)");
    runner.UnitTestModule(TestK04_ReadAndCount, "К04 (Просмотр исходного файла)");
    runner.UnitTestModule(TestK05_AddEditDelete, "К05 (Добавление, изменение, удаление)");
    runner.UnitTestModule(TestK06_Search, "К06 (Поиск по ключу ID)");
    runner.UnitTestModule(TestK07_K08_SecondFile, "К07-К08 (Второй файл надёжных контейнеров)");
    runner.UnitTestModule(TestK09_SortAndFilter, "К09 (Сортировка и фильтрация)");
    runner.UnitTestModule(TestK10_Errors, "К10 (Обработка ошибок и path traversal)");
    runner.UnitTestModule(TestK11_Persistence, "К11 (Сохранность после перезапуска)");
    runner.UnitTestModule(TestK12_StegoAndManualCalc, "К12 (LSB-R/LSB-M, MSE/PSNR/SSIM, Chi2, RS)");
    return 0;
}