#include "record.h"

#include <cmath>
#include <ctime>
#include <iomanip>
#include <sstream>
#include <stdexcept>
#include <string>

using namespace std;

static string ReadFixedText(const char* value, size_t maxSize) {
    if (value == nullptr || maxSize == 0) {
        return "";
    }

    size_t length = 0;

    while (length < maxSize && value[length] != '\0') {
        length++;
    }

    return string(value, length);
}

StegoRecord CreateEmptyRecord() {
    StegoRecord r = {};

    r.method = METHOD_LSBR_SEQ;
    r.bitsPerChannel = 1;
    r.riskLevel = RISK_LOW;

    CopyText(r.timestamp, sizeof(r.timestamp), CurrentDateTime());

    return r;
}

void CopyText(char* dest, int maxSize, const string& text) {
    if (dest == nullptr || maxSize <= 0) {
        return;
    }

    int len = static_cast<int>(text.size());

    if (len >= maxSize) {
        len = maxSize - 1;
    }

    for (int i = 0; i < len; i++) {
        dest[i] = text[i];
    }

    dest[len] = '\0';

    for (int i = len + 1; i < maxSize; i++) {
        dest[i] = '\0';
    }
}

string Trim(const string& s) {
    size_t start = 0;

    while (start < s.size() && (s[start] == ' ' || s[start] == '\t' || s[start] == '\r' || s[start] == '\n')) {
        start++;
    }

    size_t end = s.size();

    while (end > start && (s[end - 1] == ' ' || s[end - 1] == '\t' || s[end - 1] == '\r' || s[end - 1] == '\n')) {
        end--;
    }

    return s.substr(start, end - start);
}

string CurrentDateTime() {
    time_t now = time(nullptr);

    tm localTm = {};

    if (localtime_r(&now, &localTm) == nullptr) {
        throw runtime_error("Не удалось получить текущее локальное время.");
    }

    ostringstream oss;

    oss << put_time(&localTm, "%Y-%m-%d %H:%M:%S");

    return oss.str();
}

void CheckSafeDataPath(const string& path) {
    string clean = Trim(path);

    if (clean.empty()) {
        throw runtime_error("Ошибка пути: имя файла не может быть пустым.");
    }

    if (clean.find("..") != string::npos) {
        throw runtime_error("Ошибка безопасности пути: запрещено использовать '..'.");
    }

    if (clean[0] == '/' || clean[0] == '\\' || clean[0] == '~') {
        throw runtime_error("Ошибка безопасности пути: допускаются только относительные пути внутри каталога проекта.");
    }
}

void CheckImagePath(const string& path) {
    CheckSafeDataPath(path);

    string clean = Trim(path);

    if (clean.size() < 4) {
        throw runtime_error("Ошибка формата изображения: ожидается файл .png или .bmp.");
    }

    string ext = clean.substr(clean.size() - 4);

    for (size_t i = 0; i < ext.size(); i++) {
        if (ext[i] >= 'A' && ext[i] <= 'Z') {
            ext[i] = static_cast<char>(ext[i] - 'A' + 'a');
        }
    }

    if (ext != ".png" && ext != ".bmp") {
        throw runtime_error("Ошибка формата изображения: поддерживаются только PNG (.png) и BMP (.bmp).");
    }
}

void ValidateRecord(const StegoRecord& r) {
    if (r.id == 0) {
        throw runtime_error("Ошибка поля «ID»: ключ должен быть больше 0.");
    }

    string containerName = ReadFixedText(r.containerName, sizeof(r.containerName));

    string sourceImage = ReadFixedText(r.sourceImage, sizeof(r.sourceImage));

    string stegoImage = ReadFixedText(r.stegoImage, sizeof(r.stegoImage));

    if (Trim(containerName).empty()) {
        throw runtime_error("Ошибка поля «Имя контейнера»: поле не может быть пустым.");
    }

    if (Trim(sourceImage).empty()) {
        throw runtime_error("Ошибка поля «Исходное изображение»: укажите имя файла.");
    }

    if (Trim(stegoImage).empty()) {
        throw runtime_error("Ошибка поля «Стегоконтейнер»: укажите имя файла.");
    }

    CheckImagePath(sourceImage);
    CheckImagePath(stegoImage);

    if (r.method < 1 || r.method > 3) {
        throw runtime_error("Ошибка поля «Метод»: допустимы значения 1, 2 или 3.");
    }

    if (r.bitsPerChannel < 1 || r.bitsPerChannel > 4) {
        throw runtime_error("Ошибка поля «Бит на канал»: допустим диапазон от 1 до 4.");
    }

    if (r.method == METHOD_LSBM_PM1 && r.bitsPerChannel != 1) {
        throw runtime_error("Ошибка поля «Бит на канал»: для метода LSB-M допустим только 1 бит.");
    }

    if (r.capacityBytes == 0) {
        throw runtime_error("Ошибка поля «Ёмкость»: значение должно быть больше 0.");
    }

    if (r.payloadBytes > r.capacityBytes) {
        throw runtime_error("Ошибка поля «Размер сообщения»: сообщение больше ёмкости контейнера.");
    }

    if (!isfinite(r.fillRatio) || r.fillRatio < 0.0 || r.fillRatio > 1.0001) {
        throw runtime_error("Ошибка поля «Заполнение»: диапазон [0.0; 1.0].");
    }

    if (!isfinite(r.mse) || r.mse < 0.0) {
        throw runtime_error("Ошибка поля «MSE»: значение должно быть >= 0.");
    }

    if (!isfinite(r.psnr) || r.psnr < 0.0 || r.psnr > 150.0) {
        throw runtime_error("Ошибка поля «PSNR»: диапазон [0.0; 150.0] дБ.");
    }

    if (!isfinite(r.ssim) || r.ssim < -1.0 || r.ssim > 1.0001) {
        throw runtime_error("Ошибка поля «SSIM»: диапазон [-1.0; 1.0].");
    }

    if (!isfinite(r.chiSquarePValue) || r.chiSquarePValue < 0.0 || r.chiSquarePValue > 1.0001) {
        throw runtime_error("Ошибка поля «Chi2 p-value»: диапазон [0.0; 1.0].");
    }

    if (!isfinite(r.rsEstimate) || r.rsEstimate < 0.0 || r.rsEstimate > 1.0001) {
        throw runtime_error("Ошибка поля «RS-оценка»: диапазон [0.0; 1.0].");
    }

    if (r.riskLevel > 2) {
        throw runtime_error("Ошибка поля «Риск»: допустимы значения 0, 1 или 2.");
    }
}

bool IsReliableContainer(const StegoRecord& r) {
    return r.psnr >= 40.0 && r.ssim >= 0.98 && r.riskLevel == RISK_LOW;
}

string MethodToString(uint8_t method) {
    if (method == METHOD_LSBR_SEQ) {
        return "LSB-R (посл.)";
    }

    if (method == METHOD_LSBR_PRNG) {
        return "LSB-R (PRNG)";
    }

    if (method == METHOD_LSBM_PM1) {
        return "LSB-M (+-1)";
    }

    return "Неизвестно";
}

string RiskToString(uint8_t risk) {
    if (risk == RISK_LOW) {
        return "Низкий";
    }

    if (risk == RISK_MEDIUM) {
        return "Средний";
    }

    if (risk == RISK_HIGH) {
        return "Высокий";
    }

    return "Неизвестно";
}