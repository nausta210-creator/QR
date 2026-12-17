#include "storage.h"

#include <algorithm>
#include <cstdio>
#include <cmath>
#include <cstring>
#include <fstream>
#include <limits>
#include <stdexcept>

using namespace std;

static const uint32_t RECORD_DISK_SIZE = 403;
static const streamoff HEADER_DISK_SIZE = 16;

static string FixedText(const char* value, size_t size) {
    if (value == nullptr) {
        return "";
    }

    size_t length = 0;

    while (length < size && value[length] != '\0') {
        length++;
    }

    return string(value, length);
}

static bool ReadHeader(ifstream& in, FileHeader& h) {
    in.read(h.magic, 4);
    in.read(reinterpret_cast<char*>(&h.version), 4);
    in.read(reinterpret_cast<char*>(&h.recordSize), 4);
    in.read(reinterpret_cast<char*>(&h.reserved), 4);

    return static_cast<bool>(in);
}

static void WriteHeader(ofstream& out, const FileHeader& h) {
    out.write(h.magic, 4);
    out.write(reinterpret_cast<const char*>(&h.version), 4);
    out.write(reinterpret_cast<const char*>(&h.recordSize), 4);
    out.write(reinterpret_cast<const char*>(&h.reserved), 4);
}

static bool ReadRecord(ifstream& in, StegoRecord& r) {
    r = {};

    in.read(reinterpret_cast<char*>(&r.id), 4);
    in.read(r.containerName, 64);
    in.read(r.sourceImage, 128);
    in.read(r.stegoImage, 128);
    in.read(reinterpret_cast<char*>(&r.method), 1);
    in.read(reinterpret_cast<char*>(&r.bitsPerChannel), 1);
    in.read(reinterpret_cast<char*>(&r.payloadBytes), 4);
    in.read(reinterpret_cast<char*>(&r.capacityBytes), 4);
    in.read(reinterpret_cast<char*>(&r.fillRatio), 8);
    in.read(reinterpret_cast<char*>(&r.mse), 8);
    in.read(reinterpret_cast<char*>(&r.psnr), 8);
    in.read(reinterpret_cast<char*>(&r.ssim), 8);
    in.read(reinterpret_cast<char*>(&r.chiSquarePValue), 8);
    in.read(reinterpret_cast<char*>(&r.rsEstimate), 8);
    in.read(reinterpret_cast<char*>(&r.riskLevel), 1);
    in.read(r.timestamp, 20);

    if (!in) {
        return false;
    }

    if (memchr(r.containerName, '\0', sizeof(r.containerName)) == nullptr) {
        return false;
    }

    if (memchr(r.sourceImage, '\0', sizeof(r.sourceImage)) == nullptr) {
        return false;
    }

    if (memchr(r.stegoImage, '\0', sizeof(r.stegoImage)) == nullptr) {
        return false;
    }

    if (memchr(r.timestamp, '\0', sizeof(r.timestamp)) == nullptr) {
        return false;
    }

    return true;
}

template <typename OutputStream>
static void WriteRecord(OutputStream& out, const StegoRecord& r) {
    out.write(reinterpret_cast<const char*>(&r.id), 4);
    out.write(r.containerName, 64);
    out.write(r.sourceImage, 128);
    out.write(r.stegoImage, 128);
    out.write(reinterpret_cast<const char*>(&r.method), 1);
    out.write(reinterpret_cast<const char*>(&r.bitsPerChannel), 1);
    out.write(reinterpret_cast<const char*>(&r.payloadBytes), 4);
    out.write(reinterpret_cast<const char*>(&r.capacityBytes), 4);
    out.write(reinterpret_cast<const char*>(&r.fillRatio), 8);
    out.write(reinterpret_cast<const char*>(&r.mse), 8);
    out.write(reinterpret_cast<const char*>(&r.psnr), 8);
    out.write(reinterpret_cast<const char*>(&r.ssim), 8);
    out.write(reinterpret_cast<const char*>(&r.chiSquarePValue), 8);
    out.write(reinterpret_cast<const char*>(&r.rsEstimate), 8);
    out.write(reinterpret_cast<const char*>(&r.riskLevel), 1);
    out.write(r.timestamp, 20);
}

RecordStorage::RecordStorage(const string& srcPath, const string& secPath) : sourceFile(srcPath), secondFile(secPath) {
    CheckSafeDataPath(sourceFile);
    CheckSafeDataPath(secondFile);

    if (sourceFile == secondFile) {
        throw runtime_error("Основной и второй файлы должны иметь разные пути.");
    }
}

FileHeader RecordStorage::MakeHeader() const {
    FileHeader h = {};

    memcpy(h.magic, "STGR", 4);

    h.version = 1;
    h.recordSize = RECORD_DISK_SIZE;
    h.reserved = 0;

    return h;
}

void RecordStorage::ReplaceFileAtomic(const string& tempPath, const string& targetPath) const {
    if (rename(tempPath.c_str(), targetPath.c_str()) != 0) {
        remove(tempPath.c_str());

        throw runtime_error("Ошибка атомарной замены файла: " + targetPath);
    }
}

bool RecordStorage::FileExists(const string& path) const {
    ifstream in(path, ios::binary);
    return in.is_open();
}

void RecordStorage::CreateEmptyFile(const string& path) const {
    CheckSafeDataPath(path);

    string tempPath = path + ".tmp";

    ofstream out(tempPath, ios::binary | ios::trunc);

    if (!out.is_open()) {
        throw runtime_error("Не удалось создать файл: " + path);
    }

    WriteHeader(out, MakeHeader());

    out.flush();

    bool ok = out.good();

    out.close();

    if (!ok || out.fail()) {
        remove(tempPath.c_str());

        throw runtime_error("Ошибка записи заголовка файла: " + path);
    }

    ReplaceFileAtomic(tempPath, path);
}

int RecordStorage::CountRecords(const string& path) const {
    CheckSafeDataPath(path);

    ifstream in(path, ios::binary | ios::ate);

    if (!in.is_open()) {
        throw runtime_error("Файл не найден или нет доступа: " + path);
    }

    streamoff fileSize = in.tellg();

    if (fileSize < HEADER_DISK_SIZE) {
        throw runtime_error("Нарушен формат файла (малый размер): " + path);
    }

    in.seekg(0, ios::beg);

    FileHeader h = {};

    if (!ReadHeader(in, h) || memcmp(h.magic, "STGR", 4) != 0 || h.version != 1 || h.recordSize != RECORD_DISK_SIZE) {

        throw runtime_error("Файл не соответствует формату StegoShield: " + path);
    }

    streamoff dataBytes = fileSize - HEADER_DISK_SIZE;

    if (dataBytes % RECORD_DISK_SIZE != 0) {
        throw runtime_error("Файл повреждён: неверный размер записи.");
    }

    streamoff count = dataBytes / RECORD_DISK_SIZE;

    if (count > numeric_limits<int>::max()) {
        throw runtime_error("Слишком много записей в файле.");
    }

    return static_cast<int>(count);
}

bool RecordStorage::ReadRecordAt(const string& path, int index, StegoRecord& outRec) const {
    int total = CountRecords(path);

    if (index < 0 || index >= total) {
        return false;
    }

    ifstream in(path, ios::binary);

    if (!in.is_open()) {
        throw runtime_error("Не удалось открыть файл для чтения: " + path);
    }

    streamoff offset = HEADER_DISK_SIZE + static_cast<streamoff>(index) * RECORD_DISK_SIZE;

    in.seekg(offset, ios::beg);

    if (!in) {
        throw runtime_error("Ошибка перехода к записи: " + path);
    }

    if (!ReadRecord(in, outRec)) {
        throw runtime_error("Повреждена запись в файле: " + path);
    }

    return true;
}

bool RecordStorage::FindById(uint32_t id, StegoRecord& outRec) const {
    int total = CountRecords(sourceFile);

    ifstream in(sourceFile, ios::binary);

    if (!in.is_open()) {
        throw runtime_error("Не удалось открыть основной файл.");
    }

    in.seekg(HEADER_DISK_SIZE, ios::beg);

    if (!in) {
        throw runtime_error("Ошибка перехода к записям основного файла.");
    }

    for (int i = 0; i < total; i++) {
        StegoRecord rec = {};

        if (!ReadRecord(in, rec)) {
            throw runtime_error("Ошибка чтения файла при поиске.");
        }

        if (rec.id == id) {
            outRec = rec;
            return true;
        }
    }

    return false;
}

uint32_t RecordStorage::NextFreeId() const {
    if (!FileExists(sourceFile)) {
        return 1;
    }

    int total = CountRecords(sourceFile);

    ifstream in(sourceFile, ios::binary);

    if (!in.is_open()) {
        throw runtime_error("Не удалось открыть основной файл для определения ID.");
    }

    in.seekg(HEADER_DISK_SIZE, ios::beg);

    if (!in) {
        throw runtime_error("Ошибка перехода к записям при определении ID.");
    }

    uint32_t maxId = 0;

    for (int i = 0; i < total; i++) {
        StegoRecord rec = {};

        if (!ReadRecord(in, rec)) {
            throw runtime_error("Ошибка чтения при определении ID.");
        }

        if (rec.id > maxId) {
            maxId = rec.id;
        }
    }

    if (maxId == numeric_limits<uint32_t>::max()) {
        throw runtime_error("Свободные ID закончились.");
    }

    return maxId + 1;
}

void RecordStorage::AddRecord(const StegoRecord& rec) const {
    ValidateRecord(rec);

    if (!FileExists(sourceFile)) {
        CreateEmptyFile(sourceFile);
    }

    StegoRecord found = {};

    if (FindById(rec.id, found)) {
        throw runtime_error("Запись с таким ID уже существует.");
    }

    fstream out(sourceFile, ios::binary | ios::in | ios::out);

    if (!out.is_open()) {
        throw runtime_error("Не удалось открыть файл для добавления записи.");
    }

    out.seekp(0, ios::end);

    if (!out) {
        throw runtime_error("Ошибка перехода в конец файла.");
    }

    WriteRecord(out, rec);

    out.flush();

    if (!out.good()) {
        throw runtime_error("Ошибка записи новой записи.");
    }
}

void RecordStorage::UpdateRecord(uint32_t targetId, const StegoRecord& updated) const {
    ValidateRecord(updated);

    if (updated.id != targetId) {
        StegoRecord duplicate = {};

        if (FindById(updated.id, duplicate)) {
            throw runtime_error("Новый ID уже занят.");
        }
    }

    int total = CountRecords(sourceFile);

    string tempPath = sourceFile + ".tmp";

    ifstream in(sourceFile, ios::binary);
    ofstream out(tempPath, ios::binary | ios::trunc);

    if (!in.is_open() || !out.is_open()) {
        throw runtime_error("Не удалось открыть файлы для изменения.");
    }

    in.seekg(HEADER_DISK_SIZE, ios::beg);

    if (!in) {
        in.close();
        out.close();
        remove(tempPath.c_str());

        throw runtime_error("Ошибка перехода к записям при обновлении.");
    }

    WriteHeader(out, MakeHeader());

    bool found = false;

    for (int i = 0; i < total; i++) {
        StegoRecord rec = {};

        if (!ReadRecord(in, rec)) {
            out.close();
            remove(tempPath.c_str());

            throw runtime_error("Ошибка чтения при обновлении.");
        }

        if (rec.id == targetId) {
            rec = updated;
            found = true;
        }

        WriteRecord(out, rec);

        if (!out.good()) {
            in.close();
            out.close();
            remove(tempPath.c_str());

            throw runtime_error("Ошибка записи при обновлении.");
        }
    }

    out.flush();

    bool ok = out.good();

    in.close();
    out.close();

    if (!ok || out.fail()) {
        remove(tempPath.c_str());

        throw runtime_error("Ошибка записи при обновлении.");
    }

    if (!found) {
        remove(tempPath.c_str());

        throw runtime_error("Запись для изменения не найдена.");
    }

    ReplaceFileAtomic(tempPath, sourceFile);
}

bool RecordStorage::DeleteRecord(uint32_t targetId) const {
    int total = CountRecords(sourceFile);

    string tempPath = sourceFile + ".tmp";

    ifstream in(sourceFile, ios::binary);
    ofstream out(tempPath, ios::binary | ios::trunc);

    if (!in.is_open() || !out.is_open()) {
        throw runtime_error("Не удалось открыть файлы для удаления.");
    }

    in.seekg(HEADER_DISK_SIZE, ios::beg);

    if (!in) {
        in.close();
        out.close();
        remove(tempPath.c_str());

        throw runtime_error("Ошибка перехода к записям при удалении.");
    }

    WriteHeader(out, MakeHeader());

    bool deleted = false;

    for (int i = 0; i < total; i++) {
        StegoRecord rec = {};

        if (!ReadRecord(in, rec)) {
            out.close();
            remove(tempPath.c_str());

            throw runtime_error("Ошибка чтения при удалении.");
        }

        if (rec.id == targetId) {
            deleted = true;
            continue;
        }

        WriteRecord(out, rec);

        if (!out.good()) {
            in.close();
            out.close();
            remove(tempPath.c_str());

            throw runtime_error("Ошибка записи при удалении.");
        }
    }

    out.flush();

    bool ok = out.good();

    in.close();
    out.close();

    if (!ok || out.fail()) {
        remove(tempPath.c_str());

        throw runtime_error("Ошибка записи при удалении.");
    }

    if (deleted) {
        ReplaceFileAtomic(tempPath, sourceFile);
    }
    else {
        remove(tempPath.c_str());
    }

    return deleted;
}

int RecordStorage::BuildSecondFile() const {
    int total = CountRecords(sourceFile);

    string tempPath = secondFile + ".tmp";

    ifstream in(sourceFile, ios::binary);
    ofstream out(tempPath, ios::binary | ios::trunc);

    if (!in.is_open() || !out.is_open()) {
        throw runtime_error("Не удалось открыть файлы для формирования второго файла.");
    }

    in.seekg(HEADER_DISK_SIZE, ios::beg);

    if (!in) {
        in.close();
        out.close();
        remove(tempPath.c_str());

        throw runtime_error("Ошибка перехода к записям основного файла.");
    }

    WriteHeader(out, MakeHeader());

    int count = 0;

    for (int i = 0; i < total; i++) {
        StegoRecord rec = {};

        if (!ReadRecord(in, rec)) {
            in.close();
            out.close();
            remove(tempPath.c_str());

            throw runtime_error("Ошибка чтения основного файла.");
        }

        if (IsReliableContainer(rec)) {
            WriteRecord(out, rec);
            count++;

            if (!out.good()) {
                in.close();
                out.close();
                remove(tempPath.c_str());

                throw runtime_error("Ошибка записи второго файла.");
            }
        }
    }

    out.flush();

    bool ok = out.good();

    in.close();
    out.close();

    if (!ok || out.fail()) {
        remove(tempPath.c_str());

        throw runtime_error("Ошибка записи второго файла.");
    }

    ReplaceFileAtomic(tempPath, secondFile);

    return count;
}

vector<StegoRecord> RecordStorage::GetSorted(const string& path, int fieldIndex, bool ascending) const {
    int total = CountRecords(path);

    vector<StegoRecord> list;

    for (int i = 0; i < total; i++) {
        StegoRecord rec = {};

        if (!ReadRecordAt(path, i, rec)) {
            throw runtime_error("Ошибка чтения записи при сортировке.");
        }

        list.push_back(rec);
    }

    sort(
        list.begin(),
        list.end(),
        [fieldIndex, ascending](const StegoRecord& a, const StegoRecord& b) {
            bool less = false;
            bool greater = false;

            if (fieldIndex == 0) {
                less = a.id < b.id;
                greater = a.id > b.id;
            }
            else if (fieldIndex == 1) {
                string nameA = FixedText(
                    a.containerName,
                    sizeof(a.containerName)
                );

                string nameB = FixedText(
                    b.containerName,
                    sizeof(b.containerName)
                );

                less = nameA < nameB;
                greater = nameA > nameB;
            }
            else if (fieldIndex == 2) {
                less = a.method < b.method;
                greater = a.method > b.method;
            }
            else if (fieldIndex == 3) {
                less = a.payloadBytes < b.payloadBytes;
                greater = a.payloadBytes > b.payloadBytes;
            }
            else if (fieldIndex == 4) {
                less = a.psnr < b.psnr;
                greater = a.psnr > b.psnr;
            }
            else if (fieldIndex == 5) {
                less = a.ssim < b.ssim;
                greater = a.ssim > b.ssim;
            }
            else if (fieldIndex == 6) {
                less = a.chiSquarePValue < b.chiSquarePValue;
                greater = a.chiSquarePValue > b.chiSquarePValue;
            }
            else if (fieldIndex == 7) {
                less = a.rsEstimate < b.rsEstimate;
                greater = a.rsEstimate > b.rsEstimate;
            }
            else {
                less = a.riskLevel < b.riskLevel;
                greater = a.riskLevel > b.riskLevel;
            }

            if (ascending) {
                return less;
            }

            return greater;
        }
    );

    return list;
}

vector<StegoRecord> RecordStorage::GetFiltered(const string& path, bool useMethod, uint8_t method, bool useMinPsnr, double minPsnr, bool useMaxRisk, uint8_t maxRisk) const {
    int total = CountRecords(path);

    vector<StegoRecord> result;

    for (int i = 0; i < total; i++) {
        StegoRecord rec = {};

        if (!ReadRecordAt(path, i, rec)) {
            throw runtime_error("Ошибка чтения записи при фильтрации.");
        }

        if (useMethod && rec.method != method) {
            continue;
        }

        if (useMinPsnr &&
            (!isfinite(rec.psnr) || rec.psnr < minPsnr)) {
            continue;
        }

        if (useMaxRisk && rec.riskLevel > maxRisk) {
            continue;
        }

        result.push_back(rec);
    }

    return result;
}