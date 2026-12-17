#pragma once

#include "record.h"

#include <cstdint>
#include <string>
#include <vector>

using namespace std;

//Заголовок бинарного файла. На диске занимает ровно 16 байт
struct FileHeader {
    char magic[4];
    uint32_t version;
    uint32_t recordSize; //Фиксированный размер старой записи: 403 байта
    uint32_t reserved;
};

class RecordStorage {
private:
    string sourceFile;
    string secondFile;

    FileHeader MakeHeader() const;
    void ReplaceFileAtomic(const string& tempPath, const string& targetPath) const;

public:
    RecordStorage(const string& srcPath, const string& secPath);

    string GetSourcePath() const {
        return sourceFile;
    }

    string GetSecondPath() const {
        return secondFile;
    }

    bool FileExists(const string& path) const;
    void CreateEmptyFile(const string& path) const;
    int CountRecords(const string& path) const;

    bool ReadRecordAt(const string& path, int index, StegoRecord& outRec) const;
    bool FindById(uint32_t id, StegoRecord& outRec) const;
    uint32_t NextFreeId() const;

    void AddRecord(const StegoRecord& rec) const;
    void UpdateRecord(uint32_t targetId, const StegoRecord& updated) const;
    bool DeleteRecord(uint32_t targetId) const;

    int BuildSecondFile() const;

    vector<StegoRecord> GetSorted(const string& path, int fieldIndex, bool ascending) const;

    vector<StegoRecord> GetFiltered(const string& path, bool useMethod, uint8_t method, bool useMinPsnr, double minPsnr, bool useMaxRisk, uint8_t maxRisk) const;
};