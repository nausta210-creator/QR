#pragma once

#include <cstdint>
#include <string>
#include <vector>

using namespace std;

//SHA-256
vector<uint8_t> ComputeSha256(const vector<uint8_t>& data);
vector<uint8_t> ComputeSha256Text(const string& text);
string BytesToHex(const vector<uint8_t>& bytes);

//Учётные данные
class AuthManager {
private:
    string authFile;

    struct AuthRecord {
        char magic[4];          //STGA
        uint32_t version;       //Версия формата = 1
        uint32_t iterations;    //Число раундов хеширования
        char username[64];      //Логин
        uint8_t salt[16];       //Случайная соль
        uint8_t hash[32];       //Итерированный SHA-256
    };

    vector<uint8_t> HashPassword(const string& password, const uint8_t salt[16], uint32_t iterations) const;

public:
    AuthManager(const string& filePath);

    bool HasCredentials() const;

    void SetupCredentials(const string& username, const string& password);

    bool VerifyCredentials(const string& username, const string& password) const;
};