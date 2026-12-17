#include "auth.h"
#include "record.h"

#include <cstdio>
#include <fstream>
#include <iomanip>
#include <random>
#include <sstream>
#include <stdexcept>

using namespace std;

static const uint32_t SHA256_K[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u,
    0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
    0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u,
    0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
    0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu,
    0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u,
    0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
    0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u,
    0x650a7354u, 0x766a0abb, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u,
    0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u,
    0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
    0x90befffa, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
};

static uint32_t RotRight(uint32_t x, uint32_t n) {
    return (x >> n) | (x << (32u - n));
}

//Вычисление SHA-256
vector<uint8_t> ComputeSha256(const vector<uint8_t>& input) {
    vector<uint8_t> msg = input;

    uint64_t bitLen = static_cast<uint64_t>(input.size()) * 8u;

    msg.push_back(0x80u);

    while (msg.size() % 64 != 56) {
        msg.push_back(0x00u);
    }

    for (int i = 7; i >= 0; i--) {
        msg.push_back(
            static_cast<uint8_t>((bitLen >> (i * 8)) & 0xFFu)
        );
    }

    uint32_t h[8] = {
        0x6a09e667u, 0xbb67ae85u,
        0x3c6ef372u, 0xa54ff53au,
        0x510e527fu, 0x9b05688cu,
        0x1f83d9abu, 0x5be0cd19u
    };

    for (size_t offset = 0; offset < msg.size(); offset += 64) {
        uint32_t w[64] = {};

        for (int i = 0; i < 16; i++) {
            size_t j = offset + i * 4;

            w[i] = (static_cast<uint32_t>(msg[j]) << 24) | (static_cast<uint32_t>(msg[j + 1]) << 16) | (static_cast<uint32_t>(msg[j + 2]) << 8) | static_cast<uint32_t>(msg[j + 3]);
        }

        for (int i = 16; i < 64; i++) {
            uint32_t s0 = RotRight(w[i - 15], 7) ^ RotRight(w[i - 15], 18) ^ (w[i - 15] >> 3);
            uint32_t s1 = RotRight(w[i - 2], 17) ^ RotRight(w[i - 2], 19) ^ (w[i - 2] >> 10);

            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }

        uint32_t a = h[0];
        uint32_t b = h[1];
        uint32_t c = h[2];
        uint32_t d = h[3];
        uint32_t e = h[4];
        uint32_t f = h[5];
        uint32_t g = h[6];
        uint32_t hh = h[7];

        for (int i = 0; i < 64; i++) {
            uint32_t S1 = RotRight(e, 6) ^ RotRight(e, 11) ^ RotRight(e, 25);
            uint32_t ch = (e & f) ^ ((~e) & g);
            uint32_t temp1 = hh + S1 + ch + SHA256_K[i] + w[i];
            uint32_t S0 = RotRight(a, 2) ^ RotRight(a, 13) ^ RotRight(a, 22);
            uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
            uint32_t temp2 = S0 + maj;

            hh = g;
            g = f;
            f = e;
            e = d + temp1;

            d = c;
            c = b;
            b = a;
            a = temp1 + temp2;
        }

        h[0] += a;
        h[1] += b;
        h[2] += c;
        h[3] += d;
        h[4] += e;
        h[5] += f;
        h[6] += g;
        h[7] += hh;
    }

    vector<uint8_t> digest(32);

    for (int i = 0; i < 8; i++) {
        digest[i * 4] = static_cast<uint8_t>((h[i] >> 24) & 0xFFu);
        digest[i * 4 + 1] = static_cast<uint8_t>((h[i] >> 16) & 0xFFu);
        digest[i * 4 + 2] = static_cast<uint8_t>((h[i] >> 8) & 0xFFu);
        digest[i * 4 + 3] = static_cast<uint8_t>(h[i] & 0xFFu);
    }

    return digest;
}

//Вычисление SHA-256 для строки
vector<uint8_t> ComputeSha256Text(const string& text) {
    vector<uint8_t> data(text.begin(), text.end());

    return ComputeSha256(data);
}

//Массив байтов в шестнадцатеричную строку
string BytesToHex(const vector<uint8_t>& bytes) {
    ostringstream oss;

    oss << hex << setfill('0');

    for (size_t i = 0; i < bytes.size(); i++) {
        oss << setw(2) << static_cast<int>(bytes[i]);
    }

    return oss.str();
}

//Конструктор менеджера авторизации
AuthManager::AuthManager(const string& filePath) : authFile(filePath) {}

//Хеширование пароля с солью и несколькими итерациями
vector<uint8_t> AuthManager::HashPassword(const string& password, const uint8_t salt[16], uint32_t iterations) const {
    vector<uint8_t> buf;

    for (int i = 0; i < 16; i++) {
        buf.push_back(salt[i]);
    }

    for (size_t i = 0; i < password.size(); i++) {
        buf.push_back(static_cast<uint8_t>(password[i]));
    }

    vector<uint8_t> digest = ComputeSha256(buf);

    for (uint32_t r = 1; r < iterations; r++) {
        vector<uint8_t> nextBuf = digest;

        for (int i = 0; i < 16; i++) {
            nextBuf.push_back(salt[i]);
        }

        digest = ComputeSha256(nextBuf);
    }

    return digest;
}

//Проверка наличия файла учётных данных
bool AuthManager::HasCredentials() const {
    ifstream in(authFile, ios::binary | ios::ate);

    if (!in.is_open()) {
        return false;
    }

    return in.tellg() == static_cast<streampos>(sizeof(AuthRecord));
}

//Первичная настройка учётных данных
void AuthManager::SetupCredentials(const string& username, const string& password) {
    string cleanUser = Trim(username);

    if (cleanUser.size() < 3 || cleanUser.size() >= 64) {
        throw runtime_error("Ошибка поля «Логин»: длина должна быть от 3 до 63 символов.");
    }

    if (password.size() < 4 || password.size() > 128) {
        throw runtime_error("Ошибка поля «Пароль»: длина должна быть от 4 до 128 символов.");
    }

    AuthRecord rec = {};

    rec.magic[0] = 'S';
    rec.magic[1] = 'T';
    rec.magic[2] = 'G';
    rec.magic[3] = 'A';

    rec.version = 1;
    rec.iterations = 10000;

    CopyText(rec.username, sizeof(rec.username), cleanUser);

    random_device rd;

    for (int i = 0; i < 16; i++) {
        rec.salt[i] = static_cast<uint8_t>(rd() & 0xFFu);
    }

    vector<uint8_t> digest = HashPassword(password, rec.salt, rec.iterations);

    for (int i = 0; i < 32; i++) {
        rec.hash[i] = digest[i];
    }

    //Запись во временный файл
    string tempFile = authFile + ".tmp";

    ofstream out(tempFile, ios::binary | ios::trunc);

    if (!out.is_open()) {
        throw runtime_error("Не удалось создать файл учётных данных: " + authFile);
    }

    out.write(reinterpret_cast<const char*>(&rec), sizeof(AuthRecord));

    out.flush();

    bool ok = out.good();

    out.close();

    if (!ok) {
        remove(tempFile.c_str());

        throw runtime_error("Ошибка записи файла учётных данных.");
    }

    //Атомарная замена файла
    if (rename(tempFile.c_str(), authFile.c_str()) != 0) {
        remove(tempFile.c_str());

        throw runtime_error("Не удалось заменить файл учётных данных.");
    }
}

//Проверка логина и пароля
bool AuthManager::VerifyCredentials(const string& username, const string& password) const {
    if (!HasCredentials()) {
        throw runtime_error("Учётные данные ещё не настроены.");
    }

    ifstream in(authFile, ios::binary);

    if (!in.is_open()) {
        throw runtime_error("Не удалось открыть файл учётных данных.");
    }

    AuthRecord rec = {};

    in.read(reinterpret_cast<char*>(&rec), sizeof(AuthRecord));

    if (!in.good() && !in.eof()) {
        throw runtime_error("Ошибка чтения файла учётных данных.");
    }

    in.close();

    if (rec.magic[0] != 'S' || rec.magic[1] != 'T' || rec.magic[2] != 'G' || rec.magic[3] != 'A' || rec.version != 1 || rec.iterations == 0 || rec.iterations > 1000000) {
        throw runtime_error("Нарушен формат файла учётных данных.");
    }

    rec.username[63] = '\0';

    vector<uint8_t> candidate = HashPassword(password, rec.salt, rec.iterations);

    //Сравнение хешей за постоянное время
    uint8_t diff = 0;

    for (int i = 0; i < 32; i++) {
        diff |= static_cast<uint8_t>(candidate[i] ^ rec.hash[i]);
    }

    bool usernameCorrect = (Trim(username) == string(rec.username));
    bool passwordCorrect = (diff == 0);

    return usernameCorrect && passwordCorrect;
}