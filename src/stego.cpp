#include "stego.h"
#include "auth.h"

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <cstdlib>
#include <fstream>
#include <limits>
#include <random>
#include <stdexcept>
#include <string>
#include <vector>

#if defined(__GNUC__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-function"
#pragma GCC diagnostic ignored "-Wmissing-field-initializers"
#endif

#define STB_IMAGE_IMPLEMENTATION
#define STBI_ONLY_PNG
#define STBI_ONLY_BMP
#include "../third_party/stb/stb_image.h"

#define STB_IMAGE_WRITE_IMPLEMENTATION
#include "../third_party/stb/stb_image_write.h"

#if defined(__GNUC__)
#pragma GCC diagnostic pop
#endif

using namespace std;

static const size_t HEADER_BYTES = 13;

//Проверка корректности изображения
static void ValidateImage(const Image& img) {
    if (img.width <= 0 || img.height <= 0) {
        throw runtime_error("Некорректные размеры изображения.");
    }

    uint64_t width = static_cast<uint64_t>(img.width);
    uint64_t height = static_cast<uint64_t>(img.height);

    if (width > numeric_limits<uint64_t>::max() / height) {
        throw runtime_error("Слишком большой размер изображения.");
    }

    uint64_t pixelsCount = width * height;

    if (pixelsCount > numeric_limits<uint64_t>::max() / 3u) {
        throw runtime_error("Слишком большой размер изображения.");
    }

    uint64_t expectedSize = pixelsCount * 3u;

    if (expectedSize != img.pixels.size()) {
        throw runtime_error("Размер массива пикселей не соответствует размерам изображения.");
    }
}

//Callback для записи изображения через stb_image_write
static void WriteStreamCallback(void* ctx, void* data, int size) {
    ofstream* out = static_cast<ofstream*>(ctx);

    if (out == nullptr || data == nullptr || size <= 0) {
        return;
    }

    if (out->good()) {
        out->write(static_cast<const char*>(data), size);
    }
}

//Получение начального значения генератора из ключа
static uint64_t KeyToSeed(const string& key) {
    vector<uint8_t> hash = ComputeSha256Text(key);

    if (hash.size() < 8) {
        throw runtime_error("Не удалось получить SHA-256 для ключа PRNG.");
    }

    uint64_t seed = 0;

    for (int i = 0; i < 8; i++) {
        seed = (seed << 8) | static_cast<uint64_t>(hash[i]);
    }

    return seed;
}

//Формирование порядка обхода пикселей
static vector<size_t> MakeOrder(size_t n, bool usePrng, const string& key) {
    vector<size_t> order(n);

    for (size_t i = 0; i < n; i++) {
        order[i] = i;
    }

    if (usePrng && n > 1) {
        mt19937_64 rng(KeyToSeed(key));

        for (size_t i = n - 1; i > 0; i--) {
            size_t j = static_cast<size_t>(rng() % (i + 1));
            swap(order[i], order[j]);
        }
    }

    return order;
}

//Формирование пакета для встраивания
static vector<uint8_t> BuildPacketBits(uint8_t method, uint8_t bitsPerCh, const string& msg) {
    if (msg.size() > numeric_limits<uint32_t>::max()) {
        throw runtime_error("Размер сообщения превышает допустимый формат.");
    }

    vector<uint8_t> payload(msg.begin(), msg.end());

    uint32_t len = static_cast<uint32_t>(payload.size());
    uint32_t crc = CalcCrc32(payload);

    vector<uint8_t> packet(HEADER_BYTES + payload.size());

    packet[0] = 'S';
    packet[1] = 'T';
    packet[2] = 'G';
    packet[3] = '1';

    packet[4] = static_cast<uint8_t>((method << 4) | (bitsPerCh & 0x0Fu));

    packet[5] = static_cast<uint8_t>((len >> 24) & 0xFFu);
    packet[6] = static_cast<uint8_t>((len >> 16) & 0xFFu);
    packet[7] = static_cast<uint8_t>((len >> 8) & 0xFFu);
    packet[8] = static_cast<uint8_t>(len & 0xFFu);

    packet[9] = static_cast<uint8_t>((crc >> 24) & 0xFFu);
    packet[10] = static_cast<uint8_t>((crc >> 16) & 0xFFu);
    packet[11] = static_cast<uint8_t>((crc >> 8) & 0xFFu);
    packet[12] = static_cast<uint8_t>(crc & 0xFFu);

    for (size_t i = 0; i < payload.size(); i++) {
        packet[HEADER_BYTES + i] = payload[i];
    }

    vector<uint8_t> bits;

    bits.reserve(packet.size() * 8);

    for (size_t i = 0; i < packet.size(); i++) {
        for (int shift = 7; shift >= 0; shift--) {
            bits.push_back(static_cast<uint8_t>((packet[i] >> shift) & 1u));
        }
    }

    return bits;
}

//Преобразование битов в байты
static vector<uint8_t> BitsToBytes(const vector<uint8_t>& bits, size_t byteCount) {
    if (byteCount > numeric_limits<size_t>::max() / 8u) {
        throw runtime_error("Слишком большой размер извлекаемых данных.");
    }

    if (bits.size() < byteCount * 8u) {
        throw runtime_error("Недостаточно данных для извлечения сообщения.");
    }

    vector<uint8_t> bytes(byteCount, 0);

    for (size_t i = 0; i < byteCount; i++) {
        uint8_t b = 0;

        for (int k = 0; k < 8; k++) {
            b = static_cast<uint8_t>((b << 1) | (bits[i * 8 + k] & 1u));
        }

        bytes[i] = b;
    }

    return bytes;
}

//Чтение 32-битного числа из массива байтов
static uint32_t ReadU32(const vector<uint8_t>& b, size_t pos) {
    if (pos > b.size() || b.size() - pos < 4) {
        throw runtime_error("Ошибка чтения заголовка стегоконтейнера.");
    }

    return (static_cast<uint32_t>(b[pos]) << 24) | (static_cast<uint32_t>(b[pos + 1]) << 16) | (static_cast<uint32_t>(b[pos + 2]) << 8) | static_cast<uint32_t>(b[pos + 3]);
}

//Извлечение сообщения
static string ExtractCommon(const Image& stego, uint8_t bitsPerCh, bool usePrng, const string& key) {
    if (stego.IsEmpty()) {
        throw runtime_error("Изображение пустое.");
    }

    ValidateImage(stego);

    if (bitsPerCh < 1 || bitsPerCh > 4) {
        throw runtime_error("Число бит на канал должно быть от 1 до 4.");
    }

    vector<size_t> order = MakeOrder(stego.pixels.size(), usePrng, key);

    uint64_t availableBits = static_cast<uint64_t>(order.size()) * bitsPerCh;

    if (availableBits < HEADER_BYTES * 8u) {
        throw runtime_error("Изображение слишком мало для извлечения заголовка.");
    }

    auto readBits = [&](size_t needBits) {
        vector<uint8_t> out;

        if (needBits > availableBits) {
            throw runtime_error("Недостаточно данных в изображении.");
        }

        out.reserve(needBits);

        for (size_t i = 0; i < order.size() && out.size() < needBits; i++) {
            uint8_t px = stego.pixels[order[i]];

            for (int shift = bitsPerCh - 1; shift >= 0 && out.size() < needBits; shift--) {

                out.push_back(static_cast<uint8_t>((px >> shift) & 1u));
            }
        }

        if (out.size() != needBits) {
            throw runtime_error("Не удалось извлечь необходимое количество битов.");
        }

        return out;
    };

    vector<uint8_t> headerBits = readBits(HEADER_BYTES * 8u);

    vector<uint8_t> hdr = BitsToBytes(headerBits, HEADER_BYTES);

    if (hdr[0] != 'S' || hdr[1] != 'T' || hdr[2] != 'G' || hdr[3] != '1') {

        throw runtime_error("Сигнатура STG1 не найдена. Проверьте метод, число бит и ключ.");
    }

    uint8_t storedBits = static_cast<uint8_t>(hdr[4] & 0x0Fu);

    if (storedBits != bitsPerCh) {
        throw runtime_error("Число бит на канал не совпадает с параметрами в контейнере.");
    }

    uint32_t payloadLen = ReadU32(hdr, 5);
    uint32_t expectedCrc = ReadU32(hdr, 9);

    uint32_t cap = CalcCapacityBytes(stego, bitsPerCh);

    if (payloadLen == 0 || payloadLen > cap) {
        throw runtime_error("Некорректная длина встроенного сообщения в заголовке.");
    }

    uint64_t totalBytes = HEADER_BYTES + static_cast<uint64_t>(payloadLen);
    uint64_t totalBits = totalBytes * 8u;

    if (totalBits > availableBits) {
        throw runtime_error("Длина сообщения в заголовке превышает доступные данные изображения.");
    }

    vector<uint8_t> allBits = readBits(static_cast<size_t>(totalBits));

    vector<uint8_t> all = BitsToBytes(allBits, static_cast<size_t>(totalBytes));

    vector<uint8_t> payload(all.begin() + HEADER_BYTES, all.end());

    if (CalcCrc32(payload) != expectedCrc) {
        throw runtime_error("Ошибка целостности CRC-32: неверный ключ или файл повреждён.");
    }

    return string(payload.begin(), payload.end());
}

//Общее встраивание LSB-R
static Image EmbedReplaceCommon(const Image& cover, const string& message, uint8_t method, uint8_t bitsPerCh, bool usePrng, const string& key) {
    if (cover.IsEmpty()) {
        throw runtime_error("Исходное изображение не загружено.");
    }

    ValidateImage(cover);

    if (message.empty()) {
        throw runtime_error("Секретное сообщение не может быть пустым.");
    }

    if (bitsPerCh < 1 || bitsPerCh > 4) {
        throw runtime_error("Число бит на канал должно быть 1..4.");
    }

    if (message.size() > CalcCapacityBytes(cover, bitsPerCh)) {
        throw runtime_error("Сообщение превышает ёмкость контейнера.");
    }

    vector<uint8_t> bits = BuildPacketBits(method, bitsPerCh, message);

    vector<size_t> order = MakeOrder(cover.pixels.size(), usePrng, key);

    Image stego = cover;

    uint8_t clearMask = static_cast<uint8_t>(~((1u << bitsPerCh) - 1u));

    size_t bitIdx = 0;

    for (size_t i = 0; i < order.size() && bitIdx < bits.size(); i++) {
        uint8_t chunk = 0;

        for (int b = 0; b < bitsPerCh; b++) {
            uint8_t nextBit = 0;

            if (bitIdx < bits.size()) {
                nextBit = bits[bitIdx];
                bitIdx++;
            }

            chunk = static_cast<uint8_t>((chunk << 1) | nextBit);
        }

        uint8_t& px = stego.pixels[order[i]];

        px = static_cast<uint8_t>((px & clearMask) | chunk);
    }

    return stego;
}

//Загрузка PNG/BMP
Image LoadImageRgb(const string& filePath) {
    CheckImagePath(filePath);

    ifstream in(filePath, ios::binary | ios::ate);

    if (!in.is_open()) {
        throw runtime_error("Не удалось открыть изображение: " + filePath);
    }

    streamoff sz = in.tellg();

    if (sz <= 0) {
        throw runtime_error("Файл изображения пуст: " + filePath);
    }

    if (sz > numeric_limits<int>::max()) {
        throw runtime_error("Размер файла изображения превышает допустимый предел.");
    }

    in.seekg(0, ios::beg);

    vector<uint8_t> raw(static_cast<size_t>(sz));

    in.read(reinterpret_cast<char*>(raw.data()), static_cast<streamsize>(sz));

    if (!in || in.gcount() != static_cast<streamsize>(sz)) {
        throw runtime_error("Не удалось полностью прочитать изображение: " + filePath);
    }

    int w = 0;
    int h = 0;
    int ch = 0;

    unsigned char* decoded = stbi_load_from_memory(raw.data(), static_cast<int>(raw.size()), &w, &h, &ch, 3);

    if (decoded == nullptr) {
        throw runtime_error("Ошибка декодирования PNG/BMP: " + filePath);
    }

    if (w <= 0 || h <= 0) {
        stbi_image_free(decoded);

        throw runtime_error("Некорректные размеры изображения: " + filePath);
    }

    uint64_t total = static_cast<uint64_t>(w) * static_cast<uint64_t>(h) * 3u;

    if (total > numeric_limits<size_t>::max()) {
        stbi_image_free(decoded);

        throw runtime_error("Слишком большой размер изображения.");
    }

    Image img;

    img.width = w;
    img.height = h;

    img.pixels.assign(decoded, decoded + static_cast<size_t>(total));

    stbi_image_free(decoded);

    return img;
}

//Сохранение PNG/BMP
void SaveImageRgb(const string& filePath, const Image& img) {
    CheckImagePath(filePath);

    if (img.IsEmpty()) {
        throw runtime_error("Невозможно сохранить пустое изображение.");
    }

    ValidateImage(img);

    if (img.width > numeric_limits<int>::max() / 3) {
        throw runtime_error("Ширина изображения слишком велика для сохранения.");
    }

    ofstream out(filePath, ios::binary | ios::trunc);

    if (!out.is_open()) {
        throw runtime_error("Не удалось открыть файл для записи изображения: " + filePath);
    }

    string ext = filePath.substr(filePath.size() - 4);

    for (size_t i = 0; i < ext.size(); i++) {
        if (ext[i] >= 'A' && ext[i] <= 'Z') {
            ext[i] = static_cast<char>(ext[i] - 'A' + 'a');
        }
    }

    int ok = 0;

    if (ext == ".png") {
        ok = stbi_write_png_to_func(WriteStreamCallback, &out, img.width, img.height, 3, img.pixels.data(), img.width * 3);
    } else {
        ok = stbi_write_bmp_to_func(WriteStreamCallback, &out, img.width, img.height, 3, img.pixels.data());
    }

    out.flush();

    if (!ok || !out.good()) {
        throw runtime_error("Ошибка записи PNG/BMP: " + filePath);
    }
}

//Генерация тестового изображения
Image GenerateTestCover(int width, int height) {
    if (width <= 0 || height <= 0) {
        throw runtime_error("Размеры тестового изображения должны быть положительными.");
    }

    uint64_t total = static_cast<uint64_t>(width) * static_cast<uint64_t>(height) * 3u;

    if (total > numeric_limits<size_t>::max()) {
        throw runtime_error("Слишком большой размер тестового изображения.");
    }

    Image img;

    img.width = width;
    img.height = height;

    img.pixels.resize(static_cast<size_t>(total));

    for (int y = 0; y < height; y++) {
        double ny = static_cast<double>(y) / height;

        for (int x = 0; x < width; x++) {
            double nx = static_cast<double>(x) / width;

            double w1 = 28.0 * sin(nx * 12.56637 + ny * 6.28318);

            double w2 = 22.0 * cos(nx * 18.84955 - ny * 15.70796);

            double rad = 30.0 * sin(hypot(nx - 0.5, ny - 0.5) * 20.0);

            auto clampByte = [](double v) -> uint8_t {
                int iv = static_cast<int>(lround(v));

                if (iv < 8) {
                    iv = 8;
                }

                if (iv > 247) {
                    iv = 247;
                }

                return static_cast<uint8_t>(iv);
            };

            size_t idx = (static_cast<size_t>(y) * static_cast<size_t>(width) + static_cast<size_t>(x)) * 3u;

            img.pixels[idx] = clampByte(45.0 + 150.0 * nx + 0.6 * w1 + 0.4 * rad);

            img.pixels[idx + 1] = clampByte(40.0 + 145.0 * ny + 0.6 * w2 - 0.3 * w1);

            img.pixels[idx + 2] = clampByte(60.0 + 130.0 * (1.0 - 0.5 * (nx + ny)) + 0.5 * (w1 - w2));
        }
    }

    return img;
}

//Карта различий между исходным и стегоконтейнером
Image MakeDifferenceMap(const Image& orig, const Image& stego, int scale) {
    ValidateImage(orig);
    ValidateImage(stego);

    if (orig.width != stego.width || orig.height != stego.height) {
        throw runtime_error("Размеры изображений не совпадают.");
    }

    if (scale < 0) {
        throw runtime_error("Масштаб карты различий не может быть отрицательным.");
    }

    Image diff;

    diff.width = orig.width;
    diff.height = orig.height;

    diff.pixels.resize(orig.pixels.size());

    for (size_t i = 0; i < orig.pixels.size(); i++) {
        int d = abs(static_cast<int>(orig.pixels[i]) - static_cast<int>(stego.pixels[i]));

        d *= scale;

        if (d > 255) {
            d = 255;
        }

        diff.pixels[i] = static_cast<uint8_t>(d);
    }

    return diff;
}

//Формирование плоскости младших битов
Image MakeLsbPlane(const Image& img) {
    ValidateImage(img);

    Image plane;

    plane.width = img.width;
    plane.height = img.height;

    plane.pixels.resize(img.pixels.size());

    for (size_t i = 0; i < img.pixels.size(); i++) {
        if ((img.pixels[i] & 1u) != 0) {
            plane.pixels[i] = 255u;
        } else {
            plane.pixels[i] = 0u;
        }
    }

    return plane;
}

//Расчёт ёмкости контейнера
uint32_t CalcCapacityBytes(const Image& img, uint8_t bitsPerChannel) {
    if (img.IsEmpty() || bitsPerChannel < 1 || bitsPerChannel > 4) {
        return 0;
    }

    if (img.pixels.size() > numeric_limits<uint64_t>::max() / bitsPerChannel) {
        return 0;
    }

    uint64_t totalBytes = (static_cast<uint64_t>(img.pixels.size()) * bitsPerChannel) / 8u;

    if (totalBytes <= HEADER_BYTES) {
        return 0;
    }

    uint64_t capacity = totalBytes - HEADER_BYTES;

    if (capacity > numeric_limits<uint32_t>::max()) {
        return numeric_limits<uint32_t>::max();
    }

    return static_cast<uint32_t>(capacity);
}

//Расчёт CRC-32
uint32_t CalcCrc32(const vector<uint8_t>& data) {
    uint32_t crc = 0xFFFFFFFFu;

    for (size_t i = 0; i < data.size(); i++) {
        crc ^= data[i];

        for (int b = 0; b < 8; b++) {
            if ((crc & 1u) != 0) {
                crc = (crc >> 1) ^ 0xEDB88320u;
            } else {
                crc >>= 1;
            }
        }
    }

    return ~crc;
}

//LSB-R последовательный
Image LsbReplaceSeq::Embed(const Image& cover, const string& message, uint8_t bitsPerChannel, const string&) const {
    return EmbedReplaceCommon(cover, message, METHOD_LSBR_SEQ, bitsPerChannel, false, "");
}

string LsbReplaceSeq::Extract(const Image& stego, uint8_t bitsPerChannel, const string&) const {
    return ExtractCommon(stego, bitsPerChannel, false, "");
}

//LSB-R с псевдослучайным порядком
Image LsbReplacePrng::Embed(const Image& cover, const string& message, uint8_t bitsPerChannel, const string& key) const {
    if (key.empty()) {
        throw runtime_error("Для метода LSB-R (PRNG) необходимо указать ключ.");
    }

    return EmbedReplaceCommon(cover, message, METHOD_LSBR_PRNG, bitsPerChannel, true, key);
}

string LsbReplacePrng::Extract(const Image& stego, uint8_t bitsPerChannel, const string& key) const {
    if (key.empty()) {
        throw runtime_error("Для метода LSB-R (PRNG) необходимо указать ключ.");
    }

    return ExtractCommon(stego, bitsPerChannel, true, key);
}

//LSB-M (+1/-1)
Image LsbMatchingPm1::Embed(const Image& cover, const string& message, uint8_t bitsPerChannel, const string& key) const {
    if (cover.IsEmpty()) {
        throw runtime_error("Исходное изображение не загружено.");
    }

    ValidateImage(cover);

    if (message.empty()) {
        throw runtime_error("Секретное сообщение не может быть пустым.");
    }

    if (bitsPerChannel != 1) {
        throw runtime_error("Метод LSB-M (+1/-1) работает только с 1 битом на канал.");
    }

    if (message.size() > CalcCapacityBytes(cover, 1)) {
        throw runtime_error("Сообщение превышает ёмкость контейнера.");
    }

    vector<uint8_t> bits = BuildPacketBits(METHOD_LSBM_PM1, 1, message);

    vector<size_t> order = MakeOrder(cover.pixels.size(), !key.empty(), key);

    mt19937_64 pmRng(KeyToSeed(key + "::LSB_M_PM1"));

    Image stego = cover;

    for (size_t i = 0; i < bits.size(); i++) {
        uint8_t& px = stego.pixels[order[i]];

        if ((px & 1u) != bits[i]) {
            if (px == 0) {
                px = 1;
            } else if (px == 255) {
                px = 254;
            } else {
                if ((pmRng() & 1u) != 0) {
                    px = static_cast<uint8_t>(px + 1);
                } else {
                    px = static_cast<uint8_t>(px - 1);
                }
            }
        }
    }

    return stego;
}

string LsbMatchingPm1::Extract(const Image& stego, uint8_t bitsPerChannel, const string& key) const {
    if (bitsPerChannel != 1) {
        throw runtime_error("Метод LSB-M (+1/-1) работает только с 1 битом на канал.");
    }

    return ExtractCommon(stego, 1, !key.empty(), key);
}

//Создание объекта выбранного метода
unique_ptr<LsbCoder> CreateLsbCoder(uint8_t method) {
    if (method == METHOD_LSBR_SEQ) {
        return make_unique<LsbReplaceSeq>();
    }

    if (method == METHOD_LSBR_PRNG) {
        return make_unique<LsbReplacePrng>();
    }

    if (method == METHOD_LSBM_PM1) {
        return make_unique<LsbMatchingPm1>();
    }

    throw runtime_error(
        "Неизвестный метод LSB (допустимы 1, 2 или 3)."
    );
}