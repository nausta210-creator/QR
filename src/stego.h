#pragma once

#include "record.h"

#include <cstdint>
#include <memory>
#include <string>
#include <vector>

using namespace std;

//24-битное RGB-изображение (3 байта на пиксель: R, G, B)
struct Image {
    int width = 0;
    int height = 0;
    vector<uint8_t> pixels;

    bool IsEmpty() const {
        return width <= 0 || height <= 0 || pixels.empty();
    }
};

//Загрузка и сохранение PNG / BMP (через stb_image / stb_image_write)
Image LoadImageRgb(const string& filePath);
void SaveImageRgb(const string& filePath, const Image& img);
Image GenerateTestCover(int width, int height);
Image MakeDifferenceMap(const Image& orig, const Image& stego, int scale);
Image MakeLsbPlane(const Image& img);

//Полезная ёмкость контейнера в байтах (минус 13 байт заголовка) и CRC-32
uint32_t CalcCapacityBytes(const Image& img, uint8_t bitsPerChannel);
uint32_t CalcCrc32(const vector<uint8_t>& data);

//Абстрактный базовый класс кодера LSB
class LsbCoder {
public:
    virtual ~LsbCoder() = default;

    virtual uint8_t GetMethodId() const = 0;

    virtual Image Embed(const Image& cover, const string& message, uint8_t bitsPerChannel, const string& key) const = 0;

    virtual string Extract(const Image& stego, uint8_t bitsPerChannel, const string& key) const = 0;
};

//1. Последовательная замена младших бит (LSB-R)
class LsbReplaceSeq : public LsbCoder {
public:
    uint8_t GetMethodId() const override {
        return METHOD_LSBR_SEQ;
    }

    Image Embed(const Image& cover, const string& message, uint8_t bitsPerChannel, const string& key) const override;

    string Extract(const Image& stego, uint8_t bitsPerChannel, const string& key) const override;
};

//2. Псевдослучайная замена по ключу PRNG (LSB-R PRNG)
class LsbReplacePrng : public LsbCoder {
public:
    uint8_t GetMethodId() const override {
        return METHOD_LSBR_PRNG;
    }

    Image Embed(const Image& cover, const string& message, uint8_t bitsPerChannel, const string& key) const override;

    string Extract(const Image& stego, uint8_t bitsPerChannel, const string& key) const override;
};

//3. Метод LSB Matching (+1 / -1)
class LsbMatchingPm1 : public LsbCoder {
public:
    uint8_t GetMethodId() const override {
        return METHOD_LSBM_PM1;
    }

    Image Embed(const Image& cover, const string& message, uint8_t bitsPerChannel, const string& key) const override;

    string Extract(const Image& stego, uint8_t bitsPerChannel, const string& key) const override;
};

//Фабричная функция
unique_ptr<LsbCoder> CreateLsbCoder(uint8_t method);