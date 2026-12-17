#pragma once

#include <cstdint>
#include <string>

using namespace std;

//Методы LSB-встраивания
const uint8_t METHOD_LSBR_SEQ = 1;  //LSB-R последовательный
const uint8_t METHOD_LSBR_PRNG = 2; //LSB-R псевдослучайный по ключу
const uint8_t METHOD_LSBM_PM1 = 3;  //LSB-M (+1/-1)

//Уровни риска обнаружения
const uint8_t RISK_LOW = 0;
const uint8_t RISK_MEDIUM = 1;
const uint8_t RISK_HIGH = 2;

//Структура записи в памяти
//На диск поля записываются явно в формате 403 байта
struct StegoRecord {
    uint32_t id;                //Уникальный ключ поиска (> 0)
    char containerName[64];     //Имя стегоконтейнера
    char sourceImage[128];      //Имя исходного файла (PNG/BMP)
    char stegoImage[128];       //Имя файла со встроенным сообщением
    uint8_t method;             //1...3
    uint8_t bitsPerChannel;     //1...4 бит на канал
    uint32_t payloadBytes;      //Размер встроенных данных (байт)
    uint32_t capacityBytes;     //Максимальная ёмкость контейнера (байт)
    double fillRatio;           //Степень заполнения [0...1]
    double mse;                 //Среднеквадратичная ошибка
    double psnr;                //Пиковое отношение сигнал/шум (дБ)
    double ssim;                //Индекс структурного сходства
    double chiSquarePValue;     //p-value Хи-квадрат атаки
    double rsEstimate;          //Оценка заполнения по RS-анализу
    uint8_t riskLevel;          //0 = Низкий, 1 = Средний, 2 = Высокий
    char timestamp[20];         //Дата и время "YYYY-MM-DD HH:MM:SS"
};

//Создание пустой записи с начальными значениями
StegoRecord CreateEmptyRecord();

//Безопасное копирование строки в фиксированный буфер
void CopyText(char* dest, int maxSize, const string& text);

//Проверка корректности всех полей записи
void ValidateRecord(const StegoRecord& rec);

//Проверка безопасного пути к файлу
void CheckSafeDataPath(const string& path);
void CheckImagePath(const string& path);

//Условие отбора во второй файл
bool IsReliableContainer(const StegoRecord& rec);

//Вспомогательные строковые функции
string MethodToString(uint8_t method);
string RiskToString(uint8_t risk);
string CurrentDateTime();
string Trim(const string& s);