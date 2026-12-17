#pragma once

#include "stego.h"

#include <cstdint>
#include <string>

using namespace std;

//Метрики визуального качества
struct QualityResult {
    double mse = 0.0;
    double rmse = 0.0;
    double psnr = 100.0;
    double ssim = 1.0;
    int maxDiff = 0;
};

//Метрики статистического стегоанализа
struct AnalysisResult {
    double chiSquareStat = 0.0;
    int chiSquareDf = 1;
    double chiSquarePValue = 0.0;
    double rsEstimate = 0.0;
    uint8_t riskLevel = RISK_LOW;
    string verdict;
};

//Оценка визуального качества (MSE, RMSE, PSNR, SSIM)
QualityResult EvaluateQuality(const Image& original, const Image& stego);

//Стегоанализ изображения (Хи-квадрат и RS-анализ)
AnalysisResult RunSteganalysis(const Image& img);