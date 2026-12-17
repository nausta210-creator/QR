#include "analysis.h"

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <stdexcept>
#include <vector>

using namespace std;

//Вычисление SSIM по яркости Y в неперекрывающихся окнах 8x8
static double CalcSsim(const Image& a, const Image& b) {
    int w = a.width;
    int h = a.height;

    size_t nPx = static_cast<size_t>(w) * h;

    vector<double> lumA(nPx);
    vector<double> lumB(nPx);

    for (size_t i = 0; i < nPx; i++) {
        lumA[i] = 0.299 * a.pixels[i * 3] + 0.587 * a.pixels[i * 3 + 1] + 0.114 * a.pixels[i * 3 + 2];
        lumB[i] = 0.299 * b.pixels[i * 3] + 0.587 * b.pixels[i * 3 + 1] + 0.114 * b.pixels[i * 3 + 2];
    }

    const double C1 = 6.5025;
    const double C2 = 58.5225;

    int block = min(w, h);

    if (w >= 8 && h >= 8) {
        block = 8;
    }

    double sumSsim = 0.0;
    int windows = 0;

    for (int y = 0; y + block <= h; y += block) {
        for (int x = 0; x + block <= w; x += block) {
            int n = block * block;

            double muA = 0.0;
            double muB = 0.0;

            for (int dy = 0; dy < block; dy++) {
                for (int dx = 0; dx < block; dx++) {
                    size_t idx = static_cast<size_t>(y + dy) * w + (x + dx);

                    muA += lumA[idx];
                    muB += lumB[idx];
                }
            }

            muA /= n;
            muB /= n;

            double varA = 0.0;
            double varB = 0.0;
            double covAB = 0.0;

            for (int dy = 0; dy < block; dy++) {
                for (int dx = 0; dx < block; dx++) {
                    size_t idx = static_cast<size_t>(y + dy) * w + (x + dx);

                    double da = lumA[idx] - muA;
                    double db = lumB[idx] - muB;

                    varA += da * da;
                    varB += db * db;
                    covAB += da * db;
                }
            }

            double d = 1.0;

            if (n > 1) {
                d = static_cast<double>(n - 1);
            }

            varA /= d;
            varB /= d;
            covAB /= d;

            double num = (2.0 * muA * muB + C1) * (2.0 * covAB + C2);
            double den = (muA * muA + muB * muB + C1) * (varA + varB + C2);

            if (den > 0.0) {
                sumSsim += num / den;
            } else {
                sumSsim += 1.0;
            }

            windows++;
        }
    }

    if (windows == 0) {
        return 1.0;
    }

    double res = sumSsim / windows;

    if (res > 1.0) {
        res = 1.0;
    }

    if (res < -1.0) {
        res = -1.0;
    }

    return res;
}

//Верхняя регуляризованная неполная гамма-функция Q(a, x) для вычисления p-value критерия хи-квадрат
static double GammaQ(double a, double x) {
    if (a <= 0.0) {
        return 0.0;
    }

    if (x <= 0.0) {
        return 1.0;
    }

    double gln = lgamma(a);

    if (x < a + 1.0) {
        double ap = a;
        double sum = 1.0 / a;
        double del = sum;

        for (int n = 1; n <= 300; n++) {
            ap += 1.0;
            del *= x / ap;
            sum += del;

            if (fabs(del) < fabs(sum) * 1e-12) {
                break;
            }
        }

        double p = sum * exp(-x + a * log(x) - gln);
        double q = 1.0 - p;

        if (q < 0.0) {
            return 0.0;
        }

        if (q > 1.0) {
            return 1.0;
        }

        return q;
    }

    const double FPMIN = 1e-300;

    double b = x + 1.0 - a;
    double c = 1.0 / FPMIN;
    double d = 1.0 / b;
    double h = d;

    for (int i = 1; i <= 300; i++) {
        double an = -static_cast<double>(i) * (i - a);

        b += 2.0;
        d = an * d + b;

        if (fabs(d) < FPMIN) {
            d = FPMIN;
        }

        c = b + an / c;

        if (fabs(c) < FPMIN) {
            c = FPMIN;
        }

        d = 1.0 / d;

        double del = d * c;
        h *= del;

        if (fabs(del - 1.0) < 1e-12) {
            break;
        }
    }

    double q = exp(-x + a * log(x) - gln) * h;

    if (q < 0.0) {
        return 0.0;
    }

    if (q > 1.0) {
        return 1.0;
    }

    return q;
}

//Расчёт критерия хи-квадрат
static void ChiSquareWindow(const vector<uint8_t>& px, size_t count, double& outChi2, int& outDf, double& outP ) {
    uint64_t hist[256] = {};

    for (size_t i = 0; i < count; i++) {
        hist[px[i]]++;
    }

    double chi2 = 0.0;
    int pairs = 0;

    for (int k = 0; k < 128; k++) {
        double y0 = static_cast<double>(hist[2 * k]);
        double y1 = static_cast<double>(hist[2 * k + 1]);

        double expected = 0.5 * (y0 + y1);

        if (expected >= 5.0) {
            double diff = y0 - expected;

            chi2 += (diff * diff) / expected;
            pairs++;
        }
    }

    outChi2 = chi2;

    if (pairs > 1) {
        outDf = pairs - 1;
        outP = GammaQ(0.5 * outDf, 0.5 * chi2);
    } else {
        outDf = 1;
        outP = 0.0;
    }
}

//Инверсия младшего бита
static int FlipF1(int x) {
    return x ^ 1;
}

//Инверсия по правилу M-1
static int FlipFm1(int x) {
    if (x == 0) {
        return -1;
    }

    if (x == 255) {
        return 256;
    }

    if (x % 2 == 0) {
        return x - 1;
    }

    return x + 1;
}

//Функция гладкости группы из четырёх пикселей
static int GroupSmoothness(const int g[4]) {
    return abs(g[1] - g[0]) + abs(g[2] - g[1]) + abs(g[3] - g[2]);
}

//Подсчёт групп R и S для RS-анализа
static void CountRsGroups(const Image& img, int ch, bool invertLsb, double& rm, double& sm, double& rmm, double& smm) {
    const int maskPos[4] = {0, 1, 1, 0};
    const int maskNeg[4] = {0, -1, -1, 0};

    long long rPos = 0;
    long long sPos = 0;
    long long rNeg = 0;
    long long sNeg = 0;
    long long total = 0;

    for (int y = 0; y < img.height; y++) {
        for (int x = 0; x + 4 <= img.width; x += 4) {
            int g[4];
            int gPos[4];
            int gNeg[4];

            for (int k = 0; k < 4; k++) {
                size_t idx = (static_cast<size_t>(y) * img.width + x + k) * 3u + ch;

                int v = img.pixels[idx];

                if (invertLsb) {
                    v = FlipF1(v);
                }

                g[k] = v;

                if (maskPos[k] == 1) {
                    gPos[k] = FlipF1(v);
                } else {
                    gPos[k] = v;
                }

                if (maskNeg[k] == -1) {
                    gNeg[k] = FlipFm1(v);
                } else {
                    gNeg[k] = v;
                }
            }

            int f0 = GroupSmoothness(g);
            int fP = GroupSmoothness(gPos);
            int fN = GroupSmoothness(gNeg);

            if (fP > f0) {
                rPos++;
            } else if (fP < f0) {
                sPos++;
            }

            if (fN > f0) {
                rNeg++;
            } else if (fN < f0) {
                sNeg++;
            }

            total++;
        }
    }

    if (total == 0) {
        rm = 0.0;
        sm = 0.0;
        rmm = 0.0;
        smm = 0.0;
        return;
    }

    rm = static_cast<double>(rPos) / total;
    sm = static_cast<double>(sPos) / total;
    rmm = static_cast<double>(rNeg) / total;
    smm = static_cast<double>(sNeg) / total;
}

//Оценка доли скрытых данных по RS-анализу
static double CalcRsEstimate(const Image& img) {
    if (img.width < 4) {
        return 0.0;
    }

    double sumEst = 0.0;
    int valid = 0;

    for (int ch = 0; ch < 3; ch++) {
        double rm;
        double sm;
        double rmm;
        double smm;

        double rm1;
        double sm1;
        double rmm1;
        double smm1;

        CountRsGroups(img, ch, false, rm, sm, rmm, smm);
        CountRsGroups(img, ch, true, rm1, sm1, rmm1, smm1);

        double d0 = rm - sm;
        double d1 = rm1 - sm1;

        double dm0 = rmm - smm;
        double dm1 = rmm1 - smm1;

        double A = 2.0 * (d1 + d0);
        double B = dm0 - dm1 - d1 - 3.0 * d0;
        double C = d0 - dm0;

        double z = 0.0;

        if (fabs(A) < 1e-12) {
            if (fabs(B) > 1e-12) {
                z = -C / B;
            }
        } else {
            double disc = B * B - 4.0 * A * C;

            if (disc >= 0.0) {
                double z1 = (-B + sqrt(disc)) / (2.0 * A);
                double z2 = (-B - sqrt(disc)) / (2.0 * A);

                if (fabs(z1) < fabs(z2)) {
                    z = z1;
                } else {
                    z = z2;
                }
            }
        }

        if (fabs(z - 0.5) > 1e-9) {
            double p = z / (z - 0.5);

            if (isfinite(p)) {
                if (p < 0.0) {
                    p = 0.0;
                }

                if (p > 1.0) {
                    p = 1.0;
                }

                sumEst += p;
                valid++;
            }
        }
    }

    if (valid > 0) {
        return sumEst / valid;
    }

    return 0.0;
}

//Оценка визуального качества изображения
QualityResult EvaluateQuality(const Image& original, const Image& stego) {
    if (original.IsEmpty() || stego.IsEmpty() || original.width != stego.width || original.height != stego.height || original.pixels.size() != stego.pixels.size()) {
        throw runtime_error(
            "Невозможно оценить качество: изображения пусты или разного размера."
        );
    }

    double sumSq = 0.0;
    int maxDiff = 0;

    for (size_t i = 0; i < original.pixels.size(); i++) {
        int d = abs(static_cast<int>(original.pixels[i]) - static_cast<int>(stego.pixels[i]));
        if (d > maxDiff) {
            maxDiff = d;
        }
        double dd = static_cast<double>(d); 
        sumSq += dd * dd;
    }

    QualityResult q;

    q.maxDiff = maxDiff;
    q.mse = sumSq / static_cast<double>(original.pixels.size());
    q.rmse = sqrt(q.mse);

    if (q.mse <= 1e-12) {
        q.psnr = 100.0;
    } else {
        q.psnr = 10.0 * log10((255.0 * 255.0) / q.mse);

        if (q.psnr > 100.0) {
            q.psnr = 100.0;
        }
    }

    q.ssim = CalcSsim(original, stego);

    return q;
}

//Стегоанализ изображения
AnalysisResult RunSteganalysis(const Image& img) {
    if (img.IsEmpty()) {
        throw runtime_error(
            "Невозможно провести стегоанализ пустого изображения."
        );
    }

    const double windows[4] = {
        0.10,
        0.25,
        0.50,
        1.00
    };

    AnalysisResult res;
    double bestP = -1.0;

    for (int i = 0; i < 4; i++) {
        size_t cnt = static_cast<size_t>(img.pixels.size() * windows[i]);

        if (cnt < 512) {
            cnt = min<size_t>(512, img.pixels.size());
        }

        double chi2 = 0.0;
        double pVal = 0.0;
        int df = 1;

        ChiSquareWindow(
            img.pixels,
            cnt,
            chi2,
            df,
            pVal
        );

        if (pVal > bestP) {
            bestP = pVal;

            res.chiSquareStat = chi2;
            res.chiSquareDf = df;
            res.chiSquarePValue = pVal;
        }
    }

    res.rsEstimate = CalcRsEstimate(img);

    if (res.chiSquarePValue >= 0.90 || res.rsEstimate >= 0.35) {
        res.riskLevel = RISK_HIGH;
        res.verdict =
            "Высокий риск: обнаружены статистические следы LSB-встраивания.";
    } else if (res.chiSquarePValue >= 0.50 || res.rsEstimate >= 0.15) {
        res.riskLevel = RISK_MEDIUM;
        res.verdict =
            "Средний риск: заметны умеренные статистические отклонения.";
    } else {
        res.riskLevel = RISK_LOW;
        res.verdict =
            "Низкий риск: статистические аномалии не превышают порог.";
    }

    return res;
}