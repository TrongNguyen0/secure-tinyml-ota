#include "vibe_features.h"

#include <math.h>

#ifndef M_PI
#define M_PI 3.14159265358979323846
#endif

static float tw_re[FEAT_N / 2], tw_im[FEAT_N / 2], hann[FEAT_N];
static float re[FEAT_N], im[FEAT_N];

void features_init(void)
{
    for (int i = 0; i < FEAT_N / 2; i++) {
        double a = -2.0 * M_PI * i / FEAT_N;
        tw_re[i] = (float)cos(a);
        tw_im[i] = (float)sin(a);
    }
    for (int i = 0; i < FEAT_N; i++)  /* periodic Hann, same as scipy.signal.get_window("hann") */
        hann[i] = (float)(0.5 - 0.5 * cos(2.0 * M_PI * i / FEAT_N));
}

/* In-place iterative radix-2 FFT on re/im. */
static void fft(void)
{
    for (int i = 1, j = 0; i < FEAT_N; i++) {
        int bit = FEAT_N >> 1;
        for (; j & bit; bit >>= 1)
            j ^= bit;
        j ^= bit;
        if (i < j) {
            float t = re[i]; re[i] = re[j]; re[j] = t;
            t = im[i]; im[i] = im[j]; im[j] = t;
        }
    }
    for (int len = 2; len <= FEAT_N; len <<= 1) {
        int half = len / 2, step = FEAT_N / len;
        for (int i = 0; i < FEAT_N; i += len) {
            for (int k = 0; k < half; k++) {
                float wr = tw_re[k * step], wi = tw_im[k * step];
                int a = i + k, b = a + half;
                float xr = re[b] * wr - im[b] * wi;
                float xi = re[b] * wi + im[b] * wr;
                re[b] = re[a] - xr;
                im[b] = im[a] - xi;
                re[a] += xr;
                im[a] += xi;
            }
        }
    }
}

void features_compute(const float x[FEAT_AXES][FEAT_N], float out[FEAT_COUNT])
{
    for (int ax = 0; ax < FEAT_AXES; ax++) {
        const float *s = x[ax];
        float *o = out + ax * FEAT_PER_AXIS;

        double sum = 0;
        for (int n = 0; n < FEAT_N; n++)
            sum += s[n];
        double mean = sum / FEAT_N;

        double s2 = 0, s4 = 0, peak = 0;
        for (int n = 0; n < FEAT_N; n++) {
            double d = s[n] - mean;
            s2 += d * d;
            s4 += d * d * d * d;
            if (fabs(d) > peak)
                peak = fabs(d);
            re[n] = (float)d * hann[n];
            im[n] = 0;
        }
        fft();

        for (int b = 0; b < FEAT_BANDS; b++) {
            double e = 0;
            for (int k = 1 + 16 * b; k <= 16 + 16 * b; k++)
                e += (double)re[k] * re[k] + (double)im[k] * im[k];
            o[b] = (float)log10(e / FEAT_N + 1e-12);
        }
        double m2 = s2 / FEAT_N;
        o[FEAT_BANDS] = (float)sqrt(m2);
        o[FEAT_BANDS + 1] = (float)(s4 / FEAT_N / (m2 * m2 + 1e-12));
        o[FEAT_BANDS + 2] = (float)peak;
    }
}
