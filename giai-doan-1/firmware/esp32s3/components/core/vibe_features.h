/* Vibration features, version 1. ml/features.py implements the same spec; test/host checks they match. */
#pragma once

#define FEAT_N 1024        /* samples per window per axis (3200 Hz -> 0.32 s) */
#define FEAT_HOP 512       /* 50% overlap */
#define FEAT_AXES 3
#define FEAT_BANDS 32      /* FFT bins 1..512 split into 32 bands of 16 */
#define FEAT_PER_AXIS (FEAT_BANDS + 3)  /* + rms, kurtosis, peak */
#define FEAT_COUNT (FEAT_AXES * FEAT_PER_AXIS)
#define FEAT_VERSION 1

void features_init(void);

/* x: acceleration in g. Not reentrant (static FFT buffers): call from one task only. */
void features_compute(const float x[FEAT_AXES][FEAT_N], float out[FEAT_COUNT]);
