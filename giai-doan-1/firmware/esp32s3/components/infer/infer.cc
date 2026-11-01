#include "infer.h"

#include <cmath>
#include <new>

#include "tensorflow/lite/micro/micro_interpreter.h"
#include "tensorflow/lite/micro/micro_mutable_op_resolver.h"
#include "tensorflow/lite/schema/schema_generated.h"

namespace {

constexpr size_t kArenaSize = 32 * 1024;  // the int8 autoencoder needs a few KB; headroom for bigger models
constexpr int kMaxFeatures = 1024;
alignas(16) uint8_t arena[kArenaSize];
alignas(tflite::MicroInterpreter) uint8_t interp_mem[sizeof(tflite::MicroInterpreter)];
tflite::MicroInterpreter *interp = nullptr;
int n_feat = 0;

tflite::MicroMutableOpResolver<4> &resolver()
{
    static tflite::MicroMutableOpResolver<4> r;
    static bool ready = false;
    if (!ready) {
        r.AddFullyConnected();
        r.AddRelu();
        r.AddQuantize();
        r.AddDequantize();
        ready = true;
    }
    return r;
}

}  // namespace

extern "C" void infer_unload(void)
{
    if (interp) {
        interp->~MicroInterpreter();
        interp = nullptr;
    }
}

extern "C" int infer_load(const uint8_t *model, size_t len, int n_features)
{
    infer_unload();
    if (n_features <= 0 || n_features > kMaxFeatures)
        return -1;
    flatbuffers::Verifier verifier(model, len);
    if (!tflite::VerifyModelBuffer(verifier))
        return -2;  // not a well-formed .tflite
    const tflite::Model *m = tflite::GetModel(model);
    if (m->version() != TFLITE_SCHEMA_VERSION)
        return -3;
    interp = new (interp_mem) tflite::MicroInterpreter(m, resolver(), arena, kArenaSize);
    if (interp->AllocateTensors() != kTfLiteOk) {
        infer_unload();
        return -4;  // unsupported op or arena too small
    }
    TfLiteTensor *in = interp->input(0), *out = interp->output(0);
    if (in->type != kTfLiteInt8 || out->type != kTfLiteInt8 || in->dims->size != 2 || out->dims->size != 2 ||
        in->dims->data[1] != n_features || out->dims->data[1] != n_features) {
        infer_unload();
        return -5;  // model does not match the feature vector
    }
    n_feat = n_features;
    return 0;
}

extern "C" int infer_score(const float *x, float *score)
{
    if (!interp)
        return -1;
    TfLiteTensor *in = interp->input(0);
    const float s_in = in->params.scale;
    const int z_in = in->params.zero_point;
    for (int i = 0; i < n_feat; i++) {
        long q = lroundf(x[i] / s_in) + z_in;
        in->data.int8[i] = (int8_t)(q < -128 ? -128 : q > 127 ? 127 : q);
    }
    if (interp->Invoke() != kTfLiteOk)
        return -2;
    const TfLiteTensor *out = interp->output(0);
    float acc = 0;
    for (int i = 0; i < n_feat; i++) {
        float y = (float)(out->data.int8[i] - out->params.zero_point) * out->params.scale;
        float d = y - x[i];
        acc += d * d;
    }
    *score = acc / n_feat;
    return 0;
}

extern "C" size_t infer_arena_used(void)
{
    return interp ? interp->arena_used_bytes() : 0;
}

extern "C" int infer_selftest(const package_t *p, float max_err, float *worst)
{
    static float x[kMaxFeatures];
    *worst = INFINITY;
    if (infer_load(p->model, p->model_len, p->n_features))
        return -1;
    float w = 0;
    for (int g = 0; g < p->n_golden; g++) {
        float s;
        package_normalize(p, p->golden_x + (size_t)g * p->n_features, x);
        if (infer_score(x, &s))
            return -2;
        float ref = p->golden_score[g];
        float err = fabsf(s - ref) / fmaxf(fabsf(ref), 1.0f);
        if (std::isnan(err)) {
            *worst = err;
            return -3;
        }
        if (err > w)
            w = err;
    }
    *worst = w;
    return w <= max_err ? 0 : -3;
}
