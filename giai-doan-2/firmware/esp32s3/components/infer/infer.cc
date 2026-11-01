#include "infer.h"

#include <cmath>
#include <new>

#include "tensorflow/lite/micro/micro_interpreter.h"
#include "tensorflow/lite/micro/micro_mutable_op_resolver.h"
#include "tensorflow/lite/schema/schema_generated.h"

namespace {

constexpr size_t kArena[INFER_SLOTS] = {16 * 1024, 8 * 1024};  // measured: 3.2 KB and < 2 KB; headroom for growth
constexpr int kMaxFeatures = 1024;
alignas(16) uint8_t arena_ae[kArena[INFER_AE]];
alignas(16) uint8_t arena_clf[kArena[INFER_CLF]];
uint8_t *const arenas[INFER_SLOTS] = {arena_ae, arena_clf};

struct Slot {
    alignas(tflite::MicroInterpreter) uint8_t mem[sizeof(tflite::MicroInterpreter)];
    tflite::MicroInterpreter *interp = nullptr;
    int n_in = 0, n_out = 0;
};
Slot slots[INFER_SLOTS];

tflite::MicroMutableOpResolver<5> &resolver()
{
    static tflite::MicroMutableOpResolver<5> r;
    static bool ready = false;
    if (!ready) {
        r.AddFullyConnected();
        r.AddRelu();
        r.AddSoftmax();
        r.AddQuantize();
        r.AddDequantize();
        ready = true;
    }
    return r;
}

bool valid(int slot) { return slot >= 0 && slot < INFER_SLOTS; }

// Quantise x into the input tensor, run, return the output tensor (nullptr on failure).
const TfLiteTensor *run(Slot &s, const float *x)
{
    if (!s.interp)
        return nullptr;
    TfLiteTensor *in = s.interp->input(0);
    const float scale = in->params.scale;
    const int zero = in->params.zero_point;
    for (int i = 0; i < s.n_in; i++) {
        long q = lroundf(x[i] / scale) + zero;
        in->data.int8[i] = (int8_t)(q < -128 ? -128 : q > 127 ? 127 : q);
    }
    return s.interp->Invoke() == kTfLiteOk ? s.interp->output(0) : nullptr;
}

float dequant(const TfLiteTensor *t, int i) { return (float)(t->data.int8[i] - t->params.zero_point) * t->params.scale; }

}  // namespace

extern "C" void infer_unload(int slot)
{
    if (valid(slot) && slots[slot].interp) {
        slots[slot].interp->~MicroInterpreter();
        slots[slot].interp = nullptr;
    }
}

extern "C" int infer_load(int slot, const uint8_t *model, size_t len, int n_in, int n_out)
{
    if (!valid(slot))
        return -1;
    infer_unload(slot);
    if (n_in <= 0 || n_in > kMaxFeatures || n_out <= 0 || n_out > kMaxFeatures)
        return -1;
    flatbuffers::Verifier verifier(model, len);
    if (!tflite::VerifyModelBuffer(verifier))
        return -2;  // not a well-formed .tflite
    const tflite::Model *m = tflite::GetModel(model);
    if (m->version() != TFLITE_SCHEMA_VERSION)
        return -3;
    Slot &s = slots[slot];
    s.interp = new (s.mem) tflite::MicroInterpreter(m, resolver(), arenas[slot], kArena[slot]);
    if (s.interp->AllocateTensors() != kTfLiteOk) {
        infer_unload(slot);
        return -4;  // unsupported op or arena too small
    }
    TfLiteTensor *in = s.interp->input(0), *out = s.interp->output(0);
    if (in->type != kTfLiteInt8 || out->type != kTfLiteInt8 || in->dims->size != 2 || out->dims->size != 2 ||
        in->dims->data[1] != n_in || out->dims->data[1] != n_out) {
        infer_unload(slot);
        return -5;  // model does not match the feature vector / class count
    }
    s.n_in = n_in;
    s.n_out = n_out;
    return 0;
}

extern "C" int infer_score(const float *x, float *score)
{
    Slot &s = slots[INFER_AE];
    const TfLiteTensor *out = run(s, x);
    if (!out)
        return -1;
    float acc = 0;
    for (int i = 0; i < s.n_in; i++) {
        float d = dequant(out, i) - x[i];
        acc += d * d;
    }
    *score = acc / s.n_in;
    return 0;
}

extern "C" int infer_classify(const float *x, int *cls, float *prob)
{
    Slot &s = slots[INFER_CLF];
    const TfLiteTensor *out = run(s, x);
    if (!out)
        return -1;
    int best = 0;
    for (int i = 1; i < s.n_out; i++)
        if (out->data.int8[i] > out->data.int8[best])
            best = i;
    *cls = best;
    *prob = dequant(out, best);
    return 0;
}

extern "C" size_t infer_arena_used(int slot)
{
    return valid(slot) && slots[slot].interp ? slots[slot].interp->arena_used_bytes() : 0;
}

extern "C" int infer_load_package(const package_t *p)
{
    if (infer_load(INFER_AE, p->model, p->model_len, p->n_features, p->n_features))
        return -1;
    infer_unload(INFER_CLF);
    if (p->n_classes && infer_load(INFER_CLF, p->classifier, p->classifier_len, p->n_features, p->n_classes))
        return -2;
    return 0;
}

extern "C" int infer_selftest(const package_t *p, float max_err, float *worst)
{
    static float x[kMaxFeatures];
    *worst = INFINITY;
    if (infer_load_package(p))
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
        int cls;
        float prob;
        if (p->n_classes && (infer_classify(x, &cls, &prob) || cls != (int)p->golden_class[g])) {
            *worst = w;
            return -4;  // classifier disagrees with the PC
        }
    }
    *worst = w;
    return w <= max_err ? 0 : -3;
}
