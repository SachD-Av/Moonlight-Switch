// clang rejects vshlq_n/vshrq_n with a non-literal shift inside an inline
// helper (GCC folds it after inlining). Host-test only: same operation
// expressed with the variable-shift intrinsic.
#include <arm_neon.h>
#if defined(__clang__)
#undef vshlq_n_u32
#undef vshrq_n_u32
#define vshlq_n_u32(x, n) vshlq_u32((x), vdupq_n_s32((int)(n)))
#define vshrq_n_u32(x, n) vshlq_u32((x), vdupq_n_s32(-(int)(n)))
#endif
