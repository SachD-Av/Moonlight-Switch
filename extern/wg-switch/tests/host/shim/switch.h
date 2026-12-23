// Minimal libnx stand-in so wg-nx's portable code builds on a desktop host
// (macOS/Linux, arm64) for the protocol tests. Not used on the console.
#ifndef HOST_SWITCH_SHIM_H
#define HOST_SWITCH_SHIM_H
#include <stdint.h>
#include <stdlib.h>
#include <time.h>
#include <unistd.h>

typedef uint64_t u64; typedef uint32_t u32; typedef int64_t s64; typedef int32_t s32;
#define INVALID_HANDLE 0
#define InfoType_ResourceLimit 0
#define LimitableResource_Threads 0

static inline void randomGet(void *buf, size_t len) { arc4random_buf(buf, len); }
static inline void svcSleepThread(int64_t ns) {
    struct timespec ts = { ns / 1000000000LL, ns % 1000000000LL };
    nanosleep(&ts, NULL);
}
static inline uint64_t armGetSystemTick(void) {
    struct timespec ts; clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}
static inline uint64_t armTicksToNs(uint64_t t) { return t; }
static inline int svcGetInfo(uint64_t *out, int a, int b, int c) { (void)a; (void)b; (void)c; *out = 0; return 0; }
static inline int svcGetResourceLimitCurrentValue(int64_t *out, uint64_t h, int w) { (void)h; (void)w; *out = 0; return 0; }
static inline int svcGetResourceLimitLimitValue(int64_t *out, uint64_t h, int w) { (void)h; (void)w; *out = 1000; return 0; }
static inline int svcSetThreadCoreMask(int h, int core, unsigned mask) { (void)h; (void)core; (void)mask; return 0; }
#endif
