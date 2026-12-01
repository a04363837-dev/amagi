// Runs the official aserti3-2d test vectors (BCH params: 600 s, half-life 172800 s, powLimit 2^224-1) through AMAGI's CalculateASERT.
#include <pow_asert.h>
#include <cstdio>
#include <cstring>
int main() {
    arith_uint256 lim = (arith_uint256(1) << 224) - 1;
    char name[256]; unsigned long long rb, rt, ah, t, h, exp; int n = 0, bad = 0;
    while (scanf("%255s %llu %llu %llu %llu %llu %llu", name, &rb, &rt, &ah, &t, &h, &exp) == 7) {
        // Only differences matter; pass the anchor as height 0 / time 0 so run10 (heights above INT64_MAX) fits.
        const int64_t hd = int64_t(h - ah), td = int64_t(t - rt);
        uint32_t got = CalculateASERT(uint32_t(rb), 0, 0, td, hd, 600, 172800, lim);
        ++n; if (got != exp) { ++bad; printf("FAIL %s h=%llu got %08x want %08llx\n", name, h, got, exp); }
    }
    printf("vectors: %d  failures: %d\n", n, bad);
    return bad != 0;
}
