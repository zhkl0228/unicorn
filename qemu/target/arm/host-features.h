/*
 * Unidbg: the extensions of an arm64 host.
 */
#ifndef TARGET_ARM_HOST_FEATURES_H
#define TARGET_ARM_HOST_FEATURES_H

#if defined(__aarch64__) && (defined(__APPLE__) || defined(__linux__))

#define HOST_HAS_FEATURES

/* The bits of AT_HWCAP of Linux */
enum {
    HOST_AES = 1 << 3,
    HOST_PMULL = 1 << 4,
    HOST_SHA1 = 1 << 5,
    HOST_SHA256 = 1 << 6,
    HOST_CRC32 = 1 << 7,
    HOST_FP16 = 1 << 9 | 1 << 10,
    HOST_RDM = 1 << 12,
    HOST_FCMA = 1 << 14,
    HOST_SHA3 = 1 << 17,
    HOST_DP = 1 << 20,
    HOST_SHA512 = 1 << 21,
    HOST_FHM = 1 << 23,
};

/* Whether it has all of them */
static inline bool host_has(uint32_t features)
{
#ifdef __APPLE__
    return true; /* as each processor of Apple since the M1 */
#else
    static uint64_t hwcap;

    if (hwcap == 0) {
        hwcap = qemu_getauxval(16 /* AT_HWCAP */);
    }
    return (hwcap & features) == features;
#endif
}

#endif

#endif
