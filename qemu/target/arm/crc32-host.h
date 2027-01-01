/*
 * Unidbg: the CRC32 instructions of the host. The allocator of Android has a
 * checksum in the header of each block, so they run for each malloc and free.
 */
#ifndef TARGET_ARM_CRC32_HOST_H
#define TARGET_ARM_CRC32_HOST_H

#if defined(__aarch64__) && (defined(__APPLE__) || defined(__linux__))

static inline bool host_has_crc32(bool castagnoli)
{
#ifdef __APPLE__
    return true;
#else
    static int has = -1;

    if (has == -1) {
        has = (qemu_getauxval(16 /* AT_HWCAP */) >> 7 /* HWCAP_CRC32 */) & 1;
    }
    return has;
#endif
}

#define HOST_CRC32(insn, width) __asm__(".arch_extension crc\n\t" insn " %w0, %w0, %" width "1" : "+r"(crc) : "r"(val))

static inline uint32_t host_crc32(uint32_t crc, uint64_t val, uint32_t bytes, bool castagnoli)
{
    switch (bytes | castagnoli << 4) {
    case 1:
        HOST_CRC32("crc32b", "w");
        break;
    case 2:
        HOST_CRC32("crc32h", "w");
        break;
    case 4:
        HOST_CRC32("crc32w", "w");
        break;
    case 8:
        HOST_CRC32("crc32x", "x");
        break;
    case 1 | 1 << 4:
        HOST_CRC32("crc32cb", "w");
        break;
    case 2 | 1 << 4:
        HOST_CRC32("crc32ch", "w");
        break;
    case 4 | 1 << 4:
        HOST_CRC32("crc32cw", "w");
        break;
    default:
        HOST_CRC32("crc32cx", "x");
        break;
    }
    return crc;
}

#elif defined(__x86_64__) && defined(__GNUC__)

#include <cpuid.h>

/* SSE 4.2 has the polynomial of Castagnoli only */
static inline bool host_has_crc32(bool castagnoli)
{
    static int has = -1;

    if (has == -1) {
        unsigned a, b, c, d;

        has = __get_cpuid(1, &a, &b, &c, &d) && (c & bit_SSE4_2) != 0;
    }
    return castagnoli && has;
}

static inline uint32_t host_crc32(uint32_t crc, uint64_t val, uint32_t bytes, bool castagnoli)
{
    uint64_t wide = crc;

    switch (bytes) {
    case 1:
        __asm__("crc32b %b1, %k0" : "+r"(crc) : "q"(val));
        return crc;
    case 2:
        __asm__("crc32w %w1, %k0" : "+r"(crc) : "r"(val));
        return crc;
    case 4:
        __asm__("crc32l %k1, %k0" : "+r"(crc) : "r"(val));
        return crc;
    default:
        __asm__("crc32q %1, %0" : "+r"(wide) : "r"(val));
        return wide;
    }
}

#else

static inline bool host_has_crc32(bool castagnoli)
{
    return false;
}

static inline uint32_t host_crc32(uint32_t crc, uint64_t val, uint32_t bytes, bool castagnoli)
{
    return crc;
}

#endif

#endif
