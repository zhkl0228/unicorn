#include "acutest.h"
#include "unicorn/unicorn.h"
#include "unicorn_test.h"
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>

const uint64_t code_start = 0x1000;
const uint64_t code_len = 0x4000;

static void uc_common_setup(uc_engine **uc, uc_arch arch, uc_mode mode,
                            const char *code, uint64_t size, uc_cpu_arm64 cpu)
{
    OK(uc_open(arch, mode, uc));
    OK(uc_ctl_set_cpu_model(*uc, cpu));
    OK(uc_mem_map(*uc, code_start, code_len, UC_PROT_ALL));
    OK(uc_mem_write(*uc, code_start, code, size));
}

static void test_arm64_until(void)
{
    uc_engine *uc;
    char code[] = "\x30\x00\x80\xd2\x11\x04\x80\xd2\x9c\x23\x00\x91";

    /*
    mov x16, #1
    mov x17, #0x20
    add x28, x28, 8
    */

    uint64_t r_x16 = 0x12341234;
    uint64_t r_x17 = 0x78907890;
    uint64_t r_pc = 0x00000000;
    uint64_t r_x28 = 0x12341234;

    uc_common_setup(&uc, UC_ARCH_ARM64, UC_MODE_ARM, code, sizeof(code) - 1,
                    UC_CPU_ARM64_A72);

    // initialize machine registers
    OK(uc_reg_write(uc, UC_ARM64_REG_X16, &r_x16));
    OK(uc_reg_write(uc, UC_ARM64_REG_X17, &r_x17));
    OK(uc_reg_write(uc, UC_ARM64_REG_X28, &r_x28));

    // emulate the three instructions
    OK(uc_emu_start(uc, code_start, code_start + sizeof(code) - 1, 0, 3));

    OK(uc_reg_read(uc, UC_ARM64_REG_X16, &r_x16));
    OK(uc_reg_read(uc, UC_ARM64_REG_X17, &r_x17));
    OK(uc_reg_read(uc, UC_ARM64_REG_X28, &r_x28));
    OK(uc_reg_read(uc, UC_ARM64_REG_PC, &r_pc));

    TEST_CHECK(r_x16 == 0x1);
    TEST_CHECK(r_x17 == 0x20);
    TEST_CHECK(r_x28 == 0x1234123c);
    TEST_CHECK(r_pc == (code_start + sizeof(code) - 1));

    OK(uc_close(uc));
}

static void test_arm64_code_patching(void)
{
    uc_engine *uc;
    char code[] = "\x00\x04\x00\x11"; // add w0, w0, 0x1
    uc_common_setup(&uc, UC_ARCH_ARM64, UC_MODE_ARM, code, sizeof(code) - 1,
                    UC_CPU_ARM64_A72);
    // zero out x0
    uint64_t r_x0 = 0x0;
    OK(uc_reg_write(uc, UC_ARM64_REG_X0, &r_x0));
    // emulate the instruction
    OK(uc_emu_start(uc, code_start, code_start + sizeof(code) - 1, 0, 0));
    // check value
    OK(uc_reg_read(uc, UC_ARM64_REG_X0, &r_x0));
    TEST_CHECK(r_x0 == 0x1);
    // patch instruction
    char patch_code[] = "\x00\xfc\x1f\x11"; // add w0, w0, 0x7FF
    OK(uc_mem_write(uc, code_start, patch_code, sizeof(patch_code) - 1));
    // zero out x0
    r_x0 = 0x0;
    OK(uc_reg_write(uc, UC_ARM64_REG_X0, &r_x0));
    OK(uc_emu_start(uc, code_start, code_start + sizeof(patch_code) - 1, 0, 0));
    // check value
    OK(uc_reg_read(uc, UC_ARM64_REG_X0, &r_x0));
    TEST_CHECK(r_x0 != 0x1);
    TEST_CHECK(r_x0 == 0x7ff);

    OK(uc_close(uc));
}

// Need to flush the cache before running the emulation after patching
static void test_arm64_code_patching_count(void)
{
    uc_engine *uc;
    char code[] = "\x00\x04\x00\x11"; // add w0, w0, 0x1
    uc_common_setup(&uc, UC_ARCH_ARM64, UC_MODE_ARM, code, sizeof(code) - 1,
                    UC_CPU_ARM64_A72);
    // zero out x0
    uint64_t r_x0 = 0x0;
    OK(uc_reg_write(uc, UC_ARM64_REG_X0, &r_x0));
    // emulate the instruction
    OK(uc_emu_start(uc, code_start, -1, 0, 1));
    // check value
    OK(uc_reg_read(uc, UC_ARM64_REG_X0, &r_x0));
    TEST_CHECK(r_x0 == 0x1);
    // patch instruction
    char patch_code[] = "\x00\xfc\x1f\x11"; // add w0, w0, 0x7FF
    OK(uc_mem_write(uc, code_start, patch_code, sizeof(patch_code) - 1));
    OK(uc_ctl_remove_cache(uc, code_start,
                           code_start + sizeof(patch_code) - 1));
    // zero out x0
    r_x0 = 0x0;
    OK(uc_reg_write(uc, UC_ARM64_REG_X0, &r_x0));
    OK(uc_emu_start(uc, code_start, -1, 0, 1));
    // check value
    OK(uc_reg_read(uc, UC_ARM64_REG_X0, &r_x0));
    TEST_CHECK(r_x0 != 0x1);
    TEST_CHECK(r_x0 == 0x7ff);

    OK(uc_close(uc));
}

static void test_arm64_v8_pac(void)
{
    uc_engine *uc;
    char code[] = "\x28\xfd\xea\xc8"; // casal x10, x8, [x9]
    uint64_t r_x9, r_x8, mem;

    uc_common_setup(&uc, UC_ARCH_ARM64, UC_MODE_ARM, code, sizeof(code) - 1,
                    UC_CPU_ARM64_MAX);

    OK(uc_mem_map(uc, 0x40000, 0x1000, UC_PROT_ALL));
    OK(uc_mem_write(uc, 0x40000, "\x00\x00\x00\x00\x00\x00\x00\x00", 8));
    r_x9 = 0x40000;
    OK(uc_reg_write(uc, UC_ARM64_REG_X9, &r_x9));
    r_x8 = 0xdeadbeafdeadbeaf;
    OK(uc_reg_write(uc, UC_ARM64_REG_X8, &r_x8));

    OK(uc_emu_start(uc, code_start, code_start + sizeof(code) - 1, 0, 0));

    OK(uc_mem_read(uc, 0x40000, (void *)&mem, 8));

    TEST_CHECK(LEINT64(mem) == r_x8);

    OK(uc_close(uc));
}

static void test_arm64_read_sctlr(void)
{
    uc_engine *uc;
    uc_arm64_cp_reg reg;

    OK(uc_open(UC_ARCH_ARM64, UC_MODE_LITTLE_ENDIAN | UC_MODE_ARM, &uc));

    // SCTLR_EL1. See arm reference.
    reg.crn = 1;
    reg.crm = 0;
    reg.op0 = 0b11;
    reg.op1 = 0;
    reg.op2 = 0;

    OK(uc_reg_read(uc, UC_ARM64_REG_CP_REG, &reg));

    TEST_CHECK((reg.val >> 58) == 0);

    OK(uc_close(uc));
}

static uint32_t test_arm64_mrs_hook_cb(uc_engine *uc, uc_arm64_reg reg,
                                       const uc_arm64_cp_reg *cp_reg)
{
    uint64_t r_x2 = 0x114514;

    OK(uc_reg_write(uc, reg, &r_x2));

    // Skip
    return 1;
}

static void test_arm64_mrs_hook(void)
{
    uc_engine *uc;
    uc_hook hk;
    uint64_t r_x2;
    // mrs        x2, tpidrro_el0
    char code[] = "\x62\xd0\x3b\xd5";

    uc_common_setup(&uc, UC_ARCH_ARM64, UC_MODE_LITTLE_ENDIAN | UC_MODE_ARM,
                    code, sizeof(code) - 1, UC_CPU_ARM64_A72);

    OK(uc_hook_add(uc, &hk, UC_HOOK_INSN, (void *)test_arm64_mrs_hook_cb, NULL,
                   1, 0, UC_ARM64_INS_MRS));

    OK(uc_emu_start(uc, code_start, code_start + sizeof(code) - 1, 0, 0));

    OK(uc_reg_read(uc, UC_ARM64_REG_X2, &r_x2));

    TEST_CHECK(r_x2 == 0x114514);

    OK(uc_hook_del(uc, hk));

    OK(uc_close(uc));
}

static bool test_arm64_correct_address_in_small_jump_hook_callback(
    uc_engine *uc, int type, uint64_t address, int size, int64_t value,
    void *user_data)
{
    // Check registers
    uint64_t r_x0 = 0x0;
    uint64_t r_pc = 0x0;
    OK(uc_reg_read(uc, UC_ARM64_REG_X0, &r_x0));
    OK(uc_reg_read(uc, UC_ARM64_REG_PC, &r_pc));
    TEST_CHECK(r_x0 == 0x7F00);
    TEST_CHECK(r_pc == 0x7F00);

    // Check address
    // printf("%lx\n", address);
    TEST_CHECK(address == 0x7F00);

    return false;
}

static void test_arm64_correct_address_in_small_jump_hook(void)
{
    uc_engine *uc;
    // mov x0, 0x7F00;
    // br x0
    char code[] = "\x00\xe0\x8f\xd2\x00\x00\x1f\xd6";

    uint64_t r_x0 = 0x0;
    uint64_t r_pc = 0x0;
    uc_hook hook;

    uc_common_setup(&uc, UC_ARCH_ARM64, UC_MODE_ARM, code, sizeof(code) - 1,
                    UC_CPU_ARM64_A72);
    OK(uc_hook_add(uc, &hook, UC_HOOK_MEM_UNMAPPED,
                   test_arm64_correct_address_in_small_jump_hook_callback, NULL,
                   1, 0));

    uc_assert_err(
        UC_ERR_FETCH_UNMAPPED,
        uc_emu_start(uc, code_start, code_start + sizeof(code) - 1, 0, 0));

    OK(uc_reg_read(uc, UC_ARM64_REG_X0, &r_x0));
    OK(uc_reg_read(uc, UC_ARM64_REG_PC, &r_pc));
    TEST_CHECK(r_x0 == 0x7F00);
    TEST_CHECK(r_pc == 0x7F00);

    OK(uc_close(uc));
}

static bool test_arm64_correct_address_in_long_jump_hook_callback(
    uc_engine *uc, int type, uint64_t address, int size, int64_t value,
    void *user_data)
{
    // Check registers
    uint64_t r_x0 = 0x0;
    uint64_t r_pc = 0x0;
    OK(uc_reg_read(uc, UC_ARM64_REG_X0, &r_x0));
    OK(uc_reg_read(uc, UC_ARM64_REG_PC, &r_pc));
    TEST_CHECK(r_x0 == 0x7FFFFFFFFFFFFF00);
    TEST_CHECK(r_pc == 0x7FFFFFFFFFFFFF00);

    // Check address
    // printf("%lx\n", address);
    TEST_CHECK(address == 0x7FFFFFFFFFFFFF00);

    return false;
}

static void test_arm64_correct_address_in_long_jump_hook(void)
{
    uc_engine *uc;
    // mov x0, 0x7FFFFFFFFFFFFF00;
    // br x0
    char code[] = "\xe0\xdb\x78\xb2\x00\x00\x1f\xd6";

    uint64_t r_x0 = 0x0;
    uint64_t r_pc = 0x0;
    uc_hook hook;

    uc_common_setup(&uc, UC_ARCH_ARM64, UC_MODE_ARM, code, sizeof(code) - 1,
                    UC_CPU_ARM64_A72);
    OK(uc_hook_add(uc, &hook, UC_HOOK_MEM_UNMAPPED,
                   test_arm64_correct_address_in_long_jump_hook_callback, NULL,
                   1, 0));

    uc_assert_err(
        UC_ERR_FETCH_UNMAPPED,
        uc_emu_start(uc, code_start, code_start + sizeof(code) - 1, 0, 0));

    OK(uc_reg_read(uc, UC_ARM64_REG_X0, &r_x0));
    OK(uc_reg_read(uc, UC_ARM64_REG_PC, &r_pc));
    TEST_CHECK(r_x0 == 0x7FFFFFFFFFFFFF00);
    TEST_CHECK(r_pc == 0x7FFFFFFFFFFFFF00);

    OK(uc_close(uc));
}

static void test_arm64_block_sync_pc_cb(uc_engine *uc, uint64_t addr,
                                        uint32_t size, void *data)
{
    uint64_t pc;
    OK(uc_reg_read(uc, UC_ARM64_REG_PC, (void *)&pc));
    TEST_CHECK(pc == addr);
    uint64_t val = code_start;
    bool first = *(bool *)data;
    if (first) {
        OK(uc_reg_write(uc, UC_ARM64_REG_PC, (void *)&val));
        *(bool *)data = false;
    }
}

static void test_arm64_block_sync_pc(void)
{
    uc_engine *uc;
    // add x0, x0, #1234;bl t;t:mov x1, #5678;
    const char code[] = "\x00\x48\x13\x91\x01\x00\x00\x94\xc1\xc5\x82\xd2";
    uc_hook hk;
    uint64_t x0;
    bool data = true;

    uc_common_setup(&uc, UC_ARCH_ARM64, UC_MODE_ARM, code, sizeof(code) - 1,
                    UC_CPU_ARM64_A72);
    OK(uc_hook_add(uc, &hk, UC_HOOK_BLOCK, test_arm64_block_sync_pc_cb,
                   (void *)&data, code_start + 8, code_start + 12));

    x0 = 0;
    OK(uc_reg_write(uc, UC_ARM64_REG_X0, (void *)&x0));
    OK(uc_emu_start(uc, code_start, code_start + sizeof(code) - 1, 0, 0));

    OK(uc_reg_read(uc, UC_ARM64_REG_X0, (void *)&x0));

    TEST_CHECK(x0 == (1234 * 2));

    OK(uc_hook_del(uc, hk));
    OK(uc_close(uc));
}

static bool
test_arm64_block_invalid_mem_read_write_sync_cb(uc_engine *uc, int type,
                                                uint64_t address, int size,
                                                int64_t value, void *user_data)
{
    return 0;
}

static void test_arm64_block_invalid_mem_read_write_sync(void)
{
    uc_engine *uc;
    // mov x0, #1
    // mov x1, #2
    // ldr x0, [x1]
    const char code[] = "\x20\x00\x80\xd2\x41\x00\x80\xd2\x20\x00\x40\xf9";
    uint64_t r_pc, r_x0, r_x1;
    uc_hook hk;

    uc_common_setup(&uc, UC_ARCH_ARM64, UC_MODE_ARM, code, sizeof(code) - 1,
                    UC_CPU_ARM64_A72);

    OK(uc_hook_add(uc, &hk, UC_HOOK_MEM_READ,
                   test_arm64_block_invalid_mem_read_write_sync_cb, NULL, 1,
                   0));

    uc_assert_err(
        UC_ERR_READ_UNMAPPED,
        uc_emu_start(uc, code_start, code_start + sizeof(code) - 1, 0, 0));

    OK(uc_reg_read(uc, UC_ARM64_REG_PC, &r_pc));
    OK(uc_reg_read(uc, UC_ARM64_REG_X0, &r_x0));
    OK(uc_reg_read(uc, UC_ARM64_REG_X1, &r_x1));

    TEST_CHECK(r_pc == code_start + 8);
    TEST_CHECK(r_x0 == 1);
    TEST_CHECK(r_x1 == 2);

    OK(uc_close(uc));
}

static void test_arm64_mmu(void)
{
    uc_engine *uc;
    char *data;
    char tlbe[8];
    uint64_t x0, x1, x2;
    /*
     * Not exact the binary, but aarch64-linux-gnu-as generate this code and
     reference sometimes data after ttb0_base.
     * // Read data from physical address
     * ldr X0, =0x40000000
     * ldr X1, [X0]

     * // Initialize translation table control registers
     * ldr X0, =0x180803F20
     * msr TCR_EL1, X0
     * ldr X0, =0xFFFFFFFF
     * msr MAIR_EL1, X0

     * // Set translation table
     * adr X0, ttb0_base
     * msr TTBR0_EL1, X0

     * // Enable caches and the MMU
     * mrs X0, SCTLR_EL1
     * orr X0, X0, #(0x1 << 2) // The C bit (data cache).
     * orr X0, X0, #(0x1 << 12) // The I bit (instruction cache)
     * orr X0, X0, #0x1 // The M bit (MMU).
     * msr SCTLR_EL1, X0
     * dsb SY
     * isb

     * // Read the same memory area through virtual address
     * ldr X0, =0x80000000
     * ldr X2, [X0]
     *
     * // Stop
     * b .
     */
    char code[] = "\x00\x81\x00\x58\x01\x00\x40\xf9\x00\x81\x00\x58\x40\x20\x18"
                  "\xd5\x00\x81\x00\x58\x00\xa2\x18\xd5\x40\x7f\x00\x10\x00\x20"
                  "\x18\xd5\x00\x10\x38\xd5\x00\x00\x7e\xb2\x00\x00\x74\xb2\x00"
                  "\x00\x40\xb2\x00\x10\x18\xd5\x9f\x3f\x03\xd5\xdf\x3f\x03\xd5"
                  "\xe0\x7f\x00\x58\x02\x00\x40\xf9\x00\x00\x00\x14\x1f\x20\x03"
                  "\xd5\x1f\x20\x03\xd5\x1F\x20\x03\xD5\x1F\x20\x03\xD5";

    data = malloc(0x1000);
    TEST_CHECK(data != NULL);

    OK(uc_open(UC_ARCH_ARM64, UC_MODE_ARM, &uc));
    OK(uc_ctl_tlb_mode(uc, UC_TLB_CPU));
    OK(uc_mem_map(uc, 0, 0x2000, UC_PROT_ALL));
    OK(uc_mem_write(uc, 0, code, sizeof(code) - 1));

    // generate tlb entries
    tlbe[0] = 0x41;
    tlbe[1] = 0x07;
    tlbe[2] = 0;
    tlbe[3] = 0;
    tlbe[4] = 0;
    tlbe[5] = 0;
    tlbe[6] = 0;
    tlbe[7] = 0;
    OK(uc_mem_write(uc, 0x1000, tlbe, sizeof(tlbe)));
    tlbe[3] = 0x40;
    OK(uc_mem_write(uc, 0x1008, tlbe, sizeof(tlbe)));
    OK(uc_mem_write(uc, 0x1010, tlbe, sizeof(tlbe)));
    OK(uc_mem_write(uc, 0x1018, tlbe, sizeof(tlbe)));

    // mentioned data referenced by the asm generated my aarch64-linux-gnu-as
    tlbe[0] = 0;
    tlbe[1] = 0;
    OK(uc_mem_write(uc, 0x1020, tlbe, sizeof(tlbe)));
    tlbe[0] = 0x20;
    tlbe[1] = 0x3f;
    tlbe[2] = 0x80;
    tlbe[3] = 0x80;
    tlbe[4] = 0x1;
    OK(uc_mem_write(uc, 0x1028, tlbe, sizeof(tlbe)));
    tlbe[0] = 0xff;
    tlbe[1] = 0xff;
    tlbe[2] = 0xff;
    tlbe[3] = 0xff;
    tlbe[4] = 0x00;
    OK(uc_mem_write(uc, 0x1030, tlbe, sizeof(tlbe)));
    tlbe[0] = 0x00;
    tlbe[1] = 0x00;
    tlbe[2] = 0x00;
    tlbe[3] = 0x80;
    OK(uc_mem_write(uc, 0x1038, tlbe, sizeof(tlbe)));

    for (size_t i = 0; i < 0x1000; i++) {
        data[i] = 0x44;
    }
    OK(uc_mem_map_ptr(uc, 0x40000000, 0x1000, UC_PROT_READ, data));

    OK(uc_emu_start(uc, 0, 0x44, 0, 0));
    OK(uc_reg_read(uc, UC_ARM64_REG_X0, &x0));
    OK(uc_reg_read(uc, UC_ARM64_REG_X1, &x1));
    OK(uc_reg_read(uc, UC_ARM64_REG_X2, &x2));

    TEST_CHECK(x0 == 0x80000000);
    TEST_CHECK(x1 == 0x4444444444444444);
    TEST_CHECK(x2 == 0x4444444444444444);
    free(data);
    OK(uc_close(uc));
}

static void test_arm64_pc_wrap(void)
{
    uc_engine *uc;
    // add x1 x2
    char add_x1_x2[] = "\x20\x00\x02\x8b";
    // add x1 x3
    char add_x1_x3[] = "\x20\x00\x03\x8b";
    uint64_t x0, x1, x2, x3;
    uint64_t pc = 0xFFFFFFFFFFFFFFFCULL;
    uint64_t page = 0xFFFFFFFFFFFFF000ULL;

    OK(uc_open(UC_ARCH_ARM64, UC_MODE_ARM, &uc));
    OK(uc_mem_map(uc, page, 4096, UC_PROT_READ | UC_PROT_EXEC));
    OK(uc_mem_write(uc, pc, add_x1_x2, sizeof(add_x1_x2) - 1));

    x1 = 1;
    x2 = 2;
    OK(uc_reg_write(uc, UC_ARM64_REG_X1, &x1));
    OK(uc_reg_write(uc, UC_ARM64_REG_X2, &x2));

    OK(uc_emu_start(uc, pc, pc + 4, 0, 1));

    OK(uc_mem_unmap(uc, page, 4096));

    OK(uc_reg_read(uc, UC_ARM64_REG_X0, &x0));

    TEST_CHECK((x0 == 1 + 2));

    OK(uc_mem_map(uc, page, 4096, UC_PROT_READ | UC_PROT_EXEC));
    OK(uc_mem_write(uc, pc, add_x1_x3, sizeof(add_x1_x3) - 1));

    x1 = 5;
    x2 = 0;
    x3 = 5;
    OK(uc_reg_write(uc, UC_ARM64_REG_X1, &x1));
    OK(uc_reg_write(uc, UC_ARM64_REG_X2, &x2));
    OK(uc_reg_write(uc, UC_ARM64_REG_X3, &x3));

    OK(uc_emu_start(uc, pc, pc + 4, 0, 1));

    OK(uc_mem_unmap(uc, page, 4096));

    OK(uc_reg_read(uc, UC_ARM64_REG_X0, &x0));

    TEST_CHECK((x0 == 5 + 5));

    OK(uc_close(uc));
}

static void test_arm64_mem_prot_regress_hook_mem(uc_engine *uc,
                                                 uc_mem_type type,
                                                 uint64_t address, int size,
                                                 int64_t value, void *user_data)
{
    // fprintf(stderr, "%s %p %d\n", (type == UC_MEM_WRITE) ? "UC_MEM_WRITE" :
    // "UC_MEM_READ", (void *)address, size);
}

static bool test_arm64_mem_prot_regress_hook_prot(uc_engine *uc,
                                                  uc_mem_type type,
                                                  uint64_t address, int size,
                                                  int64_t value,
                                                  void *user_data)
{
    // fprintf(stderr, "%s %p %d\n", (type == UC_MEM_WRITE_PROT) ?
    // "UC_MEM_WRITE_PROT" : ((type == UC_MEM_FETCH_PROT) ? "UC_MEM_FETCH_PROT"
    // : "UC_MEM_READ_PROT"), (void *)address, size);
    return false;
}

static bool test_arm64_mem_prot_regress_hook_unm(uc_engine *uc,
                                                 uc_mem_type type,
                                                 uint64_t address, int size,
                                                 int64_t value, void *user_data)
{
    // fprintf(stderr, "%s %p %d\n", (type == UC_MEM_WRITE_UNMAPPED) ?
    // "UC_MEM_WRITE_UNMAPPED" : ((type == UC_MEM_FETCH_UNMAPPED) ?
    // "UC_MEM_FETCH_UNMAPPED" : "UC_MEM_READ_UNMAPPED"), (void *)address,
    // size);
    return false;
}

// https://github.com/unicorn-engine/unicorn/issues/2078
static void test_arm64_mem_prot_regress(void)
{
    const uint8_t code[] = {
        0x08, 0x40, 0x5e, 0x78, // ldurh w8, [x0, #-0x1c]
    };

    uc_engine *uc;
    OK(uc_open(UC_ARCH_ARM64, UC_MODE_ARM, &uc));

    OK(uc_mem_map(uc, 0, 0x4000, UC_PROT_READ | UC_PROT_EXEC));
    OK(uc_mem_map(uc, 0x4000, 0xC000, UC_PROT_READ | UC_PROT_WRITE));
    OK(uc_mem_write(uc, 0, code, sizeof(code)));
    uc_hook hh_mem;
    OK(uc_hook_add(uc, &hh_mem, UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE,
                   test_arm64_mem_prot_regress_hook_mem, NULL, 1, 0));

    uc_hook hh_prot;
    OK(uc_hook_add(uc, &hh_prot, UC_HOOK_MEM_PROT,
                   test_arm64_mem_prot_regress_hook_prot, NULL, 1, 0));

    uc_hook hh_unm;
    OK(uc_hook_add(uc, &hh_unm, UC_HOOK_MEM_UNMAPPED,
                   test_arm64_mem_prot_regress_hook_unm, NULL, 1, 0));

    const uint64_t value = 0x801b;
    OK(uc_reg_write(uc, UC_ARM64_REG_X0, &value));

    OK(uc_emu_start(uc, 0, sizeof(code), 0, 0));

    OK(uc_close(uc));
}

static bool test_arm64_mem_read_write_cb(uc_engine *uc, int type,
                                         uint64_t address, int size,
                                         int64_t value, void *user_data)
{
    uint64_t *count = (uint64_t *)user_data;
    switch (type) {
    case UC_MEM_READ:
        count[0]++;
        break;
    case UC_MEM_WRITE:
        count[1]++;
        break;
    }

    return 0;
}
static void test_arm64_mem_hook_read_write(void)
{
    uc_engine *uc;
    // ldp x1, x2, [sp]
    // stp x1, x2,[sp]
    // ldp x1, x2, [sp]
    // stp x1, x2,[sp]
    const char code[] = {0xe1, 0x0b, 0x40, 0xa9, 0xe1, 0x0b, 0x00, 0xa9,
                         0xe1, 0x0b, 0x40, 0xa9, 0xe1, 0x0b, 0x00, 0xa9};
    uint64_t r_sp;
    r_sp = 0x16db6a040;
    uc_hook hk;
    uint64_t counter[2] = {0, 0};

    uc_common_setup(&uc, UC_ARCH_ARM64, UC_MODE_ARM, code, sizeof(code),
                    UC_CPU_ARM64_A72);

    uc_reg_write(uc, UC_ARM64_REG_SP, &r_sp);
    uc_mem_map(uc, 0x16db68000, 1024 * 16, UC_PROT_ALL);

    OK(uc_hook_add(uc, &hk, UC_HOOK_MEM_READ, test_arm64_mem_read_write_cb,
                   counter, 1, 0));
    OK(uc_hook_add(uc, &hk, UC_HOOK_MEM_WRITE, test_arm64_mem_read_write_cb,
                   counter, 1, 0));

    uc_assert_err(UC_ERR_OK, uc_emu_start(uc, code_start,
                                          code_start + sizeof(code), 0, 0));

    TEST_CHECK(counter[0] == 4 && counter[1] == 4);
    OK(uc_close(uc));
}

static void test_arm64_pc_guarantee(void)
{
    uc_engine *uc;
    // ks.asm("mov x0, #1; mov x1, #2; ldr x0, [x1]")
    const char code[] = "\x20\x00\x80\xd2\x41\x00\x80\xd2\x20\x00\x40\xf9";
    uint64_t rip;

    uc_common_setup(&uc, UC_ARCH_ARM64, UC_MODE_ARM, code, sizeof(code),
                    UC_CPU_ARM64_A72);

    uc_assert_err(UC_ERR_READ_UNMAPPED, uc_emu_start(uc, code_start,
                                          code_start + sizeof(code) - 1, 0, 0));

    OK(uc_reg_read(uc, UC_ARM64_REG_PC, (void*)&rip));
    TEST_CHECK(rip == code_start + 8);
    OK(uc_close(uc));
}

#if defined(__APPLE__) && defined(__aarch64__)
#include <libkern/OSCacheControl.h>
#include <pthread.h>
#include <sys/mman.h>

typedef int (*foreign_jit_code)(void);

static void test_arm64_hook_in_foreign_jit_runtime_cb(uc_engine *uc,
                                                      uint32_t intno,
                                                      void *user_data)
{
    foreign_jit_code code = (foreign_jit_code)user_data;

    // The hook belongs to a runtime with its own JIT (e.g. a JVM), which toggles
    // the per-thread MAP_JIT protection itself and runs in execute mode.
    pthread_jit_write_protect_np(1);

    // Invalidates translated code from within the hook.
    OK(uc_ctl_remove_cache(uc, 0x20000, 0x20004));

    // The runtime must be able to run its own code once unicorn returns.
    TEST_CHECK(code() == 42);
}

static void test_arm64_hook_in_foreign_jit_runtime(void)
{
    uc_engine *uc;
    uc_hook hook;
    // bl 0x20000 ; svc #0 ; bl 0x20000
    char code[] = "\x00\x40\x00\x94\x01\x00\x00\xd4\xfe\x3f\x00\x94";
    // add x1, x1, #1 ; ret
    char func[] = "\x21\x04\x00\x91\xc0\x03\x5f\xd6";
    uint64_t x1;

    if (!pthread_jit_write_protect_supported_np()) {
        return;
    }

    // The foreign runtime's own JIT code: mov w0, #42 ; ret
    uint32_t *jit = mmap(NULL, 0x4000, PROT_READ | PROT_WRITE | PROT_EXEC,
                         MAP_PRIVATE | MAP_ANON | MAP_JIT, -1, 0);
    TEST_ASSERT(jit != MAP_FAILED);
    pthread_jit_write_protect_np(0);
    jit[0] = 0x52800540;
    jit[1] = 0xd65f03c0;
    pthread_jit_write_protect_np(1);
    sys_icache_invalidate(jit, 8);

    OK(uc_open(UC_ARCH_ARM64, UC_MODE_ARM, &uc));
    OK(uc_mem_map(uc, 0x10000, 0x1000, UC_PROT_ALL));
    OK(uc_mem_map(uc, 0x20000, 0x1000, UC_PROT_ALL));
    OK(uc_mem_write(uc, 0x10000, code, sizeof(code) - 1));
    OK(uc_mem_write(uc, 0x20000, func, sizeof(func) - 1));
    OK(uc_hook_add(uc, &hook, UC_HOOK_INTR,
                   test_arm64_hook_in_foreign_jit_runtime_cb, jit, 1, 0));

    OK(uc_emu_start(uc, 0x10000, 0x10000 + sizeof(code) - 1, 0, 0));
    OK(uc_reg_read(uc, UC_ARM64_REG_X1, &x1));
    TEST_CHECK(x1 == 2);

    OK(uc_close(uc));
    munmap(jit, 0x4000);
}
#endif

// Unidbg: a pc that the callback of a memory hook writes is taken once the
// instruction ended: it writes its registers, and makes its other accesses.
static void test_arm64_mem_hook_write_pc_cb(uc_engine *uc, uc_mem_type type,
                                            uint64_t address, int size,
                                            int64_t value, void *user_data)
{
    uint64_t pc = code_start + 0x10;

    (*(int *)user_data)++;
    OK(uc_reg_write(uc, UC_ARM64_REG_PC, &pc));
}

static void test_arm64_mem_hook_write_pc_run(uint32_t insn, uint32_t next)
{
    uc_engine *uc;
    uc_hook hook;
    // the instruction ; next ; mov x5, #1 ; mov x5, #1 ; add x6, x6, #1
    uint32_t code[] = {insn, next, 0xd2800025, 0xd2800025, 0x910004c6};
    uint64_t data[] = {0x1122334455667788, 0x99aabbccddeeff00};
    uint64_t x1 = code_start + 0x1000;
    uint64_t x0, x2, x5, x6;
    int hits = 0;

    uc_common_setup(&uc, UC_ARCH_ARM64, UC_MODE_ARM, (const char *)code,
                    sizeof(code), UC_CPU_ARM64_A72);
    OK(uc_mem_write(uc, x1, data, sizeof(data)));
    OK(uc_reg_write(uc, UC_ARM64_REG_X1, &x1));
    OK(uc_hook_add(uc, &hook, UC_HOOK_MEM_READ, test_arm64_mem_hook_write_pc_cb,
                   &hits, 1, 0));

    OK(uc_emu_start(uc, code_start, code_start + sizeof(code), 0, 0));

    OK(uc_reg_read(uc, UC_ARM64_REG_X0, &x0));
    OK(uc_reg_read(uc, UC_ARM64_REG_X1, &x1));
    OK(uc_reg_read(uc, UC_ARM64_REG_X2, &x2));
    OK(uc_reg_read(uc, UC_ARM64_REG_X5, &x5));
    OK(uc_reg_read(uc, UC_ARM64_REG_X6, &x6));
    TEST_CHECK(hits == 2);
    TEST_CHECK(x0 == data[0]);
    TEST_CHECK(x1 == code_start + 0x1010);
    TEST_CHECK(x2 == data[1]);
    TEST_CHECK(x5 == 0);
    TEST_CHECK(x6 == 1);

    OK(uc_close(uc));
}

static void test_arm64_mem_hook_write_pc(void)
{
    // ldp x0, x2, [x1], #16, with mov x5, #1, or a branch to it, after it
    test_arm64_mem_hook_write_pc_run(0xa8c10820, 0xd2800025);
    test_arm64_mem_hook_write_pc_run(0xa8c10820, 0x14000001);
}

// Unidbg: the innermost of the most nested calls may remove translated code
static void test_arm64_most_nested_calls_cb(uc_engine *uc, uint64_t address,
                                            uint32_t size, void *user_data)
{
    int *level = user_data;

    if (*level == 64) { // On the way out of them
        return;
    }
    OK(uc_ctl_remove_cache(uc, code_start, code_start + 4));
    if (++*level < 64) {
        OK(uc_emu_start(uc, code_start, code_start + 4, 0, 0));
    } else {
        uc_assert_err(UC_ERR_RESOURCE, uc_emu_start(uc, code_start,
                                                    code_start + 4, 0, 0));
    }
}

static void test_arm64_most_nested_calls(void)
{
    uc_engine *uc;
    uc_hook hook;
    char code[] = "\x00\x04\x00\x91"; // add x0, x0, #1
    int level = 0;

    uc_common_setup(&uc, UC_ARCH_ARM64, UC_MODE_ARM, code, sizeof(code) - 1,
                    UC_CPU_ARM64_A72);
    OK(uc_hook_add(uc, &hook, UC_HOOK_CODE, test_arm64_most_nested_calls_cb,
                   &level, 1, 0));
    OK(uc_emu_start(uc, code_start, code_start + 4, 0, 0));
    TEST_CHECK(level == 64);
    OK(uc_close(uc));
}

// Unidbg: the emulation a callback is in goes on as it was told to, whatever
// the ones the callback starts were told
typedef struct {
    uc_hook hook;
    int outer;    // the hooks of the outer emulation
    int inner;    // and of the inner one
    bool stop;    // stop the outer emulation, before the inner one
    bool nested;  // the callback is in the inner emulation
    bool added;   // the callback added a hook
} test_arm64_nested;

static void test_arm64_nested_stop_cb(uc_engine *uc, uint64_t address,
                                      uint32_t size, void *user_data)
{
    test_arm64_nested *test = user_data;
    uc_context *context;

    if (test->nested) {
        test->inner++;
        OK(uc_emu_stop(uc));
        return;
    }
    if (test->outer++ != 0) {
        return;
    }
    if (test->stop) {
        OK(uc_emu_stop(uc));
    }
    OK(uc_context_alloc(uc, &context));
    OK(uc_context_save(uc, context));
    test->nested = true;
    OK(uc_emu_start(uc, code_start, code_start + 12, 0, 0));
    test->nested = false;
    OK(uc_context_restore(uc, context));
    OK(uc_context_free(context));
}

static void test_arm64_nested_stop(void)
{
    // add x0, x0, #1 ; add x0, x0, #1 ; add x0, x0, #1
    char code[] = "\x00\x04\x00\x91\x00\x04\x00\x91\x00\x04\x00\x91";

    for (int stop = 0; stop <= 1; stop++) {
        uc_engine *uc;
        test_arm64_nested test = {.stop = stop};
        uint64_t x0 = 0;

        uc_common_setup(&uc, UC_ARCH_ARM64, UC_MODE_ARM, code, sizeof(code) - 1,
                        UC_CPU_ARM64_A72);
        OK(uc_hook_add(uc, &test.hook, UC_HOOK_CODE, test_arm64_nested_stop_cb,
                       &test, 1, 0));
        OK(uc_reg_write(uc, UC_ARM64_REG_X0, &x0));
        OK(uc_emu_start(uc, code_start, code_start + sizeof(code) - 1, 0, 0));
        OK(uc_reg_read(uc, UC_ARM64_REG_X0, &x0));
        TEST_CHECK(test.inner == 1);
        TEST_CHECK(test.outer == (stop ? 1 : 3));
        TEST_CHECK(x0 == (stop ? 0 : 3));
        OK(uc_close(uc));
    }
}

static void test_arm64_nested_added_cb(uc_engine *uc, uint64_t address,
                                       uint32_t size, void *user_data)
{
    (*(int *)user_data)++;
}

static void test_arm64_nested_add_hook_cb(uc_engine *uc, uint64_t address,
                                          uint32_t size, void *user_data)
{
    test_arm64_nested *test = user_data;
    uc_context *context;

    if (test->nested) {
        return;
    }
    test->outer++;
    OK(uc_context_alloc(uc, &context));
    OK(uc_context_save(uc, context));
    test->nested = true;
    OK(uc_emu_start(uc, code_start, code_start + 12, 0, 0));
    test->nested = false;
    OK(uc_context_restore(uc, context));
    OK(uc_context_free(context));
    if (!test->added) {
        test->added = true;
        OK(uc_hook_add(uc, &test->hook, UC_HOOK_CODE,
                       test_arm64_nested_added_cb, &test->inner, 1, 0));
        OK(uc_ctl_remove_cache(uc, code_start, code_start + 12));
    }
}

// Unidbg: a callback that starts an emulation, which calls it too, adds a hook
// and removes the translated code is called once for its instruction, as is the
// hook, which sees the next one too
static void test_arm64_nested_add_hook(void)
{
    uc_engine *uc;
    uc_hook hook;
    // add x0, x0, #1 ; add x0, x0, #1 ; add x0, x0, #1
    char code[] = "\x00\x04\x00\x91\x00\x04\x00\x91\x00\x04\x00\x91";
    test_arm64_nested test = {0};

    uc_common_setup(&uc, UC_ARCH_ARM64, UC_MODE_ARM, code, sizeof(code) - 1,
                    UC_CPU_ARM64_A72);
    OK(uc_hook_add(uc, &hook, UC_HOOK_CODE, test_arm64_nested_add_hook_cb,
                   &test, code_start + 4, code_start + 4));
    OK(uc_emu_start(uc, code_start, code_start + sizeof(code) - 1, 0, 0));
    TEST_CHECK(test.outer == 1);
    TEST_CHECK(test.inner == 2);
    OK(uc_close(uc));
}

static void test_arm64_top_byte_ignored_cb(uc_engine *uc, uc_mem_type type,
                                           uint64_t address, int size,
                                           int64_t value, void *user_data)
{
    *(uint64_t *)user_data = address;
}

// TCR_EL1.TBI0: an address that a register has a tag in the top byte of
static void test_arm64_top_byte_ignored(void)
{
    // str x0, [x1]; ldr x2, [x1]; br x3; nop; mov x4, #1
    const uint32_t code[] = {0xf9000020, 0xf9400022, 0xd61f0060, 0xd503201f,
                             0xd2800024};
    const uint64_t data = 0x120000000;
    uc_engine *uc;
    uc_hook hook;
    uint64_t value = 7, pointer = 0x0200000000000010 | data, loaded = 0,
             target = 0x5a00000000000000 | (code_start + 16), moved = 0,
             address = 0;
    uc_common_setup(&uc, UC_ARCH_ARM64, UC_MODE_ARM, (const char *)code,
                    sizeof(code), UC_CPU_ARM64_A72);
    OK(uc_mem_map(uc, data, 0x1000, UC_PROT_READ | UC_PROT_WRITE));
    OK(uc_hook_add(uc, &hook, UC_HOOK_MEM_WRITE, test_arm64_top_byte_ignored_cb,
                   &address, 1, 0));
    OK(uc_reg_write(uc, UC_ARM64_REG_X0, &value));
    OK(uc_reg_write(uc, UC_ARM64_REG_X1, &pointer));
    OK(uc_reg_write(uc, UC_ARM64_REG_X3, &target));
    uc_assert_err(UC_ERR_WRITE_UNMAPPED,
                  uc_emu_start(uc, code_start, code_start + sizeof(code), 0, 0));

    uc_arm64_cp_reg tcr = {2, 0, 3, 0, 2, 1ULL << 37}; // TCR_EL1.TBI0
    OK(uc_reg_write(uc, UC_ARM64_REG_CP_REG, &tcr));
    OK(uc_emu_start(uc, code_start, code_start + sizeof(code), 0, 0));
    OK(uc_reg_read(uc, UC_ARM64_REG_X2, &loaded));
    OK(uc_reg_read(uc, UC_ARM64_REG_X4, &moved));
    TEST_CHECK(loaded == 7);
    TEST_CHECK(moved == 1);
    TEST_CHECK(address == data + 0x10);
    value = 0;
    OK(uc_mem_read(uc, data + 0x10, &value, sizeof(value)));
    TEST_CHECK(value == 7);
    OK(uc_close(uc));
}

// What has run before a permission is taken away does not run on with it
static void test_arm64_mem_protect_revoked(void)
{
    // ldr x2, [x1]
    const uint32_t code = 0xf9400022;
    const uint64_t data = 0x10000;
    const uint32_t before[] = {UC_PROT_READ, UC_PROT_READ | UC_PROT_WRITE};
    const uint32_t after[] = {UC_PROT_NONE, UC_PROT_WRITE};
    for (int i = 0; i < 2; i++) {
        uc_engine *uc;
        uc_common_setup(&uc, UC_ARCH_ARM64, UC_MODE_ARM, (const char *)&code,
                        sizeof(code), UC_CPU_ARM64_A72);
        OK(uc_mem_map(uc, data, 0x1000, before[i]));
        OK(uc_reg_write(uc, UC_ARM64_REG_X1, &data));
        OK(uc_emu_start(uc, code_start, code_start + sizeof(code), 0, 0));
        OK(uc_mem_protect(uc, data, 0x1000, after[i]));
        uc_assert_err(
            UC_ERR_READ_PROT,
            uc_emu_start(uc, code_start, code_start + sizeof(code), 0, 0));
        OK(uc_mem_protect(uc, data, 0x1000, before[i]));
        OK(uc_emu_start(uc, code_start, code_start + sizeof(code), 0, 0));

        OK(uc_mem_protect(uc, code_start, code_len, UC_PROT_READ));
        uc_assert_err(
            UC_ERR_FETCH_PROT,
            uc_emu_start(uc, code_start, code_start + sizeof(code), 0, 0));
        OK(uc_close(uc));
    }
}

typedef struct {
    uint64_t at;      // where the hook interrupts
    int interrupts;   // how often it still does
    int calls;
    uint64_t last_pc;
} InterruptState;

static void test_arm64_interrupt_cb(uc_engine *uc, uint64_t address,
                                    uint32_t size, void *user_data)
{
    InterruptState *state = user_data;
    state->calls++;
    state->last_pc = address;
    if (address == state->at && state->interrupts > 0) {
        state->interrupts--;
        OK(uc_emu_interrupt(uc));
    }
}

// An interrupted loop goes on where it left, each instruction hooked once
static void test_arm64_interrupt(void)
{
    // loop: add x0, x0, #1; nop; subs x1, x1, #1; b.ne loop; nop
    const uint32_t code[] = {0x91000400, 0xd503201f, 0xf1000421, 0x54ffffa1,
                             0xd503201f};
    const uint64_t end = code_start + sizeof(code);
    for (int at = 0; at < 4; at++) {
        uc_engine *uc;
        uc_hook hook;
        uint64_t x0 = 0, x1 = 10, pc = code_start;
        InterruptState state = {code_start + at * 4, 4, 0, 0};
        int left = 0;

        uc_common_setup(&uc, UC_ARCH_ARM64, UC_MODE_ARM, (const char *)code,
                        sizeof(code), UC_CPU_ARM64_A72);
        OK(uc_hook_add(uc, &hook, UC_HOOK_CODE, test_arm64_interrupt_cb, &state,
                       1, 0));
        OK(uc_reg_write(uc, UC_ARM64_REG_X0, &x0));
        OK(uc_reg_write(uc, UC_ARM64_REG_X1, &x1));
        while (true) {
            OK(uc_emu_start(uc, pc, end, 0, 0));
            OK(uc_reg_read(uc, UC_ARM64_REG_PC, &pc));
            if (!uc_emu_interrupted(uc)) {
                break;
            }
            left++;
            // At the block after the loop's, which is the loop again
            TEST_CHECK(pc == code_start);
            TEST_CHECK(state.last_pc == code_start + 12);
        }
        TEST_CHECK(pc == end);
        TEST_CHECK(left == 4);
        TEST_CHECK(state.calls == 41);
        OK(uc_reg_read(uc, UC_ARM64_REG_X0, &x0));
        TEST_CHECK(x0 == 10);
        OK(uc_close(uc));
    }
}

static void test_arm64_interrupt_stop_cb(uc_engine *uc, uint64_t address,
                                         uint32_t size, void *user_data)
{
    OK(uc_emu_interrupt(uc));
    OK(uc_emu_stop(uc));
}

// A stop goes before an interrupt, which does not wait for the next emulation
static void test_arm64_interrupt_and_stop(void)
{
    // b .
    const uint32_t code = 0x14000000;
    uc_engine *uc;
    uc_hook hook;

    uc_common_setup(&uc, UC_ARCH_ARM64, UC_MODE_ARM, (const char *)&code,
                    sizeof(code), UC_CPU_ARM64_A72);
    OK(uc_hook_add(uc, &hook, UC_HOOK_CODE, test_arm64_interrupt_stop_cb, NULL,
                   1, 0));
    OK(uc_emu_start(uc, code_start, code_start + 4, 0, 0));
    TEST_CHECK(!uc_emu_interrupted(uc));
    OK(uc_hook_del(uc, hook));
    OK(uc_emu_interrupt(uc));
    OK(uc_emu_start(uc, code_start, code_start + 4, 1000, 0));
    TEST_CHECK(!uc_emu_interrupted(uc));
    OK(uc_close(uc));
}

static void test_arm64_interrupt_nested_cb(uc_engine *uc, uint64_t address,
                                           uint32_t size, void *user_data)
{
    int *left = user_data;
    uc_context *context;
    if (address != code_start) {
        return;
    }
    // The nested emulation of the instruction at + 8, a loop the hook at + 8 interrupts, goes on once
    OK(uc_context_alloc(uc, &context));
    OK(uc_context_save(uc, context));
    OK(uc_emu_start(uc, code_start + 8, code_start + 16, 0, 0));
    *left += uc_emu_interrupted(uc);
    OK(uc_context_restore(uc, context));
    OK(uc_context_free(context));
}

static void test_arm64_interrupt_now_cb(uc_engine *uc, uint64_t address,
                                        uint32_t size, void *user_data)
{
    OK(uc_emu_interrupt(uc));
}

// The emulation a nested one was interrupted in ends as it would
static void test_arm64_interrupt_nested(void)
{
    // nop; b +12; b .; nop; nop
    const uint32_t code[] = {0xd503201f, 0x14000003, 0x14000000, 0xd503201f,
                             0xd503201f};
    uc_engine *uc;
    uc_hook outer, inner;
    int left = 0;
    uint64_t pc;

    uc_common_setup(&uc, UC_ARCH_ARM64, UC_MODE_ARM, (const char *)code,
                    sizeof(code), UC_CPU_ARM64_A72);
    OK(uc_hook_add(uc, &outer, UC_HOOK_CODE, test_arm64_interrupt_nested_cb,
                   &left, code_start, code_start));
    OK(uc_hook_add(uc, &inner, UC_HOOK_CODE, test_arm64_interrupt_now_cb, NULL,
                   code_start + 8, code_start + 8));
    OK(uc_emu_start(uc, code_start, code_start + sizeof(code), 0, 0));
    TEST_CHECK(left == 1);
    TEST_CHECK(!uc_emu_interrupted(uc));
    OK(uc_reg_read(uc, UC_ARM64_REG_PC, &pc));
    TEST_CHECK(pc == code_start + sizeof(code));
    OK(uc_close(uc));
}

// Between the two halves of an exclusive update other code may have run
static void test_arm64_interrupt_exclusive(void)
{
    // ldxr x2, [x1]; b +4; stxr w3, x2, [x1]
    const uint32_t code[] = {0xc85f7c22, 0x14000001, 0xc8037c22};
    const uint64_t end = code_start + sizeof(code);
    const uint64_t data = 0x10000;
    for (int interrupts = 0; interrupts < 2; interrupts++) {
        uc_engine *uc;
        uc_hook hook;
        uint64_t pc, x3 = 7;
        InterruptState state = {code_start + 4, interrupts, 0, 0};

        uc_common_setup(&uc, UC_ARCH_ARM64, UC_MODE_ARM, (const char *)code,
                        sizeof(code), UC_CPU_ARM64_A72);
        OK(uc_mem_map(uc, data, 0x1000, UC_PROT_READ | UC_PROT_WRITE));
        OK(uc_hook_add(uc, &hook, UC_HOOK_CODE, test_arm64_interrupt_cb, &state,
                       1, 0));
        OK(uc_reg_write(uc, UC_ARM64_REG_X1, &data));
        OK(uc_reg_write(uc, UC_ARM64_REG_X3, &x3));
        OK(uc_emu_start(uc, code_start, end, 0, 0));
        TEST_CHECK(uc_emu_interrupted(uc) == (interrupts == 1));
        if (interrupts == 1) {
            OK(uc_reg_read(uc, UC_ARM64_REG_PC, &pc));
            TEST_CHECK(pc == code_start + 8);
            OK(uc_emu_start(uc, pc, end, 0, 0));
        }
        OK(uc_reg_read(uc, UC_ARM64_REG_X3, &x3));
        TEST_CHECK(x3 == interrupts); // the status of stxr: 0 when it stored
        OK(uc_close(uc));
    }
}

static void test_arm64_until_translated_cb(uc_engine *uc, uint64_t address,
                                           uint32_t size, void *user_data)
{
    int *calls = user_data;
    if (++*calls == 1) {
        OK(uc_emu_start(uc, address, address + 16, 0, 0));
        OK(uc_reg_write(uc, UC_ARM64_REG_PC, &address));
    }
}

// The address to stop at is one of code that ran through it before
static void test_arm64_until_translated(void)
{
    // add x0, x0, #1, four times
    const uint32_t code[] = {0x91000400, 0x91000400, 0x91000400, 0x91000400};
    uc_engine *uc;
    uc_hook hook;
    uint64_t x0, pc;
    int calls = 0;

    uc_common_setup(&uc, UC_ARCH_ARM64, UC_MODE_ARM, (const char *)code,
                    sizeof(code), UC_CPU_ARM64_A72);
    for (int count = 4; count > 0; count--) {
        x0 = 0;
        OK(uc_reg_write(uc, UC_ARM64_REG_X0, &x0));
        OK(uc_emu_start(uc, code_start, code_start + count * 4, 0, 0));
        OK(uc_reg_read(uc, UC_ARM64_REG_X0, &x0));
        OK(uc_reg_read(uc, UC_ARM64_REG_PC, &pc));
        TEST_CHECK(x0 == count);
        TEST_CHECK(pc == code_start + count * 4);
    }

    // An emulation in a callback runs through it
    OK(uc_hook_add(uc, &hook, UC_HOOK_CODE, test_arm64_until_translated_cb,
                   &calls, code_start, code_start));
    x0 = 0;
    OK(uc_reg_write(uc, UC_ARM64_REG_X0, &x0));
    OK(uc_emu_start(uc, code_start, code_start + 8, 0, 0));
    OK(uc_reg_read(uc, UC_ARM64_REG_X0, &x0));
    OK(uc_reg_read(uc, UC_ARM64_REG_PC, &pc));
    TEST_CHECK(x0 == 4 + 2);
    TEST_CHECK(pc == code_start + 8);
    OK(uc_close(uc));
}

static void test_arm64_svc_cb(uc_engine *uc, uint32_t intno, void *data)
{
    if (++*(int *)data == 2) { // another one begins in a nested emulation
        uint64_t pc;
        OK(uc_reg_read(uc, UC_ARM64_REG_PC, &pc));
        OK(uc_emu_start(uc, code_start, code_start + 4, 0, 0));
        OK(uc_reg_write(uc, UC_ARM64_REG_PC, &pc));
    }
}

// The return of the kernel ends an exclusive access
static void test_arm64_svc_exclusive(void)
{
    for (int svc = 0; svc < 3; svc++) {
        // ldxr x2, [x1]; svc #0 or nop, twice; stxr w3, x2, [x1]
        const uint32_t code[] = {0xc85f7c22, svc > 0 ? 0xd4000001 : 0xd503201f,
                                 svc > 1 ? 0xd4000001 : 0xd503201f, 0xc8037c22};
        const uint64_t data = 0x10000;
        uc_engine *uc;
        uc_hook hook;
        uint64_t x3 = 7;
        int calls = 0;

        uc_common_setup(&uc, UC_ARCH_ARM64, UC_MODE_ARM, (const char *)code,
                        sizeof(code), UC_CPU_ARM64_A72);
        OK(uc_mem_map(uc, data, 0x1000, UC_PROT_READ | UC_PROT_WRITE));
        OK(uc_hook_add(uc, &hook, UC_HOOK_INTR, test_arm64_svc_cb, &calls, 1,
                       0));
        OK(uc_reg_write(uc, UC_ARM64_REG_X1, &data));
        OK(uc_reg_write(uc, UC_ARM64_REG_X3, &x3));
        OK(uc_emu_start(uc, code_start, code_start + sizeof(code), 0, 0));
        OK(uc_reg_read(uc, UC_ARM64_REG_X3, &x3));
        TEST_CHECK(calls == svc);
        TEST_CHECK(x3 == (svc > 0)); // the status of stxr: 0 when it stored
        OK(uc_close(uc));
    }
}

// The memory of the host mapped twice, to write code and to run it: IC IVAU
// alone tells the mapping that runs it of what the other one has written
static void test_arm64_ic_ivau_aliased(void)
{
    // blr x4; mov x5, x0; str w2, [x1]; ic ivau, x6; dsb ish; isb; blr x4
    const uint32_t code[] = {0xd63f0080, 0xaa0003e5, 0xb9000022, 0xd50b7526,
                             0xd5033b9f, 0xd5033fdf, 0xd63f0080};
    const uint64_t writable = 0x100000, executable = 0x200000;
    // movz x0, #1; ret, in a line that is not the first of its page
    static uint32_t memory[0x2000 / 4] __attribute__((aligned(0x1000)));
    const uint64_t offset = 0x1040;

    for (int tagged = 0; tagged < 2; tagged++) {
        uc_engine *uc;
        uint64_t x0, x5, x1 = writable + offset, x4 = executable + offset;
        uint64_t x2 = 0xd2800040; // movz x0, #2
        uint64_t x6 = x4 + 0x3c;  // any address in the line

        memory[offset / 4] = 0xd2800020;
        memory[offset / 4 + 1] = 0xd65f03c0;
        uc_common_setup(&uc, UC_ARCH_ARM64, UC_MODE_ARM, (const char *)code,
                        sizeof(code), UC_CPU_ARM64_A72);
        OK(uc_mem_map_ptr(uc, writable, sizeof(memory),
                          UC_PROT_READ | UC_PROT_WRITE, memory));
        OK(uc_mem_map_ptr(uc, executable, sizeof(memory),
                          UC_PROT_READ | UC_PROT_EXEC, memory));
        if (tagged) {
            uc_arm64_cp_reg tcr = {2, 0, 3, 0, 2, 1ULL << 37}; // TCR_EL1.TBI0
            OK(uc_reg_write(uc, UC_ARM64_REG_CP_REG, &tcr));
            x6 |= 0xb4ULL << 56;
        }
        OK(uc_reg_write(uc, UC_ARM64_REG_X1, &x1));
        OK(uc_reg_write(uc, UC_ARM64_REG_X2, &x2));
        OK(uc_reg_write(uc, UC_ARM64_REG_X4, &x4));
        OK(uc_reg_write(uc, UC_ARM64_REG_X6, &x6));
        OK(uc_emu_start(uc, code_start, code_start + sizeof(code), 0, 0));
        OK(uc_reg_read(uc, UC_ARM64_REG_X5, &x5));
        OK(uc_reg_read(uc, UC_ARM64_REG_X0, &x0));
        TEST_CHECK(x5 == 1);
        TEST_CHECK(x0 == 2);
        OK(uc_close(uc));
    }
}

// The form of 64 bits leaves the upper halves of the registers alone, and so
// raises no exception for what is in them
static void test_arm64_fcmla_by_element(void)
{
    // msr fpsr, xzr; fcmla v0.4h, v1.4h, v2.h[0], #0; mrs x0, fpsr
    const uint32_t code[] = {0xd51b443f, 0x2f421020, 0xd53b4420};
    const uint64_t cpacr_el1 = 3 << 20;
    const uint64_t v0[] = {0x3c003c003c003c00, 0x3c003c003c003c00};
    const uint64_t v1[] = {0x4000400040004000, 0x7c017c017c017c01}; // NaNs
    const uint64_t v2[] = {0x4200, 0};
    uint64_t result[2], x0 = 0xff;
    uc_engine *uc;

    uc_common_setup(&uc, UC_ARCH_ARM64, UC_MODE_ARM, (const char *)code,
                    sizeof(code), UC_CPU_ARM64_MAX);
    OK(uc_reg_write(uc, UC_ARM64_REG_CPACR_EL1, &cpacr_el1));
    OK(uc_reg_write(uc, UC_ARM64_REG_V0, v0));
    OK(uc_reg_write(uc, UC_ARM64_REG_V1, v1));
    OK(uc_reg_write(uc, UC_ARM64_REG_V2, v2));
    OK(uc_emu_start(uc, code_start, code_start + sizeof(code), 0, 0));
    OK(uc_reg_read(uc, UC_ARM64_REG_V0, result));
    OK(uc_reg_read(uc, UC_ARM64_REG_X0, &x0));
    // 1 + 2 * 3 and 1 + 2 * 0
    TEST_CHECK(result[0] == 0x3c0047003c004700 && result[1] == 0);
    TEST_CHECK(x0 == 0);
    OK(uc_close(uc));
}

// The sum is rounded once, also when the host has a part in it, which it does
// after the first inexact result
static void test_arm64_fused_multiply_add(void)
{
    // msr fpsr, x1; fmla v0.2s, v1.2s, v2.2s; fmla v3.2d, v4.2d, v5.d[0]
    const uint32_t code[] = {0xd51b4421, 0x0e22cc20, 0x4fc51083};
    const uint64_t cpacr_el1 = 3 << 20;
    const uint64_t inexact = 0x10;
    const uint64_t v0[] = {0xc02000003fc00000, 0};
    const uint64_t v1[] = {0x97e4afb13f800000, 0};
    const uint64_t v2[] = {0x6392831a3f800000, 0};
    const uint64_t v3[] = {0x2c9ac46f312038d8, 0x005a36f6a90f7313};
    const uint64_t v4[] = {0x41f0000000000000, 0x41dfffffffc00000};
    const uint64_t v5[] = {0x75f2e2cac3065db3, 0};
    uint64_t result[2];
    uc_engine *uc;

    uc_common_setup(&uc, UC_ARCH_ARM64, UC_MODE_ARM, (const char *)code,
                    sizeof(code), UC_CPU_ARM64_MAX);
    OK(uc_reg_write(uc, UC_ARM64_REG_CPACR_EL1, &cpacr_el1));
    OK(uc_reg_write(uc, UC_ARM64_REG_X1, &inexact));
    OK(uc_reg_write(uc, UC_ARM64_REG_V0, v0));
    OK(uc_reg_write(uc, UC_ARM64_REG_V1, v1));
    OK(uc_reg_write(uc, UC_ARM64_REG_V2, v2));
    OK(uc_reg_write(uc, UC_ARM64_REG_V3, v3));
    OK(uc_reg_write(uc, UC_ARM64_REG_V4, v4));
    OK(uc_reg_write(uc, UC_ARM64_REG_V5, v5));
    OK(uc_emu_start(uc, code_start, code_start + sizeof(code), 0, 0));
    OK(uc_reg_read(uc, UC_ARM64_REG_V0, result));
    TEST_CHECK(result[0] == 0xc02082e140200000 && result[1] == 0);
    OK(uc_reg_read(uc, UC_ARM64_REG_V3, result));
    TEST_CHECK(result[0] == 0x77f2e2cac3065db3 &&
               result[1] == 0x77e2e2cac2e0981d);
    OK(uc_close(uc));
}

static bool test_arm64_stop_in_access_unmapped(uc_engine *uc, uc_mem_type type, uint64_t address, int size,
                                               int64_t value, void *user_data)
{
    uint64_t content = 0x1234;

    OK(uc_mem_map(uc, address & ~0xfffULL, 0x1000, UC_PROT_READ | UC_PROT_WRITE));
    OK(uc_mem_write(uc, address, &content, sizeof(content)));
    OK(uc_emu_stop(uc));
    return true;
}

static void test_arm64_stop_in_access_mmio(uc_engine *uc, uint64_t offset, unsigned size, uint64_t value,
                                           void *user_data)
{
    ++*(int *)user_data;
    OK(uc_emu_stop(uc));
}

/* A callback for an access stops the run at the instruction, and not at the end of its block. */
static void test_arm64_stop_in_access(void)
{
    uc_engine *uc;
    uc_hook hook;
    uint64_t x0 = 0x40008, x1 = 0, x2 = 0x80000000, pc;
    int writes = 0;
    /*
     * add x1, x1, #1
     * ldr x0, [x0]
     * add x1, x1, #1
     * str w1, [x2]
     * add x1, x1, #1
     */
    char code[] = "\x21\x04\x00\x91\x00\x00\x40\xf9\x21\x04\x00\x91\x41\x00\x00\xb9\x21\x04\x00\x91";

    uc_common_setup(&uc, UC_ARCH_ARM64, UC_MODE_ARM, code, sizeof(code) - 1, UC_CPU_ARM64_A72);
    OK(uc_mmio_map(uc, x2, 0x1000, NULL, NULL, test_arm64_stop_in_access_mmio, &writes));
    OK(uc_hook_add(uc, &hook, UC_HOOK_MEM_READ_UNMAPPED, test_arm64_stop_in_access_unmapped, NULL, 1, 0));
    OK(uc_reg_write(uc, UC_ARM64_REG_X0, &x0));
    OK(uc_reg_write(uc, UC_ARM64_REG_X1, &x1));
    OK(uc_reg_write(uc, UC_ARM64_REG_X2, &x2));

    /* The load has not been done yet, so it can run again */
    OK(uc_emu_start(uc, code_start, code_start + sizeof(code) - 1, 0, 0));
    OK(uc_reg_read(uc, UC_ARM64_REG_PC, &pc));
    OK(uc_reg_read(uc, UC_ARM64_REG_X0, &x0));
    OK(uc_reg_read(uc, UC_ARM64_REG_X1, &x1));
    TEST_CHECK(pc == code_start + 4);
    TEST_CHECK(x0 == 0x40008);
    TEST_CHECK(x1 == 1);

    OK(uc_emu_start(uc, pc, code_start + sizeof(code) - 1, 0, 0));
    OK(uc_reg_read(uc, UC_ARM64_REG_PC, &pc));
    OK(uc_reg_read(uc, UC_ARM64_REG_X0, &x0));
    OK(uc_reg_read(uc, UC_ARM64_REG_X1, &x1));
    TEST_CHECK(pc == code_start + 12);
    TEST_CHECK(x0 == 0x1234);
    TEST_CHECK(x1 == 2);
    TEST_CHECK(writes == 1);

    OK(uc_close(uc));
}

static void test_arm64_fp16_undefined(void)
{
    // three registers of the same type without an operation, fmov v4.4h with
    // the bit that only fmov v4.2d has, two registers without an operation,
    // the scalar forms of fabs, fneg and fsqrt that vectors have, the vector
    // form of frecpx that scalars have, then fmaxnmv and fmaxnmp of half
    // precision with the lower bit of the size
    static const uint32_t codes[] = {0x0e432c44, 0x0ec31c44, 0x0ec32444,
                                     0x0ec32c44, 0x2e430c44, 0x2ec30c44,
                                     0x2ec31c44, 0x2ec33c44, 0x2f03fc44,
                                     0x0e780844, 0x5ef9c844, 0x7ef9e844,
                                     0x5ef8f844, 0x7ef8f844, 0x7ef9f844,
                                     0x0ef9f844, 0x0e70c844, 0x5e70c844};
    size_t i;

    for (i = 0; i < sizeof(codes) / sizeof(codes[0]); i++) {
        uc_engine *uc;

        uc_common_setup(&uc, UC_ARCH_ARM64, UC_MODE_ARM,
                        (const char *)&codes[i], 4, UC_CPU_ARM64_MAX);
        uc_assert_err(UC_ERR_EXCEPTION,
                      uc_emu_start(uc, code_start, code_start + 4, 0, 0));
        OK(uc_close(uc));
    }
}

static void test_arm64_sabd_overflow(void)
{
    uc_engine *uc;
    uint32_t code = 0x4ea27420; // sabd v0.4s, v1.4s, v2.4s
    int32_t a[4] = {INT32_MIN, 1, INT32_MAX, 5};
    int32_t b[4] = {1, INT32_MIN, -1, 7};
    uint32_t out[4];

    uc_common_setup(&uc, UC_ARCH_ARM64, UC_MODE_ARM, (const char *)&code, 4,
                    UC_CPU_ARM64_MAX);
    OK(uc_reg_write(uc, UC_ARM64_REG_V1, a));
    OK(uc_reg_write(uc, UC_ARM64_REG_V2, b));
    OK(uc_emu_start(uc, code_start, code_start + 4, 0, 0));
    OK(uc_reg_read(uc, UC_ARM64_REG_V0, out));
    TEST_CHECK(out[0] == 0x80000001);
    TEST_CHECK(out[1] == 0x80000001);
    TEST_CHECK(out[2] == 0x80000000);
    TEST_CHECK(out[3] == 2);
    OK(uc_close(uc));
}

static void test_arm64_fcvtzs_half_scalar(void)
{
    uc_engine *uc;
    uint32_t code = 0x5f1ffc20; // fcvtzs h0, h1, #1
    uint64_t in[2] = {0xc000, 0}, out[2] = {0, 0};

    uc_common_setup(&uc, UC_ARCH_ARM64, UC_MODE_ARM, (const char *)&code, 4,
                    UC_CPU_ARM64_MAX);
    OK(uc_reg_write(uc, UC_ARM64_REG_Q1, &in));
    OK(uc_emu_start(uc, code_start, code_start + 4, 0, 0));
    OK(uc_reg_read(uc, UC_ARM64_REG_Q0, &out));
    TEST_CHECK(out[0] == 0xfffc && out[1] == 0);
    TEST_MSG("0x%" PRIx64 " 0x%" PRIx64, out[1], out[0]);
    OK(uc_close(uc));
}

// Unidbg: a context has the registers of SVE from the first code on that uses them
static void test_arm64_sve_context(void)
{
    const uint32_t code[] = {
        0xd5181040, // msr cpacr_el1, x0
        0xd5181201, // msr zcr_el1, x1
        0xd5033fdf, // isb
        0x2518e3e0, // ptrue p0.b
        0x2538c020, // mov z0.b, #1
        0x2538c040, // mov z0.b, #2
        0x04012001, // uaddv d1, p0, z0.b
    };
    const uint64_t vectors = 0x4d5e6f708192a3b4, x0 = 0x330000, x1 = 1;
    uint64_t q0[2] = {vectors, ~vectors}, d1 = 0;
    uc_arm64_cp_reg cptr_el3 = {1, 1, 3, 6, 2, 1 << 8}; // EZ
    uc_arm64_cp_reg zcr_el3 = {1, 2, 3, 6, 0, 1};
    uc_arm64_cp_reg zcr_el2 = {1, 2, 3, 4, 0, 1};
    uc_context *before, *ones;
    uc_engine *uc, *other;

    uc_common_setup(&uc, UC_ARCH_ARM64, UC_MODE_ARM, (const char *)code,
                    sizeof(code), UC_CPU_ARM64_MAX);
    uc_common_setup(&other, UC_ARCH_ARM64, UC_MODE_ARM, (const char *)code,
                    sizeof(code), UC_CPU_ARM64_MAX);
    OK(uc_reg_write(uc, UC_ARM64_REG_CP_REG, &cptr_el3));
    OK(uc_reg_write(uc, UC_ARM64_REG_CP_REG, &zcr_el3));
    OK(uc_reg_write(uc, UC_ARM64_REG_CP_REG, &zcr_el2));
    OK(uc_context_alloc(uc, &before));
    OK(uc_context_alloc(uc, &ones));
    OK(uc_reg_write(uc, UC_ARM64_REG_Q0, q0));
    OK(uc_context_save(uc, before));

    // vectors of 32 bytes
    OK(uc_reg_write(uc, UC_ARM64_REG_X0, &x0));
    OK(uc_reg_write(uc, UC_ARM64_REG_X1, &x1));
    OK(uc_emu_start(uc, code_start, code_start + 20, 0, 0));
    OK(uc_context_save(uc, ones));
    OK(uc_emu_start(uc, code_start + 20, code_start + 28, 0, 0));
    OK(uc_reg_read(uc, UC_ARM64_REG_D1, &d1));
    TEST_CHECK(d1 == 64);
    OK(uc_context_restore(uc, ones));
    OK(uc_emu_start(uc, code_start + 24, code_start + 28, 0, 0));
    OK(uc_reg_read(uc, UC_ARM64_REG_D1, &d1));
    TEST_CHECK(d1 == 32);

    // of an engine that has not run such code
    OK(uc_context_restore(other, ones));
    OK(uc_emu_start(other, code_start + 24, code_start + 28, 0, 0));
    OK(uc_reg_read(other, UC_ARM64_REG_D1, &d1));
    TEST_CHECK(d1 == 32);

    // and what was saved before that code ran, whose sum is that of the vector register
    OK(uc_context_restore(uc, before));
    q0[0] = q0[1] = 0;
    OK(uc_reg_read(uc, UC_ARM64_REG_Q0, q0));
    TEST_CHECK(q0[0] == vectors && q0[1] == ~vectors);
    OK(uc_reg_write(uc, UC_ARM64_REG_X0, &x0));
    OK(uc_reg_write(uc, UC_ARM64_REG_X1, &x1));
    OK(uc_emu_start(uc, code_start, code_start + 16, 0, 0));
    OK(uc_emu_start(uc, code_start + 24, code_start + 28, 0, 0));
    OK(uc_reg_read(uc, UC_ARM64_REG_D1, &d1));
    TEST_CHECK(d1 == 8 * 0xff);

    OK(uc_context_free(before));
    OK(uc_context_free(ones));
    OK(uc_close(uc));
    OK(uc_close(other));
}

// Translated code stores to a page itself once it has written there. The page
// gets code then, which the next store changes
static void test_arm64_code_on_written_page(void)
{
    // str w1, [x0]; str w3, [x0, #4]; str w1, [x0]
    // blr x0; mov w5, w2; str w4, [x0]; blr x0
    const uint32_t code[] = {0xb9000001, 0xb9000403, 0xb9000001, 0xd63f0000,
                             0x2a0203e5, 0xb9000004, 0xd63f0000};
    const uint64_t page = 0x100000;

    for (int perms = UC_PROT_WRITE; perms <= UC_PROT_ALL;
         perms += UC_PROT_EXEC) { // executable later, or from the start
        uc_engine *uc;
        uint64_t x0 = page, x1 = 0x52800022; // mov w2, #1
        uint64_t x3 = 0xd65f03c0;            // ret
        uint64_t x4 = 0x52800042, x2, x5;    // mov w2, #2

        uc_common_setup(&uc, UC_ARCH_ARM64, UC_MODE_ARM, (const char *)code,
                        sizeof(code), UC_CPU_ARM64_A72);
        OK(uc_mem_map(uc, page, 0x1000, perms | UC_PROT_READ));
        OK(uc_reg_write(uc, UC_ARM64_REG_X0, &x0));
        OK(uc_reg_write(uc, UC_ARM64_REG_X1, &x1));
        OK(uc_reg_write(uc, UC_ARM64_REG_X3, &x3));
        OK(uc_reg_write(uc, UC_ARM64_REG_X4, &x4));
        OK(uc_emu_start(uc, code_start, code_start + 12, 0, 0));
        OK(uc_mem_protect(uc, page, 0x1000, UC_PROT_ALL));
        OK(uc_emu_start(uc, code_start + 12, code_start + sizeof(code), 0, 0));
        OK(uc_reg_read(uc, UC_ARM64_REG_X5, &x5));
        OK(uc_reg_read(uc, UC_ARM64_REG_X2, &x2));
        TEST_CHECK(x5 == 1);
        TEST_CHECK(x2 == 2);
        OK(uc_close(uc));
    }
}

static void test_arm64_count_bytes_cb(uc_engine *uc, uc_mem_type type,
                                      uint64_t address, int size, int64_t value,
                                      void *data)
{
    *(int *)data += size;
}

static bool test_arm64_unmapped_cb(uc_engine *uc, uc_mem_type type,
                                   uint64_t address, int size, int64_t value,
                                   void *data)
{
    return false;
}

// DC ZVA clears its block and no more, and a write hook hears of each byte,
// also when the page has been written before
static void test_arm64_dc_zva_on_written_page(void)
{
    const uint32_t code[] = {0xb9000001, 0xd50b7426}; // str w1, [x0]; dc zva, x6
    const uint64_t page = 0x100000;

    for (int perms = UC_PROT_WRITE; perms <= UC_PROT_ALL;
         perms += UC_PROT_EXEC) {
        uc_engine *uc;
        uc_hook hook, unmapped;
        uint8_t memory[0x1000];
        uint64_t x0 = page, x1 = ~0ULL, x6 = page + 0x47;
        int count = 0;

        uc_common_setup(&uc, UC_ARCH_ARM64, UC_MODE_ARM, (const char *)code,
                        sizeof(code), UC_CPU_ARM64_A72);
        OK(uc_mem_map(uc, page, 0x1000, perms | UC_PROT_READ));
        OK(uc_hook_add(uc, &unmapped, UC_HOOK_MEM_WRITE_UNMAPPED,
                       test_arm64_unmapped_cb, NULL, 1, 0));
        OK(uc_reg_write(uc, UC_ARM64_REG_X0, &x0));
        OK(uc_reg_write(uc, UC_ARM64_REG_X1, &x1));
        OK(uc_reg_write(uc, UC_ARM64_REG_X6, &x6));
        for (int run = 0; run < 3; run++) {
            if (run == 2) {
                OK(uc_hook_add(uc, &hook, UC_HOOK_MEM_WRITE,
                               test_arm64_count_bytes_cb, &count, 1, 0));
                // what was translated without it does not call it
                OK(uc_ctl_remove_cache(uc, code_start,
                                       code_start + sizeof(code)));
            }
            memset(memory, 0xff, sizeof(memory));
            OK(uc_mem_write(uc, page, memory, sizeof(memory)));
            OK(uc_emu_start(uc, code_start, code_start + sizeof(code), 0, 0));
            OK(uc_mem_read(uc, page, memory, sizeof(memory)));
            for (int i = 0; i < (int)sizeof(memory); i++) {
                if (!TEST_CHECK(memory[i] ==
                                (i >= 0x40 && i < 0x80 ? 0 : 0xff))) {
                    break;
                }
            }
        }
        TEST_CHECK(count == 4 + 64);
        // and a fault is where the register points to
        x6 = 0x200047;
        OK(uc_reg_write(uc, UC_ARM64_REG_X6, &x6));
        uc_assert_err(UC_ERR_WRITE_UNMAPPED,
                      uc_emu_start(uc, code_start, code_start + sizeof(code), 0,
                                   0));
        OK(uc_close(uc));
    }
}

static int64_t test_arm64_element(const uint8_t *v, int size, int i, bool sign)
{
    uint64_t x = 0;
    for (int b = 0; b < 1 << size; b++) {
        x |= (uint64_t)v[(i << size) + b] << (8 * b);
    }
    int shift = 64 - (8 << size);
    return sign ? (int64_t)(x << shift) >> shift : (int64_t)x;
}

// The comparisons of integers with zero, and the operations on neighbours
static void test_arm64_neon_cmp0_pairwise(void)
{
    // cmgt, cmge, cmeq, cmle, cmlt (zero), addp, smaxp, umaxp, sminp, uminp
    const uint32_t ops[] = {0x0e208800, 0x2e208800, 0x0e209800, 0x2e209800,
                            0x0e20a800, 0x0e20bc00, 0x0e20a400, 0x2e20a400,
                            0x0e20ac00, 0x2e20ac00};
    uint64_t seed = 88172645463325252ULL;
    uc_engine *uc;

    OK(uc_open(UC_ARCH_ARM64, UC_MODE_ARM, &uc));
    OK(uc_mem_map(uc, code_start, 0x1000, UC_PROT_ALL));
    for (int test = 0; test < 10 * 4 * 2 * 3 * 4; test++) {
        int op = test % 10, size = test / 10 % 4, q = test / 40 % 2;
        int regs = test / 80 % 3; // rd: another one, rn or rm
        int count = (8 << q) >> size, rd = regs == 0 ? 0 : regs;
        uint8_t v[3][16], actual[16], expected[16] = {0};
        uint32_t insn = ops[op] | q << 30 | size << 22 | 1 << 5 | rd;

        if (op >= 5) {
            insn |= 2 << 16;
        }
        if (size == 3 && (!q || op > 5)) {
            continue; // there is none
        }
        for (int i = 0; i < 48; i++) {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            // often 0 or an extreme value
            v[i / 16][i % 16] = seed >> 60 < 6   ? 0
                                : seed >> 60 < 8 ? 0x80
                                : seed >> 60 < 9 ? 0x7f
                                                 : seed >> 24;
        }
        for (int i = 0; i < count; i++) {
            int64_t r;
            if (op < 5) {
                int64_t a = test_arm64_element(v[1], size, i, true);
                r = -(op == 0   ? a > 0
                      : op == 1 ? a >= 0
                      : op == 2 ? a == 0
                      : op == 3 ? a <= 0
                                : a < 0);
            } else {
                bool sign = op == 6 || op == 8;
                const uint8_t *from = v[i < count / 2 ? 1 : 2];
                int64_t a = test_arm64_element(from, size, i * 2 % count, sign);
                int64_t b =
                    test_arm64_element(from, size, i * 2 % count + 1, sign);
                r = op == 5 ? (int64_t)((uint64_t)a + (uint64_t)b)
                    : op < 8 ? (a > b ? a : b)
                             : (a < b ? a : b);
            }
            for (int b = 0; b < 1 << size; b++) {
                expected[(i << size) + b] = (uint64_t)r >> (8 * b);
            }
        }
        OK(uc_mem_write(uc, code_start, &insn, 4));
        OK(uc_ctl_remove_cache(uc, code_start, code_start + 4));
        for (int i = 0; i < 3; i++) {
            OK(uc_reg_write(uc, UC_ARM64_REG_Q0 + i, v[i]));
        }
        OK(uc_emu_start(uc, code_start, code_start + 4, 0, 0));
        OK(uc_reg_read(uc, UC_ARM64_REG_Q0 + rd, actual));
        TEST_CHECK(memcmp(actual, expected, 16) == 0);
        TEST_MSG("insn %08x", insn);
    }
    OK(uc_close(uc));
}

/* Unidbg: indirect branches find the translations of their targets in a table, two of these have the same entry */
static void test_arm64_branch_targets_run(uc_engine *uc, const uint64_t *targets, uint64_t sum)
{
    uint64_t x2 = 0;

    for (int i = 0; i < 3; i++) {
        OK(uc_reg_write(uc, UC_ARM64_REG_X4 + i, &targets[i]));
    }
    OK(uc_reg_write(uc, UC_ARM64_REG_X2, &x2));
    OK(uc_emu_start(uc, code_start, code_start + 0x18, 0, 0));
    OK(uc_reg_read(uc, UC_ARM64_REG_X2, &x2));
    TEST_CHECK(x2 == 20 * sum);
    TEST_MSG("0x%" PRIx64 " != 20 * 0x%" PRIx64, x2, sum);
}

static void test_arm64_branch_targets(void)
{
    const uint32_t code[] = {
        0xd2800283, // mov x3, #20
        0xd63f0080, // blr x4
        0xd63f00a0, // blr x5
        0xd63f00c0, // blr x6
        0xf1000463, // subs x3, x3, #1
        0x54ffff81, // b.ne #-16
    };
    const uint32_t add_1[] = {0x91000442, 0xd65f03c0};     // add x2, x2, #1; ret
    const uint32_t add_2[] = {0x91000842, 0xd65f03c0};     // add x2, x2, #2; ret
    const uint32_t add_0x10[] = {0x91004042, 0xd65f03c0};  // add x2, x2, #0x10; ret
    const uint32_t add_0x100[] = {0x91040042, 0xd65f03c0}; // add x2, x2, #0x100; ret
    const uint64_t targets[] = {0x10000, 0x12000, 0x10100};
    const int models[] = {UC_CPU_ARM64_A72, UC_CPU_ARM64_MAX};

    for (int i = 0; i < 2; i++) {
        uc_engine *uc;

        uc_common_setup(&uc, UC_ARCH_ARM64, UC_MODE_ARM, (const char *)code, sizeof(code), models[i]);
        OK(uc_mem_map(uc, 0x10000, 0x3000, UC_PROT_ALL));
        OK(uc_mem_write(uc, targets[0], add_1, sizeof(add_1)));
        OK(uc_mem_write(uc, targets[1], add_0x10, sizeof(add_0x10)));
        OK(uc_mem_write(uc, targets[2], add_0x100, sizeof(add_0x100)));
        test_arm64_branch_targets_run(uc, targets, 0x111);

        // the code of one changes
        OK(uc_mem_write(uc, targets[0], add_2, sizeof(add_2)));
        OK(uc_ctl_remove_cache(uc, targets[0], targets[0] + sizeof(add_2)));
        test_arm64_branch_targets_run(uc, targets, 0x112);

        // other memory is where one was
        OK(uc_mem_unmap(uc, 0x12000, 0x1000));
        OK(uc_mem_map(uc, 0x12000, 0x1000, UC_PROT_ALL));
        OK(uc_mem_write(uc, targets[1], add_1, sizeof(add_1)));
        test_arm64_branch_targets_run(uc, targets, 0x103);

        // and all are gone
        OK(uc_ctl_flush_tb(uc));
        OK(uc_mem_write(uc, targets[2], add_0x10, sizeof(add_0x10)));
        test_arm64_branch_targets_run(uc, targets, 0x13);

        // nothing is at 0, and no entry without a target is taken for it
        uint64_t zero = 0;
        OK(uc_reg_write(uc, UC_ARM64_REG_X4, &zero));
        uc_assert_err(UC_ERR_FETCH_UNMAPPED, uc_emu_start(uc, code_start, code_start + sizeof(code), 0, 0));
        OK(uc_close(uc));
    }
}

static void test_arm64_crc32(void)
{
    const uint32_t code[] = {
        0x9ac24c00, // crc32x w0, w0, x2
        0x1ac34000, // crc32b w0, w0, w3
        0x9ac25c21, // crc32cx w1, w1, x2
        0x1ac35021, // crc32cb w1, w1, w3
        0x1ac24884, // crc32w w4, w4, w2
        0x1ac54484, // crc32h w4, w4, w5
        0x1ac64084, // crc32b w4, w4, w6
    };
    uc_engine *uc;
    // "12345678", "9", "56" and "7"
    uint64_t x0 = 0xffffffff, x1 = 0xffffffff, x2 = 0x3837363534333231, x3 = 0x39, x4 = 0xffffffff, x5 = 0x3635, x6 = 0x37;

    uc_common_setup(&uc, UC_ARCH_ARM64, UC_MODE_ARM, (const char *)code, sizeof(code), UC_CPU_ARM64_A72);
    OK(uc_reg_write(uc, UC_ARM64_REG_X0, &x0));
    OK(uc_reg_write(uc, UC_ARM64_REG_X1, &x1));
    OK(uc_reg_write(uc, UC_ARM64_REG_X2, &x2));
    OK(uc_reg_write(uc, UC_ARM64_REG_X3, &x3));
    OK(uc_reg_write(uc, UC_ARM64_REG_X4, &x4));
    OK(uc_reg_write(uc, UC_ARM64_REG_X5, &x5));
    OK(uc_reg_write(uc, UC_ARM64_REG_X6, &x6));
    OK(uc_emu_start(uc, code_start, code_start + sizeof(code), 0, 0));
    OK(uc_reg_read(uc, UC_ARM64_REG_X0, &x0));
    OK(uc_reg_read(uc, UC_ARM64_REG_X1, &x1));
    OK(uc_reg_read(uc, UC_ARM64_REG_X4, &x4));
    TEST_CHECK(x0 == (0xcbf43926 ^ 0xffffffff)); // the check values of both, for "123456789"
    TEST_CHECK(x1 == (0xe3069283 ^ 0xffffffff));
    TEST_CHECK(x4 == (0x5003699f ^ 0xffffffff)); // "1234567"
    OK(uc_close(uc));
}

static uc_engine *simd_setup(const uint32_t *code, size_t size)
{
    const uint64_t cpacr_el1 = 3 << 20;
    uc_engine *uc;

    uc_common_setup(&uc, UC_ARCH_ARM64, UC_MODE_ARM, (const char *)code, size, UC_CPU_ARM64_MAX);
    OK(uc_reg_write(uc, UC_ARM64_REG_CPACR_EL1, &cpacr_el1));
    return uc;
}

static uint64_t simd_low(uc_engine *uc, int reg)
{
    uint64_t value[2];

    OK(uc_reg_read(uc, reg, value));
    return value[0];
}

static void test_arm64_fpsr_hook(uc_engine *uc, uc_mem_type type, uint64_t address, int size, int64_t value,
                                 void *user_data)
{
    volatile double zero = 0;
    uint32_t fpsr;

    OK(uc_reg_read(uc, UC_ARM64_REG_FPSR, &fpsr));
    TEST_CHECK(fpsr == 0x08000010);
    *(volatile double *)user_data = zero / zero; // IOC of the caller
}

// The exceptions are the ones of the guest's instructions, whatever a callback calculates
static void test_arm64_fpsr(void)
{
    const uint32_t code[] = {
        0x1e621820, // fdiv d0, d1, d2
        0xd53b4420, // mrs x0, fpsr
        0x4e230c63, // sqadd v3.16b, v3.16b, v3.16b
        0x3dc00024, // ldr q4, [x1]
        0x1e661825, // fdiv d5, d1, d6
        0xd53b4422, // mrs x2, fpsr
        0xd51b443f, // msr fpsr, xzr
        0x1e612827, // fadd d7, d1, d1
        0xd53b4423, // mrs x3, fpsr
        0x1e621820, // fdiv d0, d1, d2
    };
    const double d1[] = {1, 0}, d2[] = {3, 0}, d6[] = {0, 0};
    const uint64_t v3[] = {0x7f, 0}, x1 = code_start;
    uc_engine *uc = simd_setup(code, sizeof(code));
    double result;
    uint64_t x0, x2, x3;
    uint32_t fpsr, zero = 0;
    uc_context *context;
    uc_hook hook;

    OK(uc_hook_add(uc, &hook, UC_HOOK_MEM_READ, test_arm64_fpsr_hook, &result, 1, 0));
    OK(uc_reg_write(uc, UC_ARM64_REG_V1, d1));
    OK(uc_reg_write(uc, UC_ARM64_REG_V2, d2));
    OK(uc_reg_write(uc, UC_ARM64_REG_V3, v3));
    OK(uc_reg_write(uc, UC_ARM64_REG_V6, d6));
    OK(uc_reg_write(uc, UC_ARM64_REG_X1, &x1));
    OK(uc_emu_start(uc, code_start, code_start + sizeof(code), 0, 0));
    OK(uc_reg_read(uc, UC_ARM64_REG_X0, &x0));
    OK(uc_reg_read(uc, UC_ARM64_REG_X2, &x2));
    OK(uc_reg_read(uc, UC_ARM64_REG_X3, &x3));
    TEST_CHECK(x0 == 0x10);       // inexact
    TEST_CHECK(x2 == 0x08000012); // and a division by 0, and the saturation
    TEST_CHECK(x3 == 0);
    OK(uc_reg_read(uc, UC_ARM64_REG_FPSR, &fpsr));
    TEST_CHECK(fpsr == 0x10);

    // a context has them too
    OK(uc_context_alloc(uc, &context));
    OK(uc_context_save(uc, context));
    OK(uc_reg_write(uc, UC_ARM64_REG_FPSR, &zero));
    OK(uc_reg_read(uc, UC_ARM64_REG_FPSR, &fpsr));
    TEST_CHECK(fpsr == 0);
    OK(uc_context_reg_read(context, UC_ARM64_REG_FPSR, &fpsr));
    TEST_CHECK(fpsr == 0x10);
    OK(uc_context_restore(uc, context));
    OK(uc_reg_read(uc, UC_ARM64_REG_FPSR, &fpsr));
    TEST_CHECK(fpsr == 0x10);
    OK(uc_context_free(context));
    OK(uc_close(uc));
}

static void test_arm64_fpcr_hook(uc_engine *uc, uint64_t address, uint32_t size, void *user_data)
{
    const uint32_t up = 1 << 22;

    if (address == code_start) {
        OK(uc_reg_write(uc, UC_ARM64_REG_FPCR, &up));
    }
}

// The mode can change in a block, before it, and in a context
static void test_arm64_fpcr(void)
{
    const uint32_t code[] = {
        0x1e621823, // fdiv d3, d1, d2
        0xd51b4400, // msr fpcr, x0
        0x1e621824, // fdiv d4, d1, d2
        0xd51b441f, // msr fpcr, xzr
        0x1e621825, // fdiv d5, d1, d2
    };
    const uint32_t loop[] = {
        0x14000001, // b .+4
        0x1e621823, // fdiv d3, d1, d2
    };
    const double d1[] = {1, 0}, d2[] = {3, 0};
    const uint64_t up = 1 << 22, near_ = 0x3fd5555555555555;
    uint32_t fpcr;
    uc_engine *uc = simd_setup(code, sizeof(code));
    uc_context *context;
    uc_hook hook;

    OK(uc_reg_write(uc, UC_ARM64_REG_V1, d1));
    OK(uc_reg_write(uc, UC_ARM64_REG_V2, d2));
    OK(uc_reg_write(uc, UC_ARM64_REG_X0, &up));
    for (int i = 0; i < 2; i++) {
        OK(uc_emu_start(uc, code_start, code_start + sizeof(code), 0, 0));
        TEST_CHECK(simd_low(uc, UC_ARM64_REG_D3) == near_);
        TEST_CHECK(simd_low(uc, UC_ARM64_REG_D4) == near_ + 1);
        TEST_CHECK(simd_low(uc, UC_ARM64_REG_D5) == near_);
    }

    OK(uc_context_alloc(uc, &context));
    OK(uc_context_save(uc, context));
    fpcr = (uint32_t)up;
    OK(uc_context_reg_write(context, UC_ARM64_REG_FPCR, &fpcr));
    OK(uc_context_restore(uc, context));
    OK(uc_emu_start(uc, code_start, code_start + sizeof(code), 0, 0));
    TEST_CHECK(simd_low(uc, UC_ARM64_REG_D3) == near_ + 1);
    TEST_CHECK(simd_low(uc, UC_ARM64_REG_D5) == near_);
    OK(uc_context_free(context));

    OK(uc_reg_write(uc, UC_ARM64_REG_FPCR, &fpcr));
    OK(uc_emu_start(uc, code_start, code_start + sizeof(code), 0, 0));
    TEST_CHECK(simd_low(uc, UC_ARM64_REG_D3) == near_ + 1);
    fpcr = 0;
    OK(uc_reg_write(uc, UC_ARM64_REG_FPCR, &fpcr));
    OK(uc_emu_start(uc, code_start, code_start + 4, 0, 0));
    TEST_CHECK(simd_low(uc, UC_ARM64_REG_D3) == near_);

    // from a callback it is there in the next block
    OK(uc_mem_write(uc, code_start, loop, sizeof(loop)));
    OK(uc_ctl_remove_cache(uc, code_start, code_start + sizeof(loop)));
    OK(uc_hook_add(uc, &hook, UC_HOOK_CODE, test_arm64_fpcr_hook, NULL, 1, 0));
    OK(uc_emu_start(uc, code_start, code_start + sizeof(loop), 0, 0));
    TEST_CHECK(simd_low(uc, UC_ARM64_REG_D3) == near_ + 1);
    OK(uc_close(uc));
}

typedef struct {
    int count;
    uint64_t address[64];
    int size[64];
} Accesses;

static void test_arm64_simd_access_hook(uc_engine *uc, uc_mem_type type, uint64_t address, int size, int64_t value,
                                        void *user_data)
{
    Accesses *accesses = user_data;

    accesses->address[accesses->count] = address;
    accesses->size[accesses->count++] = size;
}

static bool test_arm64_simd_access_invalid(uc_engine *uc, uc_mem_type type, uint64_t address, int size, int64_t value,
                                           void *user_data)
{
    test_arm64_simd_access_hook(uc, type, address, size, value, user_data);
    return false;
}

// Accesses of 8 to 128 bits at all places of a page, with and without hooks
static void test_arm64_simd_access(void)
{
    const uint32_t code[] = {
        0x3dc00000, // ldr q0, [x0]
        0x3d800020, // str q0, [x1]
        0x4e208401, // add v1.16b, v0.16b, v0.16b
        0xad400c02, // ldp q2, q3, [x0]
        0xad010c22, // stp q2, q3, [x1, #32]
        0x3d400004, // ldr b4, [x0]
        0x7d400005, // ldr h5, [x0]
        0xbd400006, // ldr s6, [x0]
        0xfd400007, // ldr d7, [x0]
        0x3d000044, // str b4, [x2]
        0x7d000445, // str h5, [x2, #2]
        0xbd000446, // str s6, [x2, #4]
        0xfd000447, // str d7, [x2, #8]
        0x4c402010, // ld1 {v16.16b-v19.16b}, [x0]
        0x0c002070, // st1 {v16.8b-v19.8b}, [x3]
    };
    const uint64_t data = 0x200000;
    uc_engine *uc = simd_setup(code, sizeof(code));
    uint8_t in[64], out[64], ones[16];
    Accesses accesses = {0};
    uint64_t x0, x1, x2, x3, pc, value[2];
    uc_hook hook;

    for (int i = 0; i < 64; i++) {
        in[i] = 0x81 + i * 3;
    }
    memset(ones, 0xff, sizeof(ones));
    OK(uc_mem_map(uc, data, 0x4000, UC_PROT_READ | UC_PROT_WRITE));
    for (int hooks = 0; hooks < 2; hooks++) {
        if (hooks) {
            OK(uc_hook_add(uc, &hook, UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE, test_arm64_simd_access_hook, &accesses, 1,
                           0));
        }
        for (int offset = 0; offset < 72; offset++) {
            x0 = data + 0x1000 - offset;
            x1 = data + 0x2000 - offset;
            x2 = data + 0x3000 - offset;
            x3 = data + 0x3100 + offset;
            OK(uc_mem_write(uc, x0, in, sizeof(in)));
            OK(uc_reg_write(uc, UC_ARM64_REG_X0, &x0));
            OK(uc_reg_write(uc, UC_ARM64_REG_X1, &x1));
            OK(uc_reg_write(uc, UC_ARM64_REG_X2, &x2));
            OK(uc_reg_write(uc, UC_ARM64_REG_X3, &x3));
            for (int i = 4; i < 8; i++) {
                OK(uc_reg_write(uc, UC_ARM64_REG_V0 + i, ones));
            }
            accesses.count = 0;
            OK(uc_emu_start(uc, code_start, code_start + sizeof(code), 0, 0));
            TEST_CHECK(accesses.count == (hooks ? 32 : 0));
            OK(uc_mem_read(uc, x1, out, 64));
            TEST_CHECK(memcmp(out, in, 16) == 0 && memcmp(out + 32, in, 32) == 0);
            OK(uc_mem_read(uc, x2, out, 16));
            TEST_CHECK(out[0] == in[0] && memcmp(out + 2, in, 2) == 0 && memcmp(out + 4, in, 4) == 0 &&
                       memcmp(out + 8, in, 8) == 0);
            OK(uc_mem_read(uc, x3, out, 32));
            TEST_CHECK(memcmp(out, in, 8) == 0 && memcmp(out + 8, in + 16, 8) == 0 &&
                       memcmp(out + 16, in + 32, 8) == 0 && memcmp(out + 24, in + 48, 8) == 0);
            for (int i = 0; i < 4; i++) { // the rest of the register is 0
                memset(out, 0, 16);
                memcpy(out, in, (size_t)1 << i);
                OK(uc_reg_read(uc, UC_ARM64_REG_V4 + i, value));
                TEST_CHECK(memcmp(value, out, 16) == 0);
            }
            OK(uc_reg_read(uc, UC_ARM64_REG_V1, value));
            TEST_CHECK((uint8_t)value[0] == (uint8_t)(in[0] * 2) && value[1] >> 56 == (uint8_t)(in[15] * 2));
        }
        if (hooks) {
            TEST_CHECK(accesses.address[0] == x0 && accesses.size[0] == 8);
            TEST_CHECK(accesses.address[1] == x0 + 8 && accesses.size[1] == 8);
            TEST_CHECK(accesses.address[2] == x1 && accesses.address[3] == x1 + 8);
            OK(uc_hook_del(uc, hook));
        }
    }

    // the second half is on a page that is not there, then on one that can not be written
    OK(uc_hook_add(uc, &hook, UC_HOOK_MEM_INVALID, test_arm64_simd_access_invalid, &accesses, 1, 0));
    accesses.count = 0;
    x0 = data + 0x4000 - 8;
    OK(uc_reg_write(uc, UC_ARM64_REG_X0, &x0));
    OK(uc_reg_write(uc, UC_ARM64_REG_V0, ones));
    uc_assert_err(UC_ERR_READ_UNMAPPED, uc_emu_start(uc, code_start, code_start + sizeof(code), 0, 0));
    TEST_CHECK(accesses.count == 1 && accesses.address[0] == data + 0x4000 && accesses.size[0] == 8);
    OK(uc_reg_read(uc, UC_ARM64_REG_V0, value));
    TEST_CHECK(memcmp(value, ones, 16) == 0);
    OK(uc_reg_read(uc, UC_ARM64_REG_PC, &pc));
    TEST_CHECK(pc == code_start);

    accesses.count = 0;
    x0 = data;
    x1 = data + 0x3000 - 8;
    OK(uc_reg_write(uc, UC_ARM64_REG_X0, &x0));
    OK(uc_reg_write(uc, UC_ARM64_REG_X1, &x1));
    OK(uc_mem_protect(uc, data + 0x3000, 0x1000, UC_PROT_READ));
    uc_assert_err(UC_ERR_WRITE_PROT, uc_emu_start(uc, code_start, code_start + sizeof(code), 0, 0));
    TEST_CHECK(accesses.count == 1 && accesses.address[0] == data + 0x3000 && accesses.size[0] == 8);
    OK(uc_reg_read(uc, UC_ARM64_REG_PC, &pc));
    TEST_CHECK(pc == code_start + 4);
    OK(uc_close(uc));
}

// More values than the host has registers
static void test_arm64_all_vector_registers(void)
{
    uint32_t code[96];
    uint64_t expected[32][2], value[2];
    uc_engine *uc;

    for (int i = 0; i < 32; i++) {
        code[i] = 0x4ee08400 | i << 16 | i << 5 | i;                         // add vi.2d, vi.2d, vi.2d
        code[32 + i] = 0x6e201c00 | ((i + 7) % 32) << 16 | i << 5 | i;       // eor vi, vi, v(i + 7)
        code[64 + i] = 0x4ee08400 | (i * 5 % 32) << 16 | (31 - i) << 5 | i;  // add vi.2d, v(31 - i).2d, v(i * 5).2d
    }
    uc = simd_setup(code, sizeof(code));
    for (int i = 0; i < 32; i++) {
        expected[i][0] = 0x0123456789abcdef * (i + 1);
        expected[i][1] = 0xfedcba9876543210 * (i + 3);
        OK(uc_reg_write(uc, UC_ARM64_REG_V0 + i, expected[i]));
    }
    OK(uc_emu_start(uc, code_start, code_start + sizeof(code), 0, 0));
    for (int i = 0; i < 32; i++) {
        expected[i][0] *= 2;
        expected[i][1] *= 2;
    }
    for (int i = 0; i < 32; i++) {
        expected[i][0] ^= expected[(i + 7) % 32][0];
        expected[i][1] ^= expected[(i + 7) % 32][1];
    }
    for (int i = 0; i < 32; i++) {
        uint64_t low = expected[31 - i][0] + expected[i * 5 % 32][0];
        uint64_t high = expected[31 - i][1] + expected[i * 5 % 32][1];
        expected[i][0] = low;
        expected[i][1] = high;
    }
    for (int i = 0; i < 32; i++) {
        OK(uc_reg_read(uc, UC_ARM64_REG_V0 + i, value));
        TEST_CHECK(memcmp(value, expected[i], 16) == 0);
    }
    OK(uc_close(uc));
}

static uint64_t nzcv_of(uint64_t a, uint64_t b, bool carry, int bits)
{
    uint64_t mask = bits == 64 ? UINT64_MAX : UINT32_MAX;
    uint64_t result = (a + b + carry) & mask;
    bool c = carry ? result <= (a & mask) : result < (a & mask);
    bool n = result >> (bits - 1) & 1, v = (~(a ^ b) & (a ^ result)) >> (bits - 1) & 1;

    return (uint64_t)n << 31 | (uint64_t)(result == 0) << 30 | (uint64_t)c << 29 | (uint64_t)v << 28;
}

static void test_arm64_flags(void)
{
    static const uint64_t values[] = {
        0, 1, 4, 5, 0x7fffffff, 0x80000000, 0xfffffffb, 0xffffffff, 0x100000000, 0x7fffffffffffffff, 0x8000000000000000,
        0xfffffffffffffffb, UINT64_MAX};
    static const uint32_t insns[] = {
        0xab010002, // adds x2, x0, x1
        0xeb010002, // subs x2, x0, x1
        0x2b010002, // adds w2, w0, w1
        0x6b010002, // subs w2, w0, w1
        0xea010002, // ands x2, x0, x1
        0x6a210002, // bics w2, w0, w1
        0xf1000002, // subs x2, x0, #0
        0xb1000002, // adds x2, x0, #0
        0x71001402, // subs w2, w0, #5
        0xb1001402, // adds x2, x0, #5
        0xeb140002, // subs x2, x0, x20
        0x2b140002, // adds w2, w0, w20
    };
    enum { COUNT = sizeof(insns) / 4, VALUES = sizeof(values) / 8 };
    uint32_t code[1 + COUNT * 3];
    uc_engine *uc;

    code[0] = 0x92800094; // mov x20, #-5
    for (int i = 0; i < COUNT; i++) {
        code[1 + i * 3] = insns[i];
        code[2 + i * 3] = 0xd53b4203; // mrs x3, nzcv
        code[3 + i * 3] = 0xa8810c82; // stp x2, x3, [x4], #16
    }
    OK(uc_open(UC_ARCH_ARM64, UC_MODE_ARM, &uc));
    OK(uc_mem_map(uc, code_start, 0x2000, UC_PROT_ALL));
    OK(uc_mem_write(uc, code_start, code, sizeof(code)));
    for (int i = 0; i < VALUES * VALUES; i++) {
        uint64_t a = values[i / VALUES], b = values[i % VALUES], results = code_start + 0x1000;
        uint32_t w = a, bic = a & ~b;
        uint64_t actual[COUNT][2];
        uint64_t expected[COUNT][2] = {
            {a + b, nzcv_of(a, b, false, 64)},
            {a - b, nzcv_of(a, ~b, true, 64)},
            {(uint32_t)(a + b), nzcv_of(a, b, false, 32)},
            {(uint32_t)(a - b), nzcv_of(a, ~b, true, 32)},
            {a & b, ((a & b) >> 63) << 31 | (uint64_t)((a & b) == 0) << 30},
            {bic, (bic & 0x80000000) | (uint64_t)(bic == 0) << 30},
            {a, nzcv_of(a, ~0ull, true, 64)},
            {a, nzcv_of(a, 0, false, 64)},
            {(uint32_t)(w - 5), nzcv_of(a, ~5ull, true, 32)},
            {a + 5, nzcv_of(a, 5, false, 64)},
            {a + 5, nzcv_of(a, 4, true, 64)},
            {(uint32_t)(w - 5), nzcv_of(a, -5ull, false, 32)},
        };

        OK(uc_reg_write(uc, UC_ARM64_REG_X0, &a));
        OK(uc_reg_write(uc, UC_ARM64_REG_X1, &b));
        OK(uc_reg_write(uc, UC_ARM64_REG_X4, &results));
        OK(uc_emu_start(uc, code_start, code_start + sizeof(code), 0, 0));
        OK(uc_mem_read(uc, results, actual, sizeof(actual)));
        for (int k = 0; k < COUNT; k++) {
            TEST_CHECK(actual[k][0] == expected[k][0] && actual[k][1] == expected[k][1]);
            TEST_MSG("%08x of %llx, %llx: %llx, %llx", insns[k], (long long)a, (long long)b, (long long)actual[k][0],
                     (long long)actual[k][1]);
        }
    }
    OK(uc_close(uc));
}

TEST_LIST = {{"test_arm64_until", test_arm64_until},
             {"test_arm64_code_patching", test_arm64_code_patching},
             {"test_arm64_code_patching_count", test_arm64_code_patching_count},
             {"test_arm64_v8_pac", test_arm64_v8_pac},
             {"test_arm64_read_sctlr", test_arm64_read_sctlr},
             {"test_arm64_mrs_hook", test_arm64_mrs_hook},
             {"test_arm64_correct_address_in_small_jump_hook",
              test_arm64_correct_address_in_small_jump_hook},
             {"test_arm64_correct_address_in_long_jump_hook",
              test_arm64_correct_address_in_long_jump_hook},
             {"test_arm64_block_sync_pc", test_arm64_block_sync_pc},
             {"test_arm64_block_invalid_mem_read_write_sync",
              test_arm64_block_invalid_mem_read_write_sync},
             {"test_arm64_mmu", test_arm64_mmu},
             {"test_arm64_pc_wrap", test_arm64_pc_wrap},
             {"test_arm64_mem_prot_regress", test_arm64_mem_prot_regress},
             {"test_arm64_mem_hook_read_write", test_arm64_mem_hook_read_write},
             {"test_arm64_pc_guarantee", test_arm64_pc_guarantee},
             {"test_arm64_mem_hook_write_pc", test_arm64_mem_hook_write_pc},
             {"test_arm64_most_nested_calls", test_arm64_most_nested_calls},
             {"test_arm64_nested_stop", test_arm64_nested_stop},
             {"test_arm64_nested_add_hook", test_arm64_nested_add_hook},
             {"test_arm64_top_byte_ignored", test_arm64_top_byte_ignored},
             {"test_arm64_mem_protect_revoked", test_arm64_mem_protect_revoked},
             {"test_arm64_interrupt", test_arm64_interrupt},
             {"test_arm64_interrupt_and_stop", test_arm64_interrupt_and_stop},
             {"test_arm64_interrupt_nested", test_arm64_interrupt_nested},
             {"test_arm64_interrupt_exclusive", test_arm64_interrupt_exclusive},
             {"test_arm64_until_translated", test_arm64_until_translated},
             {"test_arm64_svc_exclusive", test_arm64_svc_exclusive},
             {"test_arm64_ic_ivau_aliased", test_arm64_ic_ivau_aliased},
             {"test_arm64_fcmla_by_element", test_arm64_fcmla_by_element},
             {"test_arm64_fused_multiply_add", test_arm64_fused_multiply_add},
#if defined(__APPLE__) && defined(__aarch64__)
             {"test_arm64_hook_in_foreign_jit_runtime",
              test_arm64_hook_in_foreign_jit_runtime},
#endif
             {"test_arm64_stop_in_access", test_arm64_stop_in_access},
             {"test_arm64_fp16_undefined", test_arm64_fp16_undefined},
             {"test_arm64_sabd_overflow", test_arm64_sabd_overflow},
             {"test_arm64_fcvtzs_half_scalar", test_arm64_fcvtzs_half_scalar},
             {"test_arm64_sve_context", test_arm64_sve_context},
             {"test_arm64_code_on_written_page", test_arm64_code_on_written_page},
             {"test_arm64_dc_zva_on_written_page",
              test_arm64_dc_zva_on_written_page},
             {"test_arm64_neon_cmp0_pairwise", test_arm64_neon_cmp0_pairwise},
             {"test_arm64_branch_targets", test_arm64_branch_targets},
             {"test_arm64_crc32", test_arm64_crc32},
             {"test_arm64_fpsr", test_arm64_fpsr},
             {"test_arm64_fpcr", test_arm64_fpcr},
             {"test_arm64_simd_access", test_arm64_simd_access},
             {"test_arm64_all_vector_registers",
              test_arm64_all_vector_registers},
             {"test_arm64_flags", test_arm64_flags},
             {NULL, NULL}};
