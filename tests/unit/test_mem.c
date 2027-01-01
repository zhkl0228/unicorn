#include "unicorn_test.h"

static void test_map_correct(void)
{
    uc_engine *uc;

    OK(uc_open(UC_ARCH_X86, UC_MODE_64, &uc));
    OK(uc_mem_map(uc, 0x40000, 0x1000 * 16, UC_PROT_ALL)); // [0x40000, 0x50000]
    OK(uc_mem_map(uc, 0x60000, 0x1000 * 16, UC_PROT_ALL)); // [0x60000, 0x70000]
    OK(uc_mem_map(uc, 0x20000, 0x1000 * 16, UC_PROT_ALL)); // [0x20000, 0x30000]
    uc_assert_err(UC_ERR_MAP,
                  uc_mem_map(uc, 0x10000, 0x2000 * 16, UC_PROT_ALL));
    uc_assert_err(UC_ERR_MAP,
                  uc_mem_map(uc, 0x25000, 0x1000 * 16, UC_PROT_ALL));
    uc_assert_err(UC_ERR_MAP,
                  uc_mem_map(uc, 0x35000, 0x1000 * 16, UC_PROT_ALL));
    uc_assert_err(UC_ERR_MAP,
                  uc_mem_map(uc, 0x45000, 0x1000 * 16, UC_PROT_ALL));
    uc_assert_err(UC_ERR_MAP,
                  uc_mem_map(uc, 0x55000, 0x2000 * 16, UC_PROT_ALL));
    OK(uc_mem_map(uc, 0x35000, 0x5000, UC_PROT_ALL));
    OK(uc_mem_map(uc, 0x50000, 0x5000, UC_PROT_ALL));

    OK(uc_close(uc));
}

static void test_map_wrapping(void)
{
    uc_engine *uc;

    OK(uc_open(UC_ARCH_X86, UC_MODE_64, &uc));
    uc_assert_err(UC_ERR_ARG, uc_mem_map(uc, (~0ll - 0x4000) & ~0xfff, 0x8000,
                                         UC_PROT_ALL));

    OK(uc_close(uc));
}

static void test_mem_protect(void)
{
    uc_engine *qc;
    int r_eax = 0x2000;
    int r_esi = 0xdeadbeef;
    uint32_t mem;
    // add [eax + 4], esi
    char code[] = {0x01, 0x70, 0x04};

    OK(uc_open(UC_ARCH_X86, UC_MODE_32, &qc));
    OK(uc_reg_write(qc, UC_X86_REG_EAX, &r_eax));
    OK(uc_reg_write(qc, UC_X86_REG_ESI, &r_esi));
    OK(uc_mem_map(qc, 0x1000, 0x1000, UC_PROT_READ | UC_PROT_EXEC));
    OK(uc_mem_map(qc, 0x2000, 0x1000, UC_PROT_READ));
    OK(uc_mem_protect(qc, 0x2000, 0x1000, UC_PROT_READ | UC_PROT_WRITE));
    OK(uc_mem_write(qc, 0x1000, code, sizeof(code)));

    OK(uc_emu_start(qc, 0x1000, 0x1000 + sizeof(code) - 1, 0, 1));
    OK(uc_mem_read(qc, 0x2000 + 4, &mem, 4));

    TEST_CHECK(LEINT32(mem) == 0xdeadbeef);

    OK(uc_close(qc));
}

static void test_splitting_mem_unmap(void)
{
    uc_engine *uc;

    OK(uc_open(UC_ARCH_X86, UC_MODE_32, &uc));

    OK(uc_mem_map(uc, 0x20000, 0x1000, UC_PROT_NONE));
    OK(uc_mem_map(uc, 0x21000, 0x2000, UC_PROT_NONE));

    OK(uc_mem_unmap(uc, 0x21000, 0x1000));

    OK(uc_close(uc));
}

static uint64_t test_splitting_mmio_unmap_read_callback(uc_engine *uc,
                                                        uint64_t offset,
                                                        unsigned size,
                                                        void *user_data)
{
    TEST_CHECK(offset == 4);
    TEST_CHECK(size == 4);

    return 0x19260817;
}

static void test_splitting_mmio_unmap(void)
{
    uc_engine *uc;
    // mov ecx, [0x3004] <-- normal read
    // mov ebx, [0x4004] <-- mmio read
    char code[] = "\x8b\x0d\x04\x30\x00\x00\x8b\x1d\x04\x40\x00\x00";
    int r_ecx, r_ebx;
    int bytes = LEINT32(0xdeadbeef);

    OK(uc_open(UC_ARCH_X86, UC_MODE_32, &uc));

    OK(uc_mem_map(uc, 0x1000, 0x1000, UC_PROT_ALL));
    OK(uc_mem_write(uc, 0x1000, code, sizeof(code) - 1));

    OK(uc_mmio_map(uc, 0x3000, 0x2000, test_splitting_mmio_unmap_read_callback,
                   NULL, NULL, NULL));

    // Map a ram area instead
    OK(uc_mem_unmap(uc, 0x3000, 0x1000));
    OK(uc_mem_map(uc, 0x3000, 0x1000, UC_PROT_ALL));
    OK(uc_mem_write(uc, 0x3004, &bytes, 4));

    OK(uc_emu_start(uc, 0x1000, 0x1000 + sizeof(code) - 1, 0, 0));

    OK(uc_reg_read(uc, UC_X86_REG_ECX, &r_ecx));
    OK(uc_reg_read(uc, UC_X86_REG_EBX, &r_ebx));

    TEST_CHECK(r_ecx == 0xdeadbeef);
    TEST_CHECK(r_ebx == 0x19260817);

    OK(uc_close(uc));
}

static void test_mem_protect_map_ptr(void)
{
    uc_engine *uc;
    uint64_t val = 0x114514;
    uint8_t *data1 = NULL;
    uint8_t *data2 = NULL;
    uint64_t mem;

    data1 = calloc(sizeof(*data1), 0x4000);
    data2 = calloc(sizeof(*data2), 0x2000);

    OK(uc_open(UC_ARCH_X86, UC_MODE_64, &uc));

    OK(uc_mem_map_ptr(uc, 0x4000, 0x4000, UC_PROT_ALL, data1));
    OK(uc_mem_unmap(uc, 0x6000, 0x2000));
    OK(uc_mem_map_ptr(uc, 0x6000, 0x2000, UC_PROT_ALL, data2));

    OK(uc_mem_write(uc, 0x6004, &val, 8));
    OK(uc_mem_protect(uc, 0x6000, 0x1000, UC_PROT_READ));
    OK(uc_mem_read(uc, 0x6004, (void *)&mem, 8));

    TEST_CHECK(val == mem);

    OK(uc_close(uc));

    free(data2);
    free(data1);
}

static void test_map_at_the_end(void)
{
    uc_engine *uc;
    uint8_t mem[0x1000];

    memset(mem, 0xff, 0x100);

    OK(uc_open(UC_ARCH_X86, UC_MODE_64, &uc));

    OK(uc_mem_map(uc, 0xfffffffffffff000, 0x1000, UC_PROT_ALL));
    OK(uc_mem_write(uc, 0xfffffffffffff000, mem, sizeof(mem)));

    uc_assert_err(UC_ERR_WRITE_UNMAPPED,
                  uc_mem_write(uc, 0xffffffffffffff00, mem, sizeof(mem)));
    uc_assert_err(UC_ERR_WRITE_UNMAPPED, uc_mem_write(uc, 0, mem, sizeof(mem)));

    OK(uc_close(uc));
}

static void test_map_wrap(void)
{
    uc_engine *uc;

    OK(uc_open(UC_ARCH_X86, UC_MODE_64, &uc));

    uc_assert_err(UC_ERR_ARG,
                  uc_mem_map(uc, 0xfffffffffffff000, 0x2000, UC_PROT_ALL));

    OK(uc_close(uc));
}

static void test_map_big_memory(void)
{
    uc_engine *uc;

    OK(uc_open(UC_ARCH_X86, UC_MODE_64, &uc));

#if defined(_WIN32) || defined(__WIN32__) || defined(__WINDOWS__)
    uint64_t requested_size = 0xfffffffffffff000; // assume 4K page size
#else
    long ps = sysconf(_SC_PAGESIZE);
    uint64_t requested_size = (uint64_t)(-ps);
#endif

    uc_assert_err(UC_ERR_NOMEM,
                  uc_mem_map(uc, 0x0, requested_size, UC_PROT_ALL));

    OK(uc_close(uc));
}

static void test_mem_protect_remove_exec_callback(uc_engine *uc, uint64_t addr,
                                                  size_t size, void *data)
{
    uint64_t *p = (uint64_t *)data;
    (*p)++;

    OK(uc_mem_protect(uc, 0x2000, 0x1000, UC_PROT_READ));
}

static void test_mem_protect_remove_exec(void)
{
    uc_engine *uc;
    char code[] = "\x90\xeb\x00\x90";
    uc_hook hk;
    uint64_t called_count = 0;

    OK(uc_open(UC_ARCH_X86, UC_MODE_64, &uc));
    OK(uc_mem_map(uc, 0x1000, 0x1000, UC_PROT_ALL));
    OK(uc_mem_map(uc, 0x2000, 0x1000, UC_PROT_ALL));

    OK(uc_mem_write(uc, 0x1000, code, sizeof(code) - 1));
    OK(uc_hook_add(uc, &hk, UC_HOOK_BLOCK,
                   test_mem_protect_remove_exec_callback, (void *)&called_count,
                   1, 0));

    OK(uc_emu_start(uc, 0x1000, 0x1000 + sizeof(code) - 1, 0, 0));

    TEST_CHECK(called_count == 2);

    OK(uc_close(uc));
}

static uint64_t test_mem_protect_mmio_read_cb(struct uc_struct *uc,
                                              uint64_t addr, unsigned size,
                                              void *user_data)
{
    TEST_CHECK(addr == 0x20); // note, it's not 0x1020

    *(uint64_t *)user_data += 1;
    return 0x114514;
}

static void test_mem_protect_mmio_write_cb(struct uc_struct *uc, uint64_t addr,
                                           unsigned size, uint64_t data,
                                           void *user_data)
{
    TEST_CHECK(false);
    return;
}

static void test_mem_protect_mmio(void)
{
    uc_engine *uc;
    // mov eax, [0x2020]; mov [0x2020], eax
    char code[] = "\xa1\x20\x20\x00\x00\x00\x00\x00\x00\xa3\x20\x20\x00\x00\x00"
                  "\x00\x00\x00";
    uint64_t called = 0;
    uint64_t r_eax;

    OK(uc_open(UC_ARCH_X86, UC_MODE_64, &uc));
    OK(uc_mem_map(uc, 0x8000, 0x1000, UC_PROT_ALL));
    OK(uc_mem_write(uc, 0x8000, code, sizeof(code) - 1));

    OK(uc_mmio_map(uc, 0x1000, 0x3000, test_mem_protect_mmio_read_cb,
                   (void *)&called, test_mem_protect_mmio_write_cb,
                   (void *)&called));
    OK(uc_mem_protect(uc, 0x2000, 0x1000, UC_PROT_READ));

    uc_assert_err(UC_ERR_WRITE_PROT,
                  uc_emu_start(uc, 0x8000, 0x8000 + sizeof(code) - 1, 0, 0));
    OK(uc_reg_read(uc, UC_X86_REG_RAX, &r_eax));

    TEST_CHECK(called == 1);
    TEST_CHECK(r_eax == 0x114514);

    OK(uc_close(uc));
}

static void test_snapshot(void)
{
    uc_engine *uc;
    uc_context *c0, *c1;
    uint32_t mem;
    uint8_t code_data;
    // mov eax, [0x2020]; inc eax; mov [0x2020], eax
    char code[] = "\xa1\x20\x20\x00\x00\x00\x00\x00\x00\xff\xc0\xa3\x20\x20\x00"
                  "\x00\x00\x00\x00\x00";

    OK(uc_open(UC_ARCH_X86, UC_MODE_64, &uc));
    OK(uc_context_alloc(uc, &c0));
    OK(uc_context_alloc(uc, &c1));
    OK(uc_ctl_context_mode(uc, UC_CTL_CONTEXT_MEMORY));
    OK(uc_mem_map(uc, 0x1000, 0x1000, UC_PROT_ALL));
    OK(uc_mem_write(uc, 0x1000, code, sizeof(code) - 1));

    OK(uc_mem_map(uc, 0x2000, 0x1000, UC_PROT_ALL));
    OK(uc_context_save(uc, c0));

    OK(uc_emu_start(uc, 0x1000, 0x1000 + sizeof(code) - 1, 0, 0));
    OK(uc_mem_read(uc, 0x2020, &mem, sizeof(mem)));
    TEST_CHECK(LEINT32(mem) == 1);
    OK(uc_context_save(uc, c1));
    OK(uc_emu_start(uc, 0x1000, 0x1000 + sizeof(code) - 1, 0, 0));
    OK(uc_mem_read(uc, 0x2020, &mem, sizeof(mem)));
    TEST_CHECK(LEINT32(mem) == 2);
    OK(uc_context_restore(uc, c1));

    OK(uc_mem_read(uc, 0x2020, &mem, sizeof(mem)));
    TEST_CHECK(LEINT32(mem) == 1);
    OK(uc_context_restore(uc, c0));
    OK(uc_mem_read(uc, 0x2020, &mem, sizeof(mem)));
    TEST_CHECK(LEINT32(mem) == 0);

    OK(uc_mem_read(uc, 0x1000, &code_data, sizeof(code_data)));
    TEST_CHECK(code_data == 0xa1);

    OK(uc_context_free(c0));
    OK(uc_context_free(c1));
    OK(uc_close(uc));
}

static bool test_snapshot_with_vtlb_callback(uc_engine *uc, uint64_t addr,
                                             uc_mem_type type,
                                             uc_tlb_entry *result,
                                             void *user_data)
{
    result->paddr = addr - 0x400000000;
    result->perms = UC_PROT_ALL;
    return true;
}

static void test_snapshot_with_vtlb(void)
{
    uc_engine *uc;
    uc_context *c0, *c1;
    uint32_t mem;
    uc_hook hook;

    // mov eax, [0x2020]; inc eax; mov [0x2020], eax
    char code[] = "\xA1\x20\x20\x00\x00\x04\x00\x00\x00\xFF\xC0\xA3\x20\x20\x00"
                  "\x00\x04\x00\x00\x00";

    OK(uc_open(UC_ARCH_X86, UC_MODE_64, &uc));

    // Allocate contexts
    OK(uc_context_alloc(uc, &c0));
    OK(uc_context_alloc(uc, &c1));
    OK(uc_ctl_context_mode(uc, UC_CTL_CONTEXT_MEMORY));

    OK(uc_ctl_tlb_mode(uc, UC_TLB_VIRTUAL));
    OK(uc_hook_add(uc, &hook, UC_HOOK_TLB_FILL,
                   test_snapshot_with_vtlb_callback, NULL, 1, 0));

    // Map physical memory
    OK(uc_mem_map(uc, 0x1000, 0x1000, UC_PROT_EXEC | UC_PROT_READ));
    OK(uc_mem_write(uc, 0x1000, code, sizeof(code) - 1));
    OK(uc_mem_map(uc, 0x2000, 0x1000, UC_PROT_ALL));

    // Initial context save
    OK(uc_context_save(uc, c0));

    OK(uc_emu_start(uc, 0x400000000 + 0x1000,
                    0x400000000 + 0x1000 + sizeof(code) - 1, 0, 0));
    OK(uc_mem_read(uc, 0x2020, &mem, sizeof(mem)));
    TEST_CHECK(LEINT32(mem) == 1);
    OK(uc_context_save(uc, c1));
    OK(uc_emu_start(uc, 0x400000000 + 0x1000,
                    0x400000000 + 0x1000 + sizeof(code) - 1, 0, 0));
    OK(uc_mem_read(uc, 0x2020, &mem, sizeof(mem)));
    TEST_CHECK(LEINT32(mem) == 2);
    OK(uc_context_restore(uc, c1));
    // TODO check mem
    OK(uc_mem_read(uc, 0x2020, &mem, sizeof(mem)));
    TEST_CHECK(LEINT32(mem) == 1);
    OK(uc_context_restore(uc, c0));
    OK(uc_mem_read(uc, 0x2020, &mem, sizeof(mem)));
    TEST_CHECK(LEINT32(mem) == 0);
    // TODO check mem

    OK(uc_context_free(c0));
    OK(uc_context_free(c1));
    OK(uc_close(uc));
}

static void test_context_snapshot(void)
{
    uc_engine *uc;
    uc_context *ctx;
    uint64_t baseaddr = 0xfffff1000;
    uint64_t offset = 0x10;
    uint64_t tmp = 1;
    OK(uc_open(UC_ARCH_X86, UC_MODE_64, &uc));
    OK(uc_ctl_context_mode(uc, UC_CTL_CONTEXT_MEMORY | UC_CTL_CONTEXT_CPU));
    OK(uc_mem_map(uc, baseaddr, 0x1000, UC_PROT_ALL));
    OK(uc_context_alloc(uc, &ctx));
    OK(uc_context_save(uc, ctx));

    OK(uc_mem_write(uc, baseaddr + offset, &tmp, sizeof(tmp)));
    OK(uc_mem_read(uc, baseaddr + offset, &tmp, sizeof(tmp)));
    TEST_CHECK(tmp == 1);
    OK(uc_context_restore(uc, ctx));
    OK(uc_mem_read(uc, baseaddr + offset, &tmp, sizeof(tmp)));
    TEST_CHECK(tmp == 0);

    tmp = 2;
    OK(uc_mem_write(uc, baseaddr + offset, &tmp, sizeof(tmp)));
    OK(uc_mem_read(uc, baseaddr + offset, &tmp, sizeof(tmp)));
    TEST_CHECK(tmp == 2);
    OK(uc_context_restore(uc, ctx));
    OK(uc_mem_read(uc, baseaddr + offset, &tmp, sizeof(tmp)));
    TEST_CHECK(tmp == 0);

    OK(uc_context_free(ctx));
    OK(uc_close(uc));
}

static void test_snapshot_unmap(void)
{
    uc_engine *uc;
    uc_context *ctx;
    uint64_t tmp;

    OK(uc_open(UC_ARCH_X86, UC_MODE_64, &uc));
    OK(uc_ctl_context_mode(uc, UC_CTL_CONTEXT_MEMORY | UC_CTL_CONTEXT_CPU));
    OK(uc_mem_map(uc, 0x1000, 0x2000, UC_PROT_ALL));

    tmp = 1;
    OK(uc_mem_write(uc, 0x1000, &tmp, sizeof(tmp)));
    tmp = 2;
    OK(uc_mem_write(uc, 0x2000, &tmp, sizeof(tmp)));

    OK(uc_context_alloc(uc, &ctx));
    OK(uc_context_save(uc, ctx));

    uc_assert_err(UC_ERR_ARG, uc_mem_unmap(uc, 0x1000, 0x1000));
    OK(uc_mem_unmap(uc, 0x1000, 0x2000));
    uc_assert_err(UC_ERR_READ_UNMAPPED,
                  uc_mem_read(uc, 0x1000, &tmp, sizeof(tmp)));
    uc_assert_err(UC_ERR_READ_UNMAPPED,
                  uc_mem_read(uc, 0x2000, &tmp, sizeof(tmp)));

    OK(uc_context_restore(uc, ctx));
    OK(uc_mem_read(uc, 0x1000, &tmp, sizeof(tmp)));
    TEST_CHECK(tmp == 1);
    OK(uc_mem_read(uc, 0x2000, &tmp, sizeof(tmp)));
    TEST_CHECK(tmp == 2);

    OK(uc_context_free(ctx));
    OK(uc_close(uc));
}

static void parts_increment(size_t idx, char parts[3])
{
    if (idx && idx % 3 == 0) {
        if (++parts[2] > '9') {
            parts[2] = '0';
            if (++parts[1] > 'z') {
                parts[1] = 'a';
                if (++parts[0] > 'Z')
                    parts[0] = 'A';
            }
        }
    }
}

// Create a pattern string. It works the same as
// https://github.com/rapid7/metasploit-framework/blob/master/tools/exploit/pattern_create.rb
static void pattern_create(char *buf, size_t len)
{
    char parts[] = {'A', 'a', '0'};
    size_t i;

    for (i = 0; i < len; i++) {
        buf[i] = parts[i % 3];
        parts_increment(i, parts);
    }
}

static bool pattern_verify(const char *buf, size_t len)
{
    char parts[] = {'A', 'a', '0'};
    size_t i;

    for (i = 0; i < len; i++) {
        if (buf[i] != parts[i % 3])
            return false;
        parts_increment(i, parts);
    }

    return true;
}

// Test for reading and writing memory block that are bigger than INT_MAX.
static void test_mem_read_and_write_large_memory_block(void)
{
    uc_engine *uc;
    uint64_t mem_addr = 0x1000000;
    uint64_t mem_size = 0x9f000000;
    char *pmem = NULL;

    if (sizeof(void *) < 8) {
        // Don't perform the test on a 32-bit platforms since we may not have
        // enough memory space.
        return;
    }
    // Android CI/CD services do not have enough memory capacity for this
    // test to work. Executing it will result in a permanent loop with the
    // low memory killer daemon. 
#ifdef __ANDROID__
    return;
#endif 

    OK(uc_open(UC_ARCH_ARM64, UC_MODE_ARM, &uc));
    OK(uc_mem_map(uc, mem_addr, mem_size, UC_PROT_ALL));

    pmem = malloc(mem_size);
    if (TEST_CHECK(pmem != NULL)) {
        pattern_create(pmem, mem_size);

        OK(uc_mem_write(uc, mem_addr, pmem, mem_size));
        memset(pmem, 'a', mem_size);
        OK(uc_mem_read(uc, mem_addr, pmem, mem_size));
        TEST_CHECK(pattern_verify(pmem, mem_size));
        free(pmem);
    }

    OK(uc_mem_unmap(uc, mem_addr, mem_size));
    OK(uc_close(uc));
}

static bool test_v2p_tlb_fill(uc_engine *uc, uint64_t addr, uc_mem_type type,
                               uc_tlb_entry *result, void *user_data)               
{
    if (type != UC_MEM_READ)
        return false;
    result->paddr = addr;
    result->perms = UC_PROT_READ;
    return true;
}

static void test_virtual_to_physical(void)
{
    uc_engine *uc;
    uc_hook hook;
    uint64_t res;

    OK(uc_open(UC_ARCH_X86, UC_MODE_64, &uc));
    OK(uc_ctl_tlb_mode(uc, UC_TLB_VIRTUAL));
    OK(uc_hook_add(uc, &hook, UC_HOOK_TLB_FILL, test_v2p_tlb_fill, NULL, 1, 0));

    OK(uc_vmem_translate(uc, 0x1000, UC_PROT_READ, &res));
    uc_assert_err(UC_ERR_WRITE_PROT,
                  uc_vmem_translate(uc, 0x1000, UC_PROT_WRITE, &res));
    OK(uc_close(uc));
}

static bool test_virtual_write_tlb_fill(uc_engine *uc, uint64_t addr, uc_mem_type type,
                                        uc_tlb_entry *result, void *user_data)
{
    if (addr < 0x1000)
        return false;
    result->paddr = addr - 0x1000;
    result->perms = UC_PROT_ALL;
    return true;
}

static void test_virtual_write(void)
{
    uc_engine *uc;
    uc_hook hook;
    uint64_t rax = 21;
    uint64_t res = 0;
    /*
     * mov rax, [0x2000]
     */
    char code[] = { 0x48, 0x8B, 0x04, 0x25, 0x00, 0x20, 0x00, 0x00 };

    OK(uc_open(UC_ARCH_X86, UC_MODE_64, &uc));
    OK(uc_ctl_tlb_mode(uc, UC_TLB_VIRTUAL));
    OK(uc_hook_add(uc, &hook, UC_HOOK_TLB_FILL, test_virtual_write_tlb_fill, NULL, 1, 0));
    OK(uc_mem_map(uc, 0x0, 0x2000, UC_PROT_ALL));

    OK(uc_vmem_write(uc, 0x1000, UC_PROT_EXEC, code, sizeof(code)));
    OK(uc_vmem_write(uc, 0x2000, UC_PROT_READ, &rax, sizeof(rax)));

    OK(uc_emu_start(uc, 0x1000, 0x1000 + sizeof(code) - 1, 0, 1));
    OK(uc_reg_read(uc, UC_X86_REG_RAX, &res));
    TEST_CHECK(rax == res);

    OK(uc_close(uc));
}

#define MANY_REGIONS 6000

static uint64_t test_many_regions_mmio_read(uc_engine *uc, uint64_t offset, unsigned size, void *user_data)
{
    return 0x1230 + offset / 0x1000;
}

static void test_many_regions_mmio_write(uc_engine *uc, uint64_t offset, unsigned size, uint64_t value,
                                         void *user_data)
{
    *(uint64_t *)user_data = value * 0x10000 + offset;
}

/* More regions than a page has bytes: each access has the permissions and the callbacks of its own region. */
static void test_many_regions(void)
{
    uc_engine *uc;
    uint64_t code = 0x1000, base = 0x100000, mmio = 0x80000000, written = 0;
    uint64_t address, value, content;
    int i;
    /*
     * str x1, [x0]
     * str w1, [x0]
     * ldr w2, [x0]
     */
    char store[] = "\x01\x00\x00\xf9\x01\x00\x00\xb9\x02\x00\x40\xb9";

    OK(uc_open(UC_ARCH_ARM64, UC_MODE_ARM, &uc));
    OK(uc_mem_map(uc, code, 0x1000, UC_PROT_READ | UC_PROT_EXEC));
    OK(uc_mem_write(uc, code, store, sizeof(store) - 1));
    /* From both ends to the middle, and only each hundredth one is writable */
    for (i = 0; i < MANY_REGIONS; i++) {
        int region = i % 2 ? MANY_REGIONS - 1 - i / 2 : i / 2;
        OK(uc_mem_map(uc, base + region * 0x2000, 0x1000, region % 100 ? UC_PROT_READ : UC_PROT_READ | UC_PROT_WRITE));
    }
    OK(uc_mmio_map(uc, mmio, 0x2000, test_many_regions_mmio_read, NULL, test_many_regions_mmio_write, &written));

    for (i = 0; i < MANY_REGIONS; i += 50) {
        address = base + i * 0x2000 + 8;
        value = 0x1111000000000000 + i;
        OK(uc_reg_write(uc, UC_ARM64_REG_X0, &address));
        OK(uc_reg_write(uc, UC_ARM64_REG_X1, &value));
        uc_assert_err((i % 100 ? UC_ERR_WRITE_PROT : UC_ERR_OK), uc_emu_start(uc, code, code + 4, 0, 0));
        OK(uc_mem_read(uc, address, &content, sizeof(content)));
        TEST_CHECK(content == (i % 100 ? 0 : value));
    }

    address = mmio + 0x1008;
    value = 5;
    OK(uc_reg_write(uc, UC_ARM64_REG_X0, &address));
    OK(uc_reg_write(uc, UC_ARM64_REG_X1, &value));
    OK(uc_emu_start(uc, code + 4, code + 12, 0, 0));
    OK(uc_reg_read(uc, UC_ARM64_REG_X2, &content));
    TEST_CHECK(written == 0x51008);
    TEST_CHECK(content == 0x1231);

    OK(uc_close(uc));
}

#define SPLIT_PAGES 128

static uint32_t test_split_random(uint32_t *seed, uint32_t bound)
{
    *seed = *seed * 1103515245 + 12345;
    return (*seed >> 16) % bound;
}

static void test_split_check(uc_engine *uc, uint64_t base, const int *perms, const uint64_t *values)
{
    uc_mem_region *regions;
    uint64_t content[2];
    uint32_t count, i, mapped = 0;
    int page;

    OK(uc_mem_regions(uc, &regions, &count));
    for (i = 0; i < count; i++) {
        for (page = (regions[i].begin - base) / 0x1000; page <= (regions[i].end - base) / 0x1000; page++) {
            TEST_CHECK(perms[page] == regions[i].perms);
            mapped++;
        }
    }
    OK(uc_free(regions));
    for (page = 0; page < SPLIT_PAGES; page++) {
        if (perms[page] == -1) {
            uc_assert_err(UC_ERR_READ_UNMAPPED, uc_mem_read(uc, base + page * 0x1000, content, 8));
            continue;
        }
        mapped--;
        OK(uc_mem_read(uc, base + page * 0x1000, &content[0], 8));
        OK(uc_mem_read(uc, base + page * 0x1000 + 0xff8, &content[1], 8));
        TEST_CHECK(content[0] == values[page] && content[1] == values[page]);
        TEST_MSG("page %d: %" PRIx64 " %" PRIx64 " instead of %" PRIx64, page, content[0], content[1], values[page]);
    }
    TEST_CHECK(mapped == 0);
}

/* The parts of a split region keep their content and permissions, and what is mapped again after that is zero */
static void test_split_regions(void)
{
    static const int all[] = {UC_PROT_NONE, UC_PROT_READ, UC_PROT_READ | UC_PROT_WRITE, UC_PROT_ALL};
    uc_engine *uc;
    uint64_t base = 0x100000, values[SPLIT_PAGES], next = 0;
    uint32_t seed = 1;
    int perms[SPLIT_PAGES], i, page, start, pages, perm, mapped;

    OK(uc_open(UC_ARCH_ARM64, UC_MODE_ARM, &uc));
    OK(uc_ctl_set_page_size(uc, 0x1000));
    for (page = 0; page < SPLIT_PAGES; page++) {
        perms[page] = -1;
    }
    for (i = 0; i < 3000; i++) {
        start = test_split_random(&seed, SPLIT_PAGES);
        pages = 1 + test_split_random(&seed, i % 50 ? 12 : SPLIT_PAGES);
        pages = pages > SPLIT_PAGES - start ? SPLIT_PAGES - start : pages;
        perm = all[test_split_random(&seed, 4)];
        mapped = 0;
        for (page = start; page < start + pages; page++) {
            mapped += perms[page] != -1;
        }
        if (mapped == 0) {
            OK(uc_mem_map(uc, base + start * 0x1000, pages * 0x1000, perm));
            for (page = start; page < start + pages; page++) {
                perms[page] = perm;
                values[page] = 0;
            }
        } else if (mapped == pages && test_split_random(&seed, 3)) {
            OK(uc_mem_protect(uc, base + start * 0x1000, pages * 0x1000, perm));
            for (page = start; page < start + pages; page++) {
                perms[page] = perm;
            }
        } else if (mapped == pages) {
            OK(uc_mem_unmap(uc, base + start * 0x1000, pages * 0x1000));
            for (page = start; page < start + pages; page++) {
                perms[page] = -1;
            }
        }
        for (page = start; page < start + pages; page += 3) {
            if (perms[page] != -1) {
                values[page] = ++next;
                OK(uc_mem_write(uc, base + page * 0x1000, &next, 8));
                OK(uc_mem_write(uc, base + page * 0x1000 + 0xff8, &next, 8));
            }
        }
        if (i % 10 == 0) {
            test_split_check(uc, base, perms, values);
        }
    }
    test_split_check(uc, base, perms, values);
    OK(uc_close(uc));
}

#define GUEST_PAGES 400

typedef struct {
    uint64_t base;
    uint32_t seed;
    int perms[GUEST_PAGES]; /* -1 for a page that is not mapped */
    uint64_t values[GUEST_PAGES];
    uint32_t codes[GUEST_PAGES];
} GuestMap;

static void test_guest_map_write_code(uc_engine *uc, GuestMap *map, int page, uint32_t value)
{
    uint64_t address = map->base + page * 0x1000 + 0x800;
    uint32_t mov = 0xd2800000 | value << 5; /* mov x0, #value */

    map->codes[page] = value;
    OK(uc_mem_write(uc, address, &mov, 4));
    OK(uc_ctl_remove_cache(uc, address, address + 4));
}

/* One change of the map, of a few pages or many */
static void test_guest_map_change(uc_engine *uc, GuestMap *map)
{
    int pages = 1 + test_split_random(&map->seed, test_split_random(&map->seed, 8) ? 8 : 200);
    int start = test_split_random(&map->seed, GUEST_PAGES - pages);
    int perm = test_split_random(&map->seed, 8), mapped = 0, page;
    uint64_t address = map->base + start * 0x1000;

    for (page = start; page < start + pages; page++) {
        mapped += map->perms[page] != -1;
    }
    if (mapped == 0) {
        OK(uc_mem_map(uc, address, pages * 0x1000, perm));
        for (page = start; page < start + pages; page++) {
            map->perms[page] = perm;
            map->values[page] = 0;
            test_guest_map_write_code(uc, map, page, test_split_random(&map->seed, 0x10000));
        }
    } else if (mapped == pages) {
        bool protect = test_split_random(&map->seed, 3) != 0;
        if (protect) {
            OK(uc_mem_protect(uc, address, pages * 0x1000, perm));
        } else {
            OK(uc_mem_unmap(uc, address, pages * 0x1000));
        }
        for (page = start; page < start + pages; page++) {
            map->perms[page] = protect ? perm : -1;
        }
    }
}

static void test_guest_map_intr(uc_engine *uc, uint32_t intno, void *user_data)
{
    test_guest_map_change(uc, user_data);
}

/*
 * What the guest finds after each change of the map, one of a callback in the middle of the run or one before it: the
 * memory, the permissions and the code of the pages.
 */
static void test_guest_map(void)
{
    uc_engine *uc;
    uc_hook hook;
    GuestMap map = {.base = 0x7000000000, .seed = 1};
    uint64_t code = 0x1000, address, value, result;
    /* svc; ldr x0, [x1, #8]; svc; str x2, [x1, #8] */
    uint32_t insns[] = {0xd4000001, 0xf9400420, 0xd4000001, 0xf9000422};
    uc_err expected, err;
    int i, page, kind;

    OK(uc_open(UC_ARCH_ARM64, UC_MODE_ARM, &uc));
    OK(uc_mem_map(uc, code, 0x1000, UC_PROT_READ | UC_PROT_EXEC));
    OK(uc_mem_write(uc, code, insns, sizeof(insns)));
    OK(uc_hook_add(uc, &hook, UC_HOOK_INTR, test_guest_map_intr, &map, 1, 0));
    for (page = 0; page < GUEST_PAGES; page++) {
        map.perms[page] = -1;
    }
    for (i = 0; i < 30000; i++) {
        test_guest_map_change(uc, &map);
        page = test_split_random(&map.seed, GUEST_PAGES);
        kind = test_split_random(&map.seed, 3);
        address = map.base + page * 0x1000;
        value = i;
        result = 0;
        OK(uc_reg_write(uc, UC_ARM64_REG_X0, &result));
        OK(uc_reg_write(uc, UC_ARM64_REG_X1, &address));
        OK(uc_reg_write(uc, UC_ARM64_REG_X2, &value));
        if (kind == 2) {
            err = uc_emu_start(uc, address + 0x800, address + 0x804, 0, 0);
            expected = map.perms[page] == -1             ? UC_ERR_FETCH_UNMAPPED
                       : map.perms[page] & UC_PROT_EXEC ? UC_ERR_OK
                                                        : UC_ERR_FETCH_PROT;
        } else if (kind == 1) {
            err = uc_emu_start(uc, code + 8, code + 16, 0, 0);
            expected = map.perms[page] == -1              ? UC_ERR_WRITE_UNMAPPED
                       : map.perms[page] & UC_PROT_WRITE ? UC_ERR_OK
                                                         : UC_ERR_WRITE_PROT;
        } else {
            err = uc_emu_start(uc, code, code + 8, 0, 0);
            expected = map.perms[page] == -1             ? UC_ERR_READ_UNMAPPED
                       : map.perms[page] & UC_PROT_READ ? UC_ERR_OK
                                                        : UC_ERR_READ_PROT;
        }
        OK(uc_reg_read(uc, UC_ARM64_REG_X0, &result));
        if (!TEST_CHECK(err == expected)) {
            TEST_MSG("%d: page %d, kind %d, permissions %d: %s", i, page, kind, map.perms[page], uc_strerror(err));
            break;
        }
        if (err != UC_ERR_OK) {
            continue;
        }
        if (kind == 1) {
            map.values[page] = value;
            OK(uc_mem_read(uc, address + 8, &result, 8));
            TEST_CHECK(result == value);
        } else {
            value = kind == 0 ? map.values[page] : map.codes[page];
            if (!TEST_CHECK(result == value)) {
                TEST_MSG("%d: page %d, kind %d: 0x%" PRIx64 " instead of 0x%" PRIx64, i, page, kind, result, value);
                break;
            }
        }
    }
    OK(uc_close(uc));
}

static bool test_read_prot_callback(uc_engine *uc, uc_mem_type type, uint64_t address, int size, int64_t value,
                                    void *user_data)
{
    (*(int *)user_data)++;
    return true;
}

/* Each read of memory without the permission fails, not the first one alone, and so for one a callback allows */
static void test_read_prot_each_time(void)
{
    uc_engine *uc;
    uc_hook hook;
    uint64_t code = 0x1000, address = 0x10000;
    uint32_t ldr = 0xf9400020; /* ldr x0, [x1] */
    int i, called = 0;

    OK(uc_open(UC_ARCH_ARM64, UC_MODE_ARM, &uc));
    OK(uc_mem_map(uc, code, 0x1000, UC_PROT_READ | UC_PROT_EXEC));
    OK(uc_mem_write(uc, code, &ldr, 4));
    OK(uc_mem_map(uc, address, 0x1000, UC_PROT_WRITE));
    OK(uc_reg_write(uc, UC_ARM64_REG_X1, &address));
    for (i = 0; i < 3; i++) {
        uc_assert_err(UC_ERR_READ_PROT, uc_emu_start(uc, code, code + 4, 0, 0));
    }
    OK(uc_hook_add(uc, &hook, UC_HOOK_MEM_READ_PROT, test_read_prot_callback, &called, 1, 0));
    for (i = 0; i < 3; i++) {
        OK(uc_emu_start(uc, code, code + 4, 0, 0));
    }
    TEST_CHECK(called == 3);
    OK(uc_close(uc));
}

#define USED_PAGES 64
#define USED_BASE 0x100000
#define USED_CODE 0x10000

typedef struct {
    uint8_t *memory;
    bool unused[USED_PAGES];
    uint64_t values[USED_PAGES]; /* that each word of a page has, or gets at its first use */
    int together;                /* pages that a callback gives their content */
    int calls;
} test_first_use_model;

static void test_first_use_callback(uc_engine *uc, uint64_t address, void *user_data)
{
    test_first_use_model *model = user_data;
    int page = (address - USED_BASE) / 0x1000, end, i;

    TEST_CHECK((address & 0xfff) == 0 && model->unused[page]);
    model->calls++;
    end = page + model->together > USED_PAGES ? USED_PAGES : page + model->together;
    for (; page < end; page++) {
        if (model->unused[page]) {
            for (i = 0; i < 0x1000; i += 8) {
                memcpy(model->memory + page * 0x1000 + i, &model->values[page], 8);
            }
            model->unused[page] = false;
        }
    }
    if (model->together > 1) {
        OK(uc_mem_first_use(uc, address, USED_BASE + end * 0x1000ull - address, NULL, NULL));
    }
}

/* A page gets its content right before the first of any accesses */
static void test_first_use(void)
{
    static const uint32_t codes[] = {
        0xf9400020, /* ldr x0, [x1] */
        0xf9000020, /* str x0, [x1] */
        0xc85f7c20, /* ldxr x0, [x1] */
        0xf8e00020, /* ldaddal x0, x0, [x1] */
        0xd50b7421, /* dc zva, x1 */
        0xa9400021, /* ldp x1, x0, [x1] */
    };
    test_first_use_model model = {0};
    uc_engine *uc;
    uint32_t seed = 1, ret = 0xd65f03c0;
    uint64_t address, value, got, next = 0x5000000000000000, lr = USED_CODE + 0x800;
    int round, page, pages, i, op, calls;

    model.memory = calloc(USED_PAGES, 0x1000);
    OK(uc_open(UC_ARCH_ARM64, UC_MODE_ARM, &uc));
    OK(uc_ctl_set_cpu_model(uc, UC_CPU_ARM64_MAX));
    OK(uc_ctl_set_page_size(uc, 0x1000));
    OK(uc_mem_map(uc, USED_CODE, 0x1000, UC_PROT_ALL));
    OK(uc_mem_write(uc, USED_CODE, codes, sizeof(codes)));
    OK(uc_reg_write(uc, UC_ARM64_REG_LR, &lr));
    OK(uc_mem_map_ptr(uc, USED_BASE, USED_PAGES * 0x1000, UC_PROT_ALL, model.memory));
    uc_assert_err(UC_ERR_ARG, uc_mem_first_use(uc, USED_BASE + 8, 0x1000, test_first_use_callback, &model));
    uc_assert_err(UC_ERR_ARG, uc_mem_first_use(uc, USED_BASE, 0, test_first_use_callback, &model));
    for (round = 0; round < 20000; round++) {
        page = test_split_random(&seed, USED_PAGES);
        pages = 1 + test_split_random(&seed, 12);
        pages = pages > USED_PAGES - page ? USED_PAGES - page : pages;
        address = USED_BASE + page * 0x1000;
        calls = model.calls + model.unused[page];
        op = test_split_random(&seed, 16);
        switch (op) {
        case 0: /* they get another content */
        case 1:
            model.together = 1 + test_split_random(&seed, 4);
            OK(uc_mem_first_use(uc, address, pages * 0x1000, test_first_use_callback, &model));
            for (i = page; i < page + pages; i++) {
                model.unused[i] = true;
                model.values[i] = next++;
            }
            break;
        case 2: /* they stay as they are */
            OK(uc_mem_first_use(uc, address, pages * 0x1000, NULL, NULL));
            for (i = page; i < page + pages; i++) {
                if (model.unused[i]) {
                    model.unused[i] = false;
                    memcpy(&model.values[i], model.memory + i * 0x1000, 8);
                }
            }
            break;
        case 3:
            OK(uc_mem_unmap(uc, address, pages * 0x1000));
            memset(model.memory + page * 0x1000, 0, pages * 0x1000);
            OK(uc_mem_map_ptr(uc, address, pages * 0x1000, UC_PROT_ALL, model.memory + page * 0x1000));
            for (i = page; i < page + pages; i++) {
                model.unused[i] = false;
                model.values[i] = 0;
            }
            break;
        case 4: /* no use */
            OK(uc_mem_protect(uc, address, pages * 0x1000, UC_PROT_READ));
            OK(uc_mem_protect(uc, address, pages * 0x1000, UC_PROT_ALL));
            break;
        case 5: /* the last word of a page and the first one of the next */
            i = page + 1 < USED_PAGES ? page + 1 : page;
            OK(uc_mem_read(uc, USED_BASE + i * 0x1000 - 4, &got, 8));
            TEST_CHECK(!model.unused[i] && !model.unused[i - 1]);
            TEST_CHECK((uint32_t)got == model.values[i - 1] >> 32 && got >> 32 == (uint32_t)model.values[i]);
            break;
        case 6:
            OK(uc_mem_write(uc, address, &model.values[page], 8));
            TEST_CHECK(!model.unused[page] && model.calls == calls);
            break;
        case 7: /* code */
            OK(uc_mem_write(uc, address + 0x10, &ret, 4));
            OK(uc_emu_start(uc, address + 0x10, lr, 0, 0));
            OK(uc_mem_write(uc, address + 0x10, &model.values[page], 8));
            TEST_CHECK(!model.unused[page] && model.calls == calls);
            break;
        default:
            i = op % 6;
            value = next++;
            got = address + test_split_random(&seed, 0x100) * 8;
            if (i == 4) {
                got = address + 0xe00;
            }
            OK(uc_reg_write(uc, UC_ARM64_REG_X1, &got));
            OK(uc_reg_write(uc, UC_ARM64_REG_X0, i == 1 ? &model.values[page] : &value));
            OK(uc_emu_start(uc, USED_CODE + i * 4, USED_CODE + i * 4 + 4, 0, 0));
            TEST_CHECK(!model.unused[page] && model.calls == calls);
            if (i != 1 && i != 4) {
                OK(uc_reg_read(uc, UC_ARM64_REG_X0, &value));
                TEST_CHECK(value == model.values[page]);
            }
            /* back to what the page had */
            if (i >= 3) {
                for (value = 0; value < 0x1000; value += 8) {
                    memcpy(model.memory + page * 0x1000 + value, &model.values[page], 8);
                }
            }
            break;
        }
    }
    for (page = 0; page < USED_PAGES; page++) {
        for (i = 0; i < 0x1000; i += 0x7f8) {
            OK(uc_mem_read(uc, USED_BASE + page * 0x1000 + i, &got, 8));
            TEST_CHECK(got == model.values[page]);
            TEST_MSG("page %d + 0x%x: 0x%" PRIx64 " != 0x%" PRIx64, page, i, got, model.values[page]);
        }
    }
    OK(uc_close(uc));
    free(model.memory);
}

TEST_LIST = {{"test_map_correct", test_map_correct},
             {"test_map_wrapping", test_map_wrapping},
             {"test_mem_protect", test_mem_protect},
             {"test_splitting_mem_unmap", test_splitting_mem_unmap},
             {"test_splitting_mmio_unmap", test_splitting_mmio_unmap},
             {"test_mem_protect_map_ptr", test_mem_protect_map_ptr},
             {"test_map_at_the_end", test_map_at_the_end},
             {"test_map_wrap", test_map_wrap},
             {"test_map_big_memory", test_map_big_memory},
             {"test_mem_protect_remove_exec", test_mem_protect_remove_exec},
             {"test_mem_protect_mmio", test_mem_protect_mmio},
             {"test_snapshot", test_snapshot},
             {"test_snapshot_with_vtlb", test_snapshot_with_vtlb},
             {"test_context_snapshot", test_context_snapshot},
             {"test_snapshot_unmap", test_snapshot_unmap},
             {"test_mem_read_and_write_large_memory_block",
              test_mem_read_and_write_large_memory_block},
             {"test_virtual_to_physical", test_virtual_to_physical},
             {"test_virtual_write", test_virtual_write},
             {"test_many_regions", test_many_regions},
             {"test_split_regions", test_split_regions},
             {"test_guest_map", test_guest_map},
             {"test_read_prot_each_time", test_read_prot_each_time},
             {"test_first_use", test_first_use},
             {NULL, NULL}};
