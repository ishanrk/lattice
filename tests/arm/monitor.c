/* Host-side observation only. No instrumentation in the target binary. */
#include <stdint.h>
#include <unicorn/unicorn.h>

struct observation {
    uint64_t instructions;
    uint32_t min_sp;
    uint32_t max_sp;
    uint32_t deepest_pc;
    uint32_t stack_floor;
    uint32_t stack_top;
    uint32_t fault;
    uint32_t address;
};

static void observe(uc_engine *cpu, uint64_t pc, uint32_t size, void *data)
{
    struct observation *stats = data;
    uint32_t sp = 0;
    (void) size;
    if (uc_reg_read(cpu, UC_ARM_REG_SP, &sp) != UC_ERR_OK ||
        sp < stats->stack_floor || sp > stats->stack_top) {
        stats->fault = 1;
        stats->address = sp;
        uc_emu_stop(cpu);
        return;
    }
    if (sp < stats->min_sp) {
        stats->min_sp = sp;
        stats->deepest_pc = (uint32_t)pc;
    }
    if (sp > stats->max_sp)
        stats->max_sp = sp;
    ++stats->instructions;
}

static void forbidden(uc_engine *cpu, uc_mem_type kind, uint64_t address,
                      int size, int64_t value, void *data)
{
    struct observation *stats = data;
    (void) size;
    (void) value;
    stats->fault = kind == UC_MEM_READ ? 2 : 3;
    stats->address = (uint32_t)address;
    uc_emu_stop(cpu);
}

int measure(uc_engine *cpu, struct observation *stats, uint32_t page, uint32_t base)
{
    uc_hook handle;
    uc_err err = uc_hook_add(cpu, &handle, UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE,
                             (void *)forbidden, stats, page, base - 1);
    if (err != UC_ERR_OK)
        return err;
    return uc_hook_add(cpu, &handle, UC_HOOK_CODE, (void *)observe, stats, 1, 0);
}
