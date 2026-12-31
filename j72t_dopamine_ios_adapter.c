/* SPDX-License-Identifier: MIT */
/*
 * iOS-side adapter for the public Dopamine/libjailbreak primitives.  This is
 * source for the eventual arm64 helper target; it is not built by the host
 * Windows checkout. The hook below patches the verified XNU dispatch pointer,
 * never the protected function text, and requires a read-back after writing.
 */
#include "j72t_dopamine_bridge.h"
#include "j72t_dopamine_info_view.h"
#include "j72t_dopamine_symbols_20h392.h"

#include <sys/sysctl.h>
#include <string.h>

#include "../external/Dopamine/BaseBin/libjailbreak/src/primitives.h"
#include "../external/Dopamine/BaseBin/libjailbreak/src/translation.h"

static bool live_identify(void *ctx, const char *board, const char *identifier)
{
    char model[64] = {0};
    char board_name[64] = {0};
    char os_build[64] = {0};
    size_t model_length = sizeof(model) - 1;
    size_t board_length = sizeof(board_name) - 1;
    size_t build_length = sizeof(os_build) - 1;
    (void)ctx;
    if (strcmp(board, J72T_BOARD) || strcmp(identifier, J72T_IDENTIFIER) ||
        sysctlbyname("hw.machine", model, &model_length, NULL, 0) != 0 ||
        sysctlbyname("hw.board", board_name, &board_length, NULL, 0) != 0 ||
        sysctlbyname("kern.osversion", os_build, &build_length, NULL, 0) != 0)
        return false;
    /* iPad6,12 has more than one board string in public catalogs. Refuse the
     * sibling J72sAP rather than silently using the wrong offsets. */
    return strcmp(model, J72T_IDENTIFIER) == 0 &&
           strcmp(os_build, J72T_KERNEL_BUILD) == 0 &&
           (strcmp(board_name, "J72tAP") == 0 || strcmp(board_name, "J72t") == 0);
}

static bool live_resolve_shutdown(void *ctx, uint64_t *shutdown_address)
{
    (void)ctx;
    if (!shutdown_address)
        return false;
    /* Symbol values in the extracted kernelcache are static; Dopamine has
     * already measured the live kernel slide. PE_halt_restart is the dispatch
     * variable, so patching this pointer avoids overwriting XNU text. */
    *shutdown_address = J72T_PE_HALT_RESTART + J72T_DOPAMINE_KERNEL_SLIDE;
    return true;
}

static bool live_install_temporary_hook(void *ctx, uint64_t shutdown_address,
                                        uint64_t handoff_address,
                                        uint64_t *original_word)
{
    uint64_t expected = J72T_PE_HALT_RESTART + J72T_DOPAMINE_KERNEL_SLIDE;
    uint64_t old_value = 0;
    uint64_t readback = 0;
    (void)ctx;
    if (!original_word || shutdown_address != expected ||
        (handoff_address >> 63) == 0 || (handoff_address & 3))
        return false;
    if (kreadbuf(shutdown_address, &old_value, sizeof(old_value)) != 0 ||
        !old_value || (old_value & 3))
        return false;
    if (kwritebuf(shutdown_address, &handoff_address, sizeof(handoff_address)) != 0 ||
        kreadbuf(shutdown_address, &readback, sizeof(readback)) != 0 ||
        readback != handoff_address) {
        (void)kwritebuf(shutdown_address, &old_value, sizeof(old_value));
        return false;
    }
    *original_word = old_value;
    return true;
}

static bool live_restore_hook(void *ctx, uint64_t shutdown_address,
                              uint64_t original_word)
{
    uint64_t expected = J72T_PE_HALT_RESTART + J72T_DOPAMINE_KERNEL_SLIDE;
    uint64_t readback = 0;
    (void)ctx;
    if (shutdown_address != expected || !original_word || (original_word & 3) ||
        kwritebuf(shutdown_address, &original_word, sizeof(original_word)) != 0 ||
        kreadbuf(shutdown_address, &readback, sizeof(readback)) != 0)
        return false;
    return readback == original_word;
}

static bool live_read_kernel(void *ctx, uint64_t address, void *out, size_t length)
{
    (void)ctx;
    return kreadbuf(address, out, length) == 0;
}

static bool live_write_kernel(void *ctx, uint64_t address, const void *data, size_t length)
{
    (void)ctx;
    return kwritebuf(address, data, length) == 0;
}

static bool live_kernel_call(void *ctx, uint64_t function, size_t argc,
                             const uint64_t *argv, uint64_t *result)
{
    uint64_t value = 0;
    (void)ctx;
    if (!result || !argv || argc > 8 || !is_kcall_available())
        return false;
    if (kcall(&value, function, (int)argc, argv) != 0)
        return false;
    *result = value;
    return true;
}

static bool live_flush_kernel(void *ctx, uint64_t kernel_address, size_t length)
{
    const uint64_t args[] = { kernel_address, length };
    uint64_t result = UINT64_MAX;
    (void)ctx;
    if (!kernel_address || !length || length > UINT64_C(0x04000000) ||
        !is_kcall_available() ||
        kcall(&result, J72T_FLUSH_DCACHE64 + J72T_DOPAMINE_KERNEL_SLIDE,
              2, args) != 0)
        return false;
    const uint64_t icache_args[] = { kernel_address, length, 0 };
    result = UINT64_MAX;
    return kcall(&result, J72T_INVALIDATE_ICACHE64 + J72T_DOPAMINE_KERNEL_SLIDE,
                 3, icache_args) == 0;
}

static bool live_allocate_wired(void *ctx, size_t length, uint64_t *kernel_address,
                                uint64_t *physical_address)
{
    uint64_t base = 0;
    uint64_t physical;
    uint64_t offset;
    size_t allocation_size;
    size_t page_offset;
    (void)ctx;
    /* The m1n1 image is entered with translation disabled, so its physical
     * pages must be contiguous. Bound the request rather than allowing a
     * malformed bundle to consume an unbounded kernel allocation. */
    if (!kernel_address || !physical_address || !length ||
        (length & (J72T_WARM_PAGE - 1)) || length > UINT64_C(0x04000000))
        return false;
    allocation_size = length + J72T_WARM_PAGE;
    if (kalloc_with_options(&base, allocation_size, KALLOC_OPTION_GLOBAL) != 0)
        return false;
    physical = kvtophys(base);
    if (!physical)
        return false;
    offset = (-physical) & (J72T_WARM_PAGE - 1);
    if (offset > allocation_size - length)
        return false;
    physical += offset;
    base += offset;
    for (page_offset = 0; page_offset < length; page_offset += J72T_WARM_PAGE) {
        uint64_t page_physical = kvtophys(base + page_offset);
        if (!page_physical || page_physical != physical + page_offset)
            return false;
    }
    *kernel_address = base;
    *physical_address = physical;
    return true;
}

struct j72t_dopamine_ops j72t_dopamine_live_ops(void)
{
    return (struct j72t_dopamine_ops){
        .identify = live_identify,
        .read_kernel = live_read_kernel,
        .write_kernel = live_write_kernel,
        .allocate_wired = live_allocate_wired,
        .resolve_shutdown = live_resolve_shutdown,
        .install_temporary_hook = live_install_temporary_hook,
        .restore_hook = live_restore_hook,
        .kernel_call = live_kernel_call,
        .flush_kernel = live_flush_kernel,
    };
}

bool j72t_dopamine_stage_live(const struct j72t_warm_cstar_entry *record,
                              const struct j72t_cpu1_mailbox *mailbox,
                              uint64_t *record_address)
{
    struct j72t_dopamine_ops ops = j72t_dopamine_live_ops();
    return j72t_stage_warm_record(&ops, record, mailbox, record_address);
}

bool j72t_dopamine_stage_trampoline_live(
    const uint8_t *code, size_t code_length,
    const struct j72t_trampoline_context *context,
    uint64_t *trampoline_kernel_address,
    uint64_t *trampoline_physical_address)
{
    struct j72t_dopamine_ops ops = j72t_dopamine_live_ops();
    return j72t_stage_trampoline(&ops, code, code_length, context,
                                 trampoline_kernel_address,
                                 trampoline_physical_address);
}

bool j72t_dopamine_install_cpu1_pen_intercept_live(
    uint64_t kernel_slide, uint64_t cpu_object_kernel_address,
    uint64_t processor_kernel_address, uint64_t pen_kernel_entry,
    struct j72t_cpu1_intercept *result)
{
    struct j72t_dopamine_ops ops = j72t_dopamine_live_ops();
    return j72t_install_cpu1_pen_intercept(&ops, kernel_slide,
                                           cpu_object_kernel_address,
                                           processor_kernel_address,
                                           pen_kernel_entry, result);
}

bool j72t_dopamine_stage_cpu1_pen_live(
    const uint8_t *pen_code, size_t pen_code_size,
    uint64_t mailbox_physical_address, struct j72t_staged_image *staged)
{
    struct j72t_dopamine_ops ops = j72t_dopamine_live_ops();
    return j72t_stage_cpu1_pen(&ops, pen_code, pen_code_size,
                               mailbox_physical_address, staged);
}

bool j72t_dopamine_discover_cpu1_processor_live(
    uint64_t kernel_slide, struct j72t_cpu1_runtime *runtime)
{
    struct j72t_dopamine_ops ops = j72t_dopamine_live_ops();
    return j72t_discover_cpu1_processor(&ops, kernel_slide, runtime);
}

bool j72t_dopamine_request_cpu1_exit_live(
    uint64_t kernel_slide, struct j72t_cpu1_runtime *runtime)
{
    struct j72t_dopamine_ops ops = j72t_dopamine_live_ops();
    return j72t_request_cpu1_exit(&ops, kernel_slide, runtime);
}

bool j72t_dopamine_deliver_cpu1_pen_and_exit_live(
    uint64_t kernel_slide, uint64_t cpu_object_kernel_address,
    uint64_t processor_kernel_address, uint64_t pen_kernel_entry,
    struct j72t_cpu1_delivery *delivery)
{
    struct j72t_dopamine_ops ops = j72t_dopamine_live_ops();
    return j72t_deliver_cpu1_pen_and_exit(
        &ops, kernel_slide, cpu_object_kernel_address,
        processor_kernel_address, pen_kernel_entry, delivery);
}

bool j72t_dopamine_find_cpu1_iocpu_live(
    uint64_t kernel_slide, uint64_t processor_kernel_address,
    uint64_t scan_start, uint64_t scan_end,
    uint64_t *cpu_object_kernel_address)
{
    struct j72t_dopamine_ops ops = j72t_dopamine_live_ops();
    return j72t_find_cpu1_iocpu(&ops, kernel_slide, processor_kernel_address,
                                scan_start, scan_end,
                                cpu_object_kernel_address);
}

bool j72t_dopamine_probe_cpu1_debug_blocks_live(
    uint64_t kernel_slide, struct j72t_cpu1_debug_snapshot *snapshot)
{
    struct j72t_dopamine_ops ops = j72t_dopamine_live_ops();
    return j72t_probe_cpu1_debug_blocks(
        &ops, J72T_CPU_DATA_TABLE_STATIC_VA + kernel_slide, snapshot);
}

bool j72t_dopamine_live_dram_window(uint64_t *phys_base, uint64_t *mem_size)
{
    if (!phys_base || !mem_size || !gSystemInfo.kernelConstant.physBase ||
        !gSystemInfo.kernelConstant.physSize ||
        (gSystemInfo.kernelConstant.physBase & (J72T_WARM_PAGE - 1)) ||
        (gSystemInfo.kernelConstant.physSize & (J72T_WARM_PAGE - 1)))
        return false;
    *phys_base = gSystemInfo.kernelConstant.physBase;
    *mem_size = gSystemInfo.kernelConstant.physSize;
    return true;
}
