/* SPDX-License-Identifier: MIT */
#include "j72t_dopamine_bridge.h"
#include "j72t_dopamine_symbols_20h392.h"

#include <string.h>

_Static_assert(sizeof(struct j72t_warm_smp_mailbox) == J72T_WARM_SMP_MAILBOX_SIZE,
               "warm SMP mailbox ABI drift");

static bool inverse_ok(uint64_t value, uint64_t inverse)
{
    return inverse == ~value;
}

static bool add_u64_checked(uint64_t left, uint64_t right, uint64_t *out)
{
    if (!out || UINT64_MAX - left < right)
        return false;
    *out = left + right;
    return true;
}

bool j72t_probe_cpu1_debug_blocks(const struct j72t_dopamine_ops *ops,
                                  uint64_t cpu_data_table,
                                  struct j72t_cpu1_debug_snapshot *snapshot)
{
    uint64_t entry;
    uint64_t cpu_data;
    uint64_t reg_private;
    uint64_t debug_block;
    uint64_t halt_block;

    if (!ops || !ops->read_kernel || !cpu_data_table || !snapshot ||
        !add_u64_checked(cpu_data_table,
                         J72T_CPU_DATA_ENTRY_STRIDE +
                             J72T_CPU_DATA_POINTER_OFFSET, &entry) ||
        !ops->read_kernel(ops->ctx, entry, &cpu_data, sizeof(cpu_data)) ||
        !cpu_data ||
        !add_u64_checked(cpu_data, J72T_CPU_DATA_REG_PRIVATE_OFFSET, &entry) ||
        !ops->read_kernel(ops->ctx, entry, &reg_private, sizeof(reg_private)) ||
        !add_u64_checked(cpu_data, J72T_CPU_DATA_DEBUG_BLOCK_OFFSET, &entry) ||
        !ops->read_kernel(ops->ctx, entry, &debug_block, sizeof(debug_block)) ||
        !add_u64_checked(cpu_data, J72T_CPU_DATA_HALT_BLOCK_OFFSET, &entry) ||
        !ops->read_kernel(ops->ctx, entry, &halt_block, sizeof(halt_block)) ||
        !reg_private || !debug_block || !halt_block)
        return false;

    snapshot->cpu_data = cpu_data;
    snapshot->reg_private = reg_private;
    snapshot->debug_block = debug_block;
    snapshot->halt_block = halt_block;
    return true;
}

bool j72t_validate_warm_record(const struct j72t_warm_cstar_entry *record)
{
    if (!record || record->magic != J72T_CSTAR_MAGIC || record->captured > 1)
        return false;
    if (!record->phys_base || !record->mem_size ||
        (record->phys_base & (J72T_WARM_PAGE - 1)) ||
        (record->mem_size & (J72T_WARM_PAGE - 1)))
        return false;
    /* A zero-captured template is completed by the EL1 trampoline at the
     * exact shutdown boundary. A captured record is checked fully here. */
    if (record->captured == 1) {
        if ((record->vbar >> 63) == 0 || (record->vbar & 0x7ff))
            return false;
        /* SCTLR M/C/I must be clear when m1n1 receives the warm entry. */
        if (record->sctlr & UINT64_C(0x1005))
            return false;
    }
    return true;
}

bool j72t_validate_cpu1_mailbox(const struct j72t_cpu1_mailbox *mailbox)
{
    if (!mailbox || !mailbox->cpu1_parked)
        return false;
    if (mailbox->magic != J72T_WARM_SMP_CONFIG_MAGIC ||
        !mailbox->mailbox_pa || !mailbox->generation)
        return false;
    return inverse_ok(mailbox->mailbox_pa, mailbox->mailbox_pa_inverse) &&
           inverse_ok(mailbox->generation, mailbox->generation_inverse) &&
           inverse_ok(mailbox->m1n1_entry, mailbox->m1n1_entry_inverse) &&
           inverse_ok(mailbox->m1n1_stack, mailbox->m1n1_stack_inverse);
}

bool j72t_validate_warm_smp_snapshot(const struct j72t_warm_smp_config *config,
                                     const struct j72t_warm_smp_mailbox *mailbox)
{
    if (!config || !mailbox || config->magic != J72T_WARM_SMP_CONFIG_MAGIC ||
        !config->mailbox_pa || config->mailbox_pa_inverse != ~config->mailbox_pa ||
        !config->generation || config->generation_inverse != ~config->generation ||
        mailbox->magic != J72T_WARM_SMP_MAILBOX_MAGIC ||
        mailbox->magic_inverse != ~mailbox->magic ||
        mailbox->version != J72T_WARM_SMP_MAILBOX_VERSION ||
        mailbox->size != J72T_WARM_SMP_MAILBOX_SIZE ||
        mailbox->generation != config->generation ||
        mailbox->generation_inverse != ~config->generation ||
        mailbox->pen_pa_inverse != ~mailbox->pen_pa ||
        mailbox->flags || mailbox->flags_inverse != ~mailbox->flags ||
        mailbox->status != J72T_WARM_SMP_STATUS_PARKED ||
        mailbox->status_inverse != ~mailbox->status ||
        mailbox->observed_generation != config->generation ||
        mailbox->observed_generation_inverse != ~config->generation ||
        (mailbox->observed_mpidr & 0xff) != 1)
        return false;
    return true;
}

bool j72t_stage_warm_record(const struct j72t_dopamine_ops *ops,
                            const struct j72t_warm_cstar_entry *record,
                            const struct j72t_cpu1_mailbox *mailbox,
                            uint64_t *record_address)
{
    uint64_t kernel_address = 0;
    uint64_t physical_address = 0;
    struct j72t_warm_cstar_entry readback;

    if (!ops || !ops->identify || !ops->allocate_wired || !ops->write_kernel ||
        !ops->read_kernel || !record_address ||
        !j72t_validate_warm_record(record) ||
        !j72t_validate_cpu1_mailbox(mailbox) ||
        !ops->identify(ops->ctx, J72T_BOARD, J72T_IDENTIFIER))
        return false;

    if (!ops->allocate_wired(ops->ctx, sizeof(*record), &kernel_address,
                             &physical_address) || !kernel_address ||
        !physical_address || (physical_address & (J72T_WARM_PAGE - 1)))
        return false;
    if (!ops->write_kernel(ops->ctx, kernel_address, record, sizeof(*record)) ||
        !ops->read_kernel(ops->ctx, kernel_address, &readback, sizeof(readback)) ||
        memcmp(&readback, record, sizeof(readback)) != 0)
        return false;
    *record_address = physical_address;
    return true;
}

bool j72t_stage_warm_record_at(const struct j72t_dopamine_ops *ops,
                               const struct j72t_warm_cstar_entry *record,
                               const struct j72t_cpu1_mailbox *mailbox,
                               uint64_t record_kernel_address,
                               uint64_t record_physical_address,
                               uint64_t image_kernel_address,
                               uint64_t image_size)
{
    struct j72t_warm_cstar_entry readback;
    uint64_t image_end;

    if (!ops || !ops->identify || !ops->write_kernel || !ops->read_kernel ||
        !record || !mailbox || !j72t_validate_warm_record(record) ||
        !j72t_validate_cpu1_mailbox(mailbox) || !record_kernel_address ||
        !record_physical_address || !image_kernel_address || !image_size ||
        !ops->identify(ops->ctx, J72T_BOARD, J72T_IDENTIFIER))
        return false;
    if (image_kernel_address > UINT64_MAX - image_size)
        return false;
    image_end = image_kernel_address + image_size;
    if (record_kernel_address < image_kernel_address ||
        record_kernel_address > image_end - sizeof(*record) ||
        (record_kernel_address - image_kernel_address) !=
            J72T_WARM_CSTAR_ENTRY_IMAGE_VA_OFFSET ||
        (record_kernel_address & 63) || (record_physical_address & 63))
        return false;
    if (!ops->write_kernel(ops->ctx, record_kernel_address, record,
                           sizeof(*record)) ||
        !ops->read_kernel(ops->ctx, record_kernel_address, &readback,
                          sizeof(readback)))
        return false;
    return memcmp(&readback, record, sizeof(readback)) == 0;
}

bool j72t_stage_trampoline(const struct j72t_dopamine_ops *ops,
                           const uint8_t *code, size_t code_length,
                           const struct j72t_trampoline_context *context,
                           uint64_t *trampoline_kernel_address,
                           uint64_t *trampoline_physical_address)
{
    uint64_t kernel_address = 0;
    uint64_t physical_address = 0;
    struct j72t_trampoline_context readback;
    uint8_t *context_address;

    if (!ops || !ops->identify || !ops->allocate_wired ||
        !ops->write_kernel || !ops->read_kernel || !code || !code_length ||
        !context || !trampoline_kernel_address || !trampoline_physical_address ||
        code_length < J72T_TRAMPOLINE_CONTEXT_OFFSET ||
        code_length > J72T_WARM_PAGE - J72T_TRAMPOLINE_CONTEXT_OFFSET ||
        !context->m1n1_entry_pa || !context->m1n1_boot_args_pa ||
        !context->m1n1_image_base_pa || !context->warm_record_pa ||
        !ops->identify(ops->ctx, J72T_BOARD, J72T_IDENTIFIER))
        return false;
    if (!ops->allocate_wired(ops->ctx, J72T_WARM_PAGE, &kernel_address,
                             &physical_address) ||
        !kernel_address || !physical_address || (physical_address & 3))
        return false;
    if (!ops->write_kernel(ops->ctx, kernel_address, code, code_length))
        return false;
    context_address = (uint8_t *)(uintptr_t)(kernel_address +
                                             J72T_TRAMPOLINE_CONTEXT_OFFSET);
    if (!ops->write_kernel(ops->ctx, (uint64_t)(uintptr_t)context_address,
                           context, sizeof(*context)) ||
        (ops->flush_kernel &&
         !ops->flush_kernel(ops->ctx, kernel_address, J72T_WARM_PAGE)) ||
        !ops->read_kernel(ops->ctx, (uint64_t)(uintptr_t)context_address,
                          &readback, sizeof(readback)) ||
        memcmp(&readback, context, sizeof(readback)) != 0)
        return false;
    *trampoline_kernel_address = kernel_address;
    *trampoline_physical_address = physical_address;
    return true;
}

bool j72t_prepare_full_handoff(const struct j72t_dopamine_ops *ops,
                               const struct j72t_warm_cstar_entry *record,
                               const struct j72t_cpu1_mailbox *mailbox,
                               const struct j72t_handoff_plan *plan,
                               struct j72t_handoff_result *result)
{
    struct j72t_trampoline_context context;
    uint64_t record_kernel_address;
    uint64_t trampoline_kernel_address = 0;
    uint64_t trampoline_physical_address = 0;
    uint64_t shutdown_address = 0;
    uint64_t original_pointer = 0;

    if (!ops || !record || !mailbox || !plan || !result ||
        !plan->m1n1_image_kernel_address || !plan->m1n1_image_physical_address ||
        !plan->m1n1_image_size || !plan->warm_record_physical_address ||
        !plan->m1n1_entry_pa || !plan->m1n1_boot_args_pa ||
        !plan->m1n1_image_base_pa || !plan->trampoline_code ||
        !plan->trampoline_code_length ||
        plan->m1n1_image_kernel_address > UINT64_MAX - plan->m1n1_image_size)
        return false;
    if (plan->m1n1_image_size < J72T_WARM_CSTAR_ENTRY_IMAGE_VA_OFFSET +
                               sizeof(*record))
        return false;
    if (plan->m1n1_image_physical_address > UINT64_MAX - plan->m1n1_image_size ||
        plan->warm_record_physical_address < plan->m1n1_image_physical_address ||
        plan->warm_record_physical_address >
            plan->m1n1_image_physical_address + plan->m1n1_image_size - sizeof(*record))
        return false;
    record_kernel_address = plan->m1n1_image_kernel_address +
                            J72T_WARM_CSTAR_ENTRY_IMAGE_VA_OFFSET;
    if (!j72t_stage_warm_record_at(ops, record, mailbox, record_kernel_address,
                                   plan->warm_record_physical_address,
                                   plan->m1n1_image_kernel_address,
                                   plan->m1n1_image_size))
        return false;
    context.m1n1_entry_pa = plan->m1n1_entry_pa;
    context.m1n1_boot_args_pa = plan->m1n1_boot_args_pa;
    context.m1n1_image_base_pa = plan->m1n1_image_base_pa;
    context.warm_record_pa = plan->warm_record_physical_address;
    if (!j72t_stage_trampoline(ops, plan->trampoline_code,
                               plan->trampoline_code_length, &context,
                               &trampoline_kernel_address,
                               &trampoline_physical_address))
        return false;
    if (!j72t_prepare_shutdown_hook(ops, trampoline_kernel_address,
                                    &shutdown_address, &original_pointer))
        return false;
    *result = (struct j72t_handoff_result){
        .warm_record_kernel_address = record_kernel_address,
        .trampoline_kernel_address = trampoline_kernel_address,
        .trampoline_physical_address = trampoline_physical_address,
        .shutdown_address = shutdown_address,
        .original_shutdown_pointer = original_pointer,
        .hook_installed = true,
    };
    return true;
}

bool j72t_abort_full_handoff(const struct j72t_dopamine_ops *ops,
                             struct j72t_handoff_result *result)
{
    if (!ops || !result || !result->hook_installed || !ops->restore_hook)
        return false;
    if (!ops->restore_hook(ops->ctx, result->shutdown_address,
                           result->original_shutdown_pointer))
        return false;
    result->hook_installed = false;
    return true;
}

bool j72t_prepare_shutdown_hook(const struct j72t_dopamine_ops *ops,
                                uint64_t handoff_address,
                                uint64_t *shutdown_address,
                                uint64_t *original_word)
{
    if (!ops || !ops->resolve_shutdown || !ops->install_temporary_hook ||
        !handoff_address || !shutdown_address || !original_word)
        return false;
    if (!ops->resolve_shutdown(ops->ctx, shutdown_address) || !*shutdown_address)
        return false;
    return ops->install_temporary_hook(ops->ctx, *shutdown_address,
                                       handoff_address, original_word);
}

static bool j72t_canonical_kernel_pointer(uint64_t value)
{
    return value && (value >> 63) && !(value & 3);
}

bool j72t_stage_cpu1_pen(const struct j72t_dopamine_ops *ops,
                         const uint8_t *pen_code, size_t pen_code_size,
                         uint64_t mailbox_physical_address,
                         struct j72t_staged_image *staged)
{
    uint8_t *patched;
    uint8_t readback[0x400];
    uint64_t kernel_address = 0;
    uint64_t physical_address = 0;
    size_t check_size;

    if (!ops || !ops->allocate_wired || !ops->write_kernel ||
        !ops->read_kernel || !pen_code || !pen_code_size || !staged ||
        !mailbox_physical_address || pen_code_size > 0x400 ||
        pen_code_size < 0x208 || (mailbox_physical_address & 0x3f))
        return false;
    patched = (uint8_t *)__builtin_alloca(pen_code_size);
    memcpy(patched, pen_code, pen_code_size);
    memcpy(patched + 0x200, &mailbox_physical_address, sizeof(uint64_t));
    if (!ops->allocate_wired(ops->ctx, J72T_WARM_PAGE, &kernel_address,
                             &physical_address) || !kernel_address ||
        !physical_address || (kernel_address & (J72T_WARM_PAGE - 1)) ||
        (physical_address & (J72T_WARM_PAGE - 1)) ||
        !ops->write_kernel(ops->ctx, kernel_address, patched, pen_code_size) ||
        (ops->flush_kernel &&
         !ops->flush_kernel(ops->ctx, kernel_address, pen_code_size)))
        return false;
    check_size = pen_code_size < sizeof(readback) ? pen_code_size : sizeof(readback);
    if (!ops->read_kernel(ops->ctx, kernel_address, readback, check_size) ||
        memcmp(readback, patched, check_size) != 0)
        return false;
    *staged = (struct j72t_staged_image){
        .kernel_address = kernel_address,
        .physical_address = physical_address,
        .size = pen_code_size,
    };
    return true;
}

bool j72t_install_cpu1_pen_intercept(const struct j72t_dopamine_ops *ops,
                                     uint64_t kernel_slide,
                                     uint64_t cpu_object_kernel_address,
                                     uint64_t processor_kernel_address,
                                     uint64_t pen_kernel_entry,
                                     struct j72t_cpu1_intercept *result)
{
    uint8_t vtable_copy[0x580];
    uint64_t vtable = 0;
    uint32_t cpu_number = 0;
    uint64_t object_processor = 0;
    uint64_t clone_kernel = 0;
    uint64_t clone_physical = 0;
    uint64_t original_vtable;
    uint64_t expected_start = J72T_APPLEARMCPU_START_STATIC_VA + kernel_slide;
    uint64_t expected_halt = J72T_APPLEARMCPU_HALT_STATIC_VA + kernel_slide;
    uint64_t original_halt;

    if (!ops || !ops->read_kernel || !ops->write_kernel ||
        !ops->allocate_wired || !result ||
        !j72t_canonical_kernel_pointer(cpu_object_kernel_address) ||
        !j72t_canonical_kernel_pointer(processor_kernel_address) ||
        !j72t_canonical_kernel_pointer(pen_kernel_entry))
        return false;
    if (!ops->read_kernel(ops->ctx, cpu_object_kernel_address,
                          &vtable, sizeof(vtable)) ||
        !ops->read_kernel(ops->ctx,
                          cpu_object_kernel_address + J72T_IOCPU_CPU_NUMBER_OFFSET,
                          &cpu_number, sizeof(cpu_number)) ||
        !ops->read_kernel(ops->ctx,
                          cpu_object_kernel_address + J72T_IOCPU_MACH_PROCESSOR_OFFSET,
                          &object_processor, sizeof(object_processor)) ||
        cpu_number != 1 || object_processor != processor_kernel_address ||
        !j72t_canonical_kernel_pointer(vtable))
        return false;
    original_vtable = vtable;
    if (!ops->read_kernel(ops->ctx, vtable, vtable_copy, sizeof(vtable_copy)))
        return false;
    if (*(uint64_t *)(void *)(vtable_copy + J72T_IOCPU_START_VTABLE_OFFSET) !=
            expected_start ||
        *(uint64_t *)(void *)(vtable_copy + J72T_IOCPU_HALT_VTABLE_OFFSET) !=
            expected_halt)
        return false;
    original_halt = *(uint64_t *)(void *)(vtable_copy +
                                         J72T_IOCPU_HALT_VTABLE_OFFSET);
    *(uint64_t *)(void *)(vtable_copy + J72T_IOCPU_HALT_VTABLE_OFFSET) =
        pen_kernel_entry;
    if (!ops->allocate_wired(ops->ctx, sizeof(vtable_copy), &clone_kernel,
                             &clone_physical) ||
        !clone_kernel || !clone_physical ||
        (clone_kernel & (J72T_WARM_PAGE - 1)) ||
        !ops->write_kernel(ops->ctx, clone_kernel, vtable_copy,
                           sizeof(vtable_copy)))
        return false;
    if (!ops->write_kernel(ops->ctx, cpu_object_kernel_address, &clone_kernel,
                           sizeof(clone_kernel)))
        return false;
    if (!ops->read_kernel(ops->ctx, cpu_object_kernel_address, &vtable,
                          sizeof(vtable)) || vtable != clone_kernel) {
        (void)ops->write_kernel(ops->ctx, cpu_object_kernel_address,
                                &original_vtable, sizeof(original_vtable));
        return false;
    }
    *result = (struct j72t_cpu1_intercept){
        .cpu_object_kernel_address = cpu_object_kernel_address,
        .processor_kernel_address = processor_kernel_address,
        .original_vtable_kernel_address = original_vtable,
        .clone_vtable_kernel_address = clone_kernel,
        .original_halt_entry = original_halt,
        .pen_kernel_entry = pen_kernel_entry,
        .installed = true,
    };
    return true;
}

bool j72t_restore_cpu1_pen_intercept(const struct j72t_dopamine_ops *ops,
                                     struct j72t_cpu1_intercept *intercept)
{
    uint64_t current;
    if (!ops || !ops->read_kernel || !ops->write_kernel || !intercept ||
        !intercept->installed || !intercept->original_vtable_kernel_address)
        return false;
    if (!ops->read_kernel(ops->ctx, intercept->cpu_object_kernel_address,
                          &current, sizeof(current)) ||
        current != intercept->clone_vtable_kernel_address ||
        !ops->write_kernel(ops->ctx, intercept->cpu_object_kernel_address,
                           &intercept->original_vtable_kernel_address,
                           sizeof(intercept->original_vtable_kernel_address)) ||
        !ops->read_kernel(ops->ctx, intercept->cpu_object_kernel_address,
                          &current, sizeof(current)) ||
        current != intercept->original_vtable_kernel_address)
        return false;
    intercept->installed = false;
    return true;
}

bool j72t_discover_cpu1_processor(const struct j72t_dopamine_ops *ops,
                                  uint64_t kernel_slide,
                                  struct j72t_cpu1_runtime *runtime)
{
    const uint64_t cpu_number = 1;
    uint64_t processor = 0;
    uint64_t function;

    if (!ops || !ops->kernel_call || !runtime ||
        kernel_slide > UINT64_MAX - J72T_CPU_TO_PROCESSOR ||
        !ops->kernel_call(ops->ctx, J72T_CPU_TO_PROCESSOR + kernel_slide,
                          1, &cpu_number, &processor) ||
        !j72t_canonical_kernel_pointer(processor))
        return false;
    function = J72T_CPU_TO_PROCESSOR + kernel_slide;
    (void)function;
    *runtime = (struct j72t_cpu1_runtime){
        .processor_kernel_address = processor,
        .processor_discovered = true,
        .exit_result = 0,
        .exit_requested = false,
    };
    return true;
}

bool j72t_request_cpu1_exit(const struct j72t_dopamine_ops *ops,
                            uint64_t kernel_slide,
                            struct j72t_cpu1_runtime *runtime)
{
    const uint64_t argv[] = { 0, 1, 0 };
    uint64_t args[3];
    uint64_t result = UINT64_MAX;

    if (!ops || !ops->kernel_call || !runtime ||
        !runtime->processor_discovered ||
        !j72t_canonical_kernel_pointer(runtime->processor_kernel_address) ||
        kernel_slide > UINT64_MAX - J72T_PROCESSOR_EXIT)
        return false;
    memcpy(args, argv, sizeof(args));
    args[0] = runtime->processor_kernel_address;
    if (!ops->kernel_call(ops->ctx, J72T_PROCESSOR_EXIT + kernel_slide,
                          3, args, &result) || result != 0)
        return false;
    runtime->exit_result = result;
    runtime->exit_requested = true;
    return true;
}

bool j72t_deliver_cpu1_pen_and_exit(const struct j72t_dopamine_ops *ops,
                                    uint64_t kernel_slide,
                                    uint64_t cpu_object_kernel_address,
                                    uint64_t processor_kernel_address,
                                    uint64_t pen_kernel_entry,
                                    struct j72t_cpu1_delivery *delivery)
{
    struct j72t_cpu1_delivery candidate = {0};

    if (!delivery ||
        !j72t_install_cpu1_pen_intercept(ops, kernel_slide,
                                         cpu_object_kernel_address,
                                         processor_kernel_address,
                                         pen_kernel_entry,
                                         &candidate.intercept) ||
        !j72t_discover_cpu1_processor(ops, kernel_slide, &candidate.runtime) ||
        candidate.runtime.processor_kernel_address !=
            candidate.intercept.processor_kernel_address ||
        !j72t_request_cpu1_exit(ops, kernel_slide, &candidate.runtime)) {
        if (candidate.intercept.installed)
            (void)j72t_restore_cpu1_pen_intercept(ops, &candidate.intercept);
        return false;
    }
    candidate.delivered = true;
    *delivery = candidate;
    return true;
}

bool j72t_find_cpu1_iocpu(const struct j72t_dopamine_ops *ops,
                          uint64_t kernel_slide,
                          uint64_t processor_kernel_address,
                          uint64_t scan_start,
                          uint64_t scan_end,
                          uint64_t *cpu_object_kernel_address)
{
    uint8_t page[J72T_WARM_PAGE];
    uint64_t expected_vtable;
    uint64_t found = 0;

    /* This is intentionally a caller-bounded scan. Never infer a kernel heap
     * range from a guessed address, and never read more than 256 MiB in one
     * invocation. A failed page read is treated as an unmapped hole. */
    if (!ops || !ops->read_kernel || !cpu_object_kernel_address ||
        !j72t_canonical_kernel_pointer(processor_kernel_address) ||
        kernel_slide > UINT64_MAX - J72T_APPLEARMCPU_VTABLE_STATIC_VA ||
        scan_start >= scan_end || (scan_start & (J72T_WARM_PAGE - 1)) ||
        (scan_end & (J72T_WARM_PAGE - 1)) ||
        scan_end - scan_start > UINT64_C(0x10000000))
        return false;
    expected_vtable = J72T_APPLEARMCPU_VTABLE_STATIC_VA + kernel_slide;
    if (!j72t_canonical_kernel_pointer(expected_vtable))
        return false;

    for (uint64_t page_address = scan_start; page_address < scan_end;
         page_address += J72T_WARM_PAGE) {
        if (!ops->read_kernel(ops->ctx, page_address, page, sizeof(page)))
            continue;
        for (size_t offset = 0;
             offset + J72T_IOCPU_MACH_PROCESSOR_OFFSET + sizeof(uint64_t) <=
                 sizeof(page); offset += sizeof(uint64_t)) {
            uint64_t vtable;
            uint64_t object_processor;
            uint32_t cpu_number;
            memcpy(&vtable, page + offset, sizeof(vtable));
            if (vtable != expected_vtable)
                continue;
            memcpy(&cpu_number, page + offset + J72T_IOCPU_CPU_NUMBER_OFFSET,
                   sizeof(cpu_number));
            if (cpu_number != 1)
                continue;
            memcpy(&object_processor,
                   page + offset + J72T_IOCPU_MACH_PROCESSOR_OFFSET,
                   sizeof(object_processor));
            if (object_processor != processor_kernel_address)
                continue;
            uint64_t candidate = page_address + offset;
            if (found && found != candidate)
                return false; /* Ambiguous: do not patch an arbitrary object. */
            found = candidate;
        }
    }
    if (!found)
        return false;
    *cpu_object_kernel_address = found;
    return true;
}
