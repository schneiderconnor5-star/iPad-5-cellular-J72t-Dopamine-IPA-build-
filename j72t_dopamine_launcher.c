/* SPDX-License-Identifier: MIT */
#include "j72t_dopamine_launcher.h"

#include <string.h>

struct j72t_boot_video {
    uint64_t base, display, stride, width, height, depth;
};

/* Matches orchard-m1n1-a9-sequential/src/xnuboot.h revision-3 layout. */
struct j72t_boot_args {
    uint16_t revision;
    uint16_t version;
    uint32_t reserved0;
    uint64_t virt_base;
    uint64_t phys_base;
    uint64_t mem_size;
    uint64_t top_of_kernel_data;
    struct j72t_boot_video video;
    uint32_t machine_type;
    uint32_t reserved1;
    uint64_t devtree;
    uint32_t devtree_size;
    uint32_t reserved2;
    char cmdline[1024];
    uint64_t boot_flags;
    uint64_t mem_size_actual;
};

_Static_assert(sizeof(struct j72t_boot_args) == 0x480,
               "m1n1 boot_args ABI drift");

static bool range_fits(size_t offset, size_t length, size_t total)
{
    return offset <= total && length <= total - offset;
}

static bool physical_range_end(uint64_t address, uint64_t size, uint64_t *end)
{
    if (!size || !end || UINT64_MAX - address < size)
        return false;
    *end = address + size;
    return true;
}

static bool physical_ranges_overlap(uint64_t left_address, uint64_t left_size,
                                    uint64_t right_address, uint64_t right_size)
{
    uint64_t left_end;
    uint64_t right_end;
    return physical_range_end(left_address, left_size, &left_end) &&
           physical_range_end(right_address, right_size, &right_end) &&
           left_address < right_end && right_address < left_end;
}

static bool conflicts_with_reserved(
    const struct j72t_reserved_physical_range *ranges, size_t count,
    uint64_t address, uint64_t size)
{
    size_t index;
    if (count && !ranges)
        return true;
    if (count > 128)
        return true;
    for (index = 0; index < count; index++) {
        if (!ranges[index].physical_address || !ranges[index].size ||
            physical_ranges_overlap(address, size,
                                     ranges[index].physical_address,
                                     ranges[index].size))
            return true;
    }
    return false;
}

static bool stage_blob(const struct j72t_dopamine_ops *ops,
                       const uint8_t *data, size_t data_size,
                       uint64_t *physical_address)
{
    uint8_t readback[0x4000];
    uint64_t kernel_address = 0;
    uint64_t physical = 0;
    size_t allocation_size;
    size_t offset;

    if (!ops || !data || !data_size || !physical_address ||
        data_size > SIZE_MAX - (J72T_WARM_PAGE - 1))
        return false;
    allocation_size = (data_size + J72T_WARM_PAGE - 1) &
                      ~(size_t)(J72T_WARM_PAGE - 1);
    if (!ops->allocate_wired(ops->ctx, allocation_size, &kernel_address,
                             &physical) || !kernel_address || !physical ||
        (physical & (J72T_WARM_PAGE - 1)))
        return false;
    for (offset = 0; offset < data_size; offset += sizeof(readback)) {
        size_t chunk = data_size - offset;
        if (chunk > sizeof(readback))
            chunk = sizeof(readback);
        if (!ops->write_kernel(ops->ctx, kernel_address + offset,
                               data + offset, chunk) ||
            !ops->read_kernel(ops->ctx, kernel_address + offset, readback,
                              chunk) || memcmp(readback, data + offset, chunk))
            return false;
    }
    *physical_address = physical;
    return true;
}

static bool stage_boot_args(const struct j72t_dopamine_ops *ops,
                            uint64_t phys_base, uint64_t mem_size,
                            uint64_t image_physical, size_t image_size,
                            const uint8_t *device_tree, size_t device_tree_size,
                            const char *cmdline, uint64_t *boot_args_physical,
                            uint64_t *device_tree_physical)
{
    struct j72t_boot_args args = {0};
    uint64_t kernel_address = 0;
    uint64_t args_physical = 0;
    uint64_t dt_physical = 0;
    struct j72t_boot_args readback;
    const char *line = cmdline ? cmdline : "orchard-entry ios";

    if (!device_tree || !device_tree_size || !boot_args_physical ||
        !device_tree_physical || strlen(line) >= sizeof(args.cmdline) ||
        !stage_blob(ops, device_tree, device_tree_size, &dt_physical) ||
        !ops->allocate_wired(ops->ctx, J72T_WARM_PAGE, &kernel_address,
                             &args_physical) || !kernel_address ||
        !args_physical || (args_physical & (J72T_WARM_PAGE - 1)))
        return false;

    args.revision = 3;
    args.version = 0;
    args.virt_base = phys_base;
    args.phys_base = phys_base;
    args.mem_size = mem_size;
    args.top_of_kernel_data = image_physical + image_size;
    args.devtree = dt_physical;
    args.devtree_size = (uint32_t)device_tree_size;
    memcpy(args.cmdline, line, strlen(line));
    args.mem_size_actual = mem_size;
    if (!ops->write_kernel(ops->ctx, kernel_address, &args, sizeof(args)) ||
        !ops->read_kernel(ops->ctx, kernel_address, &readback, sizeof(readback)) ||
        memcmp(&args, &readback, sizeof(args)) != 0)
        return false;
    *boot_args_physical = args_physical;
    *device_tree_physical = dt_physical;
    return true;
}

bool j72t_stage_m1n1_image(const struct j72t_dopamine_ops *ops,
                            const uint8_t *image, size_t image_size,
                            struct j72t_staged_image *staged)
{
    uint8_t readback[0x4000];
    uint64_t address = 0;
    uint64_t physical = 0;
    size_t offset;

    if (!ops || !ops->allocate_wired || !ops->write_kernel ||
        !ops->read_kernel || !image || !staged || !image_size ||
        image_size % J72T_WARM_PAGE ||
        !ops->allocate_wired(ops->ctx, image_size, &address, &physical) ||
        !address || !physical || (address & (J72T_WARM_PAGE - 1)) ||
        (physical & (J72T_WARM_PAGE - 1)))
        return false;

    for (offset = 0; offset < image_size; offset += sizeof(readback)) {
        size_t chunk = image_size - offset;
        if (chunk > sizeof(readback))
            chunk = sizeof(readback);
        if (!ops->write_kernel(ops->ctx, address + offset, image + offset, chunk) ||
            !ops->read_kernel(ops->ctx, address + offset, readback, chunk) ||
            memcmp(readback, image + offset, chunk) != 0)
            return false;
    }
    if (ops->flush_kernel && !ops->flush_kernel(ops->ctx, address, image_size))
        return false;

    staged->kernel_address = address;
    staged->physical_address = physical;
    staged->size = image_size;
    return true;
}

bool j72t_dopamine_launcher_prepare(const struct j72t_dopamine_ops *ops,
                                    const struct j72t_launcher_input *input,
                                    struct j72t_launcher_output *output)
{
    struct j72t_staged_image image = {0};
    struct j72t_handoff_plan plan = {0};
    struct j72t_cpu1_runtime cpu1_runtime = {0};
    uint64_t cpu1_object = 0;
    uint64_t record_offset = J72T_WARM_CSTAR_ENTRY_IMAGE_VA_OFFSET;
    uint64_t boot_args_physical = 0;
    uint64_t device_tree_physical = 0;

    if (!ops || !ops->identify || !input || !output ||
        !input->m1n1_image || !input->trampoline_code ||
        !input->m1n1_entry_image_offset ||
        !j72t_validate_warm_smp_snapshot(&input->warm_smp_config,
                                         &input->warm_smp_mailbox) ||
        !ops->identify(ops->ctx, J72T_BOARD, J72T_IDENTIFIER) ||
        !range_fits((size_t)record_offset, sizeof(input->warm_record),
                    input->m1n1_image_size) ||
        !range_fits((size_t)input->m1n1_entry_image_offset, 4,
                    input->m1n1_image_size) ||
        input->m1n1_image_size % J72T_WARM_PAGE)
        return false;

    if (!j72t_stage_m1n1_image(ops, input->m1n1_image,
                               input->m1n1_image_size, &image))
        return false;

    /* Reject protected-memory overlap before any boot arguments or shutdown
     * pointer are staged. The live integration supplies these ranges from its
     * measured XNU/page-table/framebuffer map. */
    if (conflicts_with_reserved(input->reserved_ranges,
                                input->reserved_range_count,
                                image.physical_address, image.size))
        return false;

    boot_args_physical = input->boot_args_physical_address;
    if (!boot_args_physical &&
        !stage_boot_args(ops, input->warm_record.phys_base,
                         input->warm_record.mem_size, image.physical_address,
                         image.size, input->device_tree, input->device_tree_size,
                         input->boot_args_cmdline, &boot_args_physical,
                         &device_tree_physical))
        return false;

    if (conflicts_with_reserved(input->reserved_ranges,
                                input->reserved_range_count,
                                boot_args_physical, J72T_WARM_PAGE) ||
        (device_tree_physical &&
         conflicts_with_reserved(input->reserved_ranges,
                                 input->reserved_range_count,
                                 device_tree_physical,
                                 input->device_tree_size)) ||
        physical_ranges_overlap(image.physical_address, image.size,
                                boot_args_physical, J72T_WARM_PAGE) ||
        (device_tree_physical &&
         physical_ranges_overlap(image.physical_address, image.size,
                                 device_tree_physical,
                                 input->device_tree_size)) ||
        (device_tree_physical &&
         physical_ranges_overlap(boot_args_physical, J72T_WARM_PAGE,
                                 device_tree_physical,
                                 input->device_tree_size)))
        return false;

    plan.m1n1_image_kernel_address = image.kernel_address;
    plan.m1n1_image_physical_address = image.physical_address;
    plan.m1n1_image_size = image.size;
    plan.warm_record_physical_address = image.physical_address + record_offset;
    plan.m1n1_entry_pa = image.physical_address + input->m1n1_entry_image_offset;
    plan.m1n1_boot_args_pa = boot_args_physical;
    plan.m1n1_image_base_pa = image.physical_address;
    plan.trampoline_code = input->trampoline_code;
    plan.trampoline_code_length = input->trampoline_code_length;

    memset(output, 0, sizeof(*output));
    output->image = image;
    output->boot_args_physical_address = boot_args_physical;
    output->device_tree_physical_address = device_tree_physical;
    if (input->enable_cpu1_delivery) {
        if (!ops->kernel_call || !input->cpu1_pen_kernel_entry ||
            !j72t_discover_cpu1_processor(ops, input->cpu1_kernel_slide,
                                          &cpu1_runtime) ||
            !j72t_find_cpu1_iocpu(ops, input->cpu1_kernel_slide,
                                  cpu1_runtime.processor_kernel_address,
                                  input->cpu1_kernel_scan_start,
                                  input->cpu1_kernel_scan_end,
                                  &cpu1_object) ||
            !j72t_deliver_cpu1_pen_and_exit(
                ops, input->cpu1_kernel_slide, cpu1_object,
                cpu1_runtime.processor_kernel_address,
                input->cpu1_pen_kernel_entry, &output->cpu1_delivery)) {
            memset(output, 0, sizeof(*output));
            return false;
        }
    }
    if (!j72t_prepare_full_handoff(ops, &input->warm_record,
                                   &input->cpu1_mailbox, &plan,
                                   &output->handoff)) {
        if (output->cpu1_delivery.delivered)
            (void)j72t_restore_cpu1_pen_intercept(ops,
                                                   &output->cpu1_delivery.intercept);
        memset(output, 0, sizeof(*output));
        return false;
    }
    return true;
}

bool j72t_dopamine_launcher_abort(const struct j72t_dopamine_ops *ops,
                                  struct j72t_launcher_output *output)
{
    bool handoff_ok;
    bool delivery_ok = true;
    if (!ops || !output)
        return false;
    handoff_ok = j72t_abort_full_handoff(ops, &output->handoff);
    if (output->cpu1_delivery.delivered)
        delivery_ok = j72t_restore_cpu1_pen_intercept(
            ops, &output->cpu1_delivery.intercept);
    return handoff_ok && delivery_ok;
}
