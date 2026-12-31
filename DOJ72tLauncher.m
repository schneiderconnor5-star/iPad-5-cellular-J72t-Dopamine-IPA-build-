// SPDX-License-Identifier: MIT
#import "DOJ72tLauncher.h"
#import "DOEnvironmentManager.h"

#include "../../../../../tools/j72t_dopamine_launcher.h"
#include "../../../../../tools/j72t_dopamine_info_view.h"

#include <CommonCrypto/CommonDigest.h>
#include <string.h>

static struct j72t_launcher_output gJ72tOutput;
static BOOL gJ72tPrepared;

static NSError *J72tError(NSString *description)
{
    return [NSError errorWithDomain:@"J72tLauncher"
                                code:1
                            userInfo:@{NSLocalizedDescriptionKey: description}];
}

static BOOL J72tVerifyResource(NSData *data, NSUInteger expectedLength,
                               const char *expectedSHA256)
{
    unsigned char digest[CC_SHA256_DIGEST_LENGTH];
    char hex[CC_SHA256_DIGEST_LENGTH * 2 + 1];
    static const char digits[] = "0123456789ABCDEF";
    NSUInteger index;

    if (!data || data.length != expectedLength || !expectedSHA256 ||
        CC_SHA256(data.bytes, (CC_LONG)data.length, digest) == NULL)
        return NO;
    for (index = 0; index < sizeof(digest); index++) {
        hex[index * 2] = digits[digest[index] >> 4];
        hex[index * 2 + 1] = digits[digest[index] & 0x0f];
    }
    hex[sizeof(hex) - 1] = '\0';
    return strcmp(hex, expectedSHA256) == 0;
}

@implementation DOJ72tLauncher

+ (BOOL)inspectCPU1DebugBlocksWithKernelSlide:(uint64_t)kernelSlide
                                     snapshot:(struct j72t_cpu1_debug_snapshot *)snapshot
                                        error:(NSError **)error
{
    if (!snapshot) {
        if (error) *error = J72tError(@"A CPU1 debug snapshot output is required");
        return NO;
    }
    memset(snapshot, 0, sizeof(*snapshot));
    if (!j72t_dopamine_probe_cpu1_debug_blocks_live(kernelSlide, snapshot)) {
        if (error) *error = J72tError(@"CPU1 debug-block discovery failed safely");
        return NO;
    }
    return YES;
}

+ (BOOL)prepareWithWarmRecord:(struct j72t_warm_cstar_entry)warmRecord
                  warmSMPConfig:(struct j72t_warm_smp_config)warmSMPConfig
                 warmSMPMailbox:(struct j72t_warm_smp_mailbox)warmSMPMailbox
                      mailbox:(struct j72t_cpu1_mailbox)mailbox
              bootArgsAddress:(uint64_t)bootArgsAddress
                        error:(NSError **)error
{
    NSString *imagePath = [[NSBundle mainBundle]
        pathForResource:@"m1n1-idevice-warm-a9-j72t-candidate" ofType:@"macho"];
    NSString *trampolinePath = [[NSBundle mainBundle]
        pathForResource:@"j72t-shutdown-trampoline" ofType:@"bin"];
    NSString *dtbPath = [[NSBundle mainBundle]
        pathForResource:@"s8003-j72t-m1n1-compatible-candidate" ofType:@"dtb"];
    NSData *imageData = imagePath ? [NSData dataWithContentsOfFile:imagePath] : nil;
    NSData *trampolineData = trampolinePath ? [NSData dataWithContentsOfFile:trampolinePath] : nil;
    NSData *dtbData = dtbPath ? [NSData dataWithContentsOfFile:dtbPath] : nil;
    struct j72t_launcher_input input = {0};
    struct j72t_dopamine_ops ops;
    uint64_t livePhysBase = 0;
    uint64_t livePhysSize = 0;

    if (gJ72tPrepared) {
        if (error) *error = J72tError(@"A J72t handoff is already armed");
        return NO;
    }
    if (!imageData || !trampolineData || !dtbData || !imageData.length ||
        !trampolineData.length || !dtbData.length) {
        if (error) *error = J72tError(@"J72t launcher resources are missing");
        return NO;
    }
    if (!J72tVerifyResource(
            imageData, 1097728,
            "51C7F341DDBA76C54128A08892D3DC905F7FA4167AE1C582C8063D2143F594CA") ||
        !J72tVerifyResource(
            trampolineData, 128,
            "7D45BAFE482B761558ADCCBAAC6648EAB1A536D69DF1C37354180C9B8667C77A") ||
        !J72tVerifyResource(
            dtbData, 54521,
            "6A1F66C35F80923A37CE5901FB63948B3765AB2E66613F5399DFAE664626A59A")) {
        if (error) *error = J72tError(@"J72t launcher resource hash mismatch");
        return NO;
    }

    if ((!warmRecord.phys_base || !warmRecord.mem_size) &&
        (!j72t_dopamine_live_dram_window(&livePhysBase, &livePhysSize))) {
        if (error) *error = J72tError(@"Dopamine did not expose a valid DRAM window");
        return NO;
    }
    if (!warmRecord.phys_base) warmRecord.phys_base = livePhysBase;
    if (!warmRecord.mem_size) warmRecord.mem_size = livePhysSize;

    input.m1n1_image = imageData.bytes;
    input.m1n1_image_size = imageData.length;
    input.m1n1_entry_image_offset = 0x4800;
    input.trampoline_code = trampolineData.bytes;
    input.trampoline_code_length = trampolineData.length;
    input.warm_record = warmRecord;
    input.warm_smp_config = warmSMPConfig;
    input.warm_smp_mailbox = warmSMPMailbox;
    /* CPU1 must already be parked by the certified warm-SMP/AOP path. Do not
     * redirect an IOCPU vtable to writable kalloc memory: KTRR/W^X execution
     * of such a page is not established on this build. The experimental
     * discovery/delivery primitives remain opt-in at the lower C API. */
    input.cpu1_mailbox = mailbox;
    input.boot_args_physical_address = bootArgsAddress;
    input.device_tree = dtbData.bytes;
    input.device_tree_size = dtbData.length;
    input.boot_args_cmdline = "orchard-entry ios";
    ops = j72t_dopamine_live_ops();
    if (!j72t_dopamine_launcher_prepare(&ops, &input, &gJ72tOutput)) {
        if (error) *error = J72tError(@"J72t preflight or transactional staging failed");
        return NO;
    }
    gJ72tPrepared = YES;
    return YES;
}

+ (BOOL)abortWithError:(NSError **)error
{
    struct j72t_dopamine_ops ops;
    if (!gJ72tPrepared) {
        if (error) *error = J72tError(@"No J72t handoff is armed");
        return NO;
    }
    ops = j72t_dopamine_live_ops();
    if (!j72t_dopamine_launcher_abort(&ops, &gJ72tOutput)) {
        if (error) *error = J72tError(@"Failed to restore the J72t shutdown hook");
        return NO;
    }
    memset(&gJ72tOutput, 0, sizeof(gJ72tOutput));
    gJ72tPrepared = NO;
    return YES;
}

+ (BOOL)triggerHandoffShutdownWithError:(NSError **)error
{
    NSError *rollbackError = nil;
    if (!gJ72tPrepared) {
        if (error) *error = J72tError(@"No prepared J72t handoff is armed");
        return NO;
    }
    /* DOEnvironmentManager's reboot method is the checked-in Dopamine path to
     * reboot3(0x8000000000000000, 0). The installed PE_halt_restart hook is
     * reached during that full-device shutdown; no userspace reboot is used. */
    [[DOEnvironmentManager sharedManager] reboot];
    /* A successful full reboot should not return. If it does, restore the
     * original dispatch pointer rather than leaving a one-shot hook armed. */
    if (![self abortWithError:&rollbackError]) {
        if (error) *error = rollbackError ?: J72tError(
            @"Dopamine shutdown returned and hook rollback failed");
        return NO;
    }
    if (error) *error = J72tError(@"Dopamine shutdown request returned unexpectedly");
    return NO;
}

@end
