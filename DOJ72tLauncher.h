// SPDX-License-Identifier: MIT
#import <Foundation/Foundation.h>

#include "../../../../../tools/j72t_dopamine_bridge.h"

NS_ASSUME_NONNULL_BEGIN

/* Dopamine-facing facade for the source-integrated J72t launcher. It loads
 * only the hash-pinned app resources and arms the one-shot hook. Shutdown is
 * available only through the explicit prepared-state trigger below. */
@interface DOJ72tLauncher : NSObject

/* Read-only diagnostic. It reports the live CPU1 data/debug pointers and
 * never maps MMIO or changes CPU state. A caller must use this before any
 * separately authorized experimental debug-delivery path. */
+ (BOOL)inspectCPU1DebugBlocksWithKernelSlide:(uint64_t)kernelSlide
                                     snapshot:(struct j72t_cpu1_debug_snapshot *)snapshot
                                        error:(NSError * _Nullable * _Nullable)error;

+ (BOOL)prepareWithWarmRecord:(struct j72t_warm_cstar_entry)warmRecord
                  warmSMPConfig:(struct j72t_warm_smp_config)warmSMPConfig
                 warmSMPMailbox:(struct j72t_warm_smp_mailbox)warmSMPMailbox
                      mailbox:(struct j72t_cpu1_mailbox)mailbox
              bootArgsAddress:(uint64_t)bootArgsAddress
                        error:(NSError * _Nullable * _Nullable)error;

+ (BOOL)abortWithError:(NSError * _Nullable * _Nullable)error;

/* Explicit final step. This calls Dopamine's existing full-device reboot
 * service only after prepare succeeded; it is intentionally never automatic. */
+ (BOOL)triggerHandoffShutdownWithError:(NSError * _Nullable * _Nullable)error;

@end

NS_ASSUME_NONNULL_END
