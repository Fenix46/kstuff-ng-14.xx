#include "fpkg_resume_worker.h"
#include "utils.h"
#include "shared_area.h"
#include "fakekeys.h"
#include "fpkg-control.h"
#include "fpkg-firmware-profile.h"
#include <errno.h>

static int is_resume_synthetic_or_native_fake_pair(uint32_t xts, uint32_t cmac,
                                                   uint32_t xts_index,
                                                   uint32_t cmac_index)
{
    if(xts == UINT32_MAX - 2U && cmac == UINT32_MAX - 3U)
        return 1;
#if KSTUFF_FPKG_P2
    /* Native AES-XTS debug PS5 FPKGs allocate 0x13<gen:16><idx+1:8> fake
     * handles paired with synthetic A53IO indices (0xff / 0xfe) and are not
     * registered in SBE or flagged in gp_probe.legacy_fake_mask. */
    if(xts_index != 0xffU || cmac_index != 0xfeU)
        return 0;
    if((xts & 0xff000000U) != 0x13000000U || (cmac & 0xff000000U) != 0x13000000U)
        return 0;
    uint16_t gen_xts = (uint16_t)((xts >> 8) & 0xffffU);
    uint16_t gen_cmac = (uint16_t)((cmac >> 8) & 0xffffU);
    uint8_t slot_xts = (uint8_t)(xts & 0xffU);
    uint8_t slot_cmac = (uint8_t)(cmac & 0xffU);
    if(!gen_xts || !gen_cmac || !slot_xts || !slot_cmac
    || slot_xts > SHARED_FAKE_KEY_SLOTS || slot_cmac > SHARED_FAKE_KEY_SLOTS
    || slot_xts == slot_cmac)
        return 0;
    int idx_xts = (int)slot_xts - 1;
    int idx_cmac = (int)slot_cmac - 1;
    if(idx_xts < 63 && idx_cmac < 63)
    {
        uint64_t bits = (UINT64_C(1) << idx_xts) | (UINT64_C(1) << idx_cmac);
        if((__atomic_load_n(&shared_area.gp_probe.legacy_fake_mask,
                            __ATOMIC_ACQUIRE) & bits) == bits)
            return 0;
    }
    uint8_t tmp[32];
    return get_fake_key(idx_xts, tmp)
        && get_fake_key(idx_cmac, tmp);
#else
    (void)xts_index;
    (void)cmac_index;
    return 0;
#endif
}

extern char sceSblServiceMailbox[];
extern char syscall_after[];

static uint64_t relocated_worker(const struct fpkg_firmware_profile *profile)
{
    return (uint64_t)(uintptr_t)sceSblServiceMailbox
         + (profile->worker - profile->mailbox);
}

/* ppfs_cleanup_kthread_resume, immediately after the ppfs_update helper
 * (found on 14.42 at worker-relative 0xffffffff80581af0, delta +0x470).
 * Synthetic-plaintext mounts have no SBL key pair, so they must NOT enter
 * the native ppfs_update_cmac_and_sbl_handle path (does not return for them);
 * this native cleanup entry actually wakes the parked ScePprPfsResumeWorker
 * kthread. Present with the same prologue and the same +0x188/+0x1a0/+0x198
 * offsets on every supported firmware's kernel ELF (14.20 excepted: it
 * reuses 14.22's delta, unverified on that kernel), so every profile carries
 * its own delta from its relocated worker address instead of gating on 14.42
 * alone. The profile worker field is a link-time relative anchor, not an
 * absolute kernel address: relocate it via relocated_worker() before adding
 * the delta.
 * Credit for locating the function on 14.42: Zha0yuE. */
static uint64_t relocated_ppfs_cleanup_kthread_resume(
    const struct fpkg_firmware_profile *profile)
{
    if(!profile->cleanup_kthread_resume_delta)
        return 0;
    return relocated_worker(profile)
         + (int64_t)profile->cleanup_kthread_resume_delta;
}

/* The UELF runs at CPL3. Arrange for the intercepted getppid syscall to
 * enter the native kernel helper with its existing return address on the
 * kernel stack. The helper then returns through syscall_after normally. */
int try_schedule_fpkg_resume_worker(uint64_t *regs, const uint64_t *args,
                                   uint32_t nr)
{
    if(nr != 7 || args[RDI] != KSTUFF_FPKG_CONTROL_MAGIC ||
       args[RSI] != KSTUFF_FPKG_CONTROL_RESUME_WORKER)
        return 0;

    int error = EINVAL;
    const struct fpkg_firmware_profile *profile = fpkg_firmware_profile_for(FWVER);
    uint64_t context = args[R8], pfs = 0, worker = 0, return_address = 0;
    uint32_t xts = 0, cmac = 0, xts_index = 0, cmac_index = 0;
    uint64_t pairs = __atomic_load_n(
        &shared_area.fpkg_plaintext_key_pairs_outstanding, __ATOMIC_ACQUIRE);
    uint8_t pending = 0, worker_type = 0, worker_suspend = 0;
    if(profile && !context &&
       args[RDX] == KSTUFF_FPKG_PROTOCOL_VERSION &&
       args[RCX] == 0 && args[R9] == KSTUFF_FPKG_CONTROL_READY_TOKEN)
    {
        /* A null context probes only the native syscall return path. */
        error = regs[CS] == 0x20 && (regs[RSP] >> 48) == 0xffff &&
                !copy_u64_from_kernel(&return_address, regs[RSP]) &&
                return_address == (uint64_t)syscall_after ? EAGAIN : EFAULT;
    }
    else if(profile && args[RDX] == KSTUFF_FPKG_PROTOCOL_VERSION &&
       args[RCX] == 0 && args[R9] == KSTUFF_FPKG_CONTROL_READY_TOKEN &&
       (context >> 48) == 0xffff && !(context & 7) &&
       __atomic_load_n(&shared_area.fpkg_a53_patch_ready, __ATOMIC_ACQUIRE) &&
       pairs && pairs <= KSTUFF_FPKG_RESUME_MAX_CONTEXTS &&
       regs[CS] == 0x20 &&
       (regs[RSP] >> 48) == 0xffff &&
       !copy_u64_from_kernel(&return_address, regs[RSP]) &&
       return_address == (uint64_t)syscall_after &&
       !copy_u64_from_kernel(&pfs, context + 0x20) &&
       !copy_u64_from_kernel(&worker, context + profile->worker_offset) &&
       (pfs >> 48) == 0xffff && (worker >> 48) == 0xffff &&
       !(worker & 7) &&
       !copy_u32_from_kernel(&xts, pfs + profile->pfs_xts_offset) &&
       !copy_u32_from_kernel(&cmac, pfs + profile->pfs_cmac_offset) &&
       !copy_u32_from_kernel(&xts_index, context + 0x38) &&
       !copy_u32_from_kernel(&cmac_index, context + 0x3c) &&
       !copy_from_kernel(&pending, context + profile->pending_offset,
                         sizeof(pending)) &&
       !copy_from_kernel(&worker_type, worker + 0xee,
                         sizeof(worker_type)) &&
       !copy_from_kernel(&worker_suspend, worker + 0xe5,
                         sizeof(worker_suspend)) &&
       is_resume_synthetic_or_native_fake_pair(xts, cmac, xts_index, cmac_index) &&
       xts_index != UINT32_MAX && cmac_index != UINT32_MAX &&
       pending == 1 && (worker_type & 0x20) && (worker_suspend & 1))
    {
        error = copy_u64_to_kernel(regs[RDI] + td_retval, 0);
        if(!error)
        {
            uint64_t resume_target =
                relocated_ppfs_cleanup_kthread_resume(profile);
            if(resume_target)
            {
                /* Synthetic-plaintext mounts use sentinel handles (0xfffffffd/
                 * 0xfffffffc) never registered with SBE. Retire the deferred
                 * request (clear pending) so the resumed kthread cannot replay
                 * the unsupported native key-unregister path, then jump to the
                 * native PPR cleanup-resume entry, which wakes the parked
                 * worker instead of only clearing its suspend flag.
                 * Credit: Zha0yuE. */
                const uint8_t no_pending = 0;
                error = copy_to_kernel(context + profile->pending_offset,
                                       &no_pending, sizeof(no_pending));
            }
            else
            {
                /* No known cleanup-resume entry for this firmware: keep the
                 * native worker path and leave the request pending. */
                resume_target = relocated_worker(profile);
            }
            if(!error)
            {
                regs[RDI] = context;
                regs[RIP] = resume_target;
                return 1;
            }
        }
    }
    regs[RAX] = error;
    regs[RSP] += sizeof(uint64_t);
    regs[RIP] = (uint64_t)syscall_after;
    return 1;
}
