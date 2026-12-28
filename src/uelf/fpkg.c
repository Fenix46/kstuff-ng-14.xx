#include <string.h>
#include <errno.h>
#include "fpkg.h"
#include "utils.h"
#include "traps.h"
#include "log.h"
#include "pfs_crypto.h"
#include "fakekeys.h"
#include "fpu.h"
#include "fpkg-control.h"
#include "fpkg-firmware-profile.h"
#include "klogk.h"

extern char sceSblServiceMailbox[];
extern char sceSblServiceMailbox_lr_verifySuperBlock[];
extern char sceSblServiceMailbox_lr_verifyImage[];
extern char sceSblServiceMailbox_lr_sceSblPfsClearKey_1[];
extern char sceSblServiceMailbox_lr_sceSblPfsClearKey_2[];
extern char sceSblServiceRequest_lr_registerMountKey_1[];
extern char sceSblServiceRequest_lr_registerMountKey_2[];
extern char sceSblServiceCryptAsync_deref_singleton[];
extern char crypt_message_resolve[];
extern char doreti_iret[];
extern char fpkg_pfs_get_xts_index[];
extern char fpkg_pfs_get_cmac_index[];
extern char fpkg_pfs_get_xts_return[];
extern char fpkg_pfs_get_cmac_return[];
extern char fpkg_pfs_cleanup_keys[];
extern char fpkg_pfs_clear_key_missing[];
extern char fpkg_pfs_verify_image_no_key_success[];

enum {
    FPKG_PFS_CONTROL_PLAINTEXT_NOAUTH = 0x0009,
    FPKG_PFS_MODE_NATIVE_ENCRYPTED = 0x000d,
    FPKG_PFS_SESSION_ARMED = 1,
    FPKG_PFS_SESSION_ACTIVE = 2,
    FPKG_PFS_SESSION_STATE_MASK = 3,
    FPKG_PFS_SESSION_PAIR_OWNED = 4,
    FPKG_PLAINTEXT_PROTOCOL_VERSION = KSTUFF_FPKG_PROTOCOL_VERSION,
    FPKG_FIH_SIZE = 0x1000,
    FPKG_SUPERBLOCK_SIZE = 0x5a0,
    FPKG_CNT_HEADER_SIZE = 0x100,
    FPKG_STAGING_SIZE = FPKG_FIH_SIZE + FPKG_SUPERBLOCK_SIZE
                      + FPKG_CNT_HEADER_SIZE,
    FPKG_CONTROL_BEGIN = 1,
    FPKG_CONTROL_WRITE = 2,
    FPKG_CONTROL_CHECK = 3,
    FPKG_CONTROL_TRACE = 10,
    FPKG_CONTROL_SCOPE_ENTER = 11,
    FPKG_CONTROL_SCOPE_LEAVE = 12,
    FPKG_CONTROL_PATCH_READY = KSTUFF_FPKG_CONTROL_PATCH_READY,
    FPKG_CONTROL_QUERY_ACTIVE = KSTUFF_FPKG_CONTROL_QUERY_ACTIVE,
    FPKG_SCOPE_KIND_MASK = 0xff,
    // Made for one unmount syscall that ShellCore issued outside its wrappers; ends at that syscall's exit.
    FPKG_SCOPE_TEMP = 0x100,
    FPKG_SCOPE_DEPTH_SHIFT = 32,
};

static void reset_fpkg_transient_state(void)
{
    __atomic_store_n(&shared_area.fpkg_a53_patch_ready, 0,
                     __ATOMIC_RELEASE);
    for(size_t i = 0; i < SHARED_FPKG_PLAINTEXT_LATCH_SLOTS; i++)
    {
        __atomic_store_n(&shared_area.fpkg_plaintext_latches[i].fake_xts_handle,
                         0, __ATOMIC_RELEASE);
        __atomic_store_n(&shared_area.fpkg_plaintext_latches[i].fake_cmac_handle,
                         0, __ATOMIC_RELEASE);
        __atomic_store_n(&shared_area.fpkg_plaintext_latches[i].state, 0,
                         __ATOMIC_RELEASE);
        __atomic_store_n(&shared_area.fpkg_plaintext_latches[i].td, 0,
                         __ATOMIC_RELEASE);
    }
    __atomic_store_n(&shared_area.fpkg_plaintext_staging.ready, 0,
                     __ATOMIC_RELEASE);
    __atomic_store_n(&shared_area.fpkg_plaintext_staging.bytes_written, 0,
                     __ATOMIC_RELEASE);
    __atomic_store_n(&shared_area.fpkg_plaintext_staging.td, 0,
                     __ATOMIC_RELEASE);
    __atomic_store_n(&shared_area.fpkg_plaintext_key_pairs_outstanding, 0,
                     __ATOMIC_RELEASE);
    __atomic_store_n(&shared_area.fpkg_plaintext_key_pairs_reserved, 0,
                     __ATOMIC_RELEASE);
}

/*
 * Private verifyImage handles.  They deliberately are not -1: the supported
 * ppfs_read_outer_block paths treat ekey == -1 as a request for the
 * unsupported ppfs_read_nsid2_plain_icv path even when the on-disk mode is
 * 0x0d.
 * These handles are never registered in the secure-module key trees.
 */
#define FPKG_PFS_PLAINTEXT_XTS_HANDLE  (UINT32_MAX - 2u)
#define FPKG_PFS_PLAINTEXT_CMAC_HANDLE (UINT32_MAX - 3u)

/*
 * Legacy verifySuperBlock resumes at the mailbox return, so the kernel's
 * registerMountKey() inserts the returned handles into a global mount-key
 * RB tree keyed by handle alone.  ClearKey (which would erase them) is
 * emulated, so reusing the same 0x13374100|idx handles on the next mount
 * makes registerMountKey() fail with EEXIST (-17).  Stamp each pair with a
 * fresh generation in the middle bytes: the top byte stays 0x13 and the low
 * byte stays the fake-key index.
 */
static uint32_t s_fpkg_handle_generation;

static uint32_t fpkg_next_handle_generation(void)
{
    uint32_t g = __atomic_load_n(&s_fpkg_handle_generation, __ATOMIC_RELAXED);
    if(!g)
    {
        g = (uint32_t)(uelf_rdtsc() >> 16);
        if(!g)
            g = 1;
    }
    g = (g + 1) & 0xffffu;
    if(!g)
        g = 1;
    __atomic_store_n(&s_fpkg_handle_generation, g, __ATOMIC_RELAXED);
    return g;
}

#define IDX_TO_HANDLE(x) (0x13000000u \
    | ((__atomic_load_n(&s_fpkg_handle_generation, __ATOMIC_RELAXED) & 0xffffu) << 8) \
    | (uint32_t)(uint8_t)((x)+1))
#define HANDLE_TO_IDX(x) ((((uint32_t)(x) & 0xff000000u) == 0x13000000u ? ((int)(uint8_t)(x)) : (int)0) - 1)

static const uint8_t fpkg_plaintext_seed_marker[16] =
    "PPRPLAIN-NOAUTH!";

/* Firmware-specific FPKG ABI and resume data share one retail profile. */
static const struct fpkg_firmware_profile* s_fpkg_profile;
static int s_fpkg_profile_initialized;

static const struct fpkg_firmware_profile* get_fpkg_profile(void)
{
    if(!s_fpkg_profile_initialized)
    {
        s_fpkg_profile = fpkg_firmware_profile_for(FWVER);
        s_fpkg_profile_initialized = 1;
    }
    return s_fpkg_profile;
}

static uint64_t fpkg_pfs_plaintext_get_xts_index(void)
{
    if(!get_fpkg_profile())
        return 0;
    return (uint64_t)fpkg_pfs_get_xts_index;
}

static uint64_t fpkg_pfs_plaintext_get_cmac_index(void)
{
    if(!get_fpkg_profile())
        return 0;
    return (uint64_t)fpkg_pfs_get_cmac_index;
}

static uint64_t fpkg_pfs_plaintext_put_cmac_call(void)
{
    const struct fpkg_firmware_profile* profile = get_fpkg_profile();
    if(!profile)
        return 0;
    return (uint64_t)fpkg_pfs_cleanup_keys
         + profile->cleanup_cmac_call_delta;
}

static uint64_t fpkg_pfs_plaintext_put_xts_call(void)
{
    const struct fpkg_firmware_profile* profile = get_fpkg_profile();
    if(!profile)
        return 0;
    return (uint64_t)fpkg_pfs_cleanup_keys
         + profile->cleanup_xts_call_delta;
}

static uint64_t fpkg_pfs_plaintext_clear_key_missing(void)
{
    if(!get_fpkg_profile())
        return 0;
    return (uint64_t)fpkg_pfs_clear_key_missing;
}

static void retain_fpkg_plaintext_key_pair(void)
{
    __atomic_fetch_add(&shared_area.fpkg_plaintext_key_pairs_outstanding,
                       1, __ATOMIC_RELEASE);
}

static int has_fpkg_plaintext_key_pair(void)
{
    return __atomic_load_n(
        &shared_area.fpkg_plaintext_key_pairs_outstanding,
        __ATOMIC_ACQUIRE) != 0;
}

static int release_fpkg_plaintext_key_pair(uint64_t* xts_remaining,
                                           uint64_t* cmac_remaining)
{
    uint64_t* counter = &shared_area.fpkg_plaintext_key_pairs_outstanding;
    uint64_t old = __atomic_load_n(counter, __ATOMIC_ACQUIRE);
    while(old)
    {
        if(__atomic_compare_exchange_n(counter, &old, old - 1, 0,
                                       __ATOMIC_ACQ_REL,
                                       __ATOMIC_ACQUIRE))
        {
            if(xts_remaining)
                *xts_remaining = old - 1;
            if(cmac_remaining)
                *cmac_remaining = old - 1;
            return 1;
        }
    }
    return 0;
}

static uint64_t fpkg_pfs_verify_image_lr(void)
{
    if(!get_fpkg_profile())
        return 0;
    return (uint64_t)sceSblServiceMailbox_lr_verifyImage;
}

static uint64_t canonicalize_debug_kernel_pointer(uint64_t value)
{
    if((value >> 48) == 0xdeb7)
        value |= 0xffffull << 48;
    return value;
}

static void canonicalize_debug_gprs(uint64_t* regs)
{
    static const uint8_t gprs[] = {
        RAX, RCX, RDX, RBX, RBP, RSI, RDI, R8,
        R9, R10, R11, R12, R13, R14, R15,
    };
    for(size_t i = 0; i < sizeof(gprs); i++)
        regs[gprs[i]] = canonicalize_debug_kernel_pointer(regs[gprs[i]]);
}

static int dmem_ranges_overlap(uint64_t first, uint64_t first_size,
                               uint64_t second, uint64_t second_size)
{
    /* Call only after both ranges have passed uelf_dmem_range_valid(), which also
     * proves that the following end-address additions cannot overflow. */
    return first < second + second_size && second < first + first_size;
}

static int copy_legacy_eekpfs(uint8_t out[256], uint64_t sg_pa)
{
    /* verifySuperBlock receives a kernel-built scatter/gather descriptor.
     * The 256-byte EEKPFS input spans at most two 16 KiB pages. */
    if(!uelf_dmem_range_valid(sg_pa, 20))
        return 0;
    uint64_t total_size;
    uint32_t segments;
    memcpy(&total_size, DMEM + sg_pa + 8, sizeof(total_size));
    memcpy(&segments, DMEM + sg_pa + 16, sizeof(segments));
    if(total_size != 256 || !segments || segments > 2
    || !uelf_dmem_range_valid(sg_pa, 32 + 16 * (uint64_t)segments))
        return 0;

    uint64_t copied = 0;
    for(uint32_t i = 0; i < segments; i++)
    {
        uint64_t pa, size;
        memcpy(&pa, DMEM + sg_pa + 32 + 16 * i, sizeof(pa));
        memcpy(&size, DMEM + sg_pa + 40 + 16 * i, sizeof(size));
        if(!size || size > 256 - copied || !uelf_dmem_range_valid(pa, size))
            return 0;
        memcpy(out + copied, DMEM + pa, size);
        copied += size;
    }
    return copied == 256;
}

static uint16_t load_u16_unaligned(const uint8_t* p)
{
    uint16_t value;
    memcpy(&value, p, sizeof(value));
    return value;
}

static uint64_t load_u64_unaligned(const uint8_t* p)
{
    uint64_t value;
    memcpy(&value, p, sizeof(value));
    return value;
}

static uint64_t validate_fpkg_plaintext_staging(
    const struct kstuff_fpkg_plaintext_staging* staging)
{
    const uint8_t* fih = staging->fih;
    const uint8_t* sblock = staging->superblock;
    uint64_t failed = 0;
    if(memcmp(fih, "\x7f" "FIH", 4)) failed |= 1ull << 0;
    /* Only debug-signed finalized images (signed byte 0x00) are staged. */
    if(fih[5] != 0) failed |= 1ull << 10;
    if(load_u64_unaligned(fih + 0x10) != 0x10000) failed |= 1ull << 1;
    if(load_u64_unaligned(fih + 0x28) != 0x10000) failed |= 1ull << 2;
    if(load_u64_unaligned(fih + 0x60) != 0x10000) failed |= 1ull << 3;
    if(load_u64_unaligned(sblock) != 2) failed |= 1ull << 4;
    if(load_u64_unaligned(sblock + 8) <= 0x01332a0a) failed |= 1ull << 5;
    if(load_u16_unaligned(sblock + 0x1c)
                                      != FPKG_PFS_MODE_NATIVE_ENCRYPTED)
        failed |= 1ull << 6;
    if(load_u64_unaligned(sblock + 0x20) != 0x10000) failed |= 1ull << 7;
    if(memcmp(sblock + 0x370, fpkg_plaintext_seed_marker,
              sizeof(fpkg_plaintext_seed_marker)))
    {
        /*
         * Native (AES-XTS) debug packages have a random seed instead of the
         * plaintext marker. Their content id lives in the embedded CNT header
         * and is needed to derive the debug image keys.
         */
        const uint8_t* cnt = staging->cnt_header;
        if(memcmp(cnt, "\x7f" "CNT", 4))
            failed |= 1ull << 9;
        const uint8_t* content_id = cnt + 0x40;
        size_t content_len = 0;
        while(content_len < 48 && content_id[content_len])
        {
            if(content_id[content_len] < 0x20
            || content_id[content_len] > 0x7e)
            {
                failed |= 1ull << 11;
                break;
            }
            content_len++;
        }
        if(content_len < 16 || content_len > 48)
            failed |= 1ull << 11;
    }
    return failed;
}

static int get_current_fpkg_thread(uint64_t* td)
{
    if(copy_current_thread_from_pcpu_cached(td))
        return EFAULT;
    *td = canonicalize_debug_kernel_pointer(*td);
    return (*td >> 48) == 0xffff ? 0 : EFAULT;
}

static uint64_t fpkg_scope_for_thread(uint64_t td)
{
    for(size_t i = 0; i < SHARED_FPKG_SCOPE_SLOTS; i++)
    {
        struct kstuff_fpkg_scope* slot = &shared_area.fpkg_scopes[i];
        if(__atomic_load_n(&slot->td, __ATOMIC_ACQUIRE) == td)
            return __atomic_load_n(&slot->state, __ATOMIC_ACQUIRE);
    }
    return 0;
}

static int enter_fpkg_scope(uint64_t td, uint64_t kind)
{
    if(kind < KSTUFF_FPKG_SCOPE_GAME_MOUNT
    || kind > KSTUFF_FPKG_SCOPE_FPKG_UNMOUNT)
        return EINVAL;

    for(size_t i = 0; i < SHARED_FPKG_SCOPE_SLOTS; i++)
    {
        struct kstuff_fpkg_scope* slot = &shared_area.fpkg_scopes[i];
        if(__atomic_load_n(&slot->td, __ATOMIC_ACQUIRE) != td)
            continue;
        uint64_t old = __atomic_load_n(&slot->state, __ATOMIC_ACQUIRE);
        for(;;)
        {
            if((old & FPKG_SCOPE_KIND_MASK) != kind)
                return EBUSY;
            uint64_t depth = old >> FPKG_SCOPE_DEPTH_SHIFT;
            if(!depth || depth == UINT32_MAX)
                return EBUSY;
            uint64_t next = old + (1ull << FPKG_SCOPE_DEPTH_SHIFT);
            if(__atomic_compare_exchange_n(&slot->state, &old, next, 0,
                                           __ATOMIC_ACQ_REL,
                                           __ATOMIC_ACQUIRE))
                return 0;
        }
    }

    for(size_t i = 0; i < SHARED_FPKG_SCOPE_SLOTS; i++)
    {
        struct kstuff_fpkg_scope* slot = &shared_area.fpkg_scopes[i];
        if(__atomic_load_n(&slot->td, __ATOMIC_ACQUIRE) != 0)
            continue;
        uint64_t expected = 0;
        if(!__atomic_compare_exchange_n(&slot->td, &expected, td, 0,
                                        __ATOMIC_ACQ_REL,
                                        __ATOMIC_ACQUIRE))
            continue;
        __atomic_store_n(&slot->state,
                         (1ull << FPKG_SCOPE_DEPTH_SHIFT) | kind,
                         __ATOMIC_RELEASE);
        return 0;
    }
    return EBUSY;
}

#if KSTUFF_FPKG_P2
static void fpkg_p2_release_scope(struct kstuff_fpkg_scope* scope);
static struct kstuff_fpkg_scope* fpkg_p2_scope_slot(uint64_t td);
#endif

static int leave_fpkg_scope(uint64_t td, uint64_t kind)
{
    for(size_t i = 0; i < SHARED_FPKG_SCOPE_SLOTS; i++)
    {
        struct kstuff_fpkg_scope* slot = &shared_area.fpkg_scopes[i];
        if(__atomic_load_n(&slot->td, __ATOMIC_ACQUIRE) != td)
            continue;
        uint64_t old = __atomic_load_n(&slot->state, __ATOMIC_ACQUIRE);
        for(;;)
        {
            uint64_t depth = old >> FPKG_SCOPE_DEPTH_SHIFT;
            if((old & FPKG_SCOPE_KIND_MASK) != kind || !depth)
                return EPERM;
            if(depth > 1)
            {
                uint64_t next = old - (1ull << FPKG_SCOPE_DEPTH_SHIFT);
                if(__atomic_compare_exchange_n(&slot->state, &old, next, 0,
                                               __ATOMIC_ACQ_REL,
                                               __ATOMIC_ACQUIRE))
                    return 0;
                continue;
            }
            if(!__atomic_compare_exchange_n(&slot->state, &old, 0, 0,
                                            __ATOMIC_ACQ_REL,
                                            __ATOMIC_ACQUIRE))
                continue;
#if KSTUFF_FPKG_P2
            // Bounds every arm by the ShellCore call that made it, even if a syscall exit hook was lost.
            fpkg_p2_release_scope(slot);
#endif
            __atomic_store_n(&slot->td, 0, __ATOMIC_RELEASE);
            return 0;
        }
    }
    return EPERM;
}

#if KSTUFF_FPKG_P2
/*
 * ShellCore's failed-launch cleanup unmounts a game outside its wrappers.
 * Stock ClearKey rejects kstuff's fake handles there and the kernel retries
 * the forced unmount forever. Give such unmounts a temporary scope for the
 * length of the syscall while any PS4 or PS5 fake key is live.
 */
static uint64_t fpkg_p2_unscoped_unmount(uint64_t td, uint64_t kind)
{
    const int plaintext = has_fpkg_plaintext_key_pair();
    if(!plaintext && !__atomic_load_n(&shared_area.ready_mask, __ATOMIC_ACQUIRE))
        return 0;
    if(kind)
        return kind;
    // The unmounted image is unknown here; the FPKG kind also takes the synthetic key indices back.
    kind = plaintext ? KSTUFF_FPKG_SCOPE_FPKG_UNMOUNT : KSTUFF_FPKG_SCOPE_GAME_UNMOUNT;
    if(enter_fpkg_scope(td, kind))
        return 0;
    struct kstuff_fpkg_scope* slot = fpkg_p2_scope_slot(td);
    if(!slot)
    {
        (void)leave_fpkg_scope(td, kind);
        return 0;
    }
    __atomic_fetch_or(&slot->state, FPKG_SCOPE_TEMP, __ATOMIC_ACQ_REL);
    return kind;
}
#endif

int current_fpkg_syscall_scope(int is_nmount, int* is_fpkg)
{
    uint64_t td;
    if(get_current_fpkg_thread(&td))
        return 0;
    uint64_t kind = fpkg_scope_for_thread(td) & FPKG_SCOPE_KIND_MASK;
    int allowed = is_nmount
                ? (kind == KSTUFF_FPKG_SCOPE_GAME_MOUNT
                || kind == KSTUFF_FPKG_SCOPE_FPKG_MOUNT)
                : (kind == KSTUFF_FPKG_SCOPE_GAME_UNMOUNT
                || kind == KSTUFF_FPKG_SCOPE_FPKG_UNMOUNT);
#if KSTUFF_FPKG_P2
    if(!allowed && !is_nmount)
    {
        kind = fpkg_p2_unscoped_unmount(td, kind);
        allowed = kind != 0;
    }
#endif
    if(!allowed)
        return 0;
    if(is_fpkg)
        *is_fpkg = kind == KSTUFF_FPKG_SCOPE_FPKG_MOUNT
               || kind == KSTUFF_FPKG_SCOPE_FPKG_UNMOUNT;
    return 1;
}

static void release_fpkg_plaintext_staging(uint64_t td)
{
    struct kstuff_fpkg_plaintext_staging* staging =
        &shared_area.fpkg_plaintext_staging;
    if(__atomic_load_n(&staging->td, __ATOMIC_ACQUIRE) != td)
        return;
    __atomic_store_n(&staging->ready, 0, __ATOMIC_RELEASE);
    __atomic_store_n(&staging->bytes_written, 0, __ATOMIC_RELAXED);
    memset(staging->fih, 0, sizeof(staging->fih));
    memset(staging->superblock, 0, sizeof(staging->superblock));
    memset(staging->cnt_header, 0, sizeof(staging->cnt_header));
    __atomic_store_n(&staging->td, 0, __ATOMIC_RELEASE);
}

static int begin_current_fpkg_plaintext_staging(uint64_t td)
{
    struct kstuff_fpkg_plaintext_staging* staging =
        &shared_area.fpkg_plaintext_staging;
    uint64_t owner = __atomic_load_n(&staging->td, __ATOMIC_ACQUIRE);
    if(owner && owner != td)
        return EBUSY;
    if(!owner)
    {
        uint64_t expected = 0;
        if(!__atomic_compare_exchange_n(&staging->td, &expected, td, 0,
                                        __ATOMIC_ACQ_REL,
                                        __ATOMIC_ACQUIRE))
            return EBUSY;
    }
    if(__atomic_load_n(&staging->ready, __ATOMIC_ACQUIRE))
        return EBUSY;
    memset(staging->fih, 0, sizeof(staging->fih));
    memset(staging->superblock, 0, sizeof(staging->superblock));
    memset(staging->cnt_header, 0, sizeof(staging->cnt_header));
    __atomic_store_n(&staging->bytes_written, 0, __ATOMIC_RELEASE);
    return 0;
}

static int write_current_fpkg_plaintext_staging(uint64_t td,
                                               uint64_t offset,
                                               uint64_t unused,
                                               uint64_t word1,
                                               uint64_t word2)
{
    (void)unused;
    struct kstuff_fpkg_plaintext_staging* staging =
        &shared_area.fpkg_plaintext_staging;
    if(__atomic_load_n(&staging->td, __ATOMIC_ACQUIRE) != td
    || __atomic_load_n(&staging->ready, __ATOMIC_ACQUIRE))
        return EPERM;
    uint64_t written = __atomic_load_n(&staging->bytes_written,
                                       __ATOMIC_ACQUIRE);
    if(offset != written || offset >= FPKG_STAGING_SIZE)
        return EINVAL;

    uint8_t chunk[16];
    memcpy(chunk, &word1, 8);
    memcpy(chunk + 8, &word2, 8);
    size_t size = FPKG_STAGING_SIZE - offset;
    if(size > sizeof(chunk))
        size = sizeof(chunk);
    if(offset < FPKG_FIH_SIZE)
    {
        size_t fih_size = FPKG_FIH_SIZE - offset;
        if(fih_size > size)
            fih_size = size;
        memcpy(staging->fih + offset, chunk, fih_size);
        if(fih_size < size)
            memcpy(staging->superblock, chunk + fih_size, size - fih_size);
    }
    else if(offset < FPKG_FIH_SIZE + FPKG_SUPERBLOCK_SIZE)
    {
        memcpy(staging->superblock + (offset - FPKG_FIH_SIZE), chunk, size);
    }
    else
    {
        memcpy(staging->cnt_header
                   + (offset - FPKG_FIH_SIZE - FPKG_SUPERBLOCK_SIZE),
               chunk, size);
    }
    __atomic_store_n(&staging->bytes_written, offset + size,
                     __ATOMIC_RELEASE);
    return 0;
}

static int arm_current_fpkg_plaintext_latch(uint64_t* armed_td)
{
    uint64_t td;
    if(get_current_fpkg_thread(&td))
        return 0;
    for(size_t i = 0; i < SHARED_FPKG_PLAINTEXT_LATCH_SLOTS; i++)
    {
        struct kstuff_fpkg_plaintext_latch* latch =
            &shared_area.fpkg_plaintext_latches[i];
        if(__atomic_load_n(&latch->td, __ATOMIC_ACQUIRE) != td)
            continue;
        uint64_t expected = 0;
        if(!__atomic_compare_exchange_n(
               &latch->state, &expected, FPKG_PFS_SESSION_ARMED, 0,
               __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
            return 0;
        if(armed_td)
            *armed_td = td;
        return 1;
    }
    for(size_t i = 0; i < SHARED_FPKG_PLAINTEXT_LATCH_SLOTS; i++)
    {
        struct kstuff_fpkg_plaintext_latch* latch =
            &shared_area.fpkg_plaintext_latches[i];
        if(__atomic_load_n(&latch->td, __ATOMIC_ACQUIRE) != 0)
            continue;
        uint64_t expected = 0;
        if(__atomic_compare_exchange_n(&latch->td,
                                       &expected, td, 0,
                                       __ATOMIC_ACQ_REL,
                                       __ATOMIC_ACQUIRE))
        {
            __atomic_store_n(&latch->state, FPKG_PFS_SESSION_ARMED,
                             __ATOMIC_RELEASE);
            if(armed_td)
                *armed_td = td;
            return 1;
        }
    }
    return 0;
}

static int consume_current_fpkg_plaintext_latch(uint64_t* consumed_td)
{
    uint64_t td;
    if(get_current_fpkg_thread(&td))
        return 0;
    if(consumed_td)
        *consumed_td = td;
    if(__atomic_load_n(&shared_area.fpkg_plaintext_staging.td,
                       __ATOMIC_ACQUIRE) != td
    || !__atomic_load_n(&shared_area.fpkg_plaintext_staging.ready,
                        __ATOMIC_ACQUIRE))
        return 0;
    for(size_t i = 0; i < SHARED_FPKG_PLAINTEXT_LATCH_SLOTS; i++)
    {
        struct kstuff_fpkg_plaintext_latch* latch =
            &shared_area.fpkg_plaintext_latches[i];
        if(__atomic_load_n(&latch->td,
                           __ATOMIC_ACQUIRE) != td)
            continue;
        uint64_t expected = FPKG_PFS_SESSION_ARMED;
        int activated = __atomic_compare_exchange_n(
            &latch->state, &expected, FPKG_PFS_SESSION_ACTIVE, 0,
            __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE);
        /*
         * Every CPU has a separate uelf image, so this state must live in
         * shared_area rather than in this image's .bss. Same-thread ownership,
         * the one-shot armed bit, exact LR, and the verified request shape are
         * the authorization boundary.
         */
        return activated;
    }
    return 0;
}

static int retain_current_fpkg_plaintext_key_pair(uint64_t td)
{
    for(size_t i = 0; i < SHARED_FPKG_PLAINTEXT_LATCH_SLOTS; i++)
    {
        struct kstuff_fpkg_plaintext_latch* latch =
            &shared_area.fpkg_plaintext_latches[i];
        if(__atomic_load_n(&latch->td, __ATOMIC_ACQUIRE) != td)
            continue;

        uint64_t old = __atomic_load_n(&latch->state, __ATOMIC_ACQUIRE);
        for(;;)
        {
            if((old & FPKG_PFS_SESSION_STATE_MASK) != FPKG_PFS_SESSION_ACTIVE
            || (old & FPKG_PFS_SESSION_PAIR_OWNED))
                return 0;
            uint64_t next = old | FPKG_PFS_SESSION_PAIR_OWNED;
            if(__atomic_compare_exchange_n(&latch->state, &old, next, 0,
                                           __ATOMIC_ACQ_REL,
                                           __ATOMIC_ACQUIRE))
            {
                retain_fpkg_plaintext_key_pair();
                return 1;
            }
        }
    }
    return 0;
}

static int rollback_current_fpkg_plaintext_key_pair(uint64_t td)
{
    for(size_t i = 0; i < SHARED_FPKG_PLAINTEXT_LATCH_SLOTS; i++)
    {
        struct kstuff_fpkg_plaintext_latch* latch =
            &shared_area.fpkg_plaintext_latches[i];
        if(__atomic_load_n(&latch->td, __ATOMIC_ACQUIRE) != td)
            continue;

        uint64_t old = __atomic_load_n(&latch->state, __ATOMIC_ACQUIRE);
        for(;;)
        {
            if(!(old & FPKG_PFS_SESSION_PAIR_OWNED))
                return 0;
            uint64_t next = old & ~FPKG_PFS_SESSION_PAIR_OWNED;
            if(__atomic_compare_exchange_n(&latch->state, &old, next, 0,
                                           __ATOMIC_ACQ_REL,
                                           __ATOMIC_ACQUIRE))
                return release_fpkg_plaintext_key_pair(NULL, NULL);
        }
    }
    return 0;
}

static void record_current_fpkg_fake_pair(uint64_t td, uint32_t xts_handle,
                                          uint32_t cmac_handle)
{
    for(size_t i = 0; i < SHARED_FPKG_PLAINTEXT_LATCH_SLOTS; i++)
    {
        struct kstuff_fpkg_plaintext_latch* latch =
            &shared_area.fpkg_plaintext_latches[i];
        if(__atomic_load_n(&latch->td, __ATOMIC_ACQUIRE) != td)
            continue;
        __atomic_store_n(&latch->fake_xts_handle, xts_handle, __ATOMIC_RELEASE);
        __atomic_store_n(&latch->fake_cmac_handle, cmac_handle, __ATOMIC_RELEASE);
        return;
    }
}

static void unregister_fake_handle(uint32_t handle)
{
    int key = HANDLE_TO_IDX(handle);
    if(key >= 0)
        (void)unregister_fake_key(key);
}

static void forget_current_fpkg_plaintext_key_pair(void)
{
    uint64_t td;
    if(get_current_fpkg_thread(&td))
        return;
    for(size_t i = 0; i < SHARED_FPKG_PLAINTEXT_LATCH_SLOTS; i++)
    {
        struct kstuff_fpkg_plaintext_latch* latch =
            &shared_area.fpkg_plaintext_latches[i];
        if(__atomic_load_n(&latch->td, __ATOMIC_ACQUIRE) == td)
        {
            __atomic_fetch_and(&latch->state,
                               ~(uint64_t)FPKG_PFS_SESSION_PAIR_OWNED,
                               __ATOMIC_ACQ_REL);
            __atomic_store_n(&latch->fake_xts_handle, 0, __ATOMIC_RELEASE);
            __atomic_store_n(&latch->fake_cmac_handle, 0, __ATOMIC_RELEASE);
            return;
        }
    }
}

static void clear_current_fpkg_plaintext_latch(int mount_failed)
{
    uint64_t td;
    if(get_current_fpkg_thread(&td))
        return;
    for(size_t i = 0; i < SHARED_FPKG_PLAINTEXT_LATCH_SLOTS; i++)
    {
        struct kstuff_fpkg_plaintext_latch* latch =
            &shared_area.fpkg_plaintext_latches[i];
        if(__atomic_load_n(&latch->td,
                           __ATOMIC_ACQUIRE) != td)
            continue;
        uint64_t state = __atomic_exchange_n(&latch->state, 0,
                                             __ATOMIC_ACQ_REL);
        uint64_t fake_xts = __atomic_exchange_n(&latch->fake_xts_handle, 0,
                                                __ATOMIC_ACQ_REL);
        uint64_t fake_cmac = __atomic_exchange_n(&latch->fake_cmac_handle, 0,
                                                 __ATOMIC_ACQ_REL);
        if(mount_failed && (state & FPKG_PFS_SESSION_PAIR_OWNED))
        {
            if(fake_xts)
                unregister_fake_handle((uint32_t)fake_xts);
            if(fake_cmac)
                unregister_fake_handle((uint32_t)fake_cmac);
            (void)release_fpkg_plaintext_key_pair(NULL, NULL);
        }
        __atomic_store_n(&latch->td, 0,
                         __ATOMIC_RELEASE);
    }
    release_fpkg_plaintext_staging(td);
}

int control_fpkg_plaintext_request(uint64_t magic, uint64_t mode,
                                  uint64_t arg0, uint64_t arg1,
                                  uint64_t arg2, uint64_t arg3,
                                  uint64_t* result)
{
    /*
     * "PPRPLAIN". No user pointer is dereferenced: WRITE carries
     * 16 snapshot bytes in R8/R9. R10 is deliberately unused because the
     * established kekcall fast snapshot ends at RAX and includes R8/R9.
     */
    *result = 0;
    if(magic != KSTUFF_FPKG_CONTROL_MAGIC)
        return EINVAL;
    if(mode == FPKG_CONTROL_PATCH_READY)
    {
        if(arg0 != FPKG_PLAINTEXT_PROTOCOL_VERSION
        || arg3 != KSTUFF_FPKG_CONTROL_READY_TOKEN
        || arg1 != 0
        || (arg2 & ~(KSTUFF_FPKG_READY_ENABLE |
                       KSTUFF_FPKG_READY_RESET_TRANSIENT))
        || ((arg2 & KSTUFF_FPKG_READY_RESET_TRANSIENT)
            && !(arg2 & KSTUFF_FPKG_READY_ENABLE)))
            return EINVAL;
        if(!(arg2 & KSTUFF_FPKG_READY_ENABLE))
        {
            __atomic_store_n(&shared_area.fpkg_a53_patch_ready, 0,
                             __ATOMIC_RELEASE);
            return 0;
        }
        if(arg2 & KSTUFF_FPKG_READY_RESET_TRANSIENT)
            reset_fpkg_transient_state();
        __atomic_store_n(&shared_area.fpkg_a53_patch_ready, 1,
                         __ATOMIC_RELEASE);
        return 0;
    }
    if(mode == FPKG_CONTROL_QUERY_ACTIVE)
    {
        if(arg0 != FPKG_PLAINTEXT_PROTOCOL_VERSION
        || arg1 != 0
        || arg2 != 0
        || arg3 != KSTUFF_FPKG_CONTROL_READY_TOKEN)
            return EINVAL;
        *result = __atomic_load_n(
            &shared_area.fpkg_plaintext_key_pairs_outstanding,
            __ATOMIC_ACQUIRE);
        return 0;
    }
    if(mode == KSTUFF_FPKG_CONTROL_SHADOW_CONTEXT)
    {
        if(arg0 != FPKG_PLAINTEXT_PROTOCOL_VERSION || arg1 ||
           arg2 >= KSTUFF_FPKG_RESUME_MAX_CONTEXTS ||
           arg3 != KSTUFF_FPKG_CONTROL_READY_TOKEN)
            return EINVAL;
        *result = shared_area.fpkg_resume_shadow_kernel;
        if(!*result)
            return EFAULT;
        *result += arg2 * KSTUFF_FPKG_RESUME_CONTEXT_SIZE;
        return 0;
    }
    if(mode == FPKG_CONTROL_TRACE)
    {
#if KSTUFF_OBS
        /* These are last-value diagnostics, not protocol state.  Keeping
         * them in the metrics snapshot avoids consuming the tiny word log
         * three entries at a time during every ShellCore mount attempt. */
        __atomic_store_n(&shared_area.metrics.fpkg_plaintext_hook_stage, arg0,
                         __ATOMIC_RELAXED);
        /* Only stage 4 deliberately carries the marker word in R8.  Later
         * trace calls inherit an arbitrary caller-saved R8 and must not
         * overwrite the captured on-disk value. */
        if(arg0 == 4)
            __atomic_store_n(
                &shared_area.metrics.fpkg_plaintext_hook_value, arg2,
                __ATOMIC_RELAXED);
#endif
#if KSTUFF_DIAG_RETAIL_PROBE
        if(arg0 <= 16)
            KLOGK(KLOGK_ROUTINE, "fpkg trace stage=%lu value=0x%lx",
                  arg0, arg2);
#else
        if(arg0 >= 10)
            KLOGK(KLOGK_URGENT, "fpkg trace stage=%lu value=0x%lx",
                  arg0, arg2);
#endif
        return 0;
    }
    uint64_t td = 0;
    if(get_current_fpkg_thread(&td))
        return EFAULT;
    if(mode == FPKG_CONTROL_SCOPE_ENTER
    || mode == FPKG_CONTROL_SCOPE_LEAVE)
    {
        if(arg0 != FPKG_PLAINTEXT_PROTOCOL_VERSION)
            return EINVAL;
        return mode == FPKG_CONTROL_SCOPE_ENTER
             ? enter_fpkg_scope(td, arg2)
             : leave_fpkg_scope(td, arg2);
    }
    if((fpkg_scope_for_thread(td) & FPKG_SCOPE_KIND_MASK)
                                      != KSTUFF_FPKG_SCOPE_FPKG_MOUNT)
        return EPERM;
    /* Mount scope tracking stays active; unsupported plaintext requests are
     * rejected, and the ShellCore wrapper returns its mount error. */
    if(!get_fpkg_profile())
        return EINVAL;
    if(mode != 0
    && !__atomic_load_n(&shared_area.fpkg_a53_patch_ready,
                        __ATOMIC_ACQUIRE))
        return EAGAIN;
    if(mode == 0)
    {
        if(arg0 != FPKG_PLAINTEXT_PROTOCOL_VERSION)
            return EINVAL;
        /* R10 is not present in the established kekcall snapshot.  Protocol
         * v8 carries sceFsMountPprPkg's result in arg2/R8 instead. */
        clear_current_fpkg_plaintext_latch(arg2 != 0);
        return 0;
    }
    if(mode == FPKG_CONTROL_BEGIN)
    {
        if(arg0 != FPKG_PLAINTEXT_PROTOCOL_VERSION)
            return EINVAL;
        return begin_current_fpkg_plaintext_staging(td);
    }
    if(mode == FPKG_CONTROL_WRITE)
        return write_current_fpkg_plaintext_staging(
            td, arg0, arg1, arg2, arg3);
    if(mode == FPKG_CONTROL_CHECK)
    {
        struct kstuff_fpkg_plaintext_staging* staging =
            &shared_area.fpkg_plaintext_staging;
        if(__atomic_load_n(&staging->td, __ATOMIC_ACQUIRE) != td)
            return EPERM;
        uint64_t failed = validate_fpkg_plaintext_staging(staging);
        if(__atomic_load_n(&staging->bytes_written, __ATOMIC_ACQUIRE)
                                                   != FPKG_STAGING_SIZE)
            failed |= 1ull << 8;
        if(failed)
            KLOGK(KLOGK_URGENT,
                  "fpkg check fail=0x%lx fih0=0x%lx seed0=0x%lx cnt0=0x%lx",
                  failed, load_u64_unaligned(staging->fih),
                  load_u64_unaligned(staging->superblock + 0x370),
                  load_u64_unaligned(staging->cnt_header));
        *result = failed;
        return 0;
    }
    if(mode != FPKG_PFS_CONTROL_PLAINTEXT_NOAUTH
    || arg0 != FPKG_PLAINTEXT_PROTOCOL_VERSION)
        return EINVAL;

    struct kstuff_fpkg_plaintext_staging* staging =
        &shared_area.fpkg_plaintext_staging;
    if(__atomic_load_n(&staging->td, __ATOMIC_ACQUIRE) != td)
        return EINVAL;
    if(__atomic_load_n(&staging->ready, __ATOMIC_ACQUIRE))
        return EBUSY;
    if(__atomic_load_n(&staging->bytes_written, __ATOMIC_ACQUIRE)
                                                   != FPKG_STAGING_SIZE
    || validate_fpkg_plaintext_staging(staging))
    {
        release_fpkg_plaintext_staging(td);
        return EINVAL;
    }
    __atomic_store_n(&staging->ready, 1, __ATOMIC_RELEASE);
    int armed = arm_current_fpkg_plaintext_latch(&td);
    if(!armed)
        release_fpkg_plaintext_staging(td);
    else
        METRIC_INC(fpkg_plaintext_profile_matches);
    KLOGK(KLOGK_URGENT, "fpkg arm ok=%d seed0=0x%lx cnt0=0x%lx",
          armed, load_u64_unaligned(staging->superblock + 0x370),
          load_u64_unaligned(staging->cnt_header));
#if KSTUFF_OBS
    log_word(0x46504b4741524d38ull); /* "FPKGARM8" */
    log_word(td);
    log_word(mode);
    log_word(armed);
    log_word(load_u64_unaligned(shared_area.fpkg_plaintext_staging.fih));
    log_word(load_u64_unaligned(
        shared_area.fpkg_plaintext_staging.superblock));
#endif
    return armed ? 0 : EBUSY;
}

static int current_fpkg_plaintext_session_active(uint64_t* active_td)
{
    uint64_t td;
    if(get_current_fpkg_thread(&td))
        return 0;
    if(active_td)
        *active_td = td;
    for(size_t i = 0; i < SHARED_FPKG_PLAINTEXT_LATCH_SLOTS; i++)
    {
        struct kstuff_fpkg_plaintext_latch* latch =
            &shared_area.fpkg_plaintext_latches[i];
        if(__atomic_load_n(&latch->td, __ATOMIC_ACQUIRE) == td
        && (__atomic_load_n(&latch->state, __ATOMIC_ACQUIRE)
            & FPKG_PFS_SESSION_STATE_MASK) == FPKG_PFS_SESSION_ACTIVE)
            return 1;
    }
    return 0;
}

static int current_fpkg_plaintext_session_pending(void)
{
    uint64_t td;
    if(get_current_fpkg_thread(&td))
        return 0;
    for(size_t i = 0; i < SHARED_FPKG_PLAINTEXT_LATCH_SLOTS; i++)
    {
        struct kstuff_fpkg_plaintext_latch* latch =
            &shared_area.fpkg_plaintext_latches[i];
        uint64_t state = __atomic_load_n(&latch->state,
                                         __ATOMIC_ACQUIRE);
        if(__atomic_load_n(&latch->td, __ATOMIC_ACQUIRE) == td
        && ((state & FPKG_PFS_SESSION_STATE_MASK) == FPKG_PFS_SESSION_ARMED
         || (state & FPKG_PFS_SESSION_STATE_MASK) == FPKG_PFS_SESSION_ACTIVE))
            return 1;
    }
    return 0;
}

static void try_emulate_plaintext_key_index(uint64_t* regs, int cmac)
{
    METRIC_INC(fpkg_plaintext_g6_traps);
    canonicalize_debug_gprs(regs);

    uint64_t active_td = 0;
    uint32_t expected_handle = cmac ? FPKG_PFS_PLAINTEXT_CMAC_HANDLE
                                    : FPKG_PFS_PLAINTEXT_XTS_HANDLE;
    /*
     * Translate the private handles to the positive FE/FF indices consumed by
     * A53.  A -1 encryption handle makes ppfs_read_outer_block select the
     * unsupported ppfs_read_nsid2_plain_icv path before A53 is reached.
     */
    uint32_t expected_index = cmac ? 0xfe : 0xff;
    uint64_t expected_return = cmac
                             ? (uint64_t)fpkg_pfs_get_cmac_return
                             : (uint64_t)fpkg_pfs_get_xts_return;
    uint64_t return_address = 0;
    if(!current_fpkg_plaintext_session_active(&active_td)
    || (uint32_t)regs[RDI] != expected_handle
    || (regs[RSI] >> 48) != 0xffff
    || copy_u64_from_kernel(&return_address, regs[RSP])
    || return_address != expected_return)
    {
        METRIC_INC(fpkg_plaintext_g6_bad_initial_indices);
        return;
    }
    if(copy_u32_to_kernel(regs[RSI], expected_index))
    {
        METRIC_INC(fpkg_plaintext_g6_copy_failures);
        return;
    }

    regs[RSP] += sizeof(uint64_t);
    regs[RIP] = return_address;
    regs[RAX] = 0;
    METRIC_INC(fpkg_plaintext_g6_applied);
    observe_current_syscall_emulated();
#if KSTUFF_OBS
    log_word(0x46504b474b494458ull); /* "FPKGKIDX" */
    log_word(cmac ? 1 : 2);
    log_word(active_td);
    log_word(return_address);
#endif
}

static void try_emulate_plaintext_cleanup_put(uint64_t* regs, int cmac)
{
    /* cleanup_a53io_pkg_keys releases the positive G6 indices produced by
     * get_*_index, not the private FC/FD handles accepted by those getters. */
    uint32_t expected_index = cmac ? 0xfe : 0xff;
    if((uint32_t)regs[RDI] != expected_index)
    {
        /* RF executes the original call for every native key index. The
         * breakpoints themselves are installed only when this unmount began
         * with a synthetic pair outstanding. Do not recheck the global
         * lifetime here: sceSblPfsClearKey can consume that pair earlier in
         * the same syscall, before cleanup_a53io_pkg_keys runs. */
        return;
    }

    /* The resolved trap is an E8 rel32 call instruction.  Report success to
     * cleanup_a53io_pkg_keys so stock code sets the corresponding context
     * field to -1, then performs its worker wake/wait and mutex destruction. */
    regs[RAX] = 0;
    regs[RIP] += 5;
    METRIC_INC(fpkg_plaintext_cleanup_put_emulated);
    observe_current_syscall_emulated();
#if KSTUFF_OBS
    log_word(0x46504b4750555431ull); /* "FPKGPUT1" */
    log_word(cmac ? 1 : 2);
    log_word(expected_index);
    log_word(regs[RIP]);
#endif
}

static void try_emulate_plaintext_clear_key_missing(uint64_t* regs)
{
    const struct fpkg_firmware_profile* abi = get_fpkg_profile();
    const uint64_t expected_pair =
        ((uint64_t)FPKG_PFS_PLAINTEXT_XTS_HANDLE << 32)
      | FPKG_PFS_PLAINTEXT_CMAC_HANDLE;
    uint64_t xts_remaining = 0;
    uint64_t cmac_remaining = 0;
    uint64_t trap = fpkg_pfs_plaintext_clear_key_missing();
    int expected_args = abi
                     && (regs[abi->clear_pair_reg] == expected_pair
                      || (regs[abi->clear_xts_reg]
                                      == FPKG_PFS_PLAINTEXT_XTS_HANDLE
                       && regs[abi->clear_cmac_reg]
                                      == FPKG_PFS_PLAINTEXT_CMAC_HANDLE));

    /* At this point sceSblPfsClearKey has normally built (a1 << 32) | a2 in
     * its generation-specific pair register and still owns its normal
     * lock/frame.  If the tree root itself is
     * null, the branch arrives before that construction and the original
     * zero-extended arguments remain in the saved argument registers, so
     * accept that equivalent exact shape too.  Unrelated misses execute the
     * trapped stock instruction through RF without register or RIP emulation.
     */
    if(!expected_args
    || !has_fpkg_plaintext_key_pair())
    {
        /* RF lets the trapped stock result assignment execute once. */
        return;
    }
    if(!release_fpkg_plaintext_key_pair(&xts_remaining, &cmac_remaining))
        return;
    /* An internal rollback unmount can run before the still-active ShellCore
     * mount wrapper reports failure.  Disown the pair so its final CLEAR does
     * not release a second, unrelated mount's global count. */
    forget_current_fpkg_plaintext_key_pair();

    /*
     * Skip the diagnostic call but retain sceSblPfsClearKey's stock unlock,
     * stack-canary check and profile-specific epilogue.
     */
    regs[abi->clear_result_reg] = 0;
    regs[RIP] = trap + abi->clear_resume_delta;
    METRIC_INC(clear_key_emulated);
    observe_current_syscall_emulated();
#if KSTUFF_OBS
    log_word(0x46504b47434c5231ull); /* "FPKGCLR1" */
    log_word(expected_pair);
    log_word(xts_remaining);
    log_word(cmac_remaining);
    log_word(regs[RIP]);
#endif
}


struct crypto_message_result
{
    int emulated_messages;
    uint64_t next_msg;
    int status;
    int total_messages;
};

enum crypto_message_kind
{
    CRYPTO_MESSAGE_OTHER,
    CRYPTO_MESSAGE_HMAC,
    CRYPTO_MESSAGE_XTS,
};

enum {
    CRYPTO_MESSAGE_DATA_QWORDS = 21,
    CRYPTO_MESSAGE_NEXT_OFFSET = 320,
    CRYPTO_MESSAGE_PAGE_SIZE = 4096,
    CRYPTO_MESSAGE_SNAPSHOT_SPAN = CRYPTO_MESSAGE_NEXT_OFFSET + sizeof(uint64_t),
};

/* Reused only while walking one linked crypto request. */
struct crypto_message_mapping
{
    uint64_t page;
    uint64_t phys_page;
    uint64_t cr3;
    int valid;
};

struct crypto_message_info
{
    enum crypto_message_kind kind;
    int key_idx;
};

static struct crypto_request_cache s_crypto_request_cache;

static int crypto_request_emulated(uint64_t* regs, uint64_t msg, uint32_t status)
{
    uint64_t frame[7] = {
        (uint64_t)doreti_iret,
        MKTRAP(TRAP_FPKG, 1), 0, 0, 0, 0,
        0
    };
    if(push_stack_checked(regs, frame, sizeof(frame)))
        return 0;
    regs[RIP] = (uint64_t)crypt_message_resolve;
    regs[RDI] = msg;
    regs[RSI] = status;
    return 1;
}

static int read_crypto_message(uint64_t msg,
                               uint64_t msg_data[CRYPTO_MESSAGE_DATA_QWORDS],
                               uint64_t* next_msg,
                               struct crypto_message_mapping* mapping)
{
    METRIC_INC(crypto_message_snapshot_reads);
    METRIC_TIME_START(start_cycles);
    uint64_t page = msg & ~(uint64_t)(CRYPTO_MESSAGE_PAGE_SIZE - 1);
    size_t offset = msg - page;
    int error;

    /* Both fields fit in this 4 KiB subpage, even for a huge-page mapping. */
    if(offset <= CRYPTO_MESSAGE_PAGE_SIZE - CRYPTO_MESSAGE_SNAPSHOT_SPAN)
    {
        if(!mapping->valid || mapping->page != page || mapping->cr3 != cr3_phys)
        {
            uint64_t phys, phys_end;
            mapping->valid = 0;
            if(virt2phys(msg, &phys, &phys_end)
               && phys_end >= phys
               && phys_end - phys >= CRYPTO_MESSAGE_SNAPSHOT_SPAN)
            {
                mapping->page = page;
                mapping->phys_page = phys - offset;
                mapping->cr3 = cr3_phys;
                mapping->valid = 1;
            }
        }
        if(mapping->valid && mapping->page == page && mapping->cr3 == cr3_phys)
        {
            const char* source = DMEM + mapping->phys_page + offset;
            memcpy(msg_data, source, sizeof(uint64_t) * CRYPTO_MESSAGE_DATA_QWORDS);
            memcpy(next_msg, source + CRYPTO_MESSAGE_NEXT_OFFSET, sizeof(*next_msg));
            error = 0;
            goto done;
        }
    }

    error = copy_from_kernel(msg_data, msg,
                             sizeof(uint64_t) * CRYPTO_MESSAGE_DATA_QWORDS);
    if(!error)
        error = copy_u64_from_kernel(next_msg, msg + CRYPTO_MESSAGE_NEXT_OFFSET);
done:
    if(error)
        METRIC_INC(crypto_message_snapshot_failures);
    METRIC_TIME(crypto_message_snapshot_cycles_total,
                crypto_message_snapshot_cycles_max, start_cycles);
    return error;
}

static int is_hmac_message(const uint64_t msg_data[CRYPTO_MESSAGE_DATA_QWORDS])
{
    return (msg_data[0] & 0x7fffffff) == 0x9132000;
}

static int is_xts_message(const uint64_t msg_data[CRYPTO_MESSAGE_DATA_QWORDS])
{
    return (msg_data[0] & 0x7ffff7ff) == 0x2108000;
}

static struct crypto_message_result unhandled_crypto_message(uint64_t next_msg)
{
    return (struct crypto_message_result){
        .emulated_messages = 0,
        .next_msg = next_msg,
        .status = ENOSYS,
        .total_messages = 1,
    };
}

static struct crypto_message_info inspect_crypto_message(
    const uint64_t msg_data[CRYPTO_MESSAGE_DATA_QWORDS], uint8_t key[32])
{
    if(is_xts_message(msg_data))
    {
        int key_idx = HANDLE_TO_IDX(msg_data[5]);
        if(key_idx < 0 || !get_fake_key(key_idx, key))
        {
            METRIC_INC(fpkg_reject_xts_non_fake);
        }
        else
        {
            struct crypto_message_info info = {
                .kind = CRYPTO_MESSAGE_XTS,
                .key_idx = key_idx,
            };
            return info;
        }
    }
    else if(is_hmac_message(msg_data))
    {
        int key_idx = HANDLE_TO_IDX(msg_data[20]);
        if(msg_data[1] > UINT64_MAX / 8 || msg_data[3] != msg_data[1] * 8)
        {
            METRIC_INC(fpkg_reject_hmac_bad_shape);
        }
        else if(key_idx < 0 || !get_fake_key(key_idx, key))
        {
            METRIC_INC(fpkg_reject_hmac_non_fake);
        }
        else
        {
            struct crypto_message_info info = {
                .kind = CRYPTO_MESSAGE_HMAC,
                .key_idx = key_idx,
            };
            return info;
        }
    }
    else
    {
        METRIC_INC(fpkg_reject_other_message);
    }
    return (struct crypto_message_info){
        .kind = CRYPTO_MESSAGE_OTHER,
        .key_idx = -1,
    };
}

static struct crypto_message_result handle_hmac_message(uint64_t msg,
                                                        const uint64_t msg_data[CRYPTO_MESSAGE_DATA_QWORDS],
                                                        uint64_t next_msg,
                                                        int key_idx, const uint8_t key[32],
                                                        struct crypto_request_cache* cache)
{
    struct crypto_message_result result = unhandled_crypto_message(next_msg);
    uint8_t hash[32] = {0};
    if(pfs_hmac_virtual_fpu_held(cache, hash, key_idx, key, msg_data[2], msg_data[1]))
    {
        result.emulated_messages = 1;
        result.status = -1;
        return result;
    }
    if(copy_to_kernel(msg+32, hash, 32))
    {
        result.emulated_messages = 1;
        result.status = -1;
        return result;
    }
    result.emulated_messages = 1;
    result.status = 0;
    return result;
}

static struct crypto_message_result handle_xts_message(
    const uint64_t msg_data[CRYPTO_MESSAGE_DATA_QWORDS], uint64_t next_msg,
    int key_idx, const uint8_t key[32], struct crypto_request_cache* cache)
{
    struct crypto_message_result result = unhandled_crypto_message(next_msg);
    METRIC_INC(xts_run_messages_total);

    uint64_t src = msg_data[2];
    uint64_t dst = msg_data[3];
    uint64_t start_sector = msg_data[4];
    uint32_t total_sectors = (uint32_t)msg_data[1];
    int is_encrypt = (msg_data[0] & 0x800) >> 11;

    if(pfs_xts_virtual_fpu_held(cache, dst, src, key_idx, key, start_sector, total_sectors, is_encrypt))
    {
        result.emulated_messages = 1;
        result.status = -1;
        return result;
    }

    result.emulated_messages = 1;
    result.status = 0;
    return result;
}

/*
static inline uint64_t rdtsc(void)
{
    uint32_t a, d;
    asm volatile("rdtsc":"=a"(a),"=d"(d));
    return (uint64_t)d << 32 | a;
}
*/

#if KSTUFF_KLOGK
static void klogk_crypto_fail(const char* why, const uint64_t msg_data[CRYPTO_MESSAGE_DATA_QWORDS])
{
    KLOGK(KLOGK_URGENT, "crypto %s op=%lx handle=%x src=%lx dst=%lx len=%lx pos=%lx keys=%lx",
          why, msg_data[0], (uint32_t)msg_data[is_xts_message(msg_data) ? 5 : 20],
          msg_data[2], msg_data[3], msg_data[1], msg_data[4],
          __atomic_load_n(&shared_area.ready_mask, __ATOMIC_RELAXED));
}

/* The handle is one of ours but its key is gone: the secure module never issued it and will reject it. */
static int is_dead_fake_key_message(const uint64_t msg_data[CRYPTO_MESSAGE_DATA_QWORDS])
{
    return (is_xts_message(msg_data) && HANDLE_TO_IDX(msg_data[5]) >= 0)
        || (is_hmac_message(msg_data) && HANDLE_TO_IDX(msg_data[20]) >= 0);
}
#endif

static int handle_crypto_request(uint64_t* regs)
{
    METRIC_TIME_START(start_cycles);
    // uint64_t start_time = rdtsc();
    int total = 0;
    int emulated = 0;
    int total_status = 0;
    int handled = 0;
    int fpu_entered = 0;
    struct crypto_message_mapping mapping = {0};
#if KSTUFF_FPKG_P2
    uint64_t diag_msg0 = 0, diag_k5 = 0, diag_k20 = 0;
#endif
    METRIC_INC(crypto_requests_total);

    /*
     * TODO(FW_PORT): at sceSblServiceCryptAsync's trap/call site, trace the
     * linked-list head argument into the saved register frame and update this
     * selection for the new firmware.  Validate it by walking several message
     * chains read-only before enabling emulation.
     */
    uint64_t start = (FWVER >= 0x800) ? regs[RBX] : regs[R14];

    for (uint64_t msg = start; msg && !total_status;)
    {
        uint64_t msg_data[CRYPTO_MESSAGE_DATA_QWORDS];
        uint64_t next_msg;
        if(read_crypto_message(msg, msg_data, &next_msg, &mapping))
        {
            KLOGK(KLOGK_URGENT, "crypto unreadable message=%lx", msg);
            total_status = -1;
            break;
        }
#if KSTUFF_FPKG_P2
        if(total == 0)
        {
            diag_msg0 = msg_data[0];
            diag_k5 = msg_data[5];
            diag_k20 = msg_data[20];
        }
#endif

        uint8_t key[32];
        struct crypto_message_info msg_info = inspect_crypto_message(msg_data, key);
#if KSTUFF_KLOGK
        if(msg_info.kind == CRYPTO_MESSAGE_OTHER && is_dead_fake_key_message(msg_data))
            klogk_crypto_fail("rejected fake handle", msg_data);
#endif
        METRIC_INC(crypto_messages_total);
        if(msg_info.kind == CRYPTO_MESSAGE_XTS)
            METRIC_INC(crypto_messages_xts);
        else if(msg_info.kind == CRYPTO_MESSAGE_HMAC)
            METRIC_INC(crypto_messages_hmac);
        else
            METRIC_INC(crypto_messages_other);
        if(!fpu_entered && msg_info.kind != CRYPTO_MESSAGE_OTHER)
        {
            if(uelf_fpu_enter())
            {
                METRIC_INC(fpkg_request_fpu_enter_fail);
                KLOGK(KLOGK_URGENT, "crypto fpu enter failed message=%lx", msg);
                break;
            }
            fpu_entered = 1;
        }

        struct crypto_message_result result;
        if(msg_info.kind == CRYPTO_MESSAGE_XTS)
            result = handle_xts_message(msg_data, next_msg, msg_info.key_idx, key,
                                        &s_crypto_request_cache);
        else if(msg_info.kind == CRYPTO_MESSAGE_HMAC)
            result = handle_hmac_message(msg, msg_data, next_msg,
                                         msg_info.key_idx, key,
                                         &s_crypto_request_cache);
        else
            result = unhandled_crypto_message(next_msg);
        int status = result.status;

        total += result.total_messages;

        if (status != ENOSYS)
        {
            emulated += result.emulated_messages;
            METRIC_ADD(crypto_emulated_messages, result.emulated_messages);
            if (status)
            {
                total_status = status;
#if KSTUFF_KLOGK
                klogk_crypto_fail(msg_info.kind == CRYPTO_MESSAGE_XTS ? "xts failed" : "hmac failed", msg_data);
#endif
            }
        }
        msg = result.next_msg;
    }

    if (emulated)
    {
        if (emulated < total)
        {
            // not all requests successfully emulated
            // we can't run only part of the request, so just report failure
            total_status = -1;
            KLOGK(KLOGK_URGENT, "crypto mixed fake and native emu=%d msgs=%d", emulated, total);
        }

        if(!crypto_request_emulated(regs, (FWVER >= 0x800) ? regs[RBX] : regs[R14], total_status))
        {
            KLOGK(KLOGK_URGENT, "crypto resume push failed message=%lx", start);
            goto exit;
        }
        METRIC_INC(crypto_requests_emulated);
        if(total_status)
            METRIC_INC(crypto_requests_failed);
        // uint64_t end_time = rdtsc();
        /*log_word(0x1234);
        log_word(end_time - start_time);*/
        handled = 1;
    }

exit:
#if KSTUFF_FPKG_P2
    {
        static uint16_t s_crypto_diag_count;
        if(s_crypto_diag_count < 16)
        {
            s_crypto_diag_count++;
            KLOGK(KLOGK_URGENT,
                  "P2 crypto #%u start=%lx total=%d emu=%d st=%d handled=%d m0=%lx k5=%lx k20=%lx",
                  (unsigned)s_crypto_diag_count, start, total, emulated,
                  total_status, handled, diag_msg0, diag_k5, diag_k20);
        }
    }
#endif
    if(!handled)
    {
        METRIC_INC(crypto_requests_fallback);
        METRIC_INC(fpkg_request_no_emulation);
    }
    if(fpu_entered)
        uelf_fpu_exit();
    METRIC_TIME(fpkg_crypto_request_cycles_total, fpkg_crypto_request_cycles_max, start_cycles);
    return handled;
}

int is_fpkg_trap_rip(uint64_t rip)
{
    if(rip == (uint64_t)sceSblServiceCryptAsync_deref_singleton)
        return 1;
    const struct fpkg_firmware_profile* profile = get_fpkg_profile();
    if(!profile)
        return 0;
    return rip == (uint64_t)fpkg_pfs_get_xts_index
        || rip == (uint64_t)fpkg_pfs_get_cmac_index
        || rip == (uint64_t)fpkg_pfs_cleanup_keys + profile->cleanup_cmac_call_delta
        || rip == (uint64_t)fpkg_pfs_cleanup_keys + profile->cleanup_xts_call_delta
        || rip == (uint64_t)fpkg_pfs_clear_key_missing;
}

int try_handle_fpkg_trap(uint64_t* regs)
{
    if(regs[RIP] == (uint64_t)sceSblServiceCryptAsync_deref_singleton)
    {
        if(handle_crypto_request(regs))
            observe_current_syscall_emulated();
        else
        {
            regs[RAX] |= -1ull << 48;
            regs[RBX] |= -1ull << 48;
        }
    }
    else if(regs[RIP] == fpkg_pfs_plaintext_get_xts_index())
    {
        try_emulate_plaintext_key_index(regs, 0);
    }
    else if(regs[RIP] == fpkg_pfs_plaintext_get_cmac_index())
    {
        try_emulate_plaintext_key_index(regs, 1);
    }
    else if(regs[RIP] == fpkg_pfs_plaintext_put_cmac_call())
    {
        try_emulate_plaintext_cleanup_put(regs, 1);
    }
    else if(regs[RIP] == fpkg_pfs_plaintext_put_xts_call())
    {
        try_emulate_plaintext_cleanup_put(regs, 0);
    }
    else if(regs[RIP] == fpkg_pfs_plaintext_clear_key_missing())
    {
        try_emulate_plaintext_clear_key_missing(regs);
    }
    else
        return 0;
    return 1;
}

static int zero_clear_key_response(uint64_t dst)
{
    const size_t sz = 16;
    uint64_t phys1, phys1_end;
    if(!virt2phys(dst, &phys1, &phys1_end) || phys1_end <= phys1)
        return EFAULT;
    size_t chk1 = phys1_end - phys1;
    if(chk1 >= sz)
    {
        memset(DMEM + phys1, 0, sz);
        return 0;
    }
    if(dst > ~0ull - chk1)
        return EFAULT;
    uint64_t phys2, phys2_end;
    size_t rem = sz - chk1;
    if(!virt2phys(dst + chk1, &phys2, &phys2_end)
    || phys2_end <= phys2
    || (phys2_end - phys2) < rem)
        return EFAULT;
    memset(DMEM + phys1, 0, chk1);
    memset(DMEM + phys2, 0, rem);
    return 0;
}

int try_handle_fpkg_mailbox(uint64_t* regs, uint64_t lr)
{
    const struct fpkg_firmware_profile* fpkg_abi = get_fpkg_profile();
    uint64_t fpkg_verify_image_lr = fpkg_pfs_verify_image_lr();
    int is_fpkg_verify_image = fpkg_verify_image_lr
                           && lr == fpkg_verify_image_lr;

    if(lr == (uint64_t)sceSblServiceMailbox_lr_verifySuperBlock
    || is_fpkg_verify_image)
    {
        /* DR delivery may poison the high pointer bits in saved GPRs. */
        if(is_fpkg_verify_image)
            canonicalize_debug_gprs(regs);
        uint64_t request_address = regs[RDX];
        uint64_t req[13] = {0};
        int req_head_copy_error = copy_from_kernel(req, request_address, 64);
        KLOGK(KLOGK_URGENT, "DIAGV0 lr=%lx err=%x is=%x r0=%lx r3=%lx",
              lr, (unsigned)req_head_copy_error, (unsigned)is_fpkg_verify_image,
              req[0], req[3]);
        int fpkg_plaintext_pending = is_fpkg_verify_image && fpkg_abi
                                 && __atomic_load_n(
                                      &shared_area.fpkg_plaintext_staging.ready,
                                      __ATOMIC_ACQUIRE)
                                 && current_fpkg_plaintext_session_pending();
        METRIC_INC(verify_superblock_mailbox);
#if KSTUFF_OBS
        if(is_fpkg_verify_image)
        {
            __atomic_store_n(&shared_area.metrics.fpkg_verify_last_lr, lr,
                             __ATOMIC_RELAXED);
            __atomic_store_n(&shared_area.metrics.fpkg_verify_expected_lr,
                             fpkg_verify_image_lr, __ATOMIC_RELAXED);
            __atomic_store_n(&shared_area.metrics.fpkg_verify_last_req0,
                             req[0], __ATOMIC_RELAXED);
            __atomic_store_n(&shared_area.metrics.fpkg_verify_last_req3,
                             req[3], __ATOMIC_RELAXED);
        }
#endif
#if KSTUFF_OBS
        if(is_fpkg_verify_image)
        {
            /*
             * Log before validating the generation-specific request shape.
             * Otherwise a changed layout is indistinguishable from a missed
             * mailbox breakpoint and the real SM request may merely time out.
             */
            log_word(0x46504b474d425833ull); /* "FPKGMBX3" */
            log_word(lr);
            log_word(fpkg_verify_image_lr);
            log_word(request_address);
            log_word((uint32_t)req_head_copy_error);
            log_word(req[0]);
            log_word(req[3]);
            log_word(fpkg_plaintext_pending);
        }
#endif
        if(req_head_copy_error)
            return 0;
        if(is_fpkg_verify_image)
        {
            int tail_copy_error = copy_from_kernel(req + 8, request_address + 64,
                                                   sizeof(req) - 64);
            KLOGK(KLOGK_URGENT, "DIAGV1a lr=%lx err=%x r0=%lx r1=%lx r2=%lx r3=%lx",
                  lr, (unsigned)tail_copy_error, req[0], req[1], req[2], req[3]);
            KLOGK(KLOGK_URGENT, "DIAGV1b r4=%lx r5=%lx r6=%lx",
                  req[4], req[5], req[6]);
            KLOGK(KLOGK_URGENT,
                  "DIAGV2 r7=%lx r8=%lx r9=%lx r10=%lx r11=%lx r12=%lx",
                  req[7], req[8], req[9], req[10], req[11], req[12]);
            uint64_t extra[3] = {0, 0, 0};
            if(!copy_from_kernel(extra, request_address + 104, sizeof(extra)))
                KLOGK(KLOGK_URGENT, "DIAGV3 r13=%lx r14=%lx r15=%lx",
                      extra[0], extra[1], extra[2]);
            if(uelf_dmem_range_valid(req[7], 0x380))
                KLOGK(KLOGK_URGENT, "DIAGV4 sb0=%lx mode=%lx seed=%lx",
                      load_u64_unaligned(DMEM + req[7]),
                      (uint64_t)load_u16_unaligned(DMEM + req[7] + 0x1c),
                      load_u64_unaligned(DMEM + req[7] + 0x370));
            if(uelf_dmem_range_valid(req[6], 16))
                KLOGK(KLOGK_URGENT, "DIAGV5 fih0=%lx fih5=%lx",
                      load_u64_unaligned(DMEM + req[6]),
                      (uint64_t)DMEM[req[6] + 5]);
            if(req[0] != 1 || req[3] != 0x20000 || tail_copy_error)
                return 0;
        }

        uint64_t fih_read_size = 0;
        uint64_t sblock_input_size = 0;
        uint64_t fpkg_request_malformed = 0;
        int fpkg_verify_plaintext_pending = is_fpkg_verify_image
                                         && fpkg_plaintext_pending;
        if(fpkg_verify_plaintext_pending)
        {
#if KSTUFF_OBS
            __atomic_store_n(&shared_area.metrics.fpkg_verify_last_fih_pa,
                             req[6], __ATOMIC_RELAXED);
            __atomic_store_n(&shared_area.metrics.fpkg_verify_last_sblock_pa,
                             req[7], __ATOMIC_RELAXED);
            __atomic_store_n(&shared_area.metrics.fpkg_verify_last_icv_pa,
                             req[4], __ATOMIC_RELAXED);
#endif

            /* req[9] is { FIH output size, superblock output capacity }. */
            fih_read_size = (uint32_t)req[9];
            sblock_input_size = req[9] >> 32;
            /*
             * At this call site [rbp-0x160] is the wrapper's fourth
             * argument, not an output-buffer size.  Its value is allowed to
             * vary between callers and must not be used to validate the
             * mailbox request.  The request itself gives the two exact
             * extents in req[9]; validate those and every range we write.
             */
            /* req[4], req[6] and req[7] are the physical destinations which
             * the real secure module writes.  They are stable across the
             * supported kernels even when the caller keeps the corresponding
             * virtual pointers in different (or optional) registers. */
            int fih_range_valid = uelf_dmem_range_valid(req[6], FPKG_FIH_SIZE);
            int sblock_range_valid = uelf_dmem_range_valid(req[7], 0x3000);
            int icv_range_valid = uelf_dmem_range_valid(req[4], FPKG_FIH_SIZE);
            if(!fih_range_valid)
                fpkg_request_malformed |= 1ull << 0;
            if(!sblock_range_valid)
                fpkg_request_malformed |= 1ull << 1;
            if(!icv_range_valid)
                fpkg_request_malformed |= 1ull << 2;
            if(fih_read_size != FPKG_FIH_SIZE)
                fpkg_request_malformed |= 1ull << 3;
            if(sblock_input_size != 0x3000)
                fpkg_request_malformed |= 1ull << 4;
            if(fih_range_valid && sblock_range_valid && icv_range_valid
            && (((req[4] | req[6] | req[7]) & (FPKG_FIH_SIZE - 1))
             || dmem_ranges_overlap(req[6], FPKG_FIH_SIZE, req[7], 0x3000)
             || dmem_ranges_overlap(req[6], FPKG_FIH_SIZE,
                                    req[4], FPKG_FIH_SIZE)
             || dmem_ranges_overlap(req[7], 0x3000,
                                    req[4], FPKG_FIH_SIZE)))
                fpkg_request_malformed |= 1ull << 5;
        }
        uint64_t latch_td = 0;
        int fpkg_plaintext_latched = fpkg_verify_plaintext_pending
                                  && !fpkg_request_malformed
                                  && consume_current_fpkg_plaintext_latch(
                                         &latch_td);
#if KSTUFF_OBS
        if(is_fpkg_verify_image)
        {
            __atomic_store_n(&shared_area.metrics.fpkg_verify_last_malformed,
                             fpkg_request_malformed, __ATOMIC_RELAXED);
            __atomic_store_n(&shared_area.metrics.fpkg_verify_last_latch_td,
                             latch_td, __ATOMIC_RELAXED);
        }
#endif
#if KSTUFF_OBS
        if(is_fpkg_verify_image)
        {
            log_word(0x46504b474d425832ull); /* "FPKGMBX2" */
            log_word(lr);
            log_word(fpkg_verify_image_lr);
            log_word(latch_td);
            log_word(fpkg_plaintext_latched);
            log_word(fpkg_request_malformed);
            log_word(__atomic_load_n(
                &shared_area.metrics.fpkg_plaintext_hook_stage,
                __ATOMIC_RELAXED));
            log_word(__atomic_load_n(
                &shared_area.metrics.fpkg_plaintext_hook_value,
                __ATOMIC_RELAXED));
        }
#endif

        /*
         * The legacy path enters through verifySuperBlock. FPKG instead enters
         * through verifyImage at a firmware-specific return address.
         * For an explicitly armed PLAINTEXT_NOAUTH profile the secure module
         * is intentionally not entered:
         * return its normal success shape with two distinct sentinel handles
         * and both completed read sizes. sm_pfs normally uses the vnode/FIH
         * context in request qwords 10/11 to read and fill a 0x1000-byte FIH
         * buffer plus a 0x5a0-byte verified superblock. Calling VFS from the
         * debug exception is unsafe, so snapshots both file ranges
         * before nmount and this trap supplies the same output buffers.
         * registerMountKey indexes a global RB tree by handle alone.  The
         * emulated result therefore jumps past both key registrations and the
         * pair-tree insertion: the sentinels never enter either global table.
         * A retained-pair counter lets the later unmount trap complete the
         * matching sceSblPfsClearKey tree miss without touching unrelated
         * pairs.
         * The kernel-side verify_fpkg_sblock_100 continuation still checks the
         * returned read sizes and parses the superblock metadata. Later in the
         * same nmount, exact ppfs_get_{xts,cmac}_index entry traps return the
         * positive sentinel indices ff/fe without allocating nonexistent keys.
         * A53 uses the invalid XTS/AES index ff as the private request marker:
         * signed outer reads also carry CMAC/SHA fe, while an unsigned inner
         * PFS may omit that SHA key.  The request is diverted to plaintext
         * IDMA before ff can be used as a real KMB index.
         *
         * The FIH geometry, tweak, NAPS metadata offsets and the superblock
         * remain the bytes from the package.  This is required even without
         * authentication: the kernel derives its outer ICV/fsmeta table
         * geometry from FIH +0x90 before any read request reaches A53.
         * verifySuperBlock keeps its established DMEM layout. At the
         * verifyImage mailbox call the secure-module output buffers have not
         * been filled yet, so the exact LR, request shape, firmware ABI
         * profile and one-shot same-thread latch are all required.
         * The active same-thread session authorizes only the two exact sentinel
         * key-index calls from setup_a53io_pkg_keys and is explicitly cleared
         * by fpkg_mount after sceFsMountPprPkg returns.
         */
        uint16_t pfs_mode = 0;
        int mode_error = 0;
        if(is_fpkg_verify_image)
        {
            if(fpkg_plaintext_latched)
                pfs_mode = FPKG_PFS_CONTROL_PLAINTEXT_NOAUTH;
            else
                mode_error = EPERM;
        }
        else
        {
            if(!uelf_dmem_range_valid(req[3], 0x380))
                return 0;
            memcpy(&pfs_mode, DMEM+req[3]+0x1c, sizeof(pfs_mode));
        }
        if(!mode_error && fpkg_abi && fpkg_plaintext_latched
        && pfs_mode == FPKG_PFS_CONTROL_PLAINTEXT_NOAUTH)
        {
            /* sm_pfs command 0x0001 returns the fixed verified header size. */
            const uint64_t sblock_read_size = 0x5a0;
            struct kstuff_fpkg_plaintext_staging* staging =
                &shared_area.fpkg_plaintext_staging;
#if KSTUFF_OBS
            uint64_t staged_fih_magic = load_u64_unaligned(staging->fih);
            uint64_t staged_sblock_header =
                load_u64_unaligned(staging->superblock);
#endif
            int copy_error = fpkg_request_malformed ? EINVAL : 0;
            int pair_retained = 0;
            if(!copy_error
            && (__atomic_load_n(&staging->td, __ATOMIC_ACQUIRE) != latch_td
             || !__atomic_load_n(&staging->ready, __ATOMIC_ACQUIRE)))
                copy_error = EPERM;
            if(!copy_error)
            {
                pair_retained = retain_current_fpkg_plaintext_key_pair(latch_td);
                if(!pair_retained)
                    copy_error = EBUSY;
            }
            if(!copy_error)
                memcpy(DMEM + req[6], staging->fih, sizeof(staging->fih));
            /*
             * Keep the FIH block geometry at +0x90 intact.  Clearing it makes
             * set_icv_table publish offset=0 and rejects metadata LBNs in the
             * kernel before they reach the A53 no-auth selector.
             */
            if(!copy_error)
            {
                memcpy(DMEM + req[7], staging->superblock,
                       sblock_read_size);
                memset(DMEM + req[7] + sblock_read_size, 0,
                       sblock_input_size - sblock_read_size);
            }
            /* Keep the staged, marker-bearing mode 0x0d on the stock path. */
            if(!copy_error)
                memcpy(DMEM + req[7] + 0x1c,
                       &(const uint16_t){FPKG_PFS_MODE_NATIVE_ENCRYPTED},
                       sizeof(uint16_t));
            if(!copy_error)
                memset(DMEM + req[4], 0, fih_read_size);
#if KSTUFF_OBS
            log_word(0x46504b4756494d47ull); /* "FPKGVIMG" */
            log_word(req[6]);
            log_word(req[7]);
            log_word(req[4]);
            log_word(req[9]);
            log_word(fpkg_request_malformed);
            log_word(copy_error);
            log_word(staged_fih_magic);
            log_word(staged_sblock_header);
#endif
            if(copy_error)
            {
                if(pair_retained)
                    (void)rollback_current_fpkg_plaintext_key_pair(latch_td);
                return 0;
            }

            struct
            {
                uint32_t command;
                uint32_t status;
                uint32_t ekey;
                uint32_t skey;
                uint64_t fih_read_size;
                uint64_t sblock_read_size;
            } fake_resp = {
                .command = 0,
                .status = 0,
                .ekey = FPKG_PFS_PLAINTEXT_XTS_HANDLE,
                .skey = FPKG_PFS_PLAINTEXT_CMAC_HANDLE,
                .fih_read_size = fih_read_size,
                .sblock_read_size = sblock_read_size,
            };
            _Static_assert(sizeof(fake_resp) == 32,
                           "unexpected verifyImage response layout");
            size_t fake_resp_size = sizeof(fake_resp);
            memcpy(req, &fake_resp, sizeof(fake_resp));
            if(fpkg_abi->verify_success_abi == FPKG_VERIFY_SUCCESS_R14_R15
            || fpkg_abi->verify_success_abi
                                      == FPKG_VERIFY_SUCCESS_R13_STACK_158)
            {
                /*
                 * The 1.xx-6.xx wrapper uses the old in/out request ABI.
                 * After the mailbox returns it reads the completed FIH and
                 * superblock sizes from dwords at request+0x4c and +0x54.
                 * Merely returning the newer 32-byte response header leaves
                 * the input capacity (0x3000) in the first slot and zero in
                 * the second.  Besides reporting the wrong FIH length, that
                 * makes the wrapper skip the superblock's movbe conversion.
                 */
                memcpy((uint8_t*)req + 0x4c, &fih_read_size,
                       sizeof(uint32_t));
                memcpy((uint8_t*)req + 0x54, &sblock_read_size,
                       sizeof(uint32_t));
                fake_resp_size = 0x58;
            }
            /*
             * Recreate the generation-specific values that the skipped
             * wrapper code would have prepared, then enter its no-key success
             * block. That block combines the pair and publishes both
             * completed read sizes. We enter it after (and deliberately
             * without executing)
             * registerMountKey() or the pair RB-tree insertion.
             */
            uint64_t success_stack_value = FPKG_PFS_PLAINTEXT_XTS_HANDLE;
            int success_stack_offset = 0;
            if(fpkg_abi->verify_success_abi
                                      == FPKG_VERIFY_SUCCESS_R13_STACK_158)
                success_stack_offset = -0x158;
            else if(fpkg_abi->verify_success_abi
                                      == FPKG_VERIFY_SUCCESS_R13_STACK_150)
                success_stack_offset = -0x150;
            else if(fpkg_abi->verify_success_abi
                                      == FPKG_VERIFY_SUCCESS_PACKED_STACK_158
                 || fpkg_abi->verify_success_abi
                                      == FPKG_VERIFY_SUCCESS_PACKED_STACK_150)
            {
                success_stack_offset = fpkg_abi->verify_success_abi
                                      == FPKG_VERIFY_SUCCESS_PACKED_STACK_158
                                     ? -0x158 : -0x150;
                /*
                 * The 10.x-13.x no-key continuation loads this qword and
                 * publishes its upper dword as ekey (XTS) and its lower
                 * dword as skey (CMAC).  Keep that order distinct from the
                 * in-memory key-index pair used later by ppfs cleanup.
                 */
                success_stack_value =
                    ((uint64_t)FPKG_PFS_PLAINTEXT_XTS_HANDLE << 32)
                  | FPKG_PFS_PLAINTEXT_CMAC_HANDLE;
            }
            if(success_stack_offset
            && copy_u64_to_kernel(
                   (uint64_t)((int64_t)regs[RBP] + success_stack_offset),
                   success_stack_value))
            {
                (void)rollback_current_fpkg_plaintext_key_pair(latch_td);
                return 0;
            }
            /* Publish output data before the response that makes the caller
             * treat those physical buffers as completed. */
            __atomic_thread_fence(__ATOMIC_RELEASE);
            /*
             * Publish the mailbox response last.  If the stack-local write
             * fails, the stock secure-module call can still run without
             * observing a partially forged response header.
             */
            if(copy_to_kernel(regs[RDX], req, fake_resp_size))
            {
                (void)rollback_current_fpkg_plaintext_key_pair(latch_td);
                return 0;
            }
            if(fpkg_abi->verify_success_abi == FPKG_VERIFY_SUCCESS_R14_R15)
            {
                regs[R14] = FPKG_PFS_PLAINTEXT_XTS_HANDLE;
                regs[R15] = FPKG_PFS_PLAINTEXT_CMAC_HANDLE;
            }
            else if(fpkg_abi->verify_success_abi
                                      != FPKG_VERIFY_SUCCESS_PACKED_STACK_158
                 && fpkg_abi->verify_success_abi
                                      != FPKG_VERIFY_SUCCESS_PACKED_STACK_150)
            {
                regs[R13] = FPKG_PFS_PLAINTEXT_CMAC_HANDLE;
            }
            release_fpkg_plaintext_staging(latch_td);
            regs[RIP] = (uint64_t)fpkg_pfs_verify_image_no_key_success;
            regs[RAX] = 0;
            regs[RSP] += 8;
            METRIC_INC(verify_superblock_emulated);
            observe_current_syscall_emulated();
            return 1;
        }

        /* The FPKG command has a different request layout from verifySuperBlock. */
        if(is_fpkg_verify_image)
            return 0;

        uint8_t eekpfs[256] = {0};
        if(!copy_legacy_eekpfs(eekpfs, req[2]))
            return 0;
        uint8_t crypt_seed[16];
        memcpy(crypt_seed, DMEM+req[3]+0x370, 16);
        uint8_t ek[32] = {}, sk[32] = {};
        if(pfs_derive_fake_keys(eekpfs, crypt_seed, ek, sk))
        {
            (void)fpkg_next_handle_generation();
            int key1 = register_fake_key(ek);
            if(key1 >= 0)
            {
                int key2 = register_fake_key(sk);
                if(key2 >= 0)
                {
                    uint32_t fake_resp[4] = {0, 0, IDX_TO_HANDLE(key1), IDX_TO_HANDLE(key2)};
                    if(copy_to_kernel(regs[RDX], fake_resp, sizeof(fake_resp)))
                    {
                        unregister_fake_key(key2);
                        unregister_fake_key(key1);
                        return 0;
                    }
                    regs[RIP] = lr;
                    regs[RAX] = 0;
                    regs[RSP] += 8;
                    METRIC_INC(verify_superblock_emulated);
                    observe_current_syscall_emulated();
                }
                else
                    unregister_fake_key(key1);
            }
        }
    }
    else if(lr == (uint64_t)sceSblServiceMailbox_lr_sceSblPfsClearKey_1
         || lr == (uint64_t)sceSblServiceMailbox_lr_sceSblPfsClearKey_2)
    {
        METRIC_INC(clear_key_mailbox);
        uint32_t handle;
        if(copy_u32_from_kernel(&handle, regs[RDX] + 8))
            return 0;

        int key = HANDLE_TO_IDX(handle);
        if(key >= 0 && claim_fake_key(key))
        {
            if(zero_clear_key_response(regs[RDX]))
            {
                restore_claimed_fake_key(key);
                return 0;
            }
            release_claimed_fake_key(key);
            regs[RIP] = lr;
            regs[RAX] = 0;
            regs[RSP] += 8;
            METRIC_INC(clear_key_emulated);
            observe_current_syscall_emulated();
        }
    }
    /*else
    {
        uint64_t req[2];
        copy_from_kernel(req, regs[RDX], sizeof(req));
        if((uint32_t)req[0] == 3)
        {
            log_word(0x4141414141414141);
            log_word(req[0]);
            log_word(req[1]);
            int key = HANDLE_TO_IDX(req[1]);
            log_word(key);
            if(key >= 0 && unregister_fake_key(key))
            {
                log_word(0x4141414141414142);
                log_word(lr);
                copy_to_kernel(regs[RDX], (const uint64_t[16]){}, 128);
                regs[RIP] = lr;
                regs[RAX] = 0;
                regs[RSP] += 8;
                return 1;
            }
        }
        return 0;
    }*/
    else
        return 0;
    return 1;
}

#if KSTUFF_FPKG_P2
enum {
    /* 14.22 verifyImage: `call sx_xlock` returns to 0x8048ec8e, the mailbox call to 0x8048ee44; the low region is identical on 14.00. */
    FPKG_P2_LOCK_RETURN_DELTA = 0x1b6,
    /* 14.22 verifySuperBlock: sx_xlock return is 0x17d before sceSblServiceMailbox_lr_verifySuperBlock. */
    FPKG_P2_SUPER_LOCK_RETURN_DELTA = 0x17d,
    /* 14.22 sceSblPfsClearKey: `call sx_xlock` returns to 0x80490088, 0x259 before clear_key_missing (0x804902e1) and 0x386 before the first mailbox lr (0x8049040e). */
    FPKG_P2_CLEAR_LOCK_RETURN_DELTA = 0x259,
    FPKG_P2_CLEAR_MAILBOX_LR_DELTA = 0x386,
    /* ClearKey frame at its lock return: 5 pushes + `sub rsp,0x98`, and the key handle slot still holds -1. */
    FPKG_P2_CLEAR_FRAME = 0x28 + 0x98,
    FPKG_P2_CLEAR_HANDLE = -0xb8,
    FPKG_P2_MAX_FRAMES = 8,
    FPKG_P2_MAX_STACK_SPAN = 0x8000,
    FPKG_SUPERBLOCK_CAPACITY = 0x3000,
    /* verifyImage rbp-relative slots: response/request block, packed key pair read at no_key_success, 7th argument (superblock buffer). */
    FPKG_P2_RESPONSE = -0x130,
    FPKG_P2_PACKED_KEYS = -0x150,
    FPKG_P2_SBLOCK_ARG = 0x10,
};

enum {
    FPKG_P2_FAIL_NOT_PENDING = 1 << 0,
    FPKG_P2_FAIL_FIH_BUFFER = 1 << 1,
    FPKG_P2_FAIL_SBLOCK_BUFFER = 1 << 2,
    FPKG_P2_FAIL_OUTPUT_BUFFER = 1 << 3,
    FPKG_P2_FAIL_FIH_SIZE = 1 << 4,
    FPKG_P2_FAIL_SBLOCK_SIZE = 1 << 5,
    FPKG_P2_FAIL_OVERLAP = 1 << 6,
    FPKG_P2_FAIL_LATCH = 1 << 7,
    FPKG_P2_FAIL_STAGING = 1 << 8,
    FPKG_P2_FAIL_PAIR = 1 << 9,
    FPKG_P2_FAIL_COPY = 1 << 10,
    FPKG_P2_FAIL_SCOPE = 1 << 11,
    /* ClearKey return: bookkeeping lost (stock ran), frame not the verified shape (stock ran), or no outstanding pair to release (still emulated). */
    FPKG_P2_FAIL_CLEAR_SCOPE = 1 << 12,
    FPKG_P2_FAIL_CLEAR_FRAME = 1 << 13,
    FPKG_P2_FAIL_CLEAR_UNTRACKED = 1 << 14,
    FPKG_P2_FAIL_NATIVE_KEY = 1 << 15,
    FPKG_P2_FAIL_SUPER_PTR = 1 << 16,
    FPKG_P2_FAIL_SUPER_LAYOUT = 1 << 17,
    FPKG_P2_FAIL_SUPER_SEED = 1 << 18,
    FPKG_P2_FAIL_SUPER_DERIVE = 1 << 19,
    FPKG_P2_FAIL_SUPER_KEYS = 1 << 20,
    FPKG_P2_FAIL_SUPER_COPY = 1 << 21,
    /* ClearKey's own return could not be hooked, so its stock result stands and the fake keys stay registered. */
    FPKG_P2_FAIL_CLEAR_RETURN = 1 << 22,
};

static uint64_t fpkg_p2_lock_return(void)
{
    const struct fpkg_firmware_profile* profile = get_fpkg_profile();
    // The delta and the no_key_success stack contract were checked on the 14.00/14.22 layout only.
    if(FWVER < 0x1400 || !profile
    || profile->verify_success_abi != FPKG_VERIFY_SUCCESS_PACKED_STACK_150)
        return 0;
    return (uint64_t)sceSblServiceMailbox_lr_verifyImage
         - FPKG_P2_LOCK_RETURN_DELTA;
}

static uint64_t fpkg_p2_super_lock_return(void)
{
    const struct fpkg_firmware_profile* profile = get_fpkg_profile();
    if(FWVER < 0x1400 || !profile
    || profile->verify_success_abi != FPKG_VERIFY_SUCCESS_PACKED_STACK_150)
        return 0;
    return (uint64_t)sceSblServiceMailbox_lr_verifySuperBlock
         - FPKG_P2_SUPER_LOCK_RETURN_DELTA;
}

static uint64_t fpkg_p2_clear_lock_return(void)
{
    if(!fpkg_p2_lock_return())
        return 0;
    // Two independent offsets must agree, so a wrong 14_xx.h entry disables the hook instead of hijacking a foreign slot.
    uint64_t ret = (uint64_t)fpkg_pfs_clear_key_missing
                 - FPKG_P2_CLEAR_LOCK_RETURN_DELTA;
    if(ret != (uint64_t)sceSblServiceMailbox_lr_sceSblPfsClearKey_1
            - FPKG_P2_CLEAR_MAILBOX_LR_DELTA)
        return 0;
    return ret;
}

static struct kstuff_fpkg_scope* fpkg_p2_scope_slot(uint64_t td)
{
    for(size_t i = 0; i < SHARED_FPKG_SCOPE_SLOTS; i++)
        if(__atomic_load_n(&shared_area.fpkg_scopes[i].td,
                           __ATOMIC_ACQUIRE) == td)
            return &shared_area.fpkg_scopes[i];
    return NULL;
}

static int is_kernel_pointer(uint64_t value)
{
    return (value >> 48) == 0xffff;
}

enum {
    FPKG_P2_IDX_XTS = 1,
    FPKG_P2_IDX_CMAC = 2,
    /* Indices the A53 plaintext patch maps to 0x7ff/0x7fe; XTS takes two consecutive bitmap bits (count 2), CMAC one. */
    FPKG_P2_IDX_XTS_INDEX = 0xff,
    FPKG_P2_IDX_CMAC_INDEX = 0xfe,
    /* "kms"+0x88 is the index bitmap (1 = free); qword 3 holds 0xc0..0xff and qword 4 starts at 0x100. */
    FPKG_P2_IDX_BITMAP_Q3 = 0x88 + 3 * 8,
    FPKG_P2_IDX_RESERVED_ALL = 7,
    /* 14.22 0x8057f109/0x8057f154: r15 = [rbx+0x20] (pfs), handles at pfs+0x474/+0x478, outputs at [rbp-0x24] and rbx+0x3c. */
    FPKG_P2_IDX_CTX_PFS = 0x20,
    FPKG_P2_IDX_PFS_XTS_HANDLE = 0x474,
    FPKG_P2_IDX_PFS_CMAC_HANDLE = 0x478,
    FPKG_P2_IDX_XTS_OUT = -0x24,
    FPKG_P2_IDX_CTX_CMAC_OUT = 0x3c,
    FPKG_P2_IDX_MAX_CALLER_FRAME = 0x1000,
};

enum {
    FPKG_P2_IDX_FAIL_SCOPE = 1 << 0,
    FPKG_P2_IDX_FAIL_SESSION = 1 << 1,
    FPKG_P2_IDX_FAIL_CALLER = 1 << 2,
    FPKG_P2_IDX_FAIL_HANDLE = 1 << 3,
    FPKG_P2_IDX_FAIL_NATIVE_OK = 1 << 4,
    FPKG_P2_IDX_FAIL_COPY = 1 << 5,
    FPKG_P2_IDX_FAIL_PA = 1 << 6,
    FPKG_P2_IDX_FAIL_BUSY = 1 << 7,
    FPKG_P2_IDX_FAIL_FOREIGN = 1 << 8,
    FPKG_P2_IDX_FAIL_RELEASE = 1 << 9,
};

static void fpkg_p2_idx_fail(uint64_t failure)
{
    __atomic_store_n(&shared_area.gp_probe.idx_last_failure, failure,
                     __ATOMIC_RELEASE);
    KLOGK(KLOGK_URGENT, "P2 idx fail 0x%lx", failure);
}

static uint64_t fpkg_p2_idx_return(int cmac)
{
    if(!get_fpkg_profile())
        return 0;
    return cmac ? (uint64_t)fpkg_pfs_get_cmac_return
                : (uint64_t)fpkg_pfs_get_xts_return;
}

/* Caches the DMEM offsets of the "kms" word and bitmap; the bitmap offset doubles as the ready flag. */
static int fpkg_p2_idx_cache_pa(void)
{
    if(__atomic_load_n(&shared_area.gp_probe.idx_bitmap_pa, __ATOMIC_ACQUIRE))
        return 1;
    uint64_t lock = __atomic_load_n(&shared_area.gp_probe.idx_lock,
                                    __ATOMIC_ACQUIRE);
    if(!lock)
        return 0;
    uint64_t word, bitmap, limit;
    if(!virt2phys(lock + 0x18, &word, &limit) || limit - word < 8
    || !virt2phys(lock + FPKG_P2_IDX_BITMAP_Q3, &bitmap, &limit)
    || limit - bitmap < 16)
    {
        fpkg_p2_idx_fail(FPKG_P2_IDX_FAIL_PA);
        return 0;
    }
    __atomic_store_n(&shared_area.gp_probe.idx_lock_word_pa, word,
                     __ATOMIC_RELEASE);
    __atomic_store_n(&shared_area.gp_probe.idx_bitmap_pa, bitmap,
                     __ATOMIC_RELEASE);
    return 1;
}

enum {
    /* kstuff_fpkg_scope.p2_armed: locks this syscall counts in armed/idx_armed. */
    FPKG_P2_LOCK_SBL = 1 << 0,
    FPKG_P2_LOCK_IDX = 1 << 1,
    FPKG_P2_LOCKS = FPKG_P2_LOCK_SBL | FPKG_P2_LOCK_IDX,
    /* Getter emulations done in this nmount; once both are, "kms" has nothing left to hook. */
    FPKG_P2_IDX_DONE_XTS = 1 << 2,
    FPKG_P2_IDX_DONE_CMAC = 1 << 3,
    FPKG_P2_IDX_DONE = FPKG_P2_IDX_DONE_XTS | FPKG_P2_IDX_DONE_CMAC,
    /* Parked kms waiters' flags were stripped from the free word and must be reattached on the last getter. */
    FPKG_P2_IDX_PARKED = 1 << 4,
    /* Cleanup mutex was pre-armed during nmount (for failed mountppfs unwind); normal nmount exit without hitting cleanup is not an error. */
    FPKG_P2_CLEANUP_MOUNT = 1 << 5,
    /* Cleanup handshake already succeeded in this syscall (e.g. failed mountppfs unwind ran before ClearKey). */
    FPKG_P2_CLEANUP_DONE = 1 << 6,
    FPKG_P2_SCOPE_ALL = FPKG_P2_LOCKS | FPKG_P2_IDX_DONE | FPKG_P2_IDX_PARKED
                      | FPKG_P2_CLEANUP_MOUNT | FPKG_P2_CLEANUP_DONE,
    /* sx waiter flags (shared 0x2, exclusive 0x4) a sleeper ORs into the owner word it gave up on. */
    FPKG_P2_SX_WAITERS = 0x6,
};

/* ~10-20 us of TSC: long enough for the spinner we just let go to re-read the free word, short enough not to hide the lock from the FPKG thread. */
#define FPKG_P2_RESTORE_COOLDOWN (1ull << 15)

static uint64_t fpkg_p2_sbl_pa(void)
{
    return __atomic_load_n(&shared_area.gp_probe.lock_word_pa,
                           __ATOMIC_ACQUIRE);
}

static uint64_t fpkg_p2_idx_pa(void)
{
    if(!__atomic_load_n(&shared_area.gp_probe.idx_bitmap_pa, __ATOMIC_ACQUIRE))
        return 0;
    return __atomic_load_n(&shared_area.gp_probe.idx_lock_word_pa,
                           __ATOMIC_ACQUIRE);
}

/* Owner pointer whose td_state is TDS_INACTIVE, so sx_xlock sleeps instead of spinning. */
static uint64_t fpkg_p2_fake_owner(void)
{
#if KSTUFF_FSELF_P3
    return __atomic_load_n(&shared_area.fself_p3.fake_owner,
                           __ATOMIC_ACQUIRE);
#else
    return 0;
#endif
}

/* Same data-only sx_xlock proof as P3: rbx = sx, r12 = curthread, canary at [rbp-0x30]. */
static int fpkg_p2_in_sx_xlock(const uint64_t* regs, uint64_t lock, uint64_t td)
{
#if KSTUFF_FSELF_P3
    if(!lock || regs[RBX] != lock || regs[R12] != td)
        return 0;
    uint64_t guard, copy;
    return !kpeek64_checked(shared_area.fself_p3.guard, &guard) && guard
        && !kpeek64_checked(regs[RBP] - 0x30, &copy) && copy == guard;
#else
    (void)regs;
    (void)lock;
    (void)td;
    return 0;
#endif
}

/* Free sx word: shared bit 1 set, no owner above the low nibble; waiter bits may also be set. */
static int fpkg_p2_sx_free(uint64_t word)
{
    return (word & 1) && !(word & ~0xfull);
}

static int fpkg_p2_poison_free_lock(uint64_t pa, uint64_t poison,
                                    int keep_waiters)
{
    // A free word has shared bit 1 set (plus optional waiter flags); a held lock (owner pointer or UELF's HELD tag) is never overwritten.
    if(!pa)
        return 0;
    uint64_t* word = (uint64_t*)__builtin_assume_aligned(DMEM + pa, 8);
    uint64_t old = __atomic_load_n(word, __ATOMIC_ACQUIRE);
    while(keep_waiters ? fpkg_p2_sx_free(old) : (old == 1))
    {
        uint64_t next = poison | (keep_waiters ? (old & FPKG_P2_SX_WAITERS) : 0);
        if(__atomic_compare_exchange_n(word, &old, next, 0,
                                       __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST))
            return 1;
    }
    return 0;
}

/*
 * Turns a poisoned sx word back into a free one.  A sleeper whose adaptive
 * budget ran out ORs its waiter flag into the poison instead of faulting;
 * nobody would ever unlock that, so the flag moves onto the free word, where
 * the next owner's unlock wakes it.
 */
static void fpkg_p2_restore_sx(uint64_t pa, uint64_t poison, int flagged_only)
{
    if(!pa)
        return;
    uint64_t* word = (uint64_t*)__builtin_assume_aligned(DMEM + pa, 8);
    uint64_t old = __atomic_load_n(word, __ATOMIC_ACQUIRE);
    while((old & ~0xfull) == poison
       && (!flagged_only || (old & FPKG_P2_SX_WAITERS)))
    {
        if(__atomic_compare_exchange_n(word, &old,
                                       1 | (old & FPKG_P2_SX_WAITERS), 0,
                                       __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST))
        {
            if(old & FPKG_P2_SX_WAITERS)
            {
                __atomic_fetch_add(&shared_area.gp_probe.heals, 1,
                                   __ATOMIC_RELAXED);
                KLOGK(KLOGK_URGENT, "P2 heal %s word=0x%lx",
                      poison == KSTUFF_IDX_LOCK_POISON ? "kms" : "sbl", old);
            }
            return;
        }
    }
}

/*
 * Rewrites a poisoned "kms" word to free for the FPKG getter and returns the old waiter bits.
 * keep_waiters carries old waiter flags; add_waiters reattaches the exclusive-waiter bit when a
 * later getter is about to wake sleepers the FPKG word carried across the first getter.
 */
static uint64_t fpkg_p2_open_kms(uint64_t pa, int keep_waiters,
                                 uint64_t add_waiters)
{
    if(!pa)
        return 0;
    uint64_t* word = (uint64_t*)__builtin_assume_aligned(DMEM + pa, 8);
    uint64_t old = __atomic_load_n(word, __ATOMIC_ACQUIRE);
    while((old & ~0xfull) == KSTUFF_IDX_LOCK_POISON)
    {
        uint64_t waiters = old & FPKG_P2_SX_WAITERS;
        uint64_t next = 1 | add_waiters | (keep_waiters ? waiters : 0);
        if(__atomic_compare_exchange_n(word, &old, next, 0,
                                       __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST))
        {
            if(keep_waiters && (add_waiters || waiters))
            {
                __atomic_fetch_add(&shared_area.gp_probe.heals, 1,
                                   __ATOMIC_RELAXED);
                KLOGK(KLOGK_URGENT, "P2 heal kms word=0x%lx", old);
            }
            return waiters;
        }
    }
    return 0;
}

static void fpkg_p2_rearm_lock(uint64_t pa, uint64_t poison,
                               const uint64_t* armed, int lock)
{
    // While kms is armed, leave a flagged poison for the FPKG consumer: its fault moves the waiter bits
    // onto the free word, whose getter unlock wakes the parked acquirers. SBL has no park path, so heal
    // its flagged poison immediately as before instead of leaving a sleeper stuck on an ownerless word.
    if(lock != 1 || !__atomic_load_n(armed, __ATOMIC_ACQUIRE))
        fpkg_p2_restore_sx(pa, poison, 1);
    if(!__atomic_load_n(armed, __ATOMIC_ACQUIRE) || !pa)
        return;
    uint64_t restored = __atomic_load_n(&shared_area.gp_probe.restore_tsc[lock],
                                        __ATOMIC_RELAXED);
    /* Another CPU can stamp restore_tsc after now was read (or differ by slight TSC skew);
     * treat that as still inside the cooldown instead of wrapping now - restored. */
    const uint64_t now = uelf_rdtsc();
    if(restored && (now <= restored || now - restored < FPKG_P2_RESTORE_COOLDOWN))
        return;
    // A disarm that ran between the armed check and the plant would otherwise leave a stray poison behind.
    // Kms keeps any waiter flag on the free word it re-poisons, so an aborted mount's sleeper is not stranded.
    if(fpkg_p2_poison_free_lock(pa, poison, lock == 1)
    && !__atomic_load_n(armed, __ATOMIC_ACQUIRE))
        fpkg_p2_restore_sx(pa, poison, 0);
}

static void fpkg_p2_rearm_cleanup(void);

void fpkg_p2_rearm(void)
{
    fpkg_p2_rearm_lock(fpkg_p2_sbl_pa(), KSTUFF_GP_PROBE_POISON,
                       &shared_area.gp_probe.armed, 0);
    fpkg_p2_rearm_lock(fpkg_p2_idx_pa(), KSTUFF_IDX_LOCK_POISON,
                       &shared_area.gp_probe.idx_armed, 1);
    fpkg_p2_rearm_cleanup();
}

static void fpkg_p2_note_restore(int lock)
{
    __atomic_store_n(&shared_area.gp_probe.restore_tsc[lock], uelf_rdtsc(),
                     __ATOMIC_RELAXED);
}

static uint64_t fpkg_p2_scope_armed(uint64_t td)
{
    struct kstuff_fpkg_scope* scope = fpkg_p2_scope_slot(td);
    return scope ? __atomic_load_n(&scope->p2_armed, __ATOMIC_ACQUIRE) : 0;
}

/*
 * Takes indices 0xfe..0x100 out of the "kms" allocator so no native mount is
 * ever bound to the synthetic indices and a stock put of them (FPKG unmount
 * cleanup, or the get_cmac failure path) frees only kstuff's reservation.
 * Holding the sx via the HELD owner tag excludes every kernel bitmap writer.
 */
static void fpkg_p2_reserve_indices(void)
{
    if(!fpkg_p2_idx_cache_pa())
        return;
    uint64_t* word = (uint64_t*)(DMEM
        + __atomic_load_n(&shared_area.gp_probe.idx_lock_word_pa,
                          __ATOMIC_ACQUIRE));
    uint64_t* q3 = (uint64_t*)(DMEM
        + __atomic_load_n(&shared_area.gp_probe.idx_bitmap_pa,
                          __ATOMIC_ACQUIRE));
    uint64_t* const qwords[3] = { q3, q3, q3 + 1 };
    const uint64_t masks[3] = { 1ull << 62, 1ull << 63, 1ull };
    // Plain reads suffice to see that nothing has to be taken back.
    if(__atomic_load_n(&shared_area.gp_probe.idx_reserved, __ATOMIC_ACQUIRE)
                                              == FPKG_P2_IDX_RESERVED_ALL
    && !(__atomic_load_n(q3, __ATOMIC_ACQUIRE) & (masks[0] | masks[1]))
    && !(__atomic_load_n(q3 + 1, __ATOMIC_ACQUIRE) & masks[2]))
        return;
    // Accept a free or poisoned word with any waiter flag set; keep those flags across the HELD window.
    uint64_t prev = __atomic_load_n(word, __ATOMIC_ACQUIRE);
    for(;;)
    {
        if(!fpkg_p2_sx_free(prev)
        && (prev & ~0xfull) != KSTUFF_IDX_LOCK_POISON)
        {
            fpkg_p2_idx_fail(FPKG_P2_IDX_FAIL_BUSY);
            return;
        }
        uint64_t held = KSTUFF_IDX_LOCK_HELD | (prev & FPKG_P2_SX_WAITERS);
        if(__atomic_compare_exchange_n(word, &prev, held, 0,
                                       __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST))
            break;
    }
    uint64_t reserved = __atomic_load_n(&shared_area.gp_probe.idx_reserved,
                                        __ATOMIC_ACQUIRE);
    uint64_t failure = 0;
    for(int i = 0; i < 3; i++)
    {
        uint64_t bit = 1ull << i;
        if(__atomic_load_n(qwords[i], __ATOMIC_ACQUIRE) & masks[i])
        {
            __atomic_fetch_and(qwords[i], ~masks[i], __ATOMIC_SEQ_CST);
            if(reserved & bit)
            {
                __atomic_fetch_add(&shared_area.gp_probe.idx_rereserved, 1,
                                   __ATOMIC_RELAXED);
                KLOGK(KLOGK_ROUTINE, "P2 idx rereserve bit=%d", i);
            }
            reserved |= bit;
        }
        else if(!(reserved & bit))
            failure |= FPKG_P2_IDX_FAIL_FOREIGN;
    }
    __atomic_store_n(&shared_area.gp_probe.idx_reserved, reserved,
                     __ATOMIC_RELEASE);
    // A poison left behind after the last disarm would only cost one extra #GP, but restoring the free word is cleaner.
    uint64_t release = prev;
    if((release & ~0xfull) == KSTUFF_IDX_LOCK_POISON
    && !__atomic_load_n(&shared_area.gp_probe.idx_armed, __ATOMIC_ACQUIRE))
        release = 1 | (release & FPKG_P2_SX_WAITERS);
    uint64_t held = KSTUFF_IDX_LOCK_HELD;
    for(;;)
    {
        // A waiter that gave up on HELD and flagged it sleeps until someone unlocks, so it gets the free word with its flag.
        uint64_t next = (held & FPKG_P2_SX_WAITERS)
                      ? 1 | (held & FPKG_P2_SX_WAITERS) : release;
        if(__atomic_compare_exchange_n(word, &held, next, 0,
                                       __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST))
        {
            if(next != release)
            {
                __atomic_fetch_add(&shared_area.gp_probe.heals, 1,
                                   __ATOMIC_RELAXED);
                KLOGK(KLOGK_URGENT, "P2 heal kms-held word=0x%lx", held);
            }
            break;
        }
        if((held & ~0xfull) != KSTUFF_IDX_LOCK_HELD)
        {
            failure |= FPKG_P2_IDX_FAIL_RELEASE;
            break;
        }
    }
    if(failure)
        fpkg_p2_idx_fail(failure);
}

static struct kstuff_fpkg_scope* fpkg_p2_current_scope(void)
{
    uint64_t td;
    if(copy_current_thread_from_pcpu_cached(&td))
        return NULL;
    return fpkg_p2_scope_slot(td);
}

static int fpkg_p2_scope_is_temp(const struct kstuff_fpkg_scope* scope)
{
    return scope && (__atomic_load_n(&scope->state, __ATOMIC_ACQUIRE) & FPKG_SCOPE_TEMP);
}

/* Arms `locks` for the calling thread's FPKG syscall; returns 1 when the syscall needs a disarming exit hook. */
static int fpkg_p2_arm(struct kstuff_fpkg_scope* scope, uint64_t locks)
{
    uint64_t lock = __atomic_load_n(&shared_area.gp_probe.lock,
                                    __ATOMIC_ACQUIRE);
    if(!scope || !lock || !fpkg_p2_lock_return())
        return 0;
    if(!fpkg_p2_sbl_pa())
    {
        uint64_t phys, limit;
        if(!virt2phys(lock + 0x18, &phys, &limit) || limit - phys < 8)
            return 0;
        __atomic_store_n(&shared_area.gp_probe.lock_word_pa, phys,
                         __ATOMIC_RELEASE);
    }
    // fake_owner is published once by core_main's P3 setup; do not arm "kms" (or park on it) before it exists.
    if((locks & FPKG_P2_LOCK_IDX)
    && (!fpkg_p2_idx_cache_pa() || !fpkg_p2_fake_owner()))
        locks &= ~FPKG_P2_LOCK_IDX;
    // Reserve before poisoning so the HELD acquisition normally finds the word free.
    if(locks & FPKG_P2_LOCK_IDX)
        fpkg_p2_reserve_indices();
    __atomic_fetch_and(&scope->p2_armed, ~((uint64_t)FPKG_P2_IDX_DONE
                                           | FPKG_P2_IDX_PARKED
                                           | FPKG_P2_CLEANUP_MOUNT
                                           | FPKG_P2_CLEANUP_DONE),
                       __ATOMIC_ACQ_REL);
    uint64_t added = locks & ~__atomic_fetch_or(&scope->p2_armed, locks,
                                                __ATOMIC_ACQ_REL);
    if(added & FPKG_P2_LOCK_SBL)
        __atomic_fetch_add(&shared_area.gp_probe.armed, 1, __ATOMIC_ACQ_REL);
    if(added & FPKG_P2_LOCK_IDX)
        __atomic_fetch_add(&shared_area.gp_probe.idx_armed, 1,
                           __ATOMIC_ACQ_REL);
    if(added)
    {
        __atomic_fetch_add(&shared_area.gp_probe.arm_calls, 1,
                           __ATOMIC_RELAXED);
        // Closing one game issues ~70 unscoped unmounts; only those that reach ClearKey are worth a line.
        if(!fpkg_p2_scope_is_temp(scope))
            KLOGK(KLOGK_ROUTINE, "P2 arm locks=0x%lx td=%lx sbl=%lu kms=%lu", added,
                  __atomic_load_n(&scope->td, __ATOMIC_RELAXED),
                  __atomic_load_n(&shared_area.gp_probe.armed, __ATOMIC_RELAXED),
                  __atomic_load_n(&shared_area.gp_probe.idx_armed, __ATOMIC_RELAXED));
    }
    fpkg_p2_rearm();
    return 1;
}

/* Drops the scope's share of each lock in `mask`; idempotent, so the exit hook, ClearKey and scope leave can all call it. */
static void fpkg_p2_disarm_scope(struct kstuff_fpkg_scope* scope, uint64_t mask)
{
    uint64_t clear = mask | ((mask & FPKG_P2_LOCK_IDX) ? FPKG_P2_IDX_PARKED : 0);
    uint64_t old = __atomic_fetch_and(&scope->p2_armed, ~clear,
                                      __ATOMIC_ACQ_REL);
    uint64_t dropped = old & mask & FPKG_P2_LOCKS;
    if(!dropped)
        return;
    __atomic_fetch_add(&shared_area.gp_probe.disarm_calls, 1,
                       __ATOMIC_RELAXED);
    if(!fpkg_p2_scope_is_temp(scope))
        KLOGK(KLOGK_ROUTINE, "P2 disarm locks=0x%lx td=%lx", dropped,
              __atomic_load_n(&scope->td, __ATOMIC_RELAXED));
    if((dropped & FPKG_P2_LOCK_SBL)
    && !__atomic_sub_fetch(&shared_area.gp_probe.armed, 1, __ATOMIC_ACQ_REL))
        fpkg_p2_restore_sx(fpkg_p2_sbl_pa(), KSTUFF_GP_PROBE_POISON, 0);
    if(dropped & FPKG_P2_LOCK_IDX)
    {
        uint64_t pa = fpkg_p2_idx_pa();
        if(!__atomic_sub_fetch(&shared_area.gp_probe.idx_armed, 1,
                               __ATOMIC_ACQ_REL))
        {
            // An abort before any getter heals poison|waiters to free|waiters, so a parked
            // foreign acquirer stays linked to the next native owner's unlock. If a getter already
            // stripped the waiter bit, PARKED reattaches it on abort.
            fpkg_p2_restore_sx(pa, KSTUFF_IDX_LOCK_POISON, 0);
            if((old & FPKG_P2_IDX_PARKED) && pa)
                __atomic_fetch_or((uint64_t*)__builtin_assume_aligned(DMEM + pa, 8), 0x4ull,
                                  __ATOMIC_SEQ_CST);
        }
    }
}

static uint64_t fpkg_p2_find_return_slot(const uint64_t* regs,
                                         const uint64_t* targets,
                                         int count, int* which);

/*
 * 14.22 cleanup_a53io_pkg_keys (fpkg_pfs_cleanup_keys, 0x80573dd0) puts the
 * ctx+0x3c/+0x38 indices, stores -1 only for puts that returned 0, then
 * wakes the a53io worker and sleeps on ctx with no timeout.  The worker
 * (0x80580e4f) exits, waking cleanup, only once ctx+0x38 == -1.  A53 rejects
 * the synthetic 0xfe/0xff with -40, so stock cleanup sleeps forever: the
 * unmount never returns and ShellCore's launch queue stays wedged.  The DR
 * build faked both puts; here cleanup's ctx-mutex lock right after the puts
 * (call returns at +0x19c) faults on a poison planted at ClearKey time and
 * the -1 stores are done there.
 */
enum {
    FPKG_P2_CLEANUP_CMAC_CALL_DELTA = 0x12b,
    FPKG_P2_CLEANUP_XTS_CALL_DELTA = 0x15b,
    FPKG_P2_CLEANUP_MTX_RETURN_DELTA = 0x19c,
    /* ClearKey saves its caller's rbx (pfs in ppr_pfs_unmount, which passes it to the 0x80dbeb30 tail-call wrapper) below r15/r14/r13/r12. */
    FPKG_P2_CLEAR_SAVED_RBX = -0x28,
    FPKG_P2_PFS_A53IO_CTX = 0x878,
    FPKG_P2_CTX_XTS_INDEX = 0x38,
    /* struct mtx at ctx+0x170: lock_object, then the owner word (4 = unowned). */
    FPKG_P2_CTX_MTX_WORD = 0x188,
    FPKG_P2_MTX_UNOWNED = 4,
};

enum {
    FPKG_P2_CLEANUP_FAIL_LAYOUT = 1 << 0,
    FPKG_P2_CLEANUP_FAIL_PFS = 1 << 1,
    FPKG_P2_CLEANUP_FAIL_CTX = 1 << 2,
    FPKG_P2_CLEANUP_FAIL_PA = 1 << 3,
    FPKG_P2_CLEANUP_FAIL_BUSY = 1 << 4,
    FPKG_P2_CLEANUP_FAIL_LOCKED = 1 << 5,
    /* Another thread took the ctx mutex first (poison restored, handshake left stock). */
    FPKG_P2_CLEANUP_FAIL_FOREIGN = 1 << 6,
    /* The unmounting thread took it outside cleanup's post-put lock. */
    FPKG_P2_CLEANUP_FAIL_FRAME = 1 << 7,
    FPKG_P2_CLEANUP_FAIL_INDICES = 1 << 8,
    /* The syscall ended without reaching cleanup. */
    FPKG_P2_CLEANUP_FAIL_UNUSED = 1 << 9,
};

static void fpkg_p2_cleanup_fail(uint64_t failure)
{
    __atomic_store_n(&shared_area.gp_probe.cleanup_last_failure, failure,
                     __ATOMIC_RELEASE);
    KLOGK(KLOGK_URGENT, "P2 cleanup fail 0x%lx", failure);
}

static uint64_t fpkg_p2_cleanup_mtx_return(void)
{
    const struct fpkg_firmware_profile* abi = get_fpkg_profile();
    // Both put call sites must match the 14.22 body the +0x19c return was read from.
    if(!fpkg_p2_lock_return() || !abi
    || abi->cleanup_cmac_call_delta != FPKG_P2_CLEANUP_CMAC_CALL_DELTA
    || abi->cleanup_xts_call_delta != FPKG_P2_CLEANUP_XTS_CALL_DELTA)
        return 0;
    return (uint64_t)fpkg_pfs_cleanup_keys + FPKG_P2_CLEANUP_MTX_RETURN_DELTA;
}

static int fpkg_p2_ctx_has_synthetic_indices(uint64_t ctx)
{
    uint32_t xts, cmac;
    return !copy_u32_from_kernel(&xts, ctx + FPKG_P2_CTX_XTS_INDEX)
        && !copy_u32_from_kernel(&cmac, ctx + FPKG_P2_IDX_CTX_CMAC_OUT)
        && xts == FPKG_P2_IDX_XTS_INDEX && cmac == FPKG_P2_IDX_CMAC_INDEX;
}

static int fpkg_p2_pair_synthetic_or_fake(uint32_t xts_handle,
                                          uint32_t cmac_handle);

static uint64_t fpkg_p2_cleanup_poison(size_t slot_idx)
{
    return KSTUFF_CLEANUP_MTX_POISON
         | (((uint64_t)slot_idx << KSTUFF_CLEANUP_MTX_POISON_SLOT_SHIFT)
            & KSTUFF_CLEANUP_MTX_POISON_SLOT_MASK);
}

static int fpkg_p2_poison_cleanup_mtx(uint64_t pa, uint64_t poison)
{
    if(!pa)
        return 0;
    uint64_t unowned = FPKG_P2_MTX_UNOWNED;
    return __atomic_compare_exchange_n((uint64_t*)__builtin_assume_aligned(DMEM + pa, 8),
                                       &unowned, poison, 0,
                                       __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST);
}

/*
 * Restores a poisoned ctx->mtx owner word back to MTX_UNOWNED (4), masking out
 * FreeBSD mutex flag bits (MTX_RECURSED/MTX_CONTESTED in bits 0..2) so a
 * contested poison word (0xdeb1...02) is never left stuck in the mutex.
 */
static int fpkg_p2_restore_cleanup_mtx(uint64_t pa, uint64_t poison)
{
    if(!pa)
        return 0;
    uint64_t* word = (uint64_t*)__builtin_assume_aligned(DMEM + pa, 8);
    uint64_t old = __atomic_load_n(word, __ATOMIC_ACQUIRE);
    while((old & ~0x7ull) == poison)
    {
        if(__atomic_compare_exchange_n(word, &old, FPKG_P2_MTX_UNOWNED, 0,
                                       __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST))
            return 1;
    }
    return 0;
}

static void fpkg_p2_rearm_cleanup(void)
{
    if(!__atomic_load_n(&shared_area.gp_probe.cleanup_armed, __ATOMIC_ACQUIRE))
        return;
    const uint64_t now = uelf_rdtsc();
    for(size_t i = 0; i < SHARED_FPKG_SCOPE_SLOTS; i++)
    {
        struct kstuff_fpkg_scope* scope = &shared_area.fpkg_scopes[i];
        uint64_t pa = __atomic_load_n(&scope->p2_cleanup_pa, __ATOMIC_ACQUIRE);
        if(!pa)
            continue;
        uint64_t restored = __atomic_load_n(&scope->p2_cleanup_restore_tsc,
                                            __ATOMIC_RELAXED);
        if(restored && (now <= restored || now - restored < FPKG_P2_RESTORE_COOLDOWN))
            continue;
        if(__atomic_load_n(&scope->p2_cleanup_pa, __ATOMIC_ACQUIRE) != pa)
            continue;
        const uint64_t poison = fpkg_p2_cleanup_poison(i);
        // If the scope disarmed concurrently after we loaded pa, undo our stray poison immediately.
        if(fpkg_p2_poison_cleanup_mtx(pa, poison)
        && __atomic_load_n(&scope->p2_cleanup_pa, __ATOMIC_ACQUIRE) != pa)
            fpkg_p2_restore_cleanup_mtx(pa, poison);
    }
}

static int fpkg_p2_disarm_cleanup_slot(struct kstuff_fpkg_scope* scope)
{
    if(!scope)
        return 0;
    const size_t slot_idx = (size_t)(scope - shared_area.fpkg_scopes);
    if(slot_idx >= SHARED_FPKG_SCOPE_SLOTS)
        return 0;
    uint64_t pa = __atomic_exchange_n(&scope->p2_cleanup_pa, 0, __ATOMIC_ACQ_REL);
    if(!pa)
        return 0;
    fpkg_p2_restore_cleanup_mtx(pa, fpkg_p2_cleanup_poison(slot_idx));
    __atomic_store_n(&scope->p2_cleanup_ctx, 0, __ATOMIC_RELEASE);
    __atomic_store_n(&scope->p2_cleanup_restore_tsc, 0, __ATOMIC_RELEASE);
    __atomic_fetch_sub(&shared_area.gp_probe.cleanup_armed, 1, __ATOMIC_ACQ_REL);
    return 1;
}

static uint64_t fpkg_p2_arm_cleanup_ctx(struct kstuff_fpkg_scope* scope,
                                        uint64_t ctx, uint64_t td,
                                        int from_mount)
{
    (void)td;
    if(!scope || !fpkg_p2_cleanup_mtx_return())
        return FPKG_P2_CLEANUP_FAIL_LAYOUT;
    const size_t slot_idx = (size_t)(scope - shared_area.fpkg_scopes);
    if(slot_idx >= SHARED_FPKG_SCOPE_SLOTS)
        return FPKG_P2_CLEANUP_FAIL_LAYOUT;
    if(!is_kernel_pointer(ctx))
        return FPKG_P2_CLEANUP_FAIL_CTX;
    if(!from_mount && !fpkg_p2_ctx_has_synthetic_indices(ctx))
        return FPKG_P2_CLEANUP_FAIL_CTX;
    uint64_t pa, limit;
    if(!virt2phys(ctx + FPKG_P2_CTX_MTX_WORD, &pa, &limit) || limit - pa < 8)
        return FPKG_P2_CLEANUP_FAIL_PA;
    const uint64_t poison = fpkg_p2_cleanup_poison(slot_idx);
    uint64_t existing = __atomic_load_n(&scope->p2_cleanup_pa, __ATOMIC_ACQUIRE);
    if(existing == pa)
    {
        if(!from_mount)
        {
            __atomic_fetch_and(&scope->p2_armed, ~(uint64_t)FPKG_P2_CLEANUP_MOUNT,
                               __ATOMIC_ACQ_REL);
            __atomic_fetch_add(&shared_area.gp_probe.cleanup_planted, 1,
                               __ATOMIC_RELAXED);
        }
        (void)fpkg_p2_poison_cleanup_mtx(pa, poison);
        return 0;
    }
    if(existing)
        return FPKG_P2_CLEANUP_FAIL_BUSY;
    __atomic_store_n(&scope->p2_cleanup_ctx, ctx, __ATOMIC_RELEASE);
    __atomic_store_n(&scope->p2_cleanup_restore_tsc, 0, __ATOMIC_RELEASE);
    if(from_mount)
        __atomic_fetch_or(&scope->p2_armed, FPKG_P2_CLEANUP_MOUNT, __ATOMIC_ACQ_REL);
    else
        __atomic_fetch_and(&scope->p2_armed, ~(uint64_t)FPKG_P2_CLEANUP_MOUNT,
                           __ATOMIC_ACQ_REL);
    __atomic_fetch_add(&shared_area.gp_probe.cleanup_armed, 1, __ATOMIC_ACQ_REL);
    uint64_t expected = 0;
    if(!__atomic_compare_exchange_n(&scope->p2_cleanup_pa, &expected, pa, 0,
                                    __ATOMIC_SEQ_CST, __ATOMIC_ACQUIRE))
    {
        __atomic_fetch_sub(&shared_area.gp_probe.cleanup_armed, 1,
                           __ATOMIC_ACQ_REL);
        return FPKG_P2_CLEANUP_FAIL_BUSY;
    }
    // If ctx->mtx is momentarily held (e.g. by the ScePfs worker), keep the slot armed so fpkg_p2_rearm() poisons it once unlocked.
    int poisoned = fpkg_p2_poison_cleanup_mtx(pa, poison);
    (void)poisoned;
    if(!from_mount)
    {
        __atomic_fetch_add(&shared_area.gp_probe.cleanup_planted, 1,
                           __ATOMIC_RELAXED);
        KLOGK(KLOGK_ROUTINE, "P2 cleanup planted td=%lx slot=%lu imm=%d",
              td, (unsigned long)slot_idx, poisoned);
    }
    else
    {
        KLOGK(KLOGK_ROUTINE, "P2 cleanup mount-armed td=%lx slot=%lu imm=%d",
              td, (unsigned long)slot_idx, poisoned);
    }
    return 0;
}

/* Called at the emulated ClearKey (same syscall, before cleanup); regs are ClearKey's frame. */
static uint64_t fpkg_p2_plant_cleanup(struct kstuff_fpkg_scope* scope,
                                      const uint64_t* regs, uint64_t td)
{
    if(scope && (__atomic_load_n(&scope->p2_armed, __ATOMIC_ACQUIRE)
                 & FPKG_P2_CLEANUP_DONE))
        return 0;
    if(!fpkg_p2_cleanup_mtx_return())
        return FPKG_P2_CLEANUP_FAIL_LAYOUT;
    uint64_t pfs, ctx, owner;
    uint32_t xts_handle, cmac_handle;
    if(kpeek64_checked(regs[RBP] + FPKG_P2_CLEAR_SAVED_RBX, &pfs)
    || !is_kernel_pointer(pfs)
    || copy_u32_from_kernel(&xts_handle, pfs + FPKG_P2_IDX_PFS_XTS_HANDLE)
    || copy_u32_from_kernel(&cmac_handle, pfs + FPKG_P2_IDX_PFS_CMAC_HANDLE)
    || !fpkg_p2_pair_synthetic_or_fake(xts_handle, cmac_handle))
        return FPKG_P2_CLEANUP_FAIL_PFS;
    // ctx+0x20 holds its pfs until cleanup starts, which pins the 0x878 offset on this firmware.
    if(kpeek64_checked(pfs + FPKG_P2_PFS_A53IO_CTX, &ctx)
    || !is_kernel_pointer(ctx)
    || kpeek64_checked(ctx + FPKG_P2_IDX_CTX_PFS, &owner) || owner != pfs)
        return FPKG_P2_CLEANUP_FAIL_CTX;
    return fpkg_p2_arm_cleanup_ctx(scope, ctx, td, 0);
}

int fpkg_p2_handle_cleanup_gp(uint64_t* regs, int reg)
{
    uint64_t td;
    if(copy_current_thread_from_pcpu_cached(&td))
        return 0;
    const size_t slot_idx = (size_t)((regs[reg] & KSTUFF_CLEANUP_MTX_POISON_SLOT_MASK)
                                     >> KSTUFF_CLEANUP_MTX_POISON_SLOT_SHIFT);
    if(slot_idx >= SHARED_FPKG_SCOPE_SLOTS)
        return 0;
    struct kstuff_fpkg_scope* scope = &shared_area.fpkg_scopes[slot_idx];
    const uint64_t poison = fpkg_p2_cleanup_poison(slot_idx);
    uint64_t pa = __atomic_load_n(&scope->p2_cleanup_pa, __ATOMIC_ACQUIRE);
    // A second fault of the same acquisition (another register still held the poison) finds the state already consumed.
    if(pa)
    {
        const uint64_t target = fpkg_p2_cleanup_mtx_return();
        const uint64_t owner_td = __atomic_load_n(&scope->td, __ATOMIC_ACQUIRE);
        int which;
        if(td == owner_td && target && fpkg_p2_find_return_slot(regs, &target, 1, &which))
        {
            uint64_t failure = 0;
            uint64_t ctx = __atomic_load_n(&scope->p2_cleanup_ctx,
                                           __ATOMIC_ACQUIRE);
            // The CMAC store is cosmetic; XTS == -1 is what lets the worker exit and wake cleanup.
            if(!fpkg_p2_ctx_has_synthetic_indices(ctx)
            || copy_u32_to_kernel(ctx + FPKG_P2_IDX_CTX_CMAC_OUT, UINT32_MAX)
            || copy_u32_to_kernel(ctx + FPKG_P2_CTX_XTS_INDEX, UINT32_MAX))
                failure = FPKG_P2_CLEANUP_FAIL_INDICES;
            else
            {
                if(__atomic_load_n(&scope->p2_armed, __ATOMIC_ACQUIRE)
                   & FPKG_P2_CLEANUP_MOUNT)
                    __atomic_fetch_add(&shared_area.gp_probe.cleanup_planted, 1,
                                       __ATOMIC_RELAXED);
                __atomic_fetch_or(&scope->p2_armed, FPKG_P2_CLEANUP_DONE,
                                  __ATOMIC_ACQ_REL);
                __atomic_fetch_add(&shared_area.gp_probe.cleanup_emulated, 1,
                                   __ATOMIC_RELAXED);
                KLOGK(KLOGK_ROUTINE, "P2 cleanup emulated td=%lx slot=%lu",
                      td, (unsigned long)slot_idx);
                observe_current_syscall_emulated();
            }
            if(failure)
                fpkg_p2_cleanup_fail(failure);
            if(!fpkg_p2_disarm_cleanup_slot(scope))
                fpkg_p2_restore_cleanup_mtx(pa, poison);
        }
        else
        {
            // Foreign thread (e.g. ScePfs worker) or non-cleanup lock inside mountppfs:
            // let it acquire ctx->mtx cleanly and keep the slot armed for fpkg_p2_rearm().
            __atomic_store_n(&scope->p2_cleanup_restore_tsc, uelf_rdtsc(),
                             __ATOMIC_RELEASE);
            fpkg_p2_restore_cleanup_mtx(pa, poison);
        }
    }
    // Same as the sx probes: the owner-state read now sees our running thread and the re-read sees the free word.
    regs[reg] = td;
    return 1;
}

/* Undoes a cleanup plant that never fired; the masked-poison CAS cannot touch a recycled ctx. */
static void fpkg_p2_drop_cleanup(struct kstuff_fpkg_scope* scope)
{
    if(!scope)
        return;
    const int was_mount = (__atomic_load_n(&scope->p2_armed, __ATOMIC_ACQUIRE)
                           & FPKG_P2_CLEANUP_MOUNT) != 0;
    if(fpkg_p2_disarm_cleanup_slot(scope) && !was_mount)
        fpkg_p2_cleanup_fail(FPKG_P2_CLEANUP_FAIL_UNUSED);
}

static void fpkg_p2_release_scope(struct kstuff_fpkg_scope* scope)
{
    fpkg_p2_drop_cleanup(scope);
    fpkg_p2_disarm_scope(scope, FPKG_P2_SCOPE_ALL);
}

/* Ends a syscall's use of its scope: a temporary one goes away, a wrapper's stays until ShellCore leaves it. */
static void fpkg_p2_finish_syscall(struct kstuff_fpkg_scope* scope)
{
    if(!scope)
        return;
    fpkg_p2_release_scope(scope);
    if(fpkg_p2_scope_is_temp(scope))
        (void)leave_fpkg_scope(__atomic_load_n(&scope->td, __ATOMIC_ACQUIRE),
                               __atomic_load_n(&scope->state, __ATOMIC_ACQUIRE) & FPKG_SCOPE_KIND_MASK);
}

void fpkg_p2_syscall_exit(uint64_t flags)
{
    struct kstuff_fpkg_scope* scope = fpkg_p2_current_scope();
    __atomic_fetch_add(&shared_area.gp_probe.exit_hooks, 1, __ATOMIC_RELAXED);
    if(!fpkg_p2_scope_is_temp(scope))
        KLOGK(KLOGK_ROUTINE, "P2 exit flags=0x%lx", flags);
    if(flags & SYSCALL_EXIT_FPKG_P2_DISARM)
        fpkg_p2_finish_syscall(scope);
    if(flags & SYSCALL_EXIT_FPKG_P2_RESERVE)
        fpkg_p2_reserve_indices();
}

/* Returns the first rbp-chain return slot whose value is one of targets[], or 0. */
static uint64_t fpkg_p2_find_return_slot(const uint64_t* regs,
                                         const uint64_t* targets,
                                         int count, int* which)
{
    uint64_t frame = regs[RBP];
    for(int i = 0; i < FPKG_P2_MAX_FRAMES; i++)
    {
        if(frame < regs[RSP] || frame - regs[RSP] > FPKG_P2_MAX_STACK_SPAN)
            return 0;
        uint64_t ret, next;
        if(kpeek64_checked(frame + 8, &ret))
            return 0;
        for(int j = 0; j < count; j++)
        {
            if(targets[j] && ret == targets[j])
            {
                *which = j;
                return frame + 8;
            }
        }
        if(kpeek64_checked(frame, &next) || next <= frame)
            return 0;
        frame = next;
    }
    return 0;
}

static int fpkg_p2_plant_tag(struct kstuff_fpkg_scope* scope, uint64_t slot,
                             uint64_t tag)
{
    uint64_t expected = 0;
    if(!__atomic_compare_exchange_n(&scope->p2_slot, &expected, slot, 0,
                                    __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
        return 0;
    if(copy_u64_to_kernel(slot, tag))
    {
        __atomic_store_n(&scope->p2_slot, 0, __ATOMIC_RELEASE);
        return 0;
    }
    __atomic_fetch_add(&shared_area.gp_probe.p2_pending, 1, __ATOMIC_ACQ_REL);
    __atomic_fetch_add(&shared_area.gp_probe.p2_hijacks, 1, __ATOMIC_RELAXED);
    KLOGK(KLOGK_ROUTINE, "P2 hijack tag=0x%lx slot=%lx td=%lx", tag, slot,
          __atomic_load_n(&scope->td, __ATOMIC_RELAXED));
    return 1;
}

static int fpkg_p2_hijack_lock_return(const uint64_t* regs, uint64_t td)
{
    if(!__atomic_load_n(&shared_area.gp_probe.armed, __ATOMIC_ACQUIRE))
        return 0;
    uint64_t kind = fpkg_scope_for_thread(td) & FPKG_SCOPE_KIND_MASK;
    uint64_t targets[2] = { 0, 0 };
    uint64_t tags[2] = { 0, 0 };
    if(kind == KSTUFF_FPKG_SCOPE_GAME_MOUNT)
    {
        targets[0] = fpkg_p2_super_lock_return();
        tags[0] = KSTUFF_FPKG_P2_SUPER_TAG;
    }
    else if(kind == KSTUFF_FPKG_SCOPE_FPKG_MOUNT
    && current_fpkg_plaintext_session_pending())
    {
        targets[0] = fpkg_p2_lock_return();
        tags[0] = KSTUFF_FPKG_P2_TAG;
    }
#if KSTUFF_DIAG_RETAIL_PROBE
    else if(kind == KSTUFF_FPKG_SCOPE_FPKG_MOUNT)
    {
        targets[0] = fpkg_p2_lock_return();
        tags[0] = KSTUFF_FPKG_P2_TAG;
    }
#endif
    // A failed nmount rolls back through ClearKey inside the mount syscall; unmount also clears the pair.
    if(kind == KSTUFF_FPKG_SCOPE_FPKG_MOUNT
    || kind == KSTUFF_FPKG_SCOPE_GAME_MOUNT
    || kind == KSTUFF_FPKG_SCOPE_FPKG_UNMOUNT
    || kind == KSTUFF_FPKG_SCOPE_GAME_UNMOUNT)
    {
        targets[1] = fpkg_p2_clear_lock_return();
        tags[1] = KSTUFF_FPKG_P2_CLEAR_TAG;
    }
    if(!targets[0] && !targets[1])
        return 0;
    struct kstuff_fpkg_scope* scope = fpkg_p2_scope_slot(td);
    if(!scope)
        return 0;
    // Every frame up to verifyImage/verifySuperBlock/ClearKey pushes rbp (14.22 sx_xlock 0x80e78f30 included), so the return slot is on the rbp chain.
    int which;
    uint64_t slot = fpkg_p2_find_return_slot(regs, targets, 2, &which);
    return slot && tags[which]
        && fpkg_p2_plant_tag(scope, slot, tags[which]);
}

/*
 * 14.22 get_xts_index/get_cmac_index call the "kms" allocator first, whose
 * sx_xlock frame chain is sx_xlock -> allocator -> getter -> caller.  The
 * getter's return slot is tagged whatever handle it looks up; the FC/FD check
 * runs at the return, where the caller's registers are verified state.
 */
static int fpkg_p2_hijack_idx_return(const uint64_t* regs, uint64_t td,
                                     int* last)
{
    *last = 0;
    if(!__atomic_load_n(&shared_area.gp_probe.idx_armed, __ATOMIC_ACQUIRE)
    || (fpkg_scope_for_thread(td) & FPKG_SCOPE_KIND_MASK)
                                      != KSTUFF_FPKG_SCOPE_FPKG_MOUNT
    || !current_fpkg_plaintext_session_active(NULL))
        return 0;
    struct kstuff_fpkg_scope* scope = fpkg_p2_scope_slot(td);
    if(!scope)
        return 0;
    const uint64_t targets[2] = { fpkg_p2_idx_return(0), fpkg_p2_idx_return(1) };
    int which;
    uint64_t slot = fpkg_p2_find_return_slot(regs, targets, 2, &which);
    if(!slot || !fpkg_p2_plant_tag(scope, slot, KSTUFF_FPKG_P2_IDX_TAG
                                   | (which ? FPKG_P2_IDX_CMAC
                                            : FPKG_P2_IDX_XTS)))
        return 0;
    // The other getter is already emulated, so "kms" has no more hooks in this nmount.
    const uint64_t other = which ? FPKG_P2_IDX_DONE_XTS : FPKG_P2_IDX_DONE_CMAC;
    *last = (__atomic_load_n(&scope->p2_armed, __ATOMIC_ACQUIRE) & other) != 0;
    return 1;
}

int fpkg_p2_handle_idx_lock_gp(uint64_t* regs, int reg)
{
    uint64_t td;
    if(copy_current_thread_from_pcpu_cached(&td))
        return 0;
    if(regs[reg] == KSTUFF_IDX_LOCK_POISON)
    {
        uint64_t pa = __atomic_load_n(&shared_area.gp_probe.idx_lock_word_pa,
                                      __ATOMIC_ACQUIRE);
        if(!pa)
            return 0;
        const int foreign = !(fpkg_p2_scope_armed(td) & FPKG_P2_LOCK_IDX);
        if(foreign)
            __atomic_fetch_add(&shared_area.gp_probe.idx_foreign, 1,
                               __ATOMIC_RELAXED);
        KLOGK(KLOGK_ROUTINE, "P2 gp kms td=%lx foreign=%d", td, foreign);
        // The frame is intact until we resume, so the hijack can precede the restore.
        int last = 0;
        const int hijacked = fpkg_p2_hijack_idx_return(regs, td, &last);
        if(!hijacked && foreign
        && __atomic_load_n(&shared_area.gp_probe.idx_armed, __ATOMIC_ACQUIRE))
        {
            const uint64_t idx_lock = __atomic_load_n(
                &shared_area.gp_probe.idx_lock, __ATOMIC_ACQUIRE);
            if(fpkg_p2_in_sx_xlock(regs, idx_lock, td))
            {
                const uint64_t fake = fpkg_p2_fake_owner();
                // A foreign kms acquirer must not consume the poison the FPKG getters still need.
                // Park it on kms before sleeping: both owner reads must see the non-running fake owner,
                // so the second read under the sleepq chain lock (rcx) also sends sx_xlock to sleep
                // after flagging the poisoned word, whose waiter bit survives an abort/disarm.
                if((reg == R13 || reg == RCX) && fake)
                {
                    regs[reg] = fake;
                    __atomic_fetch_add(&shared_area.gp_probe.idx_gp_hits, 1,
                                       __ATOMIC_RELAXED);
                    KLOGK(KLOGK_ROUTINE, "P2 park kms td=%lx reg=%s", td,
                          reg == RCX ? "rcx" : "r13");
                    return 1;
                }
            }
        }
        if(hijacked)
        {
            struct kstuff_fpkg_scope* scope = fpkg_p2_scope_slot(td);
            if(!last)
            {
                // Keep parked kms waiters asleep past the first getter: strip their flag now and
                // reattach it on the last getter, once both getter poisons have been serviced.
                if(fpkg_p2_open_kms(pa, 0, 0) && scope)
                    __atomic_fetch_or(&scope->p2_armed, FPKG_P2_IDX_PARKED,
                                      __ATOMIC_ACQ_REL);
            }
            else
            {
                uint64_t parked = scope ? (__atomic_fetch_and(&scope->p2_armed,
                                                              ~(uint64_t)FPKG_P2_IDX_PARKED,
                                                              __ATOMIC_ACQ_REL)
                                           & FPKG_P2_IDX_PARKED)
                                        : 0;
                fpkg_p2_open_kms(pa, 1, parked ? 0x4 : 0);
                if(scope)
                    fpkg_p2_disarm_scope(scope, FPKG_P2_LOCK_IDX);
            }
        }
        else
        {
            fpkg_p2_restore_sx(pa, KSTUFF_IDX_LOCK_POISON, 0);
            // Only a foreign spinner needs the cooldown; after the FPKG thread's own extra kms acquire it hid the poison from the cmac getter.
            if(foreign)
                fpkg_p2_note_restore(1);
        }
        __atomic_fetch_add(&shared_area.gp_probe.idx_gp_hits, 1,
                           __ATOMIC_RELAXED);
    }
    // Spinning on our own (running) thread keeps the owner-state read valid; a HELD word stays until UELF releases it.
    regs[reg] = td;
    return 1;
}

void fpkg_p2_handle_sbl_gp(const uint64_t* regs, uint64_t td, uint64_t pa)
{
    __atomic_fetch_add(&shared_area.gp_probe.sbl_gp_hits, 1, __ATOMIC_RELAXED);
    const int foreign = !(fpkg_p2_scope_armed(td) & FPKG_P2_LOCK_SBL);
    if(foreign)
        __atomic_fetch_add(&shared_area.gp_probe.sbl_foreign, 1,
                           __ATOMIC_RELAXED);
    KLOGK(KLOGK_ROUTINE, "P2 gp sbl td=%lx foreign=%d unscoped=%d", td, foreign,
          fpkg_p2_scope_is_temp(fpkg_p2_scope_slot(td)) != 0);
    // The frame is intact until we resume, so the hijack can precede the restore.
    fpkg_p2_hijack_lock_return(regs, td);
    fpkg_p2_restore_sx(pa, KSTUFF_GP_PROBE_POISON, 0);
    if(foreign)
        fpkg_p2_note_restore(0);
}

static int fpkg_p2_zero_kernel(uint64_t dst, uint64_t size)
{
    static const uint8_t zeros[0x200];
    while(size)
    {
        uint64_t chunk = size < sizeof(zeros) ? size : sizeof(zeros);
        if(copy_to_kernel(dst, zeros, chunk))
            return EFAULT;
        dst += chunk;
        size -= chunk;
    }
    return 0;
}

/*
 * State at verifyImage's sx_xlock return (14.22 0x8048ec8e): the thread owns
 * SblPfs:sx, [rbp-0x138] == -1 and [rbp-0x140]/[rbp-0x148] == 0 so the stock
 * tail frees nothing, r14 = FIH buffer (r8 arg), ebx = its size (*r9),
 * [rbp+0x10] = superblock buffer, r13d = its capacity (*[rbp+0x18]),
 * r15 = output buffer (rdx arg).  The DR-era mailbox emulation wrote the
 * same data to the physical images of r14 and [rbp+0x10] (req[6]/req[7]).
 */
static uint64_t fpkg_p2_emulate_verify_image(uint64_t* regs)
{
    if(!__atomic_load_n(&shared_area.fpkg_plaintext_staging.ready,
                        __ATOMIC_ACQUIRE)
    || !current_fpkg_plaintext_session_pending())
        return FPKG_P2_FAIL_NOT_PENDING;

    const uint64_t frame = regs[RBP];
    const uint64_t fih = regs[R14];
    const uint64_t fih_size = (uint32_t)regs[RBX];
    const uint64_t sblock_capacity = (uint32_t)regs[R13];
    uint64_t sblock = 0;
    uint64_t failure = 0;
    if(!is_kernel_pointer(fih) || (fih & (FPKG_FIH_SIZE - 1)))
        failure |= FPKG_P2_FAIL_FIH_BUFFER;
    if(kpeek64_checked(frame + FPKG_P2_SBLOCK_ARG, &sblock)
    || !is_kernel_pointer(sblock) || (sblock & (FPKG_FIH_SIZE - 1)))
        failure |= FPKG_P2_FAIL_SBLOCK_BUFFER;
    if(!is_kernel_pointer(regs[R15]))
        failure |= FPKG_P2_FAIL_OUTPUT_BUFFER;
    if(fih_size != FPKG_FIH_SIZE)
        failure |= FPKG_P2_FAIL_FIH_SIZE;
    if(sblock_capacity != FPKG_SUPERBLOCK_CAPACITY)
        failure |= FPKG_P2_FAIL_SBLOCK_SIZE;
    if(!failure && fih < sblock + FPKG_SUPERBLOCK_CAPACITY
    && sblock < fih + FPKG_FIH_SIZE)
        failure |= FPKG_P2_FAIL_OVERLAP;
    if(failure)
        return failure;

    uint64_t latch_td = 0;
    if(!consume_current_fpkg_plaintext_latch(&latch_td))
        return FPKG_P2_FAIL_LATCH;
    struct kstuff_fpkg_plaintext_staging* staging =
        &shared_area.fpkg_plaintext_staging;
    if(__atomic_load_n(&staging->td, __ATOMIC_ACQUIRE) != latch_td
    || !__atomic_load_n(&staging->ready, __ATOMIC_ACQUIRE))
        return FPKG_P2_FAIL_STAGING;
    const int is_plaintext =
        !memcmp(staging->superblock + 0x370, fpkg_plaintext_seed_marker,
                sizeof(fpkg_plaintext_seed_marker));
    uint32_t xts_handle = FPKG_PFS_PLAINTEXT_XTS_HANDLE;
    uint32_t cmac_handle = FPKG_PFS_PLAINTEXT_CMAC_HANDLE;
    int fake_xts = -1;
    int fake_cmac = -1;
    if(!is_plaintext)
    {
        uint8_t content_id[48] = {0};
        const uint8_t* cnt = staging->cnt_header;
        size_t content_len = 0;
        while(content_len < sizeof(content_id) && cnt[0x40 + content_len])
            content_len++;
        if(content_len < 16 || content_len > sizeof(content_id)
        || memcmp(cnt, "\x7f" "CNT", 4))
        {
            KLOGK(KLOGK_URGENT, "P2 native cid invalid len=%lu cnt0=0x%lx",
                  (unsigned long)content_len, load_u64_unaligned(cnt));
            return FPKG_P2_FAIL_NATIVE_KEY;
        }
        memcpy(content_id, cnt + 0x40, content_len);
        char cid_text[49] = {0};
        memcpy(cid_text, content_id, content_len < 48 ? content_len : 48);
        uint8_t ek[32], sk[32];
        if(!pfs_derive_native_keys(content_id, staging->superblock + 0x370,
                                   ek, sk))
        {
            KLOGK(KLOGK_URGENT, "P2 native key derive failed cid=%s", cid_text);
            return FPKG_P2_FAIL_NATIVE_KEY;
        }
        (void)fpkg_next_handle_generation();
        fake_xts = register_fake_key(ek);
        if(fake_xts < 0)
            return FPKG_P2_FAIL_NATIVE_KEY;
        fake_cmac = register_fake_key(sk);
        if(fake_cmac < 0)
        {
            unregister_fake_key(fake_xts);
            return FPKG_P2_FAIL_NATIVE_KEY;
        }
        xts_handle = (uint32_t)IDX_TO_HANDLE(fake_xts);
        cmac_handle = (uint32_t)IDX_TO_HANDLE(fake_cmac);
    }
    if(!retain_current_fpkg_plaintext_key_pair(latch_td))
    {
        if(fake_xts >= 0)
            unregister_fake_key(fake_xts);
        if(fake_cmac >= 0)
            unregister_fake_key(fake_cmac);
        return FPKG_P2_FAIL_PAIR;
    }

    const uint16_t native_mode = FPKG_PFS_MODE_NATIVE_ENCRYPTED;
    const struct
    {
        uint32_t command;
        uint32_t status;
        uint32_t ekey;
        uint32_t skey;
        uint64_t fih_read_size;
        uint64_t sblock_read_size;
    } fake_resp = {
        .ekey = xts_handle,
        .skey = cmac_handle,
        .fih_read_size = fih_size,
        .sblock_read_size = FPKG_SUPERBLOCK_SIZE,
    };
    _Static_assert(sizeof(fake_resp) == 32,
                   "unexpected verifyImage response layout");
    // no_key_success publishes the upper dword as ekey (XTS) and the lower as skey (CMAC).
    const uint64_t packed_keys = ((uint64_t)xts_handle << 32) | cmac_handle;
    if(copy_to_kernel(fih, staging->fih, sizeof(staging->fih))
    || copy_to_kernel(sblock, staging->superblock, FPKG_SUPERBLOCK_SIZE)
    || fpkg_p2_zero_kernel(sblock + FPKG_SUPERBLOCK_SIZE,
                           FPKG_SUPERBLOCK_CAPACITY - FPKG_SUPERBLOCK_SIZE)
    || copy_to_kernel(sblock + 0x1c, &native_mode, sizeof(native_mode))
    || copy_to_kernel(frame + FPKG_P2_RESPONSE, &fake_resp, sizeof(fake_resp))
    || copy_u64_to_kernel(frame + FPKG_P2_PACKED_KEYS, packed_keys))
    {
        if(fake_xts >= 0)
            unregister_fake_key(fake_xts);
        if(fake_cmac >= 0)
            unregister_fake_key(fake_cmac);
        (void)rollback_current_fpkg_plaintext_key_pair(latch_td);
        return FPKG_P2_FAIL_COPY;
    }
    if(fake_xts >= 0)
    {
        record_current_fpkg_fake_pair(latch_td, xts_handle, cmac_handle);
        KLOGK(KLOGK_URGENT, "P2 verify native handles=0x%x/0x%x",
              xts_handle, cmac_handle);
    }
    release_fpkg_plaintext_staging(latch_td);
    // The stock tail from here unlocks SblPfs:sx, stores the handles, bswaps r15 and writes *r9 = fih_read_size.
    regs[RIP] = (uint64_t)fpkg_pfs_verify_image_no_key_success;
    METRIC_INC(verify_superblock_emulated);
    observe_current_syscall_emulated();
    return 0;
}

/*
 * State at the getter's return (stock code already ran: the allocator lent an
 * index, the A53 bind of FC/FD failed with -2 and the index was put back):
 * rbx = a53io ctx, r15 = [ctx+0x20] = pfs, rbp = caller frame.  Mirrors the
 * DR-era try_emulate_plaintext_key_index: FC -> 0xff at [rbp-0x24], FD -> 0xfe
 * at ctx+0x3c, rax = 0.
 */
static uint64_t fpkg_p2_emulate_key_index(uint64_t* regs, int cmac,
                                          struct kstuff_fpkg_scope* scope,
                                          uint64_t td)
{
    if(!current_fpkg_plaintext_session_active(NULL)
    || !has_fpkg_plaintext_key_pair())
        return FPKG_P2_IDX_FAIL_SESSION;
    const uint64_t ctx = regs[RBX];
    const uint64_t pfs = regs[R15];
    uint64_t ctx_pfs;
    uint32_t handle;
    if(!is_kernel_pointer(ctx) || !is_kernel_pointer(pfs)
    || regs[RBP] <= regs[RSP]
    || regs[RBP] - regs[RSP] > FPKG_P2_IDX_MAX_CALLER_FRAME
    || kpeek64_checked(ctx + FPKG_P2_IDX_CTX_PFS, &ctx_pfs) || ctx_pfs != pfs
    || copy_u32_from_kernel(&handle, pfs + (cmac ? FPKG_P2_IDX_PFS_CMAC_HANDLE
                                                 : FPKG_P2_IDX_PFS_XTS_HANDLE)))
        return FPKG_P2_IDX_FAIL_CALLER;
    const uint32_t expected_handle = cmac ? FPKG_PFS_PLAINTEXT_CMAC_HANDLE
                                          : FPKG_PFS_PLAINTEXT_XTS_HANDLE;
    if(handle != expected_handle)
    {
        uint8_t key[32];
        int key_idx = HANDLE_TO_IDX(handle);
        if(key_idx < 0 || !get_fake_key(key_idx, key))
            return FPKG_P2_IDX_FAIL_HANDLE;
    }
    // A native success means A53 bound the handle to a real allocated index; overwriting it would leak that index.
    if(!(uint32_t)regs[RAX])
        return FPKG_P2_IDX_FAIL_NATIVE_OK;
    if(copy_u32_to_kernel(cmac ? ctx + FPKG_P2_IDX_CTX_CMAC_OUT
                               : regs[RBP] + FPKG_P2_IDX_XTS_OUT,
                          cmac ? FPKG_P2_IDX_CMAC_INDEX
                               : FPKG_P2_IDX_XTS_INDEX))
        return FPKG_P2_IDX_FAIL_COPY;
    // Pre-arm cleanup on ctx->mtx for failed mountppfs() unwinds (EchoStretch#110),
    // which call cleanup_a53io_pkg_keys() before sceSblPfsClearKey(). Normal nmount
    // exit disarms this cleanly in fpkg_p2_release_scope().
    if(cmac)
        (void)fpkg_p2_arm_cleanup_ctx(scope, ctx, td, 1);
    regs[RAX] = 0;
    METRIC_INC(fpkg_plaintext_g6_applied);
    observe_current_syscall_emulated();
    return 0;
}

/*
 * State at sceSblPfsClearKey's sx_xlock return (14.22 0x80490088): the thread
 * owns SblPfs:sx, r14 = a1 = pfs+0x474 (XTS handle), r15 = a2 = pfs+0x478
 * (CMAC handle), both zero-extended (0x80dbeb30 tail-calls ClearKey), ebx = 0,
 * [rbp-0xb8] == -1 and rsp == rbp-0xc0.  The DR-era resume (14.22 0x804902eb)
 * reloads r12, skips the handle free, unlocks SblPfs:sx, checks the canary and
 * returns ebx, so nothing between the lock and the resume needs undoing.
 */
static int fpkg_p2_pair_is_legacy_fake(int xts_key, int cmac_key)
{
    if(xts_key < 0 || cmac_key < 0 || xts_key >= 63 || cmac_key >= 63
    || xts_key == cmac_key)
        return 0;
    const uint64_t bits = (1ull << xts_key) | (1ull << cmac_key);
    return (__atomic_load_n(&shared_area.gp_probe.legacy_fake_mask,
                            __ATOMIC_ACQUIRE) & bits) == bits;
}

static void fpkg_p2_mark_legacy_pair(int key1, int key2)
{
    if(key1 < 0 || key2 < 0 || key1 >= 63 || key2 >= 63)
        return;
    __atomic_fetch_or(&shared_area.gp_probe.legacy_fake_mask,
                      (1ull << key1) | (1ull << key2), __ATOMIC_ACQ_REL);
}

static void fpkg_p2_unmark_legacy_pair(int key1, int key2)
{
    if(key1 < 0 || key2 < 0 || key1 >= 63 || key2 >= 63)
        return;
    __atomic_fetch_and(&shared_area.gp_probe.legacy_fake_mask,
                       ~((1ull << key1) | (1ull << key2)),
                       __ATOMIC_ACQ_REL);
}

/*
 * GAME_MOUNT (PS4 fPKG) enters verifySuperBlock, which is the generic PFS
 * mount (SBL cmd 0x11) rather than the PPR verifyImage path.  Emulate its
 * SBL response at the SblPfs:sx lock return and resume at the mailbox-return
 * point so the stock success path registers the pair in the kernel trees.
 * ClearKey later removes those tree entries; this path therefore uses the
 * legacy fake-key cleanup below instead of the synthetic/native verifyImage
 * shortcut.
 */
static uint64_t fpkg_p2_emulate_verify_superblock(uint64_t* regs)
{
    const uint64_t rbp = regs[RBP];
    if(!is_kernel_pointer(rbp))
        return FPKG_P2_FAIL_SUPER_PTR;
    const uint64_t sblock = regs[R15];
    if(!is_kernel_pointer(sblock))
        return FPKG_P2_FAIL_SUPER_PTR;
    uint64_t sb_head[6];
    if(copy_from_kernel(sb_head, sblock, sizeof(sb_head)))
        return FPKG_P2_FAIL_SUPER_PTR;
    const int layout_ok = (sb_head[0] == 1 || sb_head[0] == 2)
                       && sb_head[1] > 0x01332a0a
                       && ((uint32_t)(sb_head[3] >> 32) & 0xffff)
                                              == FPKG_PFS_MODE_NATIVE_ENCRYPTED
                       && sb_head[4] == 0x10000;
    uint64_t super_arg = 0;
    uint64_t sb_size = 0;
    uint64_t cmd_arg = 0;
    if(!layout_ok
    || kpeek64_checked(rbp + 0x10, &super_arg) || super_arg != sblock
    || kpeek64_checked(rbp + 0x18, &sb_size)
    || sb_size != FPKG_SUPERBLOCK_SIZE
    || kpeek64_checked(rbp + 0x20, &cmd_arg)
    || (uint32_t)cmd_arg < 1 || (uint32_t)cmd_arg > 4)
        return FPKG_P2_FAIL_SUPER_LAYOUT;
    uint8_t crypt_seed[16];
    if(copy_from_kernel(crypt_seed, sblock + 0x370, sizeof(crypt_seed)))
        return FPKG_P2_FAIL_SUPER_SEED;
    uint8_t eekpfs[256];
    uint8_t ek[32] = {0}, sk[32] = {0};
    if(!is_kernel_pointer(regs[R13])
    || copy_from_kernel(eekpfs, regs[R13], sizeof(eekpfs))
    || !pfs_derive_fake_keys(eekpfs, crypt_seed, ek, sk))
        return FPKG_P2_FAIL_SUPER_DERIVE;
    (void)fpkg_next_handle_generation();
    int key1 = register_fake_key(ek);
    if(key1 < 0)
        return FPKG_P2_FAIL_SUPER_KEYS;
    int key2 = register_fake_key(sk);
    if(key2 < 0)
    {
        (void)unregister_fake_key(key1);
        return FPKG_P2_FAIL_SUPER_KEYS;
    }
    fpkg_p2_mark_legacy_pair(key1, key2);
    KLOGK(KLOGK_ROUTINE, "P2 super sb0=%lx ver=%lx mode=%x cmd=%lx keys=%d/%d",
          sb_head[0], sb_head[1],
          (unsigned)(((uint32_t)(sb_head[3] >> 32)) & 0xffff),
          (unsigned long)(uint32_t)cmd_arg, key1, key2);
    uint8_t request[0x80];
    memset(request, 0, sizeof(request));
    uint32_t* response = (uint32_t*)request;
    response[2] = IDX_TO_HANDLE(key1);
    response[3] = IDX_TO_HANDLE(key2);
    if(copy_to_kernel(rbp - 0x130, request, sizeof(request))
    || copy_u64_to_kernel(rbp - 0x168, ~0ull)
    || copy_u64_to_kernel(rbp - 0x170, 0)
    || copy_u64_to_kernel(rbp - 0x178, 0)
    || copy_u64_to_kernel(rbp - 0x180, 0))
    {
        fpkg_p2_unmark_legacy_pair(key1, key2);
        (void)unregister_fake_key(key2);
        (void)unregister_fake_key(key1);
        return FPKG_P2_FAIL_SUPER_COPY;
    }
    regs[RAX] = 0;
    regs[RIP] = (uint64_t)sceSblServiceMailbox_lr_verifySuperBlock;
    return 0;
}

static uint64_t fpkg_p2_hook_clear_return(const uint64_t* regs,
                                          struct kstuff_fpkg_scope* scope)
{
    const uint64_t slot = regs[RBP] + 8;
    uint64_t ret;
    if(!is_kernel_pointer(regs[RBP])
    || kpeek64_checked(slot, &ret) || !is_kernel_pointer(ret))
        return FPKG_P2_FAIL_CLEAR_RETURN;
    // The tag can fault as soon as it is planted, so the state it needs goes first.
    __atomic_store_n(&scope->p2_clear_pair,
                     ((uint64_t)(uint32_t)regs[R14] << 32)
                   | (uint32_t)regs[R15],
                     __ATOMIC_RELAXED);
    __atomic_store_n(&scope->p2_clear_return, ret, __ATOMIC_RELEASE);
    if(!fpkg_p2_plant_tag(scope, slot, KSTUFF_FPKG_P2_CLEAR_RET_TAG))
    {
        __atomic_store_n(&scope->p2_clear_pair, 0, __ATOMIC_RELAXED);
        __atomic_store_n(&scope->p2_clear_return, 0, __ATOMIC_RELEASE);
        return FPKG_P2_FAIL_CLEAR_RETURN;
    }
    return 0;
}

/* Stock ClearKey has dropped the pair and SblPfs:sx, so both kernel trees are clean and the handles are reusable. */
static uint64_t fpkg_p2_finish_clear_key(uint64_t* regs,
                                         struct kstuff_fpkg_scope* scope)
{
    const uint64_t pair = __atomic_load_n(&scope->p2_clear_pair,
                                          __ATOMIC_RELAXED);
    const uint32_t xts_handle = (uint32_t)(pair >> 32);
    const uint32_t cmac_handle = (uint32_t)pair;
    const int xts_key = HANDLE_TO_IDX(xts_handle);
    const int cmac_key = HANDLE_TO_IDX(cmac_handle);
    KLOGK(KLOGK_ROUTINE, "P2 clear fake pair=%lx stock rc=0x%lx ret=%lx",
          pair, regs[RAX], regs[RIP]);
    fpkg_p2_unmark_legacy_pair(xts_key, cmac_key);
    int released = 0;
    if(xts_key >= 0)
        released = unregister_fake_key(xts_key);
    if(cmac_key >= 0)
        released &= unregister_fake_key(cmac_key);
    __atomic_store_n(&scope->p2_clear_pair, 0, __ATOMIC_RELAXED);
    __atomic_store_n(&scope->p2_clear_return, 0, __ATOMIC_RELEASE);
    regs[RAX] = 0;
    METRIC_INC(clear_key_emulated);
    observe_current_syscall_emulated();
    __atomic_fetch_add(&shared_area.p2_clear.emulated, 1, __ATOMIC_RELAXED);
    return released ? 0 : FPKG_P2_FAIL_CLEAR_UNTRACKED;
}

static int fpkg_p2_pair_synthetic_or_fake(uint32_t xts_handle,
                                          uint32_t cmac_handle)
{
    if(xts_handle == FPKG_PFS_PLAINTEXT_XTS_HANDLE
    && cmac_handle == FPKG_PFS_PLAINTEXT_CMAC_HANDLE)
        return 1;
    int xts_key = HANDLE_TO_IDX(xts_handle);
    int cmac_key = HANDLE_TO_IDX(cmac_handle);
    return xts_key >= 0 && cmac_key >= 0 && xts_key != cmac_key;
}

static uint64_t fpkg_p2_emulate_clear_key(uint64_t* regs,
                                          struct kstuff_fpkg_scope* scope,
                                          uint64_t td)
{
    // Synthetic/native-debug pairs are absent from the kernel mount-key and
    // pair trees and are finished here.  Pairs created by verifySuperBlock
    // are present in both trees, so stock ClearKey must run and only its
    // return value is replaced.
    const uint32_t xts_handle = (uint32_t)regs[R14];
    const uint32_t cmac_handle = (uint32_t)regs[R15];
    if(!fpkg_p2_pair_synthetic_or_fake(xts_handle, cmac_handle))
    {
        __atomic_fetch_add(&shared_area.p2_clear.stock, 1, __ATOMIC_RELAXED);
        KLOGK(KLOGK_ROUTINE, "P2 clear stock td=%lx", td);
        return 0;
    }
    const int is_plaintext = xts_handle == FPKG_PFS_PLAINTEXT_XTS_HANDLE
                          && cmac_handle == FPKG_PFS_PLAINTEXT_CMAC_HANDLE;
    const int xts_key_idx = HANDLE_TO_IDX(xts_handle);
    const int cmac_key_idx = HANDLE_TO_IDX(cmac_handle);
    const int legacy_fake = !is_plaintext
                         && fpkg_p2_pair_is_legacy_fake(xts_key_idx,
                                                        cmac_key_idx);
    if(!is_plaintext)
    {
        uint8_t xts_key[32], cmac_key[32];
        if(xts_key_idx < 0 || cmac_key_idx < 0
        || xts_key_idx == cmac_key_idx
        || !get_fake_key(xts_key_idx, xts_key)
        || !get_fake_key(cmac_key_idx, cmac_key))
        {
            __atomic_fetch_add(&shared_area.p2_clear.stock, 1, __ATOMIC_RELAXED);
            KLOGK(KLOGK_ROUTINE, "P2 clear stock handle td=%lx", td);
            return 0;
        }
    }
    const struct fpkg_firmware_profile* abi = get_fpkg_profile();
    uint64_t handle;
    if(!abi || regs[RBP] - regs[RSP] != FPKG_P2_CLEAR_FRAME
    || kpeek64_checked(regs[RBP] + FPKG_P2_CLEAR_HANDLE, &handle)
    || handle != UINT64_MAX)
        return FPKG_P2_FAIL_CLEAR_FRAME;
    if(legacy_fake)
    {
        uint64_t hook_failure = fpkg_p2_hook_clear_return(regs, scope);
        KLOGK(KLOGK_ROUTINE, "P2 clear legacy td=%lx pair=0x%x/0x%x hook=%s",
              td, xts_handle, cmac_handle,
              hook_failure ? "failed" : "armed");
        return hook_failure;
    }
    uint64_t failure = 0;
    if(!is_plaintext)
    {
        unregister_fake_handle(xts_handle);
        unregister_fake_handle(cmac_handle);
    }
    // FD/FC (and native-debug fake handles) are never in the tree, so -2 would fail the unmount forever even after the count was lost (e.g. kstuff reloaded).
    if(release_fpkg_plaintext_key_pair(NULL, NULL))
        forget_current_fpkg_plaintext_key_pair();
    else
        failure = FPKG_P2_FAIL_CLEAR_UNTRACKED;
    regs[abi->clear_result_reg] = 0;
    regs[RIP] = (uint64_t)fpkg_pfs_clear_key_missing + abi->clear_resume_delta;
    METRIC_INC(clear_key_emulated);
    observe_current_syscall_emulated();
    __atomic_fetch_add(&shared_area.p2_clear.emulated, 1, __ATOMIC_RELAXED);
    KLOGK(KLOGK_ROUTINE, "P2 clear emulated td=%lx fail=0x%lx", td, failure);
    // The synthetic pair was this syscall's only SblPfs:sx target, so the poison stops here instead of at syscall exit.
    fpkg_p2_disarm_scope(scope, FPKG_P2_LOCK_SBL);
    uint64_t cleanup = fpkg_p2_plant_cleanup(scope, regs, td);
    if(cleanup)
        fpkg_p2_cleanup_fail(cleanup);
    return failure;
}

/* Maps a planted tag to its real return address.  Lock-return tags resume correctly even if the bookkeeping is gone; ClearKey's callers vary, so its return comes from the scope. */
static uint64_t fpkg_p2_tag_return(uint64_t tag)
{
    if(tag == KSTUFF_FPKG_P2_TAG)
        return fpkg_p2_lock_return();
    if(tag == KSTUFF_FPKG_P2_SUPER_TAG)
        return fpkg_p2_super_lock_return();
    if(tag == KSTUFF_FPKG_P2_CLEAR_TAG)
        return fpkg_p2_clear_lock_return();
    if(tag == KSTUFF_FPKG_P2_CLEAR_RET_TAG)
    {
        struct kstuff_fpkg_scope* scope = fpkg_p2_current_scope();
        return scope ? __atomic_load_n(&scope->p2_clear_return,
                                       __ATOMIC_ACQUIRE) : 0;
    }
    if(tag == (KSTUFF_FPKG_P2_IDX_TAG | FPKG_P2_IDX_XTS))
        return fpkg_p2_idx_return(0);
    if(tag == (KSTUFF_FPKG_P2_IDX_TAG | FPKG_P2_IDX_CMAC))
        return fpkg_p2_idx_return(1);
    return 0;
}

#if KSTUFF_DIAG_RETAIL_PROBE
static void fpkg_p2_diag_verify_image(const uint64_t* regs, uint64_t td)
{
    const uint64_t frame = regs[RBP];
    uint64_t sblock = 0;
    (void)kpeek64_checked(frame + FPKG_P2_SBLOCK_ARG, &sblock);
    KLOGK(KLOGK_URGENT,
          "DIAGSV td=%lx rbp=%lx rbx=%lx r13=%lx r14=%lx r15=%lx sblock=%lx",
          td, frame, regs[RBX], regs[R13], regs[R14], regs[R15], sblock);
    if(is_kernel_pointer(regs[R14]))
    {
        uint64_t fih[6] = {0};
        if(!copy_from_kernel(fih, regs[R14], sizeof(fih)))
            KLOGK(KLOGK_URGENT,
                  "DIAGSV fih=%lx %lx %lx %lx %lx %lx",
                  fih[0], fih[1], fih[2], fih[3], fih[4], fih[5]);
    }
    if(sblock && is_kernel_pointer(sblock))
    {
        uint64_t q0 = 0, seed = 0;
        uint16_t mode = 0;
        if(!kpeek64_checked(sblock, &q0)
        && !copy_from_kernel(&mode, sblock + 0x1c, sizeof(mode))
        && !kpeek64_checked(sblock + 0x370, &seed))
            KLOGK(KLOGK_URGENT, "DIAGSV sb0=%lx mode=%x seed=%lx",
                  q0, (unsigned)mode, seed);
    }
    uint64_t f = frame;
    for(int i = 0; i < 4 && f; i++)
    {
        uint64_t ret = 0, next = 0;
        if(kpeek64_checked(f + 8, &ret) || kpeek64_checked(f, &next))
            break;
        KLOGK(KLOGK_ROUTINE, "DIAGSV ret%d=%lx", i, ret);
        if(next <= f)
            break;
        f = next;
    }
}
#endif

int try_handle_fpkg_p2_return(uint64_t* regs)
{
    if(!__atomic_load_n(&shared_area.gp_probe.p2_pending, __ATOMIC_ACQUIRE))
        return 0;
    uint64_t slot, tag;
    // [INFERENCE] AMD reports a non-canonical near-ret target at the ret itself; accept the post-pop shape too.
    if(fpkg_p2_tag_return(regs[RIP]))
    {
        tag = regs[RIP];
        slot = regs[RSP] - 8;
    }
    else
    {
        if(kpeek64_checked(regs[RSP], &tag) || !fpkg_p2_tag_return(tag))
            return 0;
        slot = regs[RSP];
    }
    uint64_t target = fpkg_p2_tag_return(tag);
    uint64_t td;
    if(copy_current_thread_from_pcpu_cached(&td))
        return 0;
    __atomic_fetch_sub(&shared_area.gp_probe.p2_pending, 1, __ATOMIC_ACQ_REL);
    regs[RSP] = slot + 8;
    regs[RIP] = target;
    struct kstuff_fpkg_scope* scope = fpkg_p2_scope_slot(td);
    uint64_t expected = slot;
    int owned = scope && __atomic_compare_exchange_n(&scope->p2_slot,
                                                     &expected, 0, 0,
                                                     __ATOMIC_ACQ_REL,
                                                     __ATOMIC_ACQUIRE);
    if(tag == KSTUFF_FPKG_P2_SUPER_TAG)
    {
        uint64_t failure = owned ? fpkg_p2_emulate_verify_superblock(regs)
                                 : FPKG_P2_FAIL_SCOPE;
        if(failure)
            __atomic_store_n(&shared_area.gp_probe.p2_last_failure, failure,
                             __ATOMIC_RELEASE);
        else
            __atomic_fetch_add(&shared_area.gp_probe.p2_emulated, 1,
                               __ATOMIC_RELAXED);
        KLOGK(failure ? KLOGK_URGENT : KLOGK_ROUTINE,
              "P2 superblock %s td=%lx fail=0x%lx",
              failure ? "failed" : "emulated", td, failure);
        return 1;
    }
    if(tag == KSTUFF_FPKG_P2_CLEAR_TAG || tag == KSTUFF_FPKG_P2_CLEAR_RET_TAG)
    {
        uint64_t failure = FPKG_P2_FAIL_CLEAR_SCOPE;
        if(owned)
            failure = tag == KSTUFF_FPKG_P2_CLEAR_TAG
                    ? fpkg_p2_emulate_clear_key(regs, scope, td)
                    : fpkg_p2_finish_clear_key(regs, scope);
        if(failure)
        {
            __atomic_store_n(&shared_area.gp_probe.p2_last_failure, failure,
                             __ATOMIC_RELEASE);
            KLOGK(KLOGK_URGENT, "P2 clear fail 0x%lx td=%lx", failure, td);
        }
        return 1;
    }
    if(tag != KSTUFF_FPKG_P2_TAG)
    {
        const int cmac = tag == (KSTUFF_FPKG_P2_IDX_TAG | FPKG_P2_IDX_CMAC);
        uint64_t failure = FPKG_P2_IDX_FAIL_SCOPE;
        if(owned)
            failure = fpkg_p2_emulate_key_index(regs, cmac, scope, td);
        if(failure)
        {
            fpkg_p2_idx_fail(failure);
            return 1;
        }
        __atomic_fetch_add(&shared_area.gp_probe.idx_emulated, 1,
                           __ATOMIC_RELAXED);
        KLOGK(KLOGK_ROUTINE, "P2 idx %s emulated td=%lx", cmac ? "cmac" : "xts", td);
        uint64_t done = cmac ? FPKG_P2_IDX_DONE_CMAC : FPKG_P2_IDX_DONE_XTS;
        // Both getters done: "kms" has nothing left to hook in this nmount.
        if(((__atomic_fetch_or(&scope->p2_armed, done, __ATOMIC_ACQ_REL) | done)
            & FPKG_P2_IDX_DONE) == FPKG_P2_IDX_DONE)
            fpkg_p2_disarm_scope(scope, FPKG_P2_LOCK_IDX);
        return 1;
    }
#if KSTUFF_DIAG_RETAIL_PROBE
    if(!current_fpkg_plaintext_session_pending())
    {
        if(owned)
            fpkg_p2_diag_verify_image(regs, td);
        return 1;
    }
#endif
    uint64_t failure = FPKG_P2_FAIL_SCOPE;
    if(owned)
        failure = fpkg_p2_emulate_verify_image(regs);
    if(failure)
        __atomic_store_n(&shared_area.gp_probe.p2_last_failure, failure,
                         __ATOMIC_RELEASE);
    else
        __atomic_fetch_add(&shared_area.gp_probe.p2_emulated, 1,
                           __ATOMIC_RELAXED);
    KLOGK(failure ? KLOGK_URGENT : KLOGK_ROUTINE, "P2 verify %s td=%lx fail=0x%lx",
          failure ? "failed" : "emulated", td, failure);
    return 1;
}
#endif

void handle_fpkg_trap(uint64_t* regs, uint32_t trapno)
{
    if(trapno == 1)
    {
        enum { FRAME_QWORDS = 12, TAIL_OFFSET_QWORDS = 7 };
        uint64_t tail[FRAME_QWORDS - TAIL_OFFSET_QWORDS];
        if(pop_stack_tail_checked(regs, tail,
                                  FRAME_QWORDS * sizeof(uint64_t),
                                  TAIL_OFFSET_QWORDS * sizeof(uint64_t),
                                  sizeof(tail)))
            return;
        regs[RBX] = tail[0];
        regs[R14] = tail[1];
        regs[R15] = tail[2];
        regs[RBP] = tail[3];
        regs[RIP] = tail[4];
        regs[RAX] = 0;
    }
}

void handle_fpkg_syscall(uint64_t* regs, int is_nmount, int is_fpkg)
{
#if KSTUFF_KELF_NO_TF
    // A DR write raises #SX on 14.xx, so the only per-syscall work left is arming the lock poisons (nmount) or re-reserving indices (unmount).
#if KSTUFF_FPKG_P2
    if(is_nmount)
    {
        struct kstuff_fpkg_scope* scope = fpkg_p2_current_scope();
        const int pending = current_fpkg_plaintext_session_pending();
#if KSTUFF_DIAG_RETAIL_PROBE
        KLOGK(KLOGK_ROUTINE, "DIAGNM nmount pending=%d td=%lx is_fpkg=%d",
              pending, scope ? __atomic_load_n(&scope->td, __ATOMIC_RELAXED) : 0,
              is_fpkg);
#endif
        if(is_fpkg)
        {
            if(pending)
            {
                if(fpkg_p2_arm(scope, FPKG_P2_LOCKS)
                && start_syscall_with_exit_hook(regs, SYSCALL_EXIT_FPKG_P2_DISARM))
                    fpkg_p2_release_scope(scope);
            }
#if KSTUFF_DIAG_RETAIL_PROBE
            else if(scope)
            {
                if(fpkg_p2_arm(scope, FPKG_P2_LOCK_SBL)
                && start_syscall_with_exit_hook(regs, SYSCALL_EXIT_FPKG_P2_DISARM))
                    fpkg_p2_release_scope(scope);
            }
#endif
        }
        else
        {
            // GAME_MOUNT (PS4 fPKG): verifySuperBlock emulation via the SblPfs:sx lock return.
            if(fpkg_p2_arm(scope, FPKG_P2_LOCK_SBL)
            && start_syscall_with_exit_hook(regs, SYSCALL_EXIT_FPKG_P2_DISARM))
                fpkg_p2_release_scope(scope);
        }
    }
    else
    {
        struct kstuff_fpkg_scope* scope = fpkg_p2_current_scope();
        uint64_t exit_flags = 0;
        // Every FPKG/GAME unmount is armed, not just tracked pairs, so ClearKey's error on FD/FC or legacy fake keys cannot fail the unmount; unmount never needs "kms".
        if(fpkg_p2_arm(scope, FPKG_P2_LOCK_SBL))
            exit_flags |= SYSCALL_EXIT_FPKG_P2_DISARM;
        else
            fpkg_p2_finish_syscall(scope);
        // Stock cleanup_a53io_pkg_keys may put 0xfe/0xff back into the allocator, so take them again once the unmount is done.
        if(is_fpkg
        && __atomic_load_n(&shared_area.gp_probe.idx_reserved,
                           __ATOMIC_ACQUIRE))
            exit_flags |= SYSCALL_EXIT_FPKG_P2_RESERVE;
        if(exit_flags && start_syscall_with_exit_hook(regs, exit_flags)
        && (exit_flags & SYSCALL_EXIT_FPKG_P2_DISARM))
            fpkg_p2_finish_syscall(scope);
    }
#else
    (void)regs;
    (void)is_nmount;
    (void)is_fpkg;
#endif
#else
    uint64_t dbgregs_for_fpkg[6] = {
        (uint64_t)sceSblServiceMailbox, 0, 0, 0,
        0, 0x401
    };
    /*
     * Native nmount must keep its original debug-register footprint.  Arm
     * the two profile-selected key-index entry breakpoints only for the same
     * thread that explicitly owns an ARMED/ACTIVE PLAINTEXT_NOAUTH session;
     * verifyImage changes ARMED to ACTIVE later during this syscall.
     */
    int enable_fpkg_plaintext_traps = is_fpkg && is_nmount
                                  && current_fpkg_plaintext_session_pending();
    /* Exact firmware profiles make this pure address arithmetic.  No kernel
     * text is read on ARM, mount, unmount, or #DB paths. */
    int cleanup_pending = is_fpkg && !is_nmount
                        && has_fpkg_plaintext_key_pair();
    uint64_t put_cmac = cleanup_pending
                      ? fpkg_pfs_plaintext_put_cmac_call() : 0;
    uint64_t put_xts = cleanup_pending
                     ? fpkg_pfs_plaintext_put_xts_call() : 0;
    uint64_t get_xts = enable_fpkg_plaintext_traps
                     ? fpkg_pfs_plaintext_get_xts_index() : 0;
    uint64_t get_cmac = enable_fpkg_plaintext_traps
                      ? fpkg_pfs_plaintext_get_cmac_index() : 0;
    uint64_t clear_key_missing = fpkg_pfs_plaintext_clear_key_missing();
    if(get_xts && get_cmac && clear_key_missing)
    {
        dbgregs_for_fpkg[1] = get_xts;
        dbgregs_for_fpkg[2] = get_cmac;
        dbgregs_for_fpkg[3] = clear_key_missing;
        dbgregs_for_fpkg[5] = 0x455; /* local DR0..DR3 + reserved bit 10 */
    }
    else if(cleanup_pending && put_cmac && put_xts && clear_key_missing)
    {
        dbgregs_for_fpkg[1] = put_cmac;
        dbgregs_for_fpkg[2] = put_xts;
        dbgregs_for_fpkg[3] = clear_key_missing;
        dbgregs_for_fpkg[5] = 0x455; /* local DR0..DR3 + reserved bit 10 */
    }
    start_syscall_with_dbgregs(regs, dbgregs_for_fpkg);
#endif
}
