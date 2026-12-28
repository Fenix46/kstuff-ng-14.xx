#include <string.h>
#include "utils.h"
#include "syscall_fixes.h"

extern char mprotect_fix_start[];
extern char mprotect_fix_end[];

static uint64_t dbgregs_for_syscall_fix[6] = {
    (uint64_t)mprotect_fix_start, (uint64_t)aslr_fix_start, 0, 0,
    0, 0x405,
};

/* application_on_exec_switched_vmspace copies appinfo bit 0x100 to vm_map
 * bit 0x4. Wire /app0/eboot.bin and /app0/eboot2.bin before removing execve hooks. */
static void fix_app_wire_flag(uint64_t* regs)
{
    uint64_t fw = FWVER;
    if(fw < 0x100 || fw > 0x1442)
        return;

    /* Derived from application_on_exec_switched_vmspace and _exec_self_imgact. */
    uint64_t proc_appinfo_offset = fw < 0x300 ? 0x500 :
                                   fw < 0x600 ? 0x538 :
                                   fw < 0x700 ? 0x560 :
                                   fw < 0x1000 ? 0x568 :
                                   fw < 0x1200 ? 0x570 : 0x578;
    uint64_t wire_flag_offset = fw < 0x105 ? 0xf4 :
                                fw < 0x200 ? 0xfc :
                                fw < 0x700 ? 0x108 :
                                fw < 0x800 ? 0x118 :
                                fw < 0x900 ? 0x120 :
                                fw < 0x1400 ? 0x140 : 0x150;

    uint64_t td, proc, imgp, imgp_proc, path_ptr, appinfo;
    uint16_t flags;
    char path[sizeof("/app0/eboot.bin")];
    if(fw < 0x300)
    {
        if(copy_u64_from_kernel(&imgp, regs[RBP] - 0x58))
            return;
    }
    else
        imgp = fw < 0x600 ? regs[R15] :
               fw < 0x700 ? regs[R13] :
               fw < 0x800 ? regs[R14] : regs[RBX];

    if(!imgp)
        return;
    if(copy_current_thread_from_pcpu_cached(&td) || !td
    || copy_u64_from_kernel(&proc, td + td_proc) || !proc
    || copy_u64_from_kernel(&imgp_proc, imgp) || imgp_proc != proc
    || copy_u64_from_kernel(&path_ptr, imgp + 0x78) || !path_ptr
    || copy_from_kernel(path, path_ptr, sizeof(path)))
        return;

    if(memcmp(path, "/app0/eboot.bin", sizeof(path)))
    {
        char terminator;
        /* The longer name needs one more byte; do not read past the shorter
         * name's terminator, which can be at the end of a mapped page. */
        if(memcmp(path, "/app0/eboot2.bin", sizeof(path))
        || copy_from_kernel(&terminator, path_ptr + sizeof(path), 1)
        || terminator)
            return;
    }

    if(copy_u64_from_kernel(&appinfo, proc + proc_appinfo_offset) || !appinfo
    || copy_u16_from_kernel(&flags, appinfo + wire_flag_offset))
        return;
    if(!(flags & 0x100))
        (void)copy_u16_to_kernel(appinfo + wire_flag_offset, flags | 0x100);
}

#if KSTUFF_KELF_NO_TF
#include "fself.h"

/* No-TF: execve is not DR-hooked, so set the appinfo wire bit at syscall entry.
 * 14.x application_on_exec_switched_vmspace reads the flags dword at appinfo+0x150
 * and copies bit 0x100 to vm_map bit 0x4 (wiring the app's segments during exec). */
void handle_syscall_execve_notf(uint64_t* regs)
{
    const uint64_t fw = FWVER;
    if(fw < 0x100 || fw > 0x1442)
        return;
    const uint64_t td = regs[RDI];
    if(!td)
        return;
    uint64_t proc = 0, appinfo = 0;
    if(copy_u64_from_kernel(&proc, td + td_proc) || !proc)
        return;
    const uint64_t proc_appinfo_offset = fw < 0x300 ? 0x500 :
                                         fw < 0x600 ? 0x538 :
                                         fw < 0x700 ? 0x560 :
                                         fw < 0x1000 ? 0x568 :
                                         fw < 0x1200 ? 0x570 : 0x578;
    const uint64_t wire_flag_offset = fw < 0x900 ? 0x120 : fw < 0x1400 ? 0x140 : 0x150;
    if(copy_u64_from_kernel(&appinfo, proc + proc_appinfo_offset) || !appinfo)
    {
#if KSTUFF_FSELF_P3
        fself_p3_debug_trace((uint32_t)proc, 0, 0x0);
#endif
        return;
    }
    uint32_t flags = 0;
    if(copy_u32_from_kernel(&flags, appinfo + wire_flag_offset))
        return;
    const uint32_t newflags = flags | 0x100;
    if(newflags != flags)
        (void)copy_u32_to_kernel(appinfo + wire_flag_offset, newflags);
#if KSTUFF_FSELF_P3
    fself_p3_debug_trace((uint32_t)appinfo, (uint16_t)(newflags & 0xffff),
                         (uint32_t)(appinfo >> 32) );
#endif
}

/* No debug-register watchpoint at mprotect_fix_start on 14.xx.  At syscall
 * entry, widen the calling process's vm_map max_protection for the requested
 * range so the real SYS_mprotect check accepts PROT_EXEC.  Same layout as
 * kernel_get_vmem_entry/kstuff_widen_max_prot. */
static int widen_vmem_range(uint64_t proc, uint64_t addr, uint64_t len, int prot)
{
    uint64_t vmspace = 0, root = 0;
    if(!proc || kpeek64_checked(proc + 0x200, &vmspace) || !vmspace)
        return -1;
    if(kpeek64_checked(vmspace + 0x1d0, &root) || !root)
        return -1;
    uint64_t cur = root;
    int found = 0;
    for(int depth = 0; cur && depth < 4096; depth++)
    {
        uint64_t start = 0, end = 0;
        if(copy_u64_from_kernel(&start, cur + 0x20)
        || copy_u64_from_kernel(&end, cur + 0x28))
            return -1;
        if(addr < start)
        {
            if(kpeek64_checked(cur + 0x10, &cur))
                return -1;
        }
        else if(addr >= end)
        {
            if(kpeek64_checked(cur + 0x18, &cur))
                return -1;
        }
        else
        {
            found = 1;
            break;
        }
    }
    if(!found)
        return -1;
    uint64_t limit = addr + len;
    if(limit < addr)
        limit = ~0ull;
    const uint16_t want = (uint16_t)((prot & 7) | 1);
    uint64_t prev_start = 0;
    int walked = 0;
    for(int count = 0; cur && count < 8192; count++)
    {
        uint64_t start = 0, end = 0;
        if(copy_u64_from_kernel(&start, cur + 0x20)
        || copy_u64_from_kernel(&end, cur + 0x28))
            return -1;
        // Lock-free walk of a live vm_map: stop if a concurrent rotation or
        // unmap hands us an invalid, out-of-range, or non-monotonic node.
        if(start >= limit || start >= end || end <= addr
        || (walked && start <= prev_start))
            break;
        prev_start = start;
        walked = 1;
        uint16_t max_prot = 0;
        if(copy_u16_from_kernel(&max_prot, cur + 0x66))
            return -1;
        if(max_prot && (max_prot & want) != want)
        {
            const uint16_t new_max = (uint16_t)(max_prot | want);
            if(copy_u16_to_kernel(cur + 0x66, new_max))
                return -1;
        }
        if(kpeek64_checked(cur + 0x08, &cur))
            return -1;
    }
    return 0;
}

void handle_syscall_mprotect_notf(uint64_t* regs)
{
    const uint64_t td = regs[RDI];
    if(!td)
        return;
    uint64_t proc = 0;
    uint64_t uap[3];
    // sy_call(td, uap) receives unpacked syscall arguments in rsi for direct
    // mprotect, indirect syscall/__syscall, and KEKCALL_REMOTE_SYSCALL alike.
    if(kpeek64_checked(td + td_proc, &proc) || !proc
    || copy_from_kernel(uap, regs[RSI], sizeof(uap)))
        return;
    uint64_t addr = uap[0];
    uint64_t len = uap[1];
    uint64_t prot = uap[2];
    if(!len || addr + len < addr)
        return;
    if((prot & 7) == 0)
        return;
    (void)widen_vmem_range(proc, addr, len, (int)prot);
}
#endif

void handle_syscall_fix(uint64_t* regs)
{
    start_syscall_with_dbgregs(regs, dbgregs_for_syscall_fix);
}

int try_handle_syscall_fix_trap(uint64_t* regs)
{
    if(regs[RIP] == (uint64_t)mprotect_fix_start)
        regs[RIP] = (uint64_t)mprotect_fix_end;
    else if (regs[RIP] == (uint64_t) aslr_fix_start)
    {
        fix_app_wire_flag(regs);
        regs[RIP] = (uint64_t) aslr_fix_end;
    }
    else
        return 0;
    return 1;
}
