from pathlib import Path
import unittest


REPO_ROOT = Path(__file__).resolve().parents[1]

CHUNK = 4 * 1024
SBL_LOOKBACK = 96
SBL_SIG = bytes([0x41, 0xB8, 0x0B, 0x00, 0x94, 0x80])
RIF_EXPIRY_HDR = bytes([0xB8, 0x0F, 0x00, 0xE9, 0x80, 0x0F, 0x82])
RIF_IOCTL_SIG = bytes([0x89, 0xF8, 0x85, 0xFF, 0x78, 0x01, 0xC3, 0x8D, 0x88])
TAIL_KEEP = SBL_LOOKBACK + len(SBL_SIG)


def _window_start(tail: int, sig_len: int) -> int:
    return tail - (sig_len - 1) if tail >= sig_len - 1 else 0


def _sim_scan(image: bytes, fail_chunks: set[int] | None = None, want_sbl: bool = False):
    """Mirror shellcore_scan_window() + scan_and_patch_shellcore_text() loop."""
    fail_chunks = fail_chunks or set()
    buf = bytearray(TAIL_KEEP + CHUNK)
    tail = 0
    sbl_off = None
    rif_expiry_hits: list[int] = []
    rif_ioctl_site = None
    rif_ioctl_matches = 0
    for off in range(0, len(image), CHUNK):
        if off in fail_chunks:
            tail = 0
            continue
        primary = min(CHUNK, len(image) - off)
        buf[tail : tail + primary] = image[off : off + primary]
        total = tail + primary
        base_off = off - tail
        window = bytes(buf[:total])

        if want_sbl and sbl_off is None and total >= len(SBL_SIG):
            limit = total - (len(SBL_SIG) - 1)
            pos = _window_start(tail, len(SBL_SIG))
            while pos < limit and sbl_off is None:
                i = window.find(SBL_SIG, pos, limit + len(SBL_SIG) - 1)
                if i < 0:
                    break
                pos = i + 1
                j_start = i - SBL_LOOKBACK if i > SBL_LOOKBACK else 0
                for j in range(j_start, i):
                    if window[j] != 0xE8:
                        continue
                    for k in range(5, 24):
                        at = j + k
                        if at + 2 >= i:
                            break
                        if window[at] == 0x85 and window[at + 1] == 0xC0 and (
                            (at + 4 <= i and window[at + 2] == 0x74)
                            or (at + 8 <= i and window[at + 2] == 0x0F and window[at + 3] == 0x84)
                        ):
                            sbl_off = base_off + at
                            break
                    if sbl_off is not None:
                        break

        if not rif_expiry_hits and total >= 11:
            limit = total - 10
            pos = _window_start(tail, 11)
            while pos < limit:
                i = window.find(RIF_EXPIRY_HDR, pos, limit + len(RIF_EXPIRY_HDR) - 1)
                if i < 0:
                    break
                pos = i + 1
                rif_expiry_hits.append(base_off + i)
                break

        if total >= len(RIF_IOCTL_SIG):
            limit = total - (len(RIF_IOCTL_SIG) - 1)
            pos = _window_start(tail, len(RIF_IOCTL_SIG))
            while pos < limit:
                i = window.find(RIF_IOCTL_SIG, pos, limit + len(RIF_IOCTL_SIG) - 1)
                if i < 0:
                    break
                pos = i + 1
                rif_ioctl_matches += 1
                if rif_ioctl_site is None:
                    rif_ioctl_site = base_off + i

        tail = min(total, TAIL_KEEP)
        buf[:tail] = buf[total - tail : total]

    return sbl_off, rif_expiry_hits, rif_ioctl_site, rif_ioctl_matches


class BootPerfTests(unittest.TestCase):
    def test_shellcore_scan_boundary_windows_no_miss_no_duplicate(self) -> None:
        # Every possible split across the 4 KiB chunk boundary for RIF ioctl.
        for split in range(1, len(RIF_IOCTL_SIG)):
            img = bytearray(CHUNK * 2)
            pos = CHUNK - split
            img[pos : pos + len(RIF_IOCTL_SIG)] = RIF_IOCTL_SIG
            _, _, site, matches = _sim_scan(bytes(img))
            self.assertEqual(matches, 1, f"split={split} duplicated or missed")
            self.assertEqual(site, pos, f"split={split} wrong site")

        # Duplicate RIF ioctl signatures (one straddling, one interior) -> 2.
        img2 = bytearray(CHUNK * 3)
        img2[CHUNK - 4 : CHUNK - 4 + len(RIF_IOCTL_SIG)] = RIF_IOCTL_SIG
        img2[CHUNK * 2 + 123 : CHUNK * 2 + 123 + len(RIF_IOCTL_SIG)] = RIF_IOCTL_SIG
        _, _, site, matches = _sim_scan(bytes(img2))
        self.assertEqual(matches, 2)
        self.assertEqual(site, CHUNK - 4)

        # Every possible split for the 11-byte RIF expiry header.
        for split in range(1, 11):
            img = bytearray(CHUNK * 2)
            pos = CHUNK - split
            img[pos : pos + 7] = RIF_EXPIRY_HDR
            _, hits, _, _ = _sim_scan(bytes(img))
            self.assertEqual(hits, [pos], f"expiry split={split}")

        # sbl_deact signature in chunk 1 with E8 call + test eax,eax; je in chunk 0.
        img3 = bytearray(CHUNK * 2)
        call_off = CHUNK - 20
        test_off = call_off + 7
        sig_off = CHUNK + 2
        img3[call_off] = 0xE8
        img3[test_off : test_off + 3] = b"\x85\xC0\x74"
        img3[sig_off : sig_off + len(SBL_SIG)] = SBL_SIG
        sbl_off, _, _, _ = _sim_scan(bytes(img3), want_sbl=True)
        self.assertEqual(sbl_off, test_off)

        # Read failure resets overlap cleanly and recovers on next chunk.
        img4 = bytearray(CHUNK * 3)
        img4[CHUNK - 3 : CHUNK - 3 + len(RIF_IOCTL_SIG)] = RIF_IOCTL_SIG
        img4[CHUNK * 2 + 5 : CHUNK * 2 + 5 + len(RIF_IOCTL_SIG)] = RIF_IOCTL_SIG
        _, _, site, matches = _sim_scan(bytes(img4), fail_chunks={CHUNK})
        self.assertEqual(matches, 1)
        self.assertEqual(site, CHUNK * 2 + 5)

    def test_makefile_compiles_shellcore_scan_at_o2(self) -> None:
        mk = (REPO_ROOT / "Makefile").read_text(encoding="utf-8")
        self.assertIn("src/core/shellcore_scan.o: src/core/shellcore_scan.c src/core/shellcore_scan.h", mk)
        self.assertIn("$(filter-out -O0,$(CORE_CFLAGS)) -O2", mk)

    def test_core_main_pml1_cache_and_single_pass_invariants(self) -> None:
        core_main = (REPO_ROOT / "src/core/core_main.c").read_text(encoding="utf-8")
        self.assertIn("struct phys_walk_cache", core_main)
        self.assertIn("if(chk > 4096)", core_main)
        self.assertIn("sizeof(cache->pml1)", core_main)
        self.assertIn("DIAG S2b shellcore scan_ms=%lu", core_main)
        self.assertIn("DIAG H3 kmalloc loop done ms=%lu", core_main)
        self.assertIn("DIAG H8 kelf/uelf built for all cpus ms=%lu", core_main)
        self.assertIn("scan_and_patch_shellcore_text(pid, shellcore_base, text_end,", core_main)
        # Per-invocation cache inside build_uelf_shared_area_mapping (never global/static).
        sa_idx = core_main.index("static void build_uelf_shared_area_mapping(")
        sa_body = core_main[sa_idx : core_main.index("\nvoid build_uelf_cr3(", sa_idx)]
        self.assertIn("virt2phys_cached(kernel_address + offset", sa_body)
        self.assertNotIn("static struct phys_walk_cache", sa_body)
        # Single-pass replacement dropped the redundant separate scanners.
        self.assertNotIn("static int scan_and_patch_rif_expiry(", core_main)
        self.assertNotIn("static int scan_and_patch_rif_ioctl_result(", core_main)
        self.assertNotIn("static int scan_and_patch_sbl_deact_expired2(", core_main)

    def test_a53_transport_monotonic_polling_and_reply_reuse(self) -> None:
        transport = (REPO_ROOT / "src/fpkg/a53_transport.c").read_text(encoding="utf-8")
        backend = (REPO_ROOT / "src/fpkg/fpkg_msgbuf_backend.c").read_text(encoding="utf-8")
        self.assertIn("#define FPKG_COREDUMP_IDLE_MS 100U", transport)
        self.assertIn("#define FPKG_COREDUMP_IDLE_FAST_MS 10U", transport)
        self.assertIn("alias_1423_now_ns()", transport)
        self.assertIn("now_ns >= idle_since_ns && now_ns - idle_since_ns >= idle_ns", transport)
        self.assertIn("FALLBACK_MAX_WRITES = 2000000U", transport)
        self.assertIn("FAST_POLL_MS = 25", transport)
        self.assertIn("usleep((fast_poll_reply && elapsed_ms < FAST_POLL_MS) ? 200U : 1000U);", transport)
        self.assertIn("if (have_reply) {", transport)
        self.assertIn("DIAG MAILBOX done result=%d ms=%lu fast_poll=%d", transport)
        self.assertIn("DIAG RACE done target=0x%lx cmd=0x%x copy=0x%lx result=%d ms=%lu", transport)
        self.assertIn("DIAG WORKER done result=0 polled=1 ms=%lu", transport)
        self.assertIn("last < ALIAS_1423_RACE_COPY_MIN || last > ALIAS_1423_RACE_COPY_FULL", transport)
        self.assertIn("0x10000ULL,", backend)
        self.assertIn("0x60000ULL,", backend)
        self.assertIn("0x171140ULL,", backend)
        self.assertIn("PRE_PT_LEN", backend)
        self.assertNotIn("PRE_READ_LEN", backend)
        self.assertIn("a53_transport_alias_race_1423_ex(", backend)
        self.assertIn("a53_transport_last_alias_error()", backend)
        self.assertIn("fpkg_notify_critical(", backend)
        # race_started must be initialized before any goto restore;
        race_idx = transport.index("int a53_transport_alias_race_1423_ex(")
        race_body = transport[race_idx : transport.index("\nint a53_transport_alias_invoke_worker_1423(", race_idx)]
        self.assertLess(race_body.index("race_started = alias_1423_now_ms();"), race_body.index("goto restore;"))

    def test_main_overlaps_fpkg_monitor_with_app_db_patch(self) -> None:
        main_c = (REPO_ROOT / "src/main.c").read_text(encoding="utf-8")
        start_mon = main_c.index("fpkg_monitor_rv = fpkg_manager_start_power_monitor();")
        patch_db = main_c.index("int db_rv = patch_app_db();")
        shellui = main_c.index("int shellui_rv = start_shellui_patch_thread(fpkg_supported);")
        run_mon = main_c.index("fpkg_manager_run_power_monitor();")
        self.assertLess(start_mon, patch_db)
        self.assertLess(patch_db, shellui)
        self.assertLess(patch_db, run_mon)

    def test_mailbox_fast_notify_gated_to_1440_and_wake_hold_invariants(self) -> None:
        transport = (REPO_ROOT / "src/fpkg/a53_transport.c").read_text(encoding="utf-8")
        self.assertIn("MP4_STATE_OFF = 0x4ec", transport)
        self.assertIn("MP4_FLAGS_OFF = 0x4f4", transport)
        self.assertIn("return fw >= 0x1400U && fw <= 0x1440U;", transport)
        self.assertIn("if (0 && mp4_fast_path_allowed()) {", transport)
        self.assertIn("const int have_clock = clock_gettime(CLOCK_MONOTONIC, &p0) == 0;", transport)
        self.assertIn("task_ctx == g_mp4sc", transport)
        self.assertIn("kwrite32(g_mp4sc + MP4_STATE_OFF, cur_state | 0x10U) == 0", transport)
        self.assertIn("if (fast_poll) {", transport)
        self.assertIn("g_mp4sc + MP4_FLAGS_OFF", transport)
        self.assertIn("(fl & 0xffffU) == 0x212U", transport)
        self.assertEqual(transport.count("MP4_STATE_OFF = 0x4ec"), 1)

        mgr = (REPO_ROOT / "src/fpkg/fpkg_manager.c").read_text(encoding="utf-8")
        self.assertIn("APPSWAP_SLOW_QUIET_POLLS = 50U", mgr)
        self.assertIn("APPSWAP_SLOW_MIN_HOLD_POLLS = 150U", mgr)
        self.assertIn("const int slow_wake = fw == 0x1442U;", mgr)
        self.assertIn("const unsigned min_hold_polls = slow_wake ? APPSWAP_SLOW_MIN_HOLD_POLLS : 0U;", mgr)


if __name__ == "__main__":
    unittest.main()
