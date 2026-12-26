<p align="center">
  <img src=".github/assets/elkerninostuff.svg" alt="ElKerninoStuff - PlayStation 5 payload" width="100%">
</p>

<p align="center">
  <img src="https://img.shields.io/badge/version-0.1.5-a78bfa?style=for-the-badge&labelColor=171b2b" alt="ElKerninoStuff 0.1.5">
  <a href="#compatibility"><img src="https://img.shields.io/badge/PS5-14.23_no--TF-67e8f9?style=for-the-badge&labelColor=171b2b" alt="PS5 firmware 14.23 no-TF - see compatibility"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-GPL--3.0-c4b5fd?style=for-the-badge&labelColor=171b2b" alt="GPL-3.0 license"></a>
</p>

<p align="center">
  <strong>FPKG support. FSELF loading. Integrated rest-mode handling.</strong><br>
  ElKerninoStuff is a community continuation and rebrand of kstuff-ng, built on sleirsgoevy's original kstuff.
</p>

<p align="center">
  <a href="#getting-started">Getting started</a> &nbsp; / &nbsp;
  <a href="#compatibility">Compatibility</a> &nbsp; / &nbsp;
  <a href="#building-from-source">Build</a> &nbsp; / &nbsp;
  <a href="#credits">Credits</a> &nbsp; / &nbsp;
  <a href="https://github.com/Fenix46/kstuff-ng/issues">Report an issue</a>
</p>

---

**ElKerninoStuff 0.1.5** is a community continuation and rebrand of **[kstuff-ng](https://github.com/EchoStretch/kstuff-ng)**, built on **[sleirsgoevy's original kstuff](https://github.com/sleirsgoevy/ps4jb-payloads/tree/bd-jb)** in the `bd-jb` branch of `ps4jb-payloads`. The project keeps the FPKG/FSELF kernel and shell patch architecture of its historical kstuff-ng creators and maintainers while continuing development in this branch.

## What it does

ElKerninoStuff provides kernel and shell patches for **fake packages (FPKGs)** and **fake-signed executables (FSELFs)** on the PlayStation 5. It includes package and executable handling, NPDRM license handling, PFS cryptography, and the system integration needed to keep these components working together.

| Component | Role |
| :--- | :--- |
| **FPKG support** | Installs firmware-specific FPKG patches, with bootstrap retries and readiness checks. |
| **FSELF loading** | Handles fake-signed executables and libraries through the kstuff hooks. |
| **Rest-mode handling** | Coordinates suspend/resume, restores retained FPKG state, and revalidates patch readiness. |
| **Shell integration** | Applies ShellCore patches, watches ShellUI for patching and retries, and updates application database DRM entries. |
| **Crypto** | Uses BearSSL and Intel ISA-L Crypto in the PFS and executable-handling paths. |

> [!IMPORTANT]
> ElKerninoStuff requires an existing exploit and a compatible payload loader that supplies the PS5 Payload SDK arguments and kernel read/write primitives. Loading this ELF is a step in an established jailbreak setup; the ELF does not provide the initial exploit.

## Getting started

1. **Check compatibility.** Confirm your console firmware and loader are suitable for the release you intend to use.
2. **Download the payload.** Get **`kstuff.elf`** (and its matching **`kstuff.elf.sha256`**) from the [latest release](https://github.com/EchoStretch/kstuff-ng/releases/latest).
3. **Load the payload.** Use your existing exploit's compatible ELF-loading workflow to launch the downloaded ELF.
4. **Wait for FPKG readiness.** Allow patch installation to finish before launching an FPKG. The success notification begins with **`FPKG patch installed successfully`** and can include the successful attempt numbers.

The welcome notification appears earlier in initialization. For FPKG use, wait for the separate FPKG success notification.

### Recommended payload order

The upstream [v1.05 release notes](https://github.com/EchoStretch/kstuff-ng/releases/tag/v1.05) recommend this order for loading speed when using these payloads:

```text
ElKerninoStuff  ->  shadowmountplus  ->  nanodns  ->  ftpsrv
```

This is a startup-order recommendation for that combination, not a list of build dependencies.

<details>
<summary><strong>Verify your download on Windows</strong></summary>

Open PowerShell in the folder containing your download:

```powershell
(Get-FileHash .\kstuff.elf -Algorithm SHA256).Hash
```

Compare the calculated hash with the first field in the accompanying `kstuff.elf.sha256` file from the same release. Letter case does not matter.

</details>

## Compatibility

**ElKerninoStuff 0.1.5** is the 14.23 no-TF continuation of kstuff-ng. On retail PS5 14.23 it deploys the alias-L2/DMA A53 bootstrap, the no-TF FPKG P2 hooks, and the no-TF FSELF P3 hooks. FPKG installation and a Minecraft `PPSA17221` 01.059.000 launch have been verified on retail hardware; other titles and older firmware paths inherit their upstream kstuff-ng status.

The 14.xx alias-L2 bootstrap uses an event-driven race spin instead of fixed 8 s spins, a merged A53 pre-read for the L1/L2/dispatch window, a combined exec/dispatch readback and no redundant cache-eviction read. The author measured FPKG patch installation dropping from about 51 s to about 20 s on a retail PS5.

| Scope | Status |
| :--- | :--- |
| **PS5 retail 14.23** | Primary branch target: no-TF KELF/UELF, FPKG P2 and FSELF P3 hooks, alias-L2 A53 bootstrap. |
| **14.xx FPKG** | Supported A53 profiles: **14.00, 14.10, 14.20, 14.22, 14.23, 14.40 and 14.42**, all installed through the alias-L2/DMA bootstrap. The legacy WRITE_MEMORY and MP4 far-write bootstrap paths are no longer present. |
| **A53 layouts** | 14.00/14.10 verified against `a53_1400.elf` (shared layout); 14.20/14.22/14.23/14.40/14.42 use the 14.23 handler/dispatch placement and re-verify the live dispatch words at install time. |
| **Console types** | Retail profile paths for the listed 14.xx firmware. |

The old pre-14.00 FPKG/A53 profiles and the `FPKG_FW_14_PLUS` build switch were removed with the legacy bootstrap backends. See the [firmware policy](include/fpkg-firmware-policy.h) and [firmware profiles](include/fpkg-firmware-profile.h).

### 14.xx no-TF experimental build

On 14.xx the hypervisor does not return a kernel-mode `#DB`, so the normal
debug-register / single-step paths cannot complete. This branch adds a no-TF
KELF/UELF path. On this branch it is the default, so a plain `make -j"$(nproc)"` builds it:

- `KSTUFF_KELF_NO_TF=1` builds the KELF trap/CR0 path using `savectx`/`resumectx`
  and ret-terminated gadgets instead of TF single-step.
- `KSTUFF_FPKG_P2=1` enables the no-TF FPKG paths via `SblPfs:sx`
  lock-owner poisoning and return hijack: `verifyImage` (PS5 PPR
  plaintext/native debug) and `verifySuperBlock` (PS4/GamePkg fake PKG with
  stock ClearKey return hook on unmount); it requires `KSTUFF_KELF_NO_TF=1`.
- `KSTUFF_FSELF_P3=1` enables no-TF FSELF (fake-signed executables) via `auth sm sx`
  lock-owner poisoning; `KSTUFF_FSELF_P3_NOXO=1` keeps fake-signed modules off the
  execute-only load path.
- `KSTUFF_KLOGK` (on whenever P2 or P3 is) writes `kstuff-k:` event lines into the kernel log.

To build for firmware that still has working single-step, turn the no-TF set off:

```sh
make -j"$(nproc)" KSTUFF_KELF_NO_TF=0 KSTUFF_FPKG_P2=0 KSTUFF_FSELF_P3=0 \
  KSTUFF_FSELF_P3_NOXO=0
```

Hardware-verified on a retail PS5 on firmware 14.10 with stock `elfldr`
payload arguments: the build initializes, applies the ShellCore patches, and
reports `FPKG patch installed successfully` after reboot. The non-debug build
was stable across cold-boot test runs. Treat this as experimental: no-TF mode
intentionally skips the normal debug-register/crypto hook paths, actual FPKG
mount/launch testing is still required, and it is not part of the declared
release firmware range.


## v1.05 highlights

The upstream [v1.05 release notes](https://github.com/EchoStretch/kstuff-ng/releases/tag/v1.05) report:

- Reduced background CPU overhead during normal system use and game launches through ShellCore NPDRM ioctl pre-filtering and per-CPU firmware profile caching (verified on FW 4.03 and 13.60).
- A fix for a rare CPU hang that could occur when a thread entered UELF with a pending floating-point exception.
- Rest-mode improvements for standby resume handling and rollback of suspend hooks if sleep preparation fails.
- Hardening across PS5 FPKG patching, plaintext mounting, fake-key handling, and FSELF verification.
- ShellUI hook safety fixes and reduced idle background polling when ShellUI is already patched.
- Fixes for internal syscall lookup, debug-register cleanup, diagnostic snapshot bounds checks, and incremental build dependencies.

See the upstream [release history](https://github.com/EchoStretch/kstuff-ng/releases) for earlier changes and downloads.

## Building from source

The repository's [build workflow](.github/workflows/build.yml) is the reference build recipe. It uses **Ubuntu 24.04**, a pinned **PS5 Payload SDK master** commit, **SQLite 3.46.1 compiled for PS5**, and the pinned crypto submodules. SDK release v0.50 predates firmware 14.23 (`crt/kernel.c` only goes up to 14.22), so the workflow builds a master commit that includes `case 0x14230000`; `make` also patches an old SDK-v0.50-linked `kstuff.elf` post-link so local builds with that release still initialize on 14.23.

### Prepare the toolchain

Install the tools used by CI in an Ubuntu environment with Git available:

```sh
sudo apt-get update
sudo apt-get install -y --no-install-recommends \
  build-essential binutils clang-18 lld-18 llvm-18 nasm yasm unzip
```

Build the `ps5-payload-sdk` from source (`master` commit `dfcd88c` or newer, which contains the 14.23 CRT offsets) and point `PS5_PAYLOAD_SDK` at the installed directory. An older SDK release (v0.50) is also accepted because `make` patches the CRT firmware switch after linking. Follow the workflow's **Build SQLite 3.46.1 for PS5** step to install `sqlite3.h` and the PS5 `libsqlite3.a` into that SDK before building.

### Clone and build

With the SDK and SQLite prepared:

```sh
git clone --recurse-submodules https://github.com/Fenix46/kstuff-ng.git ElKerninoStuff
cd ElKerninoStuff
make -j"$(nproc)"
```

The output is **`kstuff.elf`** in the repository root. To reproduce a specific published release, check out its tag (such as `v1.05`) and run `git submodule update --init --recursive` before `make`.

<details>
<summary><strong>Build options and maintenance</strong></summary>

| Option | Default / setup | Purpose |
| :--- | :--- | :--- |
| `PS5_PAYLOAD_SDK` | Set to your SDK installation | Selects the PS5 toolchain and target headers/libraries. |
| `KSTUFF_OBS` | `0` | Set to `1` to compile additional observation counters. |
| `KSTUFF_KELF_NO_TF` | `1` | 14.xx no-TF trap path. |
| `KSTUFF_FPKG_P2` | `1` | No-TF FPKG hooks (needs `KSTUFF_KELF_NO_TF=1`). |
| `KSTUFF_FSELF_P3` | `1` | No-TF FSELF hooks (needs `KSTUFF_KELF_NO_TF=1`). |
| `KSTUFF_FSELF_P3_NOXO` | `1` | Keeps fake-signed modules off the execute-only path. |
| `FPKG_A53_LD` | SDK `clang -fuse-ld=lld -Wl,--image-base=0` | Linker for the A53 FPKG worker. |
| `FPKG_RESUME_TIMEOUT_US` | `60000000` | Sets the compiled FPKG resume timeout in microseconds. |

```sh
# Initialize missing crypto submodules.
make modules

# Build with observation counters.
make -j"$(nproc)" KSTUFF_OBS=1

# Remove generated build outputs.
make clean
```

The NG build uses the root Makefile. The older kstuff-lite build script and debug-reader instructions do not apply to this repository.

</details>

## Troubleshooting

| Message or symptom | What to check |
| :--- | :--- |
| **`ps5-kstuff is already loaded`** | The payload detected an existing kstuff instance and refused to initialize again. Check whether your startup workflow already loads it. |
| **`your firmware is not supported`** | Check the release range and exact firmware/console combination. The message can identify the core or ShellCore stage. |
| **`FPKG patch installation failed. FPKG is disabled.`** | FPKG readiness was not established. Save the accompanying `kstuff-ng: fpkg:` logs and report the installation stage and result. |
| **`app.db patch failed`** | Capture the SQLite error text along with the payload version and the preceding initialization logs. |
| **Problems after rest mode** | Include whether the failure occurred during suspend, resume, or the next app launch, and attach the `kstuff-ng: fpkg-resume:` logs if available. |

For [bug reports](https://github.com/EchoStretch/kstuff-ng/issues), include the **release tag or commit**, **firmware**, **console type**, **exploit/loader**, **payload order**, reproducible steps, and relevant logs. Identify whether you used a prebuilt release or a custom build, and list any changed build options.

## Credits

**ElKerninoStuff 0.1.5** is a community continuation and rebrand of **kstuff-ng**, itself built on sleirsgoevy's original kstuff.

**Historical kstuff-ng creators and maintainers** — the people who built and maintained the project ElKerninoStuff is based on:

- **[sleirsgoevy](https://github.com/sleirsgoevy)** — original kstuff ([ps4jb-payloads, bd-jb branch](https://github.com/sleirsgoevy/ps4jb-payloads/tree/bd-jb))
- **[EchoStretch](https://github.com/EchoStretch)** — kstuff-ng design and maintenance
- **[AsakuraFuuko](https://github.com/AsakuraFuuko)** — FPKG method for firmware 12.00 to 13.60
- **[drakmor](https://github.com/drakmor)** — integration and code cleanup
- **[Pharaoh2k](https://github.com/Pharaoh2k)**, **[ArkSama](https://github.com/ArkSama)**, **[Fuuko](https://github.com/AsakuraFuuko)** — core contributors and historical maintainers
- **[eymenhuda](https://github.com/eymenhuda)** — faster 14.xx alias-L2 FPKG patch installation (event-driven race spin, merged A53 reads/readbacks and timing diagnostics; PR #17)
- **[Pyro1992](https://github.com/Pyro1992)** — rest-mode wake fix for an open FPKG game on 14.42 (PR #28)
- **[Zha0yuE](https://github.com/Zha0yuE)** — root cause and fix for the 14.42 resume worker underlying PR #28, later generalized to every supported firmware

Additional thanks to **[zecoxao](https://github.com/zecoxao)**, **[flatz](https://github.com/flatz)**, **[idlesauce](https://github.com/idlesauce)**, **[buzzer-re](https://github.com/buzzer-re)**, **[Al-Azif](https://github.com/Al-Azif)**, and everyone who contributed code, testing, and fixes to the historical project.

**ElKerninoStuff 0.1.5 maintainers:** **[Fenix46](https://github.com/Fenix46)** and **BreadJS**.

Related work: [kstuff-lite](https://github.com/EchoStretch/kstuff-lite). Crypto dependencies: [BearSSL](https://www.bearssl.org/) and [Intel ISA-L Crypto](https://github.com/intel/isa-l_crypto).

## License

ElKerninoStuff is licensed under the [GNU General Public License v3.0](LICENSE). Third-party components retain their respective licenses and notices.

---

<p align="center">
  <a href="#building-from-source">Build from source</a> &nbsp; / &nbsp;
  <a href="#credits">Credits</a> &nbsp; / &nbsp;
  <a href="https://github.com/Fenix46/kstuff-ng/issues">Report an issue</a> &nbsp; / &nbsp;
  <a href="https://github.com/sleirsgoevy/ps4jb-payloads/tree/bd-jb">Original kstuff</a>
</p>
