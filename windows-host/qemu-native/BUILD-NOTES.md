# Native Windows QEMU build notes

This document records the isolated native Windows (MSYS2 MINGW64 + WHPX + SDL + slirp)
build recipes used on this Windows host. None of these builds install Linux KVM,
patch the Windows hypervisor, or modify host VBS/security settings.

## Recommended Build: Custom QEMU 11.1.3 (`qemu-11.1.3-whpx-adapted.patch`)

QEMU 11.1.3 is the current maintained point release and **completely supersedes**
the older QEMU 9.2.2 experiment (which failed to boot UEFI Windows 10 under WHPX
with `WHPX: Failed to emulate MMIO access with EmulatorReturnStatus: 2`).

### Provenance (QEMU 11.1.3)

* QEMU: `https://download.qemu.org/qemu-11.1.3.tar.xz`, SHA-256
  `5A8289C7940DC77D3873C81A6C29BA3AFE1446FC9D36E77FA1658CDBECB84B22`.
  Detached `.sig` verified with `gpg --verify` (exit `0`, Good signature from
  `Michael Roth <michael.roth@amd.com>`, RSA key fingerprint
  `CEACC9E15534EBABB82D3FA03353C9CEF108B584`).
* Patch: `windows-host/qemu-native/qemu-11.1.3-whpx-adapted.patch` (26 files,
  29,657 bytes, verified `patch --dry-run -p1` exit `0` against pristine
  `qemu-11.1.3.tar.xz`). See `docs/06-qemu-11.1.3-whpx-analysis.md` for the full
  hunk-by-hunk audit against `zhaodice/qemu-anti-detection`.
* libslirp: same release-pinned commit `26be815b86e8d49add8c9a8b320239b9594ff03d`
  required by `qemu-11.1.3/subprojects/slirp.wrap`.
* Additional MSYS2 packages beyond the 9.2.2 toolchain: `mingw-w64-x86_64-python-wheel`
  plus the QEMU-bundled `meson-1.11.1` and `qemu_qmp-0.0.6` wheels installed
  offline from `qemu-11.1.3/python/wheels/`.

### Build Steps (QEMU 11.1.3)

Apply `qemu-11.1.3-whpx-adapted.patch` (`patch -p1`), skip the optional Windows
development symlink bundle in `scripts/symlink-install-tree.py`, place pinned
libslirp at `subprojects/slirp`, then from an MSYS2 MINGW64 shell:

```sh
../qemu-11.1.3/configure \
  --prefix=C:/absolute/path/to/isolated/qemu-11.1.3-install \
  --target-list=x86_64-softmmu \
  --enable-whpx --enable-sdl --enable-slirp \
  --disable-werror --disable-docs --disable-guest-agent --disable-download
ninja -j 4 qemu-system-x86_64.exe qemu-img.exe
```

> **Windows runtime note:** Do not leave a partial `qemu-bundle/` directory next
> to `qemu-system-x86_64.exe` (QEMU's `get_relocated_path()` treats its presence
> as a live bundle root and fails with `Permission denied` on Windows without
> symlinks). Ensure `subprojects/slirp` and MSYS2 `mingw64/bin` (or copied DLLs)
> are on `PATH`, and pass `-L <share_dir>` pointing to the firmware/data directory.

---

## Historical Experiment: QEMU 9.2.2 (Superseded)

This was an earlier experimental build targeting the legacy `patch-qemu-source.py`
baseline. It compiled cleanly (762/762 Ninja steps) and passed minimal WHPX QMP
and real-mode CPUID probes, but **failed to boot UEFI Windows 10 under WHPX**
(`WHPX: Failed to emulate MMIO access with EmulatorReturnStatus: 2`, exit code 3).

## Source and toolchain provenance

The build was prepared in the Codex chat workspace under `work/`; no system
installation or host virtualization/security setting was changed.

* QEMU: `https://download.qemu.org/qemu-9.2.2.tar.xz`, SHA-256
  `752eaeeb772923a73d536b231e05bcc09c9b1f51690a41ad9973d900e4ec9fbf`.
  The detached `.sig` verified with the
  release key fingerprint `CEACC9E15534EBABB82D3FA03353C9CEF108B584`, as
  published on QEMU's download page.
* MSYS2: `msys2-base-x86_64-20261120.tar.xz` from `repo.msys2.org`, SHA-256
  `bd267f65e3656706d5e3b27d4f7d6c498e8ee3a54fcc3be200b7079bfc01f74a`.
  Its detached signature verified with the MSYS2-published primary key
  fingerprint `0EBF782C5D53F7E5FB02A66746BD761F7A49B0EC`.
* libslirp: the upstream Git source at
  `https://gitlab.freedesktop.org/slirp/libslirp.git`, checked out at commit
  `26be815b86e8d49add8c9a8b320239b9594ff03d`, the commit pinned by the
  signed QEMU release's `subprojects/slirp.wrap`.

GnuPG reported good detached signatures for both archives; the primary
fingerprints were checked against the publishers' websites. MSYS2 package
updates and dependencies were installed using its signed-package checks.
MSYS2 is rolling-release software; the source versions above are pinned, but
this recipe does not promise bit-for-bit reproducible binaries across future
toolchain updates.

## Configuration

An isolated MINGW64 MSYS2 environment was updated and equipped with
`base-devel`, `bison`, `flex`, `git`, and the `mingw-w64-x86_64-` packages
`gcc`, `glib2`, `pixman`, `pkgconf`, `ninja`, `python`, `python-distlib`,
`python-packaging`, `python-pip`, `SDL2`, and `zstd`. The MSYS2 MINGW64
repository did not offer libslirp, so its release-pinned source was checked
out into QEMU's `subprojects/slirp`.

QEMU's bundled Meson and pycotap wheels were installed into the isolated
MSYS2 Python environment from the authenticated QEMU source archive. The
existing `kvm-qemu/scripts/patch-qemu-source.py` was applied with `--brand
ACER --strict-all-files`. The source copy's `scripts/symlink-install-tree.py`
was adjusted to skip its optional development bundle on Windows, because this
account cannot create symlinks. This does not change host Developer Mode and
means executables run from the build tree need an explicit firmware/data path.

From an MSYS2 MINGW64 shell, with an absolute Windows-style local prefix, the
configured command was:

```sh
../qemu-9.2.2/configure \
  --prefix=C:/absolute/path/to/isolated/qemu-install \
  --target-list=x86_64-softmmu \
  --enable-whpx --enable-sdl --enable-slirp \
  --disable-werror --disable-docs --disable-guest-agent --disable-download
ninja -j 3 qemu-system-x86_64.exe qemu-img.exe
```

The Windows archive extractor reported errors creating symlinks in some
unrelated ROM source and test directories. A successful configuration or
compilation alone does not prove all bundled firmware is present or that a
Windows guest will boot. Use a disposable disk for testing; never attach the
running VirtualBox VM's disk to QEMU. The build began with two compiler jobs
and was resumed incrementally with three after checking available memory.

References: [QEMU Windows build environment](https://www.qemu.org/docs/master/devel/build-environment.html),
[QEMU WHPX](https://www.qemu.org/docs/master/system/whpx.html),
[QEMU downloads and release key](https://www.qemu.org/download/),
[MSYS2 installer verification](https://www.msys2.org/docs/installer/).
