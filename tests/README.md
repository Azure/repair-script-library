# Tests

The repository does not currently run these PowerShell tests in CI. Until automation is added, run
the relevant tests locally and record the commands and results in the pull request.

## NVMe merge gates

Changes to `map.json`, either NVMe readiness detector, `win-enable-nvme-boot-driver.ps1`, or their
shared helpers must pass all three tests from the repository root:

```powershell
pwsh -NoProfile -File ./tests/test-map-catalog.ps1
pwsh -NoProfile -File ./tests/test-win-detect-nvme-readiness-generation.ps1
pwsh -NoProfile -File ./tests/test-win-enable-nvme-boot-driver.ps1
```

Do not merge an affected change when any gate fails or when the pull request does not include the
results. These tests are static and fixture-based; they do not replace the live validation required
for changes that modify a repair script's write behavior.

## MANA readiness merge gates

Changes to `linux-detect-mana-readiness.sh` or its `map.json` entry must pass both tests from the
repository root. The second test needs root on Linux or WSL because it builds disk images and
attaches them as loop devices; it also verifies that the detector writes nothing to the disk and
leaves no mount, snapshot, or loop device behind. Install `xfsprogs` first (it provides `mkfs.xfs`
and `xfs_io`); without it, the XFS and crash-consistent cases are skipped. One case temporarily writes
`/usr/lib/modprobe.d/zz-mana-detector-fixture.conf` on the test machine, to prove the detector never reads the
repair VM's own modprobe configuration, and removes it afterwards.

```powershell
pwsh -NoProfile -File ./tests/test-map-catalog.ps1
```

```bash
sudo bash ./tests/test-linux-detect-mana-readiness.sh .
```

Changes to `win-detect-mana-readiness.ps1`, `win-fix-mana-driver.ps1`, `common/helpers/ManaReadiness.ps1`,
their `map.json` entries, or the `-ReadOnly` mode of `Get-Disk-Partitions-v3.ps1` must pass these tests from the
repository root. The tests use a temporary driver store, an in-memory stand-in for the offreg reader, a small
SYSTEM hive built with `offreg.dll` and read through the real reader (skipped where `offreg.dll` is absent), and a
scratch `HKCU` key in place of a mounted hive; the hive-unload failure test runs the production `Invoke-WithHive`
against that scratch key. They need no elevation; run them in Windows PowerShell 5.1 as
well, because that is what runs on the repair VM.

```powershell
pwsh -NoProfile -File ./tests/test-map-catalog.ps1
pwsh -NoProfile -File ./tests/test-get-disk-partitions-v3.ps1
pwsh -NoProfile -File ./tests/test-win-detect-mana-readiness.ps1
pwsh -NoProfile -File ./tests/test-win-fix-mana-driver.ps1
powershell -NoProfile -ExecutionPolicy Bypass -File ./tests/test-win-detect-mana-readiness.ps1
powershell -NoProfile -ExecutionPolicy Bypass -File ./tests/test-win-fix-mana-driver.ps1
```

`win-fix-mana-driver` writes to the guest, so a change to its write behavior also needs live validation before
merge: Repair on a disabled-service and a driver-missing copy, then boot the source VM on the repaired disk and
confirm the MANA adapter binds, and Rollback on a repaired copy.

For a quick check on Linux or WSL, run the `linux-fix-mana-driver` unit tests without root or Azure credentials:

```bash
bash ./tests/test-linux-fix-mana-driver.sh --unit-only .
```

This runs the planning, file-transform, and manifest fixtures in a temporary directory. It does not attach loop
devices, mount filesystems, or replace the full fixture test below.

Changes to `linux-fix-mana-driver.sh` or its `map.json` entry must also pass its fixture test, as root on Linux or
WSL, with both gawk and mawk (put a directory whose `awk` links to `mawk` first on `PATH` for the second run).
Run the full suite only on a disposable test machine, not a shared host: it uses the host's mount and backup
locations. The suite builds loop-device disks and runs the script end to end: Report, Repair, Rollback, Rollback
again, Repair again, Rollback from the copy on the guest disk, a tampered file, a rebuilt initramfs missing its
storage driver, a kernel without mana, and a rule file that is a symbolic link. It also covers the refusals that
must leave the guest unchanged
(a linked rule file next to a regular one, a linked grub defaults file, a linked initramfs), quoted
`module_blacklist="…"` values, an EFI system partition that fstab does not name, and the parameters as
`az vm repair run` passes them (one space-free token: `rollback=<dir>` arrives as the bare directory). The initramfs rebuild runs in a real chroot against a copied
`/bin/sh` and stand-in `update-initramfs`, `dracut`, `lsinitramfs` and `lsinitrd`. Test-created directories under
`/var/lib/azure-vm-repair` are removed afterwards.

```bash
sudo bash ./tests/test-linux-fix-mana-driver.sh .
```

`linux-fix-mana-driver` writes to the guest, so a change to its write behavior also needs live validation before
merge: Repair, Rollback and Repair again on a copy of a real OS disk for each supported distribution, then boot the
source VM on the repaired disk on a MANA size and confirm the mana driver is loaded.

## Generation 1 to Generation 2 conversion merge gates

Changes to `win-convert-gen1-to-gen2.ps1` or its `map.json` entry must pass both tests from the
repository root:

```powershell
pwsh -NoProfile -File ./tests/test-win-convert-gen1-to-gen2.ps1
pwsh -NoProfile -File ./tests/test-map-catalog.ps1
```

Before merge, use the pull request branch through `--preview` and verify that Report returns
`GEN2_CONVERSION_APPLICABLE`, Convert returns `GEN2_CONVERSION_COMPLETED`, the VM upgrades to
Trusted Launch and boots with Secure Boot and vTPM, and a pre-conversion full backup restores a
bootable Generation 1 VM. Do not use `--run-on-repair` for this source-VM script.
