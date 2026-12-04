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

Changes to `linux-fix-mana-driver.sh` or its `map.json` entry must also pass its fixture test, as root on Linux or
WSL, with both gawk and mawk (put a directory whose `awk` links to `mawk` first on `PATH` for the second run). It
builds loop-device disks and runs the script end to end: Report, Repair, Rollback, Rollback again, Repair again,
Rollback from the copy on the guest disk, a tampered file, a rebuilt initramfs missing its storage driver, a kernel
without mana, and a rule file that is a symbolic link. The initramfs rebuild runs in a real chroot against a copied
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
