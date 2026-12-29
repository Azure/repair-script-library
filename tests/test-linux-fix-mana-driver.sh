#!/bin/bash
# Fixture tests for src/linux/linux-fix-mana-driver.sh. From the repository root on Linux (or WSL):
#   bash ./tests/test-linux-fix-mana-driver.sh --unit-only .
#   sudo bash ./tests/test-linux-fix-mana-driver.sh .
# Part 1 exercises the script's pure functions (plan, file transforms, manifest checks). Part 2 builds real
# partitioned disk images, attaches them as loop devices and runs the unmodified script end to end through its
# device override: Report, Repair, Rollback, Rollback again, Repair again, Rollback from the guest copy, and the
# refusals. The initramfs rebuild runs in a real chroot against a small /bin/sh and stand-in update-initramfs,
# dracut, lsinitramfs and lsinitrd copied onto each image. Requires losetup, sfdisk and mkfs.ext4.
set -u
unit_only=0
case "${1:-}" in
    --unit-only) unit_only=1; shift ;;
esac
if [ "$#" -gt 1 ] || [[ "${1:-}" == --* ]]; then
    echo "Usage: $0 [--unit-only] [repository]" >&2
    exit 2
fi
if [ "$unit_only" -eq 0 ] && [ "$EUID" -ne 0 ]; then
    echo 'Loop-device tests require root; use --unit-only to run without root.' >&2
    exit 2
fi
SOURCE_REPO=${1:-.}
WORK=$(mktemp -d /tmp/mana-fix-fixtures.XXXXXX) || exit 2
trap 'rm -rf -- "$WORK"' EXIT
mkdir -p "$WORK/repo" || exit 2
cp -r -- "$SOURCE_REPO/src" "$WORK/repo/" || exit 2
find "$WORK/repo/src/linux" -name '*.sh' -exec sed -i 's/\r$//' {} + || exit 2
cd "$WORK/repo" || exit 2
SCRIPT=src/linux/linux-fix-mana-driver.sh
pass=0
fail=0

check() {   # $1=name $2=condition result (0 ok) $3=detail
    if [ "$2" -eq 0 ]; then pass=$((pass + 1)); else echo "FAIL $1: $3"; fail=$((fail + 1)); fi
}
expect_eq() { if [ "$2" = "$3" ]; then check "$1" 0 ""; else check "$1" 1 "expected [$3] got [$2]"; fi; }
expect_in() { case "$2" in *"$3"*) check "$1" 0 "" ;; *) check "$1" 1 "[$3] not in [$2]" ;; esac; }
expect_not_in() { case "$2" in *"$3"*) check "$1" 1 "[$3] unexpectedly in [$2]" ;; *) check "$1" 0 "" ;; esac; }

# ============================================================================================================
# Part 1: functions
# ============================================================================================================
(
    . src/linux/common/helpers/Logger.sh
    MANA_FIX_SOURCE_ONLY=1 . "$SCRIPT"
    F="$WORK/unit"; mkdir -p "$F"
    out=""

    # --- modprobe rules ---------------------------------------------------------------------------------
    printf '%s\n' '# keep this' 'blacklist mana' 'options mana foo=1' '  install   mana /bin/false \' '     --and-more' \
        'install mana_ib /bin/true' 'blacklist hv-netvsc' 'blacklist mlx5_core' > "$F/m.conf"
    comment_modprobe_rules "$F/m.conf" "$F/m.out" $'blacklist mana\ninstall mana'
    out=$(cat "$F/m.out")
    expect_eq "modprobe: blacklist commented" "$(sed -n 2p "$F/m.out")" "# linux-fix-mana-driver: blacklist mana"
    expect_eq "modprobe: continued install commented on both lines" "$(sed -n 4,5p "$F/m.out" | grep -c '^# linux-fix-mana-driver:')" "2"
    expect_in "modprobe: options kept" "$out" $'\noptions mana foo=1\n'
    expect_in "modprobe: mana_ib untouched" "$out" $'\ninstall mana_ib /bin/true\n'
    expect_in "modprobe: hv-netvsc untouched when not targeted" "$out" $'\nblacklist hv-netvsc\n'
    comment_modprobe_rules "$F/m.conf" "$F/m2.out" 'blacklist hv_netvsc'
    expect_eq "modprobe: hyphenated name matched" "$(grep -c '^# linux-fix-mana-driver: blacklist hv-netvsc' "$F/m2.out")" "1"
    expect_eq "modprobe: comment line unchanged" "$(head -n1 "$F/m.out")" "# keep this"
    # modprobe joins a backslash-continued line with the next before reading the directive.
    printf '%s\n' 'blacklist \' 'mana' 'options \' 'mana foo=1' 'blacklist mlx5_core' > "$F/cont.conf"
    comment_modprobe_rules "$F/cont.conf" "$F/cont.out" 'blacklist mana'
    expect_eq "modprobe: module name on the continued line commented on both lines" "$(sed -n 1,2p "$F/cont.out" | grep -c '^# linux-fix-mana-driver:')" "2"
    expect_eq "modprobe: continued options line untouched" "$(sed -n 3,4p "$F/cont.out")" $'options \\\nmana foo=1'

    # --- kernel command line -------------------------------------------------------------------------
    cat > "$F/c.in" <<'EOF'
GRUB_CMDLINE_LINUX="quiet module_blacklist=mana"
GRUB_CMDLINE_LINUX_DEFAULT="module_blacklist=mana"
	linux	/boot/vmlinuz-6.8 root=UUID=1 ro module_blacklist=foo,mana,bar console=ttyS0
	linux	/boot/vmlinuz-6.8 root=UUID=1 ro modprobe.blacklist=hv-netvsc,mana xmodule_blacklist=mana
set kernelopts="root=UUID=1 ro module_blacklist=mana "
# GRUB_CMDLINE_LINUX="module_blacklist=mana"
options root=UUID=1 module_blacklist=mana_ib,mana2 module_blacklist=mana
EOF
    strip_cmdline_file "$F/c.in" "$F/c.out" "mana;"
    expect_eq "cmdline: last word dropped with its blank" "$(sed -n 1p "$F/c.out")" 'GRUB_CMDLINE_LINUX="quiet"'
    expect_eq "cmdline: only word dropped" "$(sed -n 2p "$F/c.out")" 'GRUB_CMDLINE_LINUX_DEFAULT=""'
    expect_eq "cmdline: list keeps other modules" "$(sed -n 3p "$F/c.out")" $'\tlinux\t/boot/vmlinuz-6.8 root=UUID=1 ro module_blacklist=foo,bar console=ttyS0'
    expect_eq "cmdline: modprobe.blacklist trimmed, look-alike kept" "$(sed -n 4p "$F/c.out")" $'\tlinux\t/boot/vmlinuz-6.8 root=UUID=1 ro modprobe.blacklist=hv-netvsc xmodule_blacklist=mana'
    expect_eq "cmdline: kernelopts in grub.cfg" "$(sed -n 5p "$F/c.out")" 'set kernelopts="root=UUID=1 ro "'
    expect_eq "cmdline: comment kept" "$(sed -n 6p "$F/c.out")" '# GRUB_CMDLINE_LINUX="module_blacklist=mana"'
    expect_eq "cmdline: similar names kept" "$(sed -n 7p "$F/c.out")" 'options root=UUID=1 module_blacklist=mana_ib,mana2'
    strip_cmdline_file "$F/c.in" "$F/c2.out" "hv_netvsc;"
    expect_eq "cmdline: hv-netvsc removed as hv_netvsc" "$(sed -n 4p "$F/c2.out")" $'\tlinux\t/boot/vmlinuz-6.8 root=UUID=1 ro modprobe.blacklist=mana xmodule_blacklist=mana'
    expect_eq "cmdline: module_blacklist needs the exact name" "$(sed -n 3p "$F/c2.out")" "$(sed -n 3p "$F/c.in")"
    # Quoted values: grub.cfg/BLS "a,b", single quotes, and the \"a,b\" escaped inside /etc/default/grub.
    cat > "$F/q.in" <<'EOF'
	linux	/boot/vmlinuz-6.8 ro module_blacklist="foo,mana" quiet
	linux	/boot/vmlinuz-6.8 ro module_blacklist="mana" quiet
options root=UUID=1 ro modprobe.blacklist='mana,bar'
GRUB_CMDLINE_LINUX="ro module_blacklist=\"foo,mana\" quiet"
GRUB_CMDLINE_LINUX="ro module_blacklist=\"mana\""
EOF
    strip_cmdline_file "$F/q.in" "$F/q.out" "mana;"; rc=$?
    expect_eq "cmdline quoted: transform succeeds" "$rc" "0"
    expect_eq "cmdline quoted: double quotes kept, other module kept, ro intact" "$(sed -n 1p "$F/q.out")" $'\tlinux\t/boot/vmlinuz-6.8 ro module_blacklist="foo" quiet'
    expect_eq "cmdline quoted: emptied argument dropped" "$(sed -n 2p "$F/q.out")" $'\tlinux\t/boot/vmlinuz-6.8 ro quiet'
    expect_eq "cmdline quoted: single quotes" "$(sed -n 3p "$F/q.out")" "options root=UUID=1 ro modprobe.blacklist='bar'"
    expect_eq "cmdline quoted: escaped quotes in grub defaults" "$(sed -n 4p "$F/q.out")" 'GRUB_CMDLINE_LINUX="ro module_blacklist=\"foo\" quiet"'
    expect_eq "cmdline quoted: escaped quotes emptied" "$(sed -n 5p "$F/q.out")" 'GRUB_CMDLINE_LINUX="ro"'
    printf '\tlinux\t/boot/vmlinuz-6.8 ro module_blacklist="foo,mana quiet\n' > "$F/u.in"
    strip_cmdline_file "$F/u.in" "$F/u.out" "mana;"; rc=$?
    expect_eq "cmdline quoted: unterminated quote refused" "$rc" "1"
    expect_eq "cmdline_modules: escaped quotes read" "$(cmdline_modules 'ro module_blacklist=\"foo,mana\"' mana)" "mana"

    # --- grubenv ---------------------------------------------------------------------------------------
    { printf '# GRUB Environment Block\nsaved_entry=abc-5.14\nkernelopts=root=UUID=1 ro module_blacklist=mana crashkernel=auto\nboot_success=0\n'; } > "$F/env.body"
    { cat "$F/env.body"; head -c $((1024 - $(wc -c < "$F/env.body"))) /dev/zero | tr '\0' '#'; } > "$F/grubenv"
    strip_cmdline_grubenv "$F/grubenv" "$F/grubenv.out" "mana;"; rc=$?
    expect_eq "grubenv: transform succeeds" "$rc" "0"
    expect_eq "grubenv: stays 1024 bytes" "$(stat -c %s "$F/grubenv.out")" "1024"
    expect_eq "grubenv: kernelopts fixed" "$(grep '^kernelopts=' "$F/grubenv.out")" "kernelopts=root=UUID=1 ro crashkernel=auto"
    expect_eq "grubenv: other variables kept" "$(grep -c -E '^(saved_entry=abc-5.14|boot_success=0)$' "$F/grubenv.out")" "2"
    head -c 1000 "$F/grubenv" > "$F/bad.env"
    strip_cmdline_grubenv "$F/bad.env" "$F/bad.out" "mana;"; rc=$?
    expect_eq "grubenv: malformed block refused" "$rc" "1"

    # --- planning --------------------------------------------------------------------------------------
    ev() { printf '{"verdict":"%s","problems":"%s","riskIndicators":"%s","unknowns":"%s","os":{"family":"linux","distro":"%s","version":"%s"},"guest":{"osPartition":"/dev/x1","newestKernel":"6.8.0-1041-azure","kernels":[%s],"ruleEvidence":"%s"}}' "$@"; }
    K1='{"version":"6.8.0-1041-azure","mana":"present-module","hvNetvsc":"present-module"}'
    plan_repair "$(ev NOT_READY 'mana-driver-disabled;' '' '' ubuntu 22.04 "$K1" '/etc/modprobe.d/x.conf: blacklist mana;kernel command line: module_blacklist=mana;')"
    expect_eq "plan: modprobe rule" "$PLAN_MODPROBE" "/etc/modprobe.d/x.conf|blacklist|mana"
    expect_eq "plan: cmdline module" "$PLAN_CMDLINE" "mana;"
    expect_in "plan: initramfs rebuild planned" "$PLAN_ACTIONS" "rebuild the initramfs of kernel 6.8.0-1041-azure"
    expect_eq "plan: no blockers" "$PLAN_BLOCKERS" ""
    plan_repair "$(ev NOT_READY 'mana-driver-disabled;' '' '' ubuntu 22.04 "$K1" '/usr/lib/modprobe.d/v.conf: install mana (blocks);')"
    expect_in "plan: vendor rule overridden from /etc" "$PLAN_ACTIONS" "override /usr/lib/modprobe.d/v.conf with /etc/modprobe.d/v.conf"
    plan_repair "$(ev UNKNOWN '' '' 'mana-rule-effect-unknown;' ubuntu 22.04 "$K1" '/etc/modprobe.d/x.conf: install mana (unknown);')"
    expect_in "plan: unknown blocks" "$PLAN_BLOCKERS" "assessment-incomplete:mana-rule-effect-unknown"
    plan_repair "$(ev READY '' '' '' ubuntu 22.04 "$K1" '/etc/modprobe.d/x.conf: blacklist mana;kernel command line: module_blacklist=mana;')"
    expect_eq "plan: rule without a reported problem (built-in driver) is left alone" "$PLAN_ACTIONS$PLAN_BLOCKERS" ""
    expect_eq "plan: built-in driver rules reported as not changed" "$PLAN_LATENT" "/etc/modprobe.d/x.conf: blacklist mana;kernel command line: module_blacklist=mana;"
    plan_repair "$(ev READY '' 'pending-boot-config-disables-mana;' '' ubuntu 22.04 "$K1" 'pending at next grub-mkconfig: module_blacklist=mana;')"
    expect_eq "plan: pending grub default fixed" "$PLAN_CMDLINE" "mana;"
    plan_repair "$(ev NOT_READY 'synthetic-driver-disabled;' '' '' ubuntu 22.04 "$K1" 'kernel command line: modprobe.blacklist=hv-netvsc;')"
    expect_eq "plan: hv_netvsc on the command line" "$PLAN_CMDLINE" "hv_netvsc;"
    expect_not_in "plan: no initramfs rebuild for a command-line-only fix" "$PLAN_ACTIONS" "initramfs"
    plan_repair "$(ev NOT_READY 'mana-driver-disabled;' '' '' ubuntu 22.04 "$K1" '/run/modprobe.d/r.conf: blacklist mana;')"
    expect_in "plan: /run rule refused" "$PLAN_BLOCKERS" "modprobe-rule-location-unsupported:/run/modprobe.d/r.conf"
    plan_repair "$(ev NOT_READY 'mana-driver-disabled;' '' '' ubuntu 22.04 "$K1" '')"
    expect_in "plan: disabled driver without a rule refused" "$PLAN_BLOCKERS" "no-rule-found-for-disabled-driver"
    plan_repair ""
    expect_eq "plan: no evidence refused" "$PLAN_BLOCKERS" "detector-produced-no-verdict;"

    # --- missing driver guidance ---------------------------------------------------------------------------
    K2='{"version":"5.15.0-1001-azure","mana":"missing","hvNetvsc":"present-module"},{"version":"5.15.0-1000-azure","mana":"present-module","hvNetvsc":"present-module"}'
    json=$(ev NOT_READY 'mana-driver-missing;' '' '' ubuntu 22.04 "$K2" '' | sed 's/"newestKernel":"[^"]*"/"newestKernel":"5.15.0-1001-azure"/')
    plan_repair "$json"
    expect_in "missing: blocker" "$PLAN_BLOCKERS" "mana-driver-missing"
    missing_driver_guidance "$json"
    expect_in "guidance: apt command" "$GUIDANCE" "apt-get install -y linux-azure"
    expect_in "guidance: minimum kernel" "$GUIDANCE" "5.15.0-1096.105"
    expect_in "guidance: installed kernel with mana" "$GUIDANCE" "Installed kernel 5.15.0-1000-azure already includes it"
    # Only hv_netvsc missing: the message names it, and a kernel without hv_netvsc is never suggested.
    K3='{"version":"6.8.0-2-azure","mana":"present-module","hvNetvsc":"missing"},{"version":"6.8.0-1-azure","mana":"present-module","hvNetvsc":"missing"},{"version":"6.8.0-0-azure","mana":"missing","hvNetvsc":"present-module"}'
    json=$(ev NOT_READY 'synthetic-driver-missing;' '' '' ubuntu 24.04 "$K3" '' | sed 's/"newestKernel":"[^"]*"/"newestKernel":"6.8.0-2-azure"/')
    missing_driver_guidance "$json"
    expect_in "guidance: hv_netvsc named" "$GUIDANCE" "has no hv_netvsc (synthetic network) driver"
    expect_not_in "guidance: not described as missing mana" "$GUIDANCE" "has no MANA driver"
    expect_in "guidance: kernel with hv_netvsc suggested" "$GUIDANCE" "Installed kernel 6.8.0-0-azure already includes it"
    expect_not_in "guidance: kernel without hv_netvsc not suggested" "$GUIDANCE" "6.8.0-1-azure"
    expect_not_in "guidance: no Accelerated Networking advice for hv_netvsc" "$GUIDANCE" "turn off Accelerated Networking"
    missing_driver_guidance "$(ev NOT_READY 'mana-driver-missing;' '' '' sles 15-SP6 "$K1" '')"
    expect_in "guidance: SLES" "$GUIDANCE" "zypper install -y kernel-azure"
    missing_driver_guidance "$(ev NOT_READY 'mana-driver-missing;' '' '' almalinux 9.6 "$K1" '')"
    expect_in "guidance: RHEL family" "$GUIDANCE" "dnf -y update kernel"
    missing_driver_guidance "$(ev NOT_READY 'mana-driver-missing;' '' '' azurelinux 3.0 "$K1" '')"
    expect_in "guidance: Azure Linux" "$GUIDANCE" "tdnf -y update kernel"

    # --- parameters ----------------------------------------------------------------------------------------
    MODE=Report; parse_parameters repair /dev/sdc; expect_eq "params: mode and device" "$MODE $DEVICE" "Repair /dev/sdc"
    MODE=Report; parse_parameters Rollback backup=/etc; rc=$?; expect_eq "params: arbitrary backup dir refused" "$rc" "1"
    MODE=Report; parse_parameters Rollback backup=/var/lib/azure-vm-repair/mana-repair-20261204120000-abc123/manifest.tsv; rc=$?
    expect_eq "params: manifest path accepted" "$rc:$BACKUP_DIR" "0:/var/lib/azure-vm-repair/mana-repair-20261204120000-abc123"
    parse_parameters 'x;rm'; rc=$?; expect_eq "params: unknown token refused" "$rc" "1"
    # What the script receives from az vm repair run. _process_bash_parameters (vm-repair repair_utils.py) passes only
    # the text after '=' of a name=value token that does not start with '++', and joins the tokens with spaces into one
    # Run Command value, which the Linux agent exports unquoted: a value with a space never reaches the script.
    through_cli() {   # prints the script's arguments, or fails as Run Command would
        local a out=""
        for a in "$@"; do case "$a" in ++*) a="${a#++}" ;; *=*) a="${a#*=}" ;; esac; out="${out:+$out }$a"; done
        case "$out" in *' '*) return 1 ;; esac
        printf '%s\n' "$out"
    }
    D=/var/lib/azure-vm-repair/mana-repair-20261204120000-abc123
    through_cli Rollback "backup=$D" >/dev/null; rc=$?
    expect_eq "params: two tokens cannot pass through az vm repair run (why rollback=<dir> is one token)" "$rc" "1"
    MODE=Report; BACKUP_DIR=""; parse_parameters "$(through_cli "rollback=$D")"; rc=$?
    expect_eq "params: documented rollback=<dir> works through az vm repair run" "$rc:$MODE:$BACKUP_DIR" "0:Rollback:$D"
    MODE=Report; BACKUP_DIR=""; parse_parameters "rollback=$D"; rc=$?
    expect_eq "params: rollback=<dir> run directly" "$rc:$MODE:$BACKUP_DIR" "0:Rollback:$D"
    MODE=Report; BACKUP_DIR=""; DEVICE=""; parse_parameters "$(through_cli "rollback=$D,/dev/sdc")"; rc=$?
    expect_eq "params: rollback with a device through az vm repair run" "$rc:$MODE:$BACKUP_DIR:$DEVICE" "0:Rollback:$D:/dev/sdc"
    MODE=Report; BACKUP_DIR=""; DEVICE=""; parse_parameters "$(through_cli Repair,/dev/sdc)"; rc=$?
    expect_eq "params: Repair,/dev/sdc through az vm repair run" "$rc:$MODE:$DEVICE" "0:Repair:/dev/sdc"
    MODE=Report; parse_parameters "$(through_cli mode=Repair)"; expect_eq "params: mode=Repair through az vm repair run" "$MODE" "Repair"
    MODE=Report; BACKUP_DIR=""; parse_parameters Repair "$D"; rc=$?; expect_eq "params: backup directory with Repair refused" "$rc" "1"
    MODE=Report; BACKUP_DIR=""; parse_parameters /var/lib/azure-vm-repair/../../etc; rc=$?; expect_eq "params: bare path outside the pattern refused" "$rc" "1"

    # --- repair VM's own devices -----------------------------------------------------------------------------
    own=$(device_stack /); rc=$?
    expect_eq "device_stack: the repair VM's root device is identified" "$rc:$([ -n "$own" ] && echo found)" "0:found"

    # --- atomic replace --------------------------------------------------------------------------------------
    ROOT="$F/noselinux"; mkdir -p "$ROOT"
    printf 'original\n' > "$F/r.conf"; chmod 0640 "$F/r.conf"; printf 'new\n' > "$F/r.new"
    replace_file "$F/r.conf" "$F/r.new"; rc=$?
    expect_eq "replace_file: content replaced, mode kept" "$rc:$(cat "$F/r.conf"):$(stat -c %a "$F/r.conf")" "0:new:640"
    replace_file "$F/r.conf" "$F/does-not-exist"; rc=$?
    expect_eq "replace_file: failed write leaves the file whole" "$rc:$(cat "$F/r.conf")" "1:new"
    expect_eq "replace_file: no temporary file left" "$(find "$F" -maxdepth 1 -name '*mana-fix-*' | wc -l)" "0"

    # --- SELinux labels: required on an enforcing guest -----------------------------------------------------
    setxl() { python3 -c 'import os, sys; os.setxattr(sys.argv[1], "security.selinux", sys.argv[2].encode() + b"\0")' "$1" "$2"; }
    LBL=system_u:object_r:modules_conf_t:s0
    ROOT="$F/sel"; mkdir -p "$ROOT/etc/selinux" "$ROOT/etc/modprobe.d"; echo ref > "$ROOT/etc/modprobe.d/ref.conf"
    printf 'SELINUX=enforcing\n' > "$ROOT/etc/selinux/config"
    ERROR_TEXT=""; label_for_new_file "$ROOT/etc/modprobe.d/ref.conf" /etc/modprobe.d/v.conf; rc=$?
    expect_eq "selinux: enforcing guest, reference label unreadable: refused" "$rc" "1"
    expect_in "selinux: refusal explained" "$ERROR_TEXT" "enforces SELinux"
    printf 'SELINUX=permissive\n' > "$ROOT/etc/selinux/config"
    label_for_new_file "$ROOT/etc/modprobe.d/ref.conf" /etc/modprobe.d/v.conf; rc=$?
    expect_eq "selinux: permissive guest, label unreadable: warning only" "$rc:$NEW_LABEL" "0:"
    printf 'SELINUX=enforcing\n' > "$ROOT/etc/selinux/config"; setxl "$ROOT/etc/modprobe.d/ref.conf" "$LBL"
    label_for_new_file "$ROOT/etc/modprobe.d/ref.conf" /etc/modprobe.d/v.conf; rc=$?
    expect_eq "selinux: enforcing guest, reference labeled: label taken" "$rc:$NEW_LABEL" "0:$LBL"
    replace_file "$ROOT/etc/modprobe.d/new.conf" "$F/r.new" "" "$LBL"; rc=$?
    expect_eq "selinux: created file labeled and verified" "$rc:$(read_label "$ROOT/etc/modprobe.d/new.conf")" "0:$LBL"
    out=$( write_label() { return 1; }; replace_file "$ROOT/etc/modprobe.d/fail.conf" "$F/r.new" "" "$LBL"; echo "$?:$([ -e "$ROOT/etc/modprobe.d/fail.conf" ] && echo created || echo absent)" )
    expect_eq "selinux: label that cannot be set: write fails, file not created" "$out" "1:absent"
    out=$( read_label() { echo other_u:object_r:etc_t:s0; }; replace_file "$ROOT/etc/modprobe.d/fail.conf" "$F/r.new" "" "$LBL"; echo "$?:$([ -e "$ROOT/etc/modprobe.d/fail.conf" ] && echo created || echo absent)" )
    expect_eq "selinux: label that does not read back: write fails, file not created" "$out" "1:absent"
    expect_eq "selinux: no temporary file left" "$(find "$ROOT/etc/modprobe.d" -name '*mana-fix-*' | wc -l)" "0"

    # enforcing=1 on the kernel command line makes a permissive config enforcing; it never relaxes one.
    mkdir -p "$ROOT/etc/default"; printf 'SELINUX=permissive\n' > "$ROOT/etc/selinux/config"
    printf 'GRUB_CMDLINE_LINUX="quiet"\n# GRUB_CMDLINE_LINUX="enforcing=1"\n' > "$ROOT/etc/default/grub"
    expect_eq "selinux: permissive config, commented enforcing=1 ignored" "$(guest_selinux_mode)" "permissive"
    printf 'GRUB_CMDLINE_LINUX="quiet enforcing=1"\n' > "$ROOT/etc/default/grub"
    expect_eq "selinux: permissive config, enforcing=1 on the command line" "$(guest_selinux_mode)" "enforcing"
    printf 'SELINUX=enforcing\n' > "$ROOT/etc/selinux/config"; printf 'GRUB_CMDLINE_LINUX="enforcing=0"\n' > "$ROOT/etc/default/grub"
    expect_eq "selinux: enforcing=0 does not relax an enforcing config" "$(guest_selinux_mode)" "enforcing"
    rm -f "$ROOT/etc/default/grub"

    # The rebuilt initramfs cannot be labeled on an enforcing guest: Repair fails, the original image goes back, and a
    # label that cannot be restored on it is named in the error with the restorecon step. chroot is stubbed.
    BI="$F/bi"; ROOT="$BI/root"; mkdir -p "$ROOT/etc/selinux" "$ROOT/boot" "$ROOT/etc/modprobe.d"
    printf 'SELINUX=enforcing\n' > "$ROOT/etc/selinux/config"
    echo original > "$ROOT/boot/initrd.img-6.8.0-9"; setxl "$ROOT/boot/initrd.img-6.8.0-9" system_u:object_r:boot_t:s0
    out=$(
        BACKUP_DIR="$BI/bk"; mkdir -p "$BACKUP_DIR"; WORK_DIR="$BI"; GUEST_BACKUP=""; MANIFEST_ENTRIES=""; MANIFEST_CREATED=x
        DET_JSON='{"guest":{"newestKernel":"6.8.0-9","kernels":[{"version":"6.8.0-9","mana":"present-module","hvNetvsc":"present-module"}]}}'
        INITRAMFS_IMAGE=/boot/initrd.img-6.8.0-9; INITRAMFS_LABEL=system_u:object_r:boot_t:s0; ERROR_TEXT=""
        bind_for_chroot() { return 0; }
        module_exists() { [ "$2" = hv_storvsc ]; }
        chroot() {
            shift
            case "$*" in
                *"command -v update-initramfs"*) return 0 ;;
                update-initramfs*) rm -f "$ROOT/boot/initrd.img-6.8.0-9"; echo rebuilt > "$ROOT/boot/initrd.img-6.8.0-9" ;;
                lsinitramfs*) printf 'usr/lib/modules/6.8.0-9/kernel/drivers/scsi/hv_storvsc.ko.zst\n' ;;
                *) return 1 ;;
            esac
        }
        write_label() { return 1; }
        rebuild_initramfs >/dev/null 2>&1; rc=$?
        printf '%s|%s|%s|%s' "$rc" "$(cat "$ROOT/boot/initrd.img-6.8.0-9")" "$ERROR_TEXT" "$MANIFEST_ENTRIES"
    )
    IFS='|' read -r b_rc b_content b_err b_manifest <<< "$out"
    expect_eq "rebuild label failure: Repair step fails" "$b_rc" "1"
    expect_eq "rebuild label failure: original image back" "$b_content" "original"
    expect_in "rebuild label failure: names the label" "$b_err" "Could not set the SELinux label system_u:object_r:boot_t:s0 on the rebuilt"
    expect_in "rebuild label failure: restorecon step in the error (original not relabeled)" "$b_err" "restorecon -v /boot/initrd.img-6.8.0-9"
    expect_eq "rebuild label failure: restored image dropped from the journal" "$b_manifest" ""

    # --- guest manifest copy ---------------------------------------------------------------------------------
    ROOT="$F/noselinux"; BACKUP_DIR="$F/bk2"; GUEST_BACKUP="$F/gb"; mkdir -p "$BACKUP_DIR" "$GUEST_BACKUP"
    MANIFEST_ENTRIES=""; MANIFEST_CREATED=2026-01-01T00:00:00Z; GUEST_COPY_INCOMPLETE=0; GUEST_MANIFEST_STALE=0
    write_manifest applied >/dev/null
    expect_eq "guest manifest: copied, status complete" "$(guest_copy_status):$(cmp -s "$BACKUP_DIR/manifest.tsv" "$GUEST_BACKUP/manifest.tsv" && echo same)" "complete:same"
    out=$( cp() { return 1; }; write_manifest applied >/dev/null; echo "$?:$(guest_copy_status):$([ -e "$GUEST_BACKUP/manifest.tsv" ] && echo present || echo removed)" )
    expect_eq "guest manifest: failed copy marks the copy incomplete and removes the old manifest" "$out" "0:incomplete:removed"
    echo old > "$GUEST_BACKUP/manifest.tsv"
    out=$( cp() { return 1; }; rm() { return 1; }; write_manifest applied >/dev/null; echo "$(guest_copy_status)" )
    expect_eq "guest manifest: failed copy that cannot be removed is reported stale" "$out" "stale"
    GUEST_BACKUP=""; expect_eq "guest manifest: no guest copy" "$(guest_copy_status)" "none"

    # --- guest paths and manifests -------------------------------------------------------------------------
    ROOT="$F/root"; mkdir -p "$ROOT/etc/modprobe.d" "$ROOT/boot/grub" "$F/elsewhere"
    ln -s "$F/elsewhere" "$ROOT/etc/default"
    guest_path /etc/default/grub >/dev/null; rc=$?
    expect_eq "guest_path: a link on the path is refused" "$rc" "1"
    expect_eq "guest_path: plain path" "$(guest_path /etc/modprobe.d/a.conf)" "$ROOT/etc/modprobe.d/a.conf"
    guest_path /etc/../etc/x >/dev/null; rc=$?; expect_eq "guest_path: dot-dot refused" "$rc" "1"
    mkdir -p "$ROOT/usr/lib/modprobe.d"; ln -s usr/lib "$ROOT/lib"; echo v > "$ROOT/usr/lib/modprobe.d/v.conf"
    expect_eq "guest_read_path: relative link followed inside the guest" "$(guest_read_path /lib/modprobe.d/v.conf)" "$ROOT/usr/lib/modprobe.d/v.conf"
    ln -s /usr/lib/modprobe.d "$ROOT/etc/modprobe.d/abs"
    expect_eq "guest_read_path: absolute link resolved at the guest root" "$(guest_read_path /etc/modprobe.d/abs/v.conf)" "$ROOT/usr/lib/modprobe.d/v.conf"
    ln -s ../../../../../../etc "$ROOT/usr/lib/up"
    expect_eq "guest_read_path: .. stops at the guest root" "$(guest_read_path /usr/lib/up/modprobe.d)" "$ROOT/etc/modprobe.d"
    ln -s loop1 "$ROOT/loop2"; ln -s loop2 "$ROOT/loop1"
    guest_read_path /loop1/x >/dev/null; rc=$?; expect_eq "guest_read_path: link loop refused" "$rc" "1"
    # Non-merged /usr: /usr/lib/modules/K exists without the module, /lib/modules/K holds it.
    rm -f "$ROOT/lib"; mkdir -p "$ROOT/usr/lib/modules/6.1.0-9" "$ROOT/lib/modules/6.1.0-9/kernel/drivers/scsi"
    : > "$ROOT/lib/modules/6.1.0-9/kernel/drivers/scsi/hv_storvsc.ko.xz"
    module_exists 6.1.0-9 hv_storvsc; rc=$?; expect_eq "module_exists: found in the second modules directory" "$rc" "0"
    module_exists 6.1.0-9 nvme; rc=$?; expect_eq "module_exists: absent everywhere" "$rc" "1"
    rm -rf "$ROOT/lib"; ln -s usr/lib "$ROOT/lib"
    echo new > "$ROOT/boot/grub/grub.cfg"; echo old > "$F/001.bak"; echo override > "$ROOT/etc/modprobe.d/o.conf"
    GUEST_UUID=u1
    mk() { printf '#schema\t%s\n#osPartitionUuid\t%s\n' "$1" "$2" > "$F/manifest.tsv"; shift 2; printf '%s\n' "$@" >> "$F/manifest.tsv"; }
    S_NEW=$(sha_of "$ROOT/boot/grub/grub.cfg"); S_OLD=$(sha_of "$F/001.bak"); S_OV=$(sha_of "$ROOT/etc/modprobe.d/o.conf")
    mk "$MANIFEST_SCHEMA" u1 "modified	/boot/grub/grub.cfg	001.bak	$S_OLD	$S_NEW" "created	/etc/modprobe.d/o.conf	002.bak	-	$S_OV"
    out=$(check_manifest "$F/manifest.tsv" "$F"); rc=$?
    expect_eq "manifest: valid" "$rc" "0"
    expect_in "manifest: restore planned" "$out" "restore modified /boot/grub/grub.cfg 001.bak"
    expect_in "manifest: override removal planned" "$out" "restore created /etc/modprobe.d/o.conf"
    mk "$MANIFEST_SCHEMA" u2 "modified	/boot/grub/grub.cfg	001.bak	$S_OLD	$S_NEW"
    check_manifest "$F/manifest.tsv" "$F" >/dev/null; rc=$?; expect_eq "manifest: other disk refused" "$rc" "1"
    mk "$MANIFEST_SCHEMA" u1 "modified	/etc/passwd	001.bak	$S_OLD	$S_NEW"
    check_manifest "$F/manifest.tsv" "$F" >/dev/null; rc=$?; expect_eq "manifest: path outside the allow-list refused" "$rc" "1"
    mk "$MANIFEST_SCHEMA" u1 "created	/boot/grub/grub.cfg	001.bak	-	$S_NEW"
    check_manifest "$F/manifest.tsv" "$F" >/dev/null; rc=$?; expect_eq "manifest: deleting a boot file refused" "$rc" "1"
    mk "$MANIFEST_SCHEMA" u1 "modified	/boot/grub/grub.cfg	001.bak	$S_NEW	$S_NEW"
    check_manifest "$F/manifest.tsv" "$F" >/dev/null; rc=$?; expect_eq "manifest: backup hash mismatch refused" "$rc" "1"
    expect_in "manifest: altered backup named as altered" "$ERROR_TEXT" "was altered"
    # A guest-disk copy where Repair skipped a large backup for lack of space: refused as a whole, with the reason.
    mk "$MANIFEST_SCHEMA" u1 "modified	/boot/grub/grub.cfg	001.bak	$S_OLD	$S_NEW" "modified	/boot/initrd.img-6.8	009.bak	$S_OLD	rebuilt"
    check_manifest "$F/manifest.tsv" "$F" >/dev/null; rc=$?
    expect_eq "manifest: missing backup refused" "$rc" "1"
    expect_in "manifest: missing backup explained" "$ERROR_TEXT" "009.bak of /boot/initrd.img-6.8 is not in"
    # An initramfs that cannot be put back keeps its journal entry, so Rollback still restores it.
    BACKUP_DIR="$F/bk"; mkdir -p "$BACKUP_DIR"; GUEST_BACKUP=""; ERROR_TEXT="dracut failed."
    MANIFEST_ENTRIES="modified	/boot/initrd.img-6.8	009.bak	$S_OLD	rebuilt"$'\n'
    restore_image /boot/initrd.img-6.8 ""; rc=$?
    expect_eq "restore_image: failure reported" "$rc" "1"
    expect_in "restore_image: journal entry kept" "$MANIFEST_ENTRIES" "/boot/initrd.img-6.8	009.bak"
    expect_in "restore_image: explained" "$ERROR_TEXT" "is restored by Rollback"
    echo edited > "$ROOT/boot/grub/grub.cfg"
    mk "$MANIFEST_SCHEMA" u1 "modified	/boot/grub/grub.cfg	001.bak	$S_OLD	$S_NEW"
    check_manifest "$F/manifest.tsv" "$F" >/dev/null; rc=$?; expect_eq "manifest: file changed after Repair refused" "$rc" "1"
    echo old > "$ROOT/boot/grub/grub.cfg"
    out=$(check_manifest "$F/manifest.tsv" "$F"); expect_in "manifest: already restored is done" "$out" "done modified /boot/grub/grub.cfg"
    mk "other/1" u1 "modified	/boot/grub/grub.cfg	001.bak	$S_OLD	$S_NEW"
    check_manifest "$F/manifest.tsv" "$F" >/dev/null; rc=$?; expect_eq "manifest: other schema refused" "$rc" "1"

    echo "UNIT $pass $fail"
) > "$WORK/unit.log" 2>&1
grep '^FAIL' "$WORK/unit.log"
read -r _ up uf < <(grep '^UNIT' "$WORK/unit.log" || echo "UNIT 0 1")
pass=$((pass + up)); fail=$((fail + uf))
[ "$up" -gt 0 ] || { echo "FAIL unit tests did not run:"; tail -n 20 "$WORK/unit.log"; }
echo "Part 1: $up passed, $uf failed"

if [ "$unit_only" -eq 1 ]; then
    echo 'Skipping loop-device tests (--unit-only).'
    [ "$up" -gt 0 ] && [ "$uf" -eq 0 ]
    exit $?
fi

# ============================================================================================================
# Part 2: end to end on loop devices
# ============================================================================================================
STATE_BEFORE=$(ls -d /var/lib/azure-vm-repair/mana-repair-* 2>/dev/null || true)

cleanup_fixtures() {
    local d
    for d in $(ls -d /var/lib/azure-vm-repair/mana-repair-* 2>/dev/null || true); do
        printf '%s\n' "$STATE_BEFORE" | grep -qxF "$d" || rm -rf "$d"
    done
    rmdir /var/lib/azure-vm-repair 2>/dev/null || true
    # Literal prefix matches: $WORK comes from mktemp and its '.' must not act as a regex wildcard.
    for m in $(findmnt -rn -o TARGET | awk -v w="$WORK/" 'index($0, w) == 1 || index($0, "/tmp/mana-fix-root-") == 1' | sort -r); do umount "$m" 2>/dev/null; done
    for l in $(losetup -a 2>/dev/null | grep -F "($WORK/" | cut -d: -f1); do losetup -d "$l" 2>/dev/null; done
}
trap cleanup_fixtures EXIT

KV=6.8.0-1041-azure

copy_with_libs() {   # $1=root $2=binary
    local lib
    mkdir -p "$1$(dirname "$2")"; cp -L "$2" "$1$2"
    for lib in $(ldd "$2" 2>/dev/null | grep -oE '/[^ ]+' || true); do mkdir -p "$1$(dirname "$lib")"; cp -L "$lib" "$1$lib"; done
}

# A guest with kernel $KV (mana, hv_netvsc and hv_storvsc as modules), grub.cfg, and stand-in initramfs tools.
# $2=ubuntu (update-initramfs, /boot/initrd.img-K) or dracut (/boot/initramfs-K.img). $3=stand-in image includes
# hv_storvsc (yes|no).
new_guest() {   # $1=name -> prints loop device; root mounted at $WORK/$1.mnt
    local name=$1 flavour=${2:-ubuntu} storvsc=${3:-yes} img="$WORK/$1.img" loop r
    truncate -s 300M "$img"
    # ESP=1 adds a second, vfat EFI system partition that fstab does not name.
    if [ "${ESP:-0}" = 1 ]; then printf 'label: gpt\n,250M,L\n,,U\n' | sfdisk -q "$img" >/dev/null
    else printf 'label: gpt\n,,L\n' | sfdisk -q "$img" >/dev/null; fi
    loop=$(losetup -fP --show "$img")
    udevadm settle 2>/dev/null || true
    mkfs.ext4 -q -F "${loop}p1"
    [ "${ESP:-0}" = 1 ] && mkfs.vfat "${loop}p2" >/dev/null 2>&1
    udevadm trigger "${loop}p1" 2>/dev/null; udevadm settle 2>/dev/null || true
    r="$WORK/$name.mnt"; mkdir -p "$r"; mount "${loop}p1" "$r"
    mkdir -p "$r/etc/modprobe.d" "$r/etc/default" "$r/boot/grub" "$r/dev" "$r/proc" "$r/sys" "$r/var/lib" "$r/usr/sbin" "$r/usr/bin" "$r/tmp"
    printf 'ID=ubuntu\nVERSION_ID="22.04"\n' > "$r/etc/os-release"
    local d="$r/lib/modules/$KV/kernel/drivers"
    mkdir -p "$d/net/ethernet/microsoft/mana" "$d/net/hyperv" "$d/scsi"
    : > "$r/lib/modules/$KV/modules.builtin"
    [ "${NO_MANA:-0}" = 1 ] || : > "$d/net/ethernet/microsoft/mana/mana.ko.zst"
    : > "$d/net/hyperv/hv_netvsc.ko.zst"; : > "$d/scsi/hv_storvsc.ko.zst"
    printf 'GRUB_DEFAULT=0\nGRUB_CMDLINE_LINUX=""\n' > "$r/etc/default/grub"
    printf 'set default=0\nmenuentry Ubuntu {\n\tlinux\t/boot/vmlinuz-%s root=UUID=0000 ro console=ttyS0 %s\n}\n' "$KV" "${GRUB_EXTRA:-}" > "$r/boot/grub/grub.cfg"
    copy_with_libs "$r" /bin/sh; copy_with_libs "$r" "$(command -v mv)"; copy_with_libs "$r" "$(command -v sleep)"
    local lines="echo \"usr/lib/modules/\$kv/kernel/drivers/net/hyperv/hv_netvsc.ko.zst\""
    [ "$storvsc" = yes ] && lines="$lines; echo \"usr/lib/modules/\$kv/kernel/drivers/scsi/hv_storvsc.ko.zst\""
    lines="$lines; for f in /etc/modprobe.d/*.conf; do [ -f \"\$f\" ] || continue; while IFS= read -r l; do echo \"conf:\$f:\$l\"; done < \"\$f\"; done"
    if [ "$flavour" = ubuntu ]; then
        printf '#!/bin/sh\nkv=""\nwhile [ $# -gt 0 ]; do case "$1" in -k) shift; kv="$1" ;; esac; shift; done\n{ echo rebuilt; %s; } > "/boot/initrd.img-$kv.new"; mv -f "/boot/initrd.img-$kv.new" "/boot/initrd.img-$kv"\n' "$lines" > "$r/usr/sbin/update-initramfs"
        printf '#!/bin/sh\nwhile IFS= read -r l; do echo "$l"; done < "$1"\n' > "$r/usr/bin/lsinitramfs"
        echo original > "$r/boot/initrd.img-$KV"
    else
        printf '#!/bin/sh\nimg=""; kv=""; drv=""\nwhile [ $# -gt 0 ]; do case "$1" in -f) ;; --add-drivers) shift; drv="$1" ;; *) if [ -z "$img" ]; then img="$1"; else kv="$1"; fi ;; esac; shift; done\n{ echo "rebuilt drivers=$drv"; %s; } > "$img.new"; mv -f "$img.new" "$img"\nsleep 60 </dev/null >/dev/null 2>&1 &\n' "$lines" > "$r/usr/sbin/dracut"
        printf '#!/bin/sh\nwhile IFS= read -r l; do echo "$l"; done < "$1"\n' > "$r/usr/bin/lsinitrd"
        echo original > "$r/boot/initramfs-$KV.img"
    fi
    chmod 0755 "$r"/usr/sbin/* "$r"/usr/bin/*
    echo "$loop"
}

OUT=""; JSON=""; RC=0
run_fix() {   # $1=loop, rest=parameters; the guest must be unmounted
    local loop=$1; shift
    OUT=$(bash -e "$SCRIPT" "$loop" "$@" 2>&1); RC=$?
    JSON=$(printf '%s\n' "$OUT" | sed -n 's/.*\[MANA-REPAIR-JSON\]//p' | tail -n1)
    if [ -n "$JSON" ] && command -v python3 >/dev/null 2>&1; then
        printf '%s' "$JSON" | python3 -c 'import json,sys; json.loads(sys.stdin.read())' 2>/dev/null || JSON="INVALID-JSON:$JSON"
    fi
}
field() { printf '%s' "$JSON" | grep -o "\"$1\":\"[^\"]*\"" | head -n1 | sed "s/^\"$1\":\"//; s/\"\$//"; }
attach() { mount "${1}p1" "$WORK/$2.mnt"; }
detach() { umount "$WORK/$2.mnt"; sync; }
img_sha() { sha256sum "$WORK/$1.img" | cut -d' ' -f1; }
left_behind() {   # $1=loop: nothing of the run may stay mounted or read-only
    local r=0
    findmnt -rn -S "${1}p1" >/dev/null 2>&1 && r=1
    [ "$(blockdev --getro "${1}p1")" = "0" ] || r=1
    ls -d /tmp/mana-fix-root-* >/dev/null 2>&1 && r=1
    return $r
}
backup_of() { printf '%s' "$JSON" | sed -n 's/.*"backupDir":"\([^"]*\)".*/\1/p'; }

# --- Case A: Ubuntu, blacklist in /etc, install rule in a vendor file, module_blacklist on the command line ------
L=$(new_guest ubuntu ubuntu yes); R="$WORK/ubuntu.mnt"
printf '# site policy\nblacklist mana\noptions mana debug=0\n' > "$R/etc/modprobe.d/disable-mana.conf"
mkdir -p "$R/usr/lib/modprobe.d"; printf 'options hv_netvsc ring_size=512\ninstall mana /bin/false\n' > "$R/usr/lib/modprobe.d/vendor.conf"
sed -i 's/ console=ttyS0 / console=ttyS0 module_blacklist=mana /' "$R/boot/grub/grub.cfg"
printf 'GRUB_DEFAULT=0\nGRUB_CMDLINE_LINUX="quiet module_blacklist=mana"\n' > "$R/etc/default/grub"
for f in etc/modprobe.d/disable-mana.conf usr/lib/modprobe.d/vendor.conf boot/grub/grub.cfg etc/default/grub "boot/initrd.img-$KV"; do
    eval "ORIG_$(echo "$f" | tr -c 'A-Za-z0-9\n' '_')=$(sha256sum "$R/$f" | cut -d' ' -f1)"
done
detach "$L" ubuntu
s0=$(img_sha ubuntu)
run_fix "$L"
expect_eq "A report: exit 0" "$RC" "0"
expect_eq "A report: outcome" "$(field outcome)" "Report"
expect_in "A report: comment-out planned" "$(field actions)" "comment out 'blacklist mana' in /etc/modprobe.d/disable-mana.conf"
expect_in "A report: vendor override planned" "$(field actions)" "override /usr/lib/modprobe.d/vendor.conf with /etc/modprobe.d/vendor.conf"
expect_eq "A report: disk unchanged" "$(img_sha ubuntu)" "$s0"
left_behind "$L"; check "A report: nothing left mounted" $? "leftover mount or read-only"

run_fix "$L" Repair
expect_eq "A repair: exit 0" "$RC" "0"
expect_eq "A repair: outcome" "$(field outcome)" "Repaired"
expect_eq "A repair: verified READY" "$(printf '%s' "$JSON" | sed -n 's/.*"after":{"verdict":"\([^"]*\)".*/\1/p')" "READY"
B1=$(backup_of)
expect_in "A repair: backup dir on the repair VM" "$(ls "$B1" 2>/dev/null)" "manifest.tsv"
left_behind "$L"; check "A repair: nothing left mounted" $? "leftover"
attach "$L" ubuntu
expect_eq "A repair: /etc rule commented" "$(grep -c '^# linux-fix-mana-driver: blacklist mana' "$R/etc/modprobe.d/disable-mana.conf")" "1"
expect_eq "A repair: options in /etc file kept" "$(grep -c '^options mana debug=0' "$R/etc/modprobe.d/disable-mana.conf")" "1"
expect_eq "A repair: vendor file untouched" "$(sha256sum "$R/usr/lib/modprobe.d/vendor.conf" | cut -d' ' -f1)" "$ORIG_usr_lib_modprobe_d_vendor_conf"
expect_eq "A repair: override keeps the vendor options" "$(grep -c '^options hv_netvsc ring_size=512' "$R/etc/modprobe.d/vendor.conf")" "1"
expect_eq "A repair: override comments the install rule" "$(grep -c '^# linux-fix-mana-driver: install mana /bin/false' "$R/etc/modprobe.d/vendor.conf")" "1"
expect_not_in "A repair: grub.cfg token removed" "$(cat "$R/boot/grub/grub.cfg")" "module_blacklist"
expect_in "A repair: grub defaults fixed" "$(cat "$R/etc/default/grub")" 'GRUB_CMDLINE_LINUX="quiet"'
expect_in "A repair: initramfs rebuilt" "$(head -n1 "$R/boot/initrd.img-$KV")" "rebuilt"
expect_in "A repair: rebuilt image carries the commented rule" "$(cat "$R/boot/initrd.img-$KV")" "conf:/etc/modprobe.d/disable-mana.conf:# linux-fix-mana-driver: blacklist mana"
expect_in "A repair: guest copy of the manifest" "$(ls "$R$B1" 2>/dev/null)" "manifest.tsv"
expect_eq "A repair: guest manifest equals the repair VM manifest" "$(sha256sum < "$R$B1/manifest.tsv")" "$(sha256sum < "$B1/manifest.tsv")"
expect_in "A repair: manifest state applied" "$(cat "$B1/manifest.tsv")" $'#state\tapplied'
expect_eq "A repair: result reports a complete guest copy" "$(field guestBackup)" "complete"
detach "$L" ubuntu

run_fix "$L" Repair
expect_eq "A repair again on a ready disk: NoChangeNeeded" "$(field outcome)" "NoChangeNeeded"

run_fix "$L" Rollback "backup=$B1"
expect_eq "A rollback: exit 0" "$RC" "0"
expect_eq "A rollback: outcome" "$(field outcome)" "RolledBack"
expect_eq "A rollback: NOT_READY again" "$(printf '%s' "$JSON" | sed -n 's/.*"after":{"verdict":"\([^"]*\)".*/\1/p')" "NOT_READY"
attach "$L" ubuntu
for f in etc/modprobe.d/disable-mana.conf usr/lib/modprobe.d/vendor.conf boot/grub/grub.cfg etc/default/grub "boot/initrd.img-$KV"; do
    v="ORIG_$(echo "$f" | tr -c 'A-Za-z0-9\n' '_')"
    expect_eq "A rollback: $f byte-identical" "$(sha256sum "$R/$f" | cut -d' ' -f1)" "${!v}"
done
[ -e "$R/etc/modprobe.d/vendor.conf" ]; check "A rollback: override removed" $((1 - $?)) "override still present"
detach "$L" ubuntu

run_fix "$L" Rollback "backup=$B1"
expect_eq "A rollback again: outcome" "$(field outcome)" "RolledBack"
expect_in "A rollback again: reports already restored" "$OUT" "already holds its original content"

run_fix "$L" Repair
expect_eq "A repair again: outcome" "$(field outcome)" "Repaired"
B2=$(backup_of)
rm -rf "$B2"
run_fix "$L" Rollback "backup=$B2"
expect_eq "A rollback from the guest copy: outcome" "$(field outcome)" "RolledBack"
expect_in "A rollback from the guest copy: says so" "$OUT" "Using the backup copy on the guest disk"

run_fix "$L" Repair
B3=$(backup_of)
attach "$L" ubuntu; echo "# edited by the customer" >> "$R/etc/default/grub"
t_grub=$(sha256sum "$R/etc/default/grub" | cut -d' ' -f1); t_cfg=$(sha256sum "$R/boot/grub/grub.cfg" | cut -d' ' -f1); t_mp=$(sha256sum "$R/etc/modprobe.d/disable-mana.conf" | cut -d' ' -f1)
detach "$L" ubuntu
run_fix "$L" Rollback "backup=$B3"
expect_eq "A tampered rollback: refused" "$RC" "1"
expect_in "A tampered rollback: names the file" "$(field error)" "/etc/default/grub changed after Repair"
attach "$L" ubuntu
# A writable mount updates the ext4 superblock, so the files themselves prove nothing was restored.
expect_eq "A tampered rollback: nothing restored" "$(sha256sum "$R/etc/default/grub" "$R/boot/grub/grub.cfg" "$R/etc/modprobe.d/disable-mana.conf" | cut -d' ' -f1 | tr '\n' ' ')" "$t_grub $t_cfg $t_mp "
[ -e "$R/etc/modprobe.d/vendor.conf" ]; check "A tampered rollback: override not removed" $? "override removed"
detach "$L" ubuntu
left_behind "$L"; check "A tampered rollback: nothing left mounted" $? "leftover"
losetup -d "$L"

# --- Case B: dracut guest, grubenv kernelopts and BLS entry, modprobe.blacklist=hv-netvsc --------------------
L=$(new_guest dracut dracut yes); R="$WORK/dracut.mnt"
printf 'ID="almalinux"\nVERSION_ID="8.10"\n' > "$R/etc/os-release"
rm -f "$R/boot/grub/grub.cfg"; rmdir "$R/boot/grub"; mkdir -p "$R/boot/grub2" "$R/boot/loader/entries"
printf 'set default="${saved_entry}"\nload_env -f ${config_directory}/grubenv\nblscfg\n' > "$R/boot/grub2/grub.cfg"
printf 'title AlmaLinux\nversion %s\nlinux /vmlinuz-%s\ninitrd /initramfs-%s.img\noptions $kernelopts\nid alma-%s\n' "$KV" "$KV" "$KV" "$KV" > "$R/boot/loader/entries/alma-$KV.conf"
body=$(printf '# GRUB Environment Block\nsaved_entry=alma-%s\nkernelopts=root=UUID=0000 ro modprobe.blacklist=hv-netvsc console=ttyS0\n' "$KV")
{ printf '%s\n' "$body"; head -c $((1024 - ${#body} - 1)) /dev/zero | tr '\0' '#'; } > "$R/boot/grub2/grubenv"
printf 'blacklist hv_netvsc\n' > "$R/etc/modprobe.d/no-netvsc.conf"
mkdir -p "$R/usr/lib/modprobe.d"; printf 'options e2e_dummy flag=1\ninstall hv_netvsc /bin/false\n' > "$R/usr/lib/modprobe.d/vendor.conf"
# An enforcing SELinux guest: the existing files carry labels the repair VM itself cannot assign.
mkdir -p "$R/etc/selinux"; printf 'SELINUX=enforcing\nSELINUXTYPE=targeted\n' > "$R/etc/selinux/config"
setlabel() { python3 -c 'import os, sys; os.setxattr(sys.argv[1], "security.selinux", sys.argv[2].encode() + b"\0")' "$1" "$2"; }
getlabel() { python3 -c 'import os, sys
try: print(os.getxattr(sys.argv[1], "security.selinux").rstrip(b"\0").decode())
except OSError: print("none")' "$1"; }
setlabel "$R/etc/modprobe.d/no-netvsc.conf" system_u:object_r:modules_conf_t:s0
setlabel "$R/usr/lib/modprobe.d/vendor.conf" system_u:object_r:lib_t:s0
setlabel "$R/boot/initramfs-$KV.img" system_u:object_r:boot_t:s0
env_orig=$(sha256sum "$R/boot/grub2/grubenv" | cut -d' ' -f1)
detach "$L" dracut
run_fix "$L" Repair
expect_eq "B repair: outcome (a process left in the chroot is stopped before unmount)" "$(field outcome)" "Repaired"
expect_in "B repair: before problem" "$(field problems)" "synthetic-driver-disabled"
BB=$(backup_of)
attach "$L" dracut
expect_eq "B repair: grubenv still 1024 bytes" "$(stat -c %s "$R/boot/grub2/grubenv")" "1024"
expect_eq "B repair: kernelopts fixed" "$(grep '^kernelopts=' "$R/boot/grub2/grubenv")" "kernelopts=root=UUID=0000 ro console=ttyS0"
expect_in "B repair: dracut got the storage drivers" "$(head -n1 "$R/boot/initramfs-$KV.img")" "drivers=hv_storvsc hv_netvsc"
expect_in "B repair: rule commented" "$(cat "$R/etc/modprobe.d/no-netvsc.conf")" "# linux-fix-mana-driver: blacklist hv_netvsc"
expect_eq "B repair: SELinux label kept on the file edited in place" "$(getlabel "$R/etc/modprobe.d/no-netvsc.conf")" "system_u:object_r:modules_conf_t:s0"
expect_eq "B repair: created override labeled like the /etc/modprobe.d files" "$(getlabel "$R/etc/modprobe.d/vendor.conf")" "system_u:object_r:modules_conf_t:s0"
expect_eq "B repair: rebuilt initramfs keeps the original image's label" "$(getlabel "$R/boot/initramfs-$KV.img")" "system_u:object_r:boot_t:s0"
detach "$L" dracut
run_fix "$L" "rollback=$BB"
expect_eq "B rollback: outcome" "$(field outcome)" "RolledBack"
attach "$L" dracut
expect_eq "B rollback: grubenv byte-identical" "$(sha256sum "$R/boot/grub2/grubenv" | cut -d' ' -f1)" "$env_orig"
expect_eq "B rollback: original initramfs back" "$(cat "$R/boot/initramfs-$KV.img")" "original"
[ -e "$R/etc/modprobe.d/vendor.conf" ]; check "B rollback: override removed" $((1 - $?)) "override still present"
detach "$L" dracut
losetup -d "$L"

# --- Case C: a rebuilt image without the storage driver is never left behind ---------------------------------
L=$(new_guest nostor ubuntu no); R="$WORK/nostor.mnt"
printf 'blacklist mana\n' > "$R/etc/modprobe.d/m.conf"
detach "$L" nostor
run_fix "$L" Repair
expect_eq "C bad image: Repair fails" "$RC" "1"
expect_in "C bad image: names the driver" "$(field error)" "missing the hv_storvsc storage driver"
expect_in "C bad image: gives the rollback command" "$(field error)" "--parameters rollback="
attach "$L" nostor
expect_eq "C bad image: original image restored at once" "$(cat "$R/boot/initrd.img-$KV")" "original"
detach "$L" nostor
BC=$(backup_of)
run_fix "$L" Rollback "backup=$BC"
expect_eq "C bad image: Rollback of the rest" "$(field outcome)" "RolledBack"
attach "$L" nostor
expect_eq "C bad image: rule restored" "$(cat "$R/etc/modprobe.d/m.conf")" "blacklist mana"
detach "$L" nostor
losetup -d "$L"

# --- Case D: kernel without mana: refused with guidance, nothing written -------------------------------------
L=$(NO_MANA=1 new_guest nomana ubuntu yes)
detach "$L" nomana
s0=$(img_sha nomana)
run_fix "$L" Repair
expect_eq "D missing driver: refused" "$RC" "1"
expect_eq "D missing driver: outcome" "$(field outcome)" "Refused"
expect_in "D missing driver: guidance" "$(field guidance)" "apt-get install -y linux-azure"
expect_eq "D missing driver: disk unchanged" "$(img_sha nomana)" "$s0"
ls /var/lib/azure-vm-repair 2>/dev/null | grep -q "$(date +%Y%m%d)" ; :
losetup -d "$L"

# --- Case E: a ready disk ---------------------------------------------------------------------------------
L=$(new_guest ready ubuntu yes)
detach "$L" ready
s0=$(img_sha ready)
run_fix "$L" Repair
expect_eq "E ready: NoChangeNeeded" "$(field outcome)" "NoChangeNeeded"
expect_eq "E ready: disk unchanged" "$(img_sha ready)" "$s0"
losetup -d "$L"

# --- Case F: the rule file is a link to the repair VM: refused before any write ------------------------------
L=$(new_guest link ubuntu yes); R="$WORK/link.mnt"
printf 'blacklist mana\n' > "$R/etc/modprobe.d/real.conf"
mkdir -p "$R/etc/modprobe.d.real"; mv "$R/etc/modprobe.d/real.conf" "$R/etc/modprobe.d.real/"; ln -s ../modprobe.d.real/real.conf "$R/etc/modprobe.d/real.conf"
detach "$L" link
s0=$(img_sha link)
run_fix "$L" Repair
expect_eq "F link: refused" "$RC" "1"
expect_in "F link: names the link" "$(field error)" "symbolic link"
losetup -d "$L"

# --- Case G: merged /usr (/lib -> usr/lib), vendor rule reached through the link (AlmaLinux 9 live finding) ------
L=$(new_guest usrmerge ubuntu yes); R="$WORK/usrmerge.mnt"
mkdir -p "$R/usr/lib"; cp -a "$R/lib/." "$R/usr/lib/"; rm -rf "$R/lib"; ln -s usr/lib "$R/lib"
mkdir -p "$R/usr/lib/modprobe.d"; printf 'options hv_netvsc ring_size=512\ninstall mana /bin/false\n' > "$R/usr/lib/modprobe.d/vendor.conf"
vendor_orig=$(sha256sum "$R/usr/lib/modprobe.d/vendor.conf" | cut -d' ' -f1)
detach "$L" usrmerge
run_fix "$L" Repair
expect_eq "G usrmerge: outcome" "$(field outcome)" "Repaired"
GB=$(backup_of)
attach "$L" usrmerge
expect_eq "G usrmerge: override keeps the vendor options" "$(grep -c '^options hv_netvsc ring_size=512' "$R/etc/modprobe.d/vendor.conf")" "1"
expect_eq "G usrmerge: vendor file untouched" "$(sha256sum "$R/usr/lib/modprobe.d/vendor.conf" | cut -d' ' -f1)" "$vendor_orig"
[ -L "$R/lib" ]; check "G usrmerge: /lib is still a link" $? "/lib replaced"
detach "$L" usrmerge
run_fix "$L" "$GB"
expect_eq "G usrmerge: rollback with the bare directory az vm repair run passes for rollback=<dir>" "$(field outcome)" "RolledBack"
losetup -d "$L"

# --- Case H: mana built into the kernel: its rules are reported, never changed --------------------------------
L=$(NO_MANA=1 new_guest builtin ubuntu yes); R="$WORK/builtin.mnt"
echo 'kernel/drivers/net/ethernet/microsoft/mana/mana.ko' >> "$R/lib/modules/$KV/modules.builtin"
printf 'blacklist mana\n' > "$R/etc/modprobe.d/m.conf"
sed -i 's/ console=ttyS0 / console=ttyS0 module_blacklist=mana /' "$R/boot/grub/grub.cfg"
detach "$L" builtin
run_fix "$L" Repair
expect_eq "H built-in: NoChangeNeeded" "$(field outcome)" "NoChangeNeeded"
expect_in "H built-in: rules reported as not changed" "$(field notChanged)" "/etc/modprobe.d/m.conf: blacklist mana"
expect_in "H built-in: explained" "$OUT" "NOT CHANGED (no effect: the driver is built into the kernel"
attach "$L" builtin
expect_eq "H built-in: rule left in place" "$(cat "$R/etc/modprobe.d/m.conf")" "blacklist mana"
detach "$L" builtin
losetup -d "$L"

# --- Case I: a symlinked rule file is refused before the regular one is touched ------------------------------
L=$(new_guest twofiles ubuntu yes); R="$WORK/twofiles.mnt"
printf 'blacklist mana\n' > "$R/etc/modprobe.d/a.conf"
mkdir -p "$R/etc/modprobe.d.real"; printf 'blacklist mana\n' > "$R/etc/modprobe.d.real/z.conf"; ln -s ../modprobe.d.real/z.conf "$R/etc/modprobe.d/z.conf"
detach "$L" twofiles
run_fix "$L" Repair
expect_eq "I symlink with a regular file: refused" "$(field outcome)" "Refused"
expect_in "I symlink with a regular file: names the link" "$(field error)" "symbolic link"
attach "$L" twofiles
expect_eq "I symlink with a regular file: regular file untouched" "$(cat "$R/etc/modprobe.d/a.conf")" "blacklist mana"
[ -e "$R/var/lib/azure-vm-repair" ]; check "I symlink with a regular file: no backup written to the guest" $((1 - $?)) "backup dir created"
detach "$L" twofiles
losetup -d "$L"

# --- Case J: quoted module_blacklist in grub.cfg ---------------------------------------------------------------
L=$(GRUB_EXTRA='module_blacklist="foo,mana"' new_guest quoted ubuntu yes); R="$WORK/quoted.mnt"
detach "$L" quoted
run_fix "$L" Repair
expect_eq "J quoted: outcome" "$(field outcome)" "Repaired"
attach "$L" quoted
expect_in "J quoted: only mana removed, quotes and ro kept" "$(cat "$R/boot/grub/grub.cfg")" ' ro console=ttyS0 module_blacklist="foo"'
detach "$L" quoted
losetup -d "$L"

# --- Case K: RHEL-style UEFI disk: grub.cfg and grubenv on an EFI partition fstab does not name, ---------------
# /boot/grub2/grubenv a link to it.
L=$(ESP=1 new_guest esp dracut yes); R="$WORK/esp.mnt"
printf 'ID="almalinux"\nVERSION_ID="8.10"\n' > "$R/etc/os-release"
rm -f "$R/boot/grub/grub.cfg"; rmdir "$R/boot/grub"; mkdir -p "$R/boot/grub2" "$R/boot/loader/entries" "$R/boot/efi" "$WORK/esp.efi"
printf 'title AlmaLinux\nversion %s\nlinux /vmlinuz-%s\ninitrd /initramfs-%s.img\noptions $kernelopts\nid alma-%s\n' "$KV" "$KV" "$KV" "$KV" > "$R/boot/loader/entries/alma-$KV.conf"
ln -s ../efi/EFI/almalinux/grubenv "$R/boot/grub2/grubenv"
mount "${L}p2" "$WORK/esp.efi"; mkdir -p "$WORK/esp.efi/EFI/almalinux"
printf 'set default="${saved_entry}"\nload_env -f ${config_directory}/grubenv\nblscfg\n' > "$WORK/esp.efi/EFI/almalinux/grub.cfg"
body=$(printf '# GRUB Environment Block\nsaved_entry=alma-%s\nkernelopts=root=UUID=0000 ro modprobe.blacklist=hv-netvsc console=ttyS0\n' "$KV")
{ printf '%s\n' "$body"; head -c $((1024 - ${#body} - 1)) /dev/zero | tr '\0' '#'; } > "$WORK/esp.efi/EFI/almalinux/grubenv"
esp_env_orig=$(sha256sum "$WORK/esp.efi/EFI/almalinux/grubenv" | cut -d' ' -f1)
umount "$WORK/esp.efi"
detach "$L" esp
run_fix "$L" Repair
expect_eq "K EFI without fstab: outcome" "$(field outcome)" "Repaired"
expect_in "K EFI without fstab: partition mounted" "$OUT" "Mounted the EFI system partition"
KB=$(backup_of)
mount "${L}p2" "$WORK/esp.efi"
expect_eq "K EFI without fstab: grubenv on the ESP fixed" "$(grep '^kernelopts=' "$WORK/esp.efi/EFI/almalinux/grubenv")" "kernelopts=root=UUID=0000 ro console=ttyS0"
expect_eq "K EFI without fstab: still 1024 bytes" "$(stat -c %s "$WORK/esp.efi/EFI/almalinux/grubenv")" "1024"
umount "$WORK/esp.efi"
attach "$L" esp
[ -L "$R/boot/grub2/grubenv" ]; check "K EFI without fstab: /boot/grub2/grubenv still a link" $? "link replaced"
detach "$L" esp
run_fix "$L" Rollback "backup=$KB"
expect_eq "K EFI without fstab: rollback" "$(field outcome)" "RolledBack"
mount "${L}p2" "$WORK/esp.efi"
expect_eq "K EFI without fstab: grubenv byte-identical after rollback" "$(sha256sum "$WORK/esp.efi/EFI/almalinux/grubenv" | cut -d' ' -f1)" "$esp_env_orig"
umount "$WORK/esp.efi"
losetup -d "$L"

# --- Case L: a linked grub defaults file Repair does not edit: refused, nothing written ------------------------
L=$(GRUB_EXTRA='module_blacklist=mana' new_guest linkdef ubuntu yes); R="$WORK/linkdef.mnt"
printf 'GRUB_DEFAULT=0\nGRUB_CMDLINE_LINUX="module_blacklist=mana"\n' > "$R/etc/default/grub.custom"
rm -f "$R/etc/default/grub"; ln -s grub.custom "$R/etc/default/grub"
cfg_orig=$(sha256sum "$R/boot/grub/grub.cfg" | cut -d' ' -f1)
detach "$L" linkdef
run_fix "$L" Repair
expect_eq "L linked defaults: refused" "$(field outcome)" "Refused"
expect_in "L linked defaults: names the target" "$(field error)" "/etc/default/grub links to /etc/default/grub.custom"
attach "$L" linkdef
expect_eq "L linked defaults: grub.cfg untouched" "$(sha256sum "$R/boot/grub/grub.cfg" | cut -d' ' -f1)" "$cfg_orig"
detach "$L" linkdef
losetup -d "$L"

# --- Case M: the boot initramfs is a link: refused before the rule is changed ----------------------------------
L=$(new_guest linkimg ubuntu yes); R="$WORK/linkimg.mnt"
printf 'blacklist mana\n' > "$R/etc/modprobe.d/m.conf"
mv "$R/boot/initrd.img-$KV" "$R/boot/real-initrd.img"; ln -s real-initrd.img "$R/boot/initrd.img-$KV"
detach "$L" linkimg
run_fix "$L" Repair
expect_eq "M linked initramfs: refused" "$(field outcome)" "Refused"
expect_in "M linked initramfs: explained" "$(field error)" "reached through a symbolic link"
attach "$L" linkimg
expect_eq "M linked initramfs: rule untouched" "$(cat "$R/etc/modprobe.d/m.conf")" "blacklist mana"
detach "$L" linkimg
losetup -d "$L"

# --- Case N: enforcing SELinux guest whose labels cannot be read: refused before any write ----------------------
L=$(new_guest selnolabel ubuntu yes); R="$WORK/selnolabel.mnt"
mkdir -p "$R/etc/selinux" "$R/usr/lib/modprobe.d"; printf 'SELINUX=enforcing\nSELINUXTYPE=targeted\n' > "$R/etc/selinux/config"
printf 'options e2e_dummy flag=1\ninstall mana /bin/false\n' > "$R/usr/lib/modprobe.d/vendor.conf"
detach "$L" selnolabel
run_fix "$L" Repair
expect_eq "N enforcing, no labels: refused" "$(field outcome)" "Refused"
expect_in "N enforcing, no labels: explained" "$(field error)" "enforces SELinux"
attach "$L" selnolabel
[ -e "$R/etc/modprobe.d/vendor.conf" ]; check "N enforcing, no labels: no override created" $((1 - $?)) "override created"
[ -e "$R/var/lib/azure-vm-repair" ]; check "N enforcing, no labels: no backup written to the guest" $((1 - $?)) "backup dir created"
detach "$L" selnolabel
losetup -d "$L"

# --- Case O: permissive SELinux guest whose labels cannot be read: repaired with a restorecon warning -------------
L=$(new_guest selperm ubuntu yes); R="$WORK/selperm.mnt"
mkdir -p "$R/etc/selinux" "$R/usr/lib/modprobe.d"; printf 'SELINUX=permissive\nSELINUXTYPE=targeted\n' > "$R/etc/selinux/config"
printf 'options e2e_dummy flag=1\ninstall mana /bin/false\n' > "$R/usr/lib/modprobe.d/vendor.conf"
detach "$L" selperm
run_fix "$L" Repair
expect_eq "O permissive, no labels: repaired" "$(field outcome)" "Repaired"
expect_in "O permissive, no labels: restorecon advised" "$OUT" "restorecon -v /etc/modprobe.d/vendor.conf"
losetup -d "$L"

rm -rf "$WORK"
echo "linux-fix-mana-driver tests: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
