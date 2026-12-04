#!/bin/bash
########################################################################################################
#
# .SYNOPSIS
#   Read-only check of whether a Linux OS disk is ready for MANA (Microsoft Azure Network Adapter) hosts. v1.0.0
#
# .DESCRIPTION
#   Runs on the repair VM against the source VM's OS disk attached as a data disk. NOTE: use the option
#   --run-on-repair. Inspecting the disk offline works even when the source VM has no network connectivity.
#   Write-protects the attached root partition at the block-device level and mounts it read-only through a
#   temporary device-mapper snapshot, then reports:
#     - for every installed kernel, whether the MANA Ethernet driver (mana) and the synthetic NIC driver
#       (hv_netvsc) are built in, available as modules, missing, or could not be determined
#     - modprobe blacklist/install rules and kernel command-line options that disable mana or hv_netvsc. modprobe
#       search-path precedence is honoured, hyphens and underscores in module names are treated alike, and the
#       command line is read from the boot entry of the newest kernel (grub.cfg, or BLS entries and grubenv on a
#       separate /boot). An install rule whose effect cannot be established is reported as unknown. Rules cannot
#       disable a built-in driver, so they are recorded but not counted as a problem for one.
#     - whether GRUB is pinned (GRUB_DEFAULT, or saved_entry with GRUB_DEFAULT=saved) to an installed kernel other
#       than the newest; the kernel that boots is then not the one assessed, so the result is unknown
#     - network configuration that references Mellanox drivers (mlx4/mlx5) or virtual-function interface
#       names (enP*), which can bind networking to a virtual function instead of the synthetic interface
#     - informational only: whether the newest initramfs image contains the mana module
#     - distro identity
#
#   Makes NO changes to the attached disk. Paths on the disk, including absolute symlinks such as /lib -> /usr/lib,
#   are resolved inside the attached filesystem and never against the repair VM. The repair VM's own disks are
#   excluded from discovery, and if they cannot be identified the script stops. Journal (ext4) or log (XFS) replay and orphan cleanup, which a disk
#   copied from a running VM needs for a current view, are written to a temporary copy-on-write file in /tmp, not
#   to the disk. If no snapshot can be created, the disk is mounted with replay disabled and the evidence reports
#   mountMode "no-replay", because recently written changes may then be missing. The disk's original write state
#   is restored and everything is unmounted before exit. A result that could not be
#   established is reported as "unknown", never as missing.
#
#   Emits one machine-readable JSON line prefixed with [MANA-EVIDENCE-JSON].
#
# .RESOLVES
#   Nothing. Detection only. linux-fix-mana-driver repairs the rules and kernel arguments this check reports; a kernel
#   without the mana driver needs a kernel update to a release that includes it.
#
# .PARAMETER 1 (optional)
#   Device override for the attached OS disk, e.g. /dev/sdc or /dev/nvme1n1. Bash scripts receive
#   positional parameters, so pass it as: --parameters ++/dev/sdc
#
# .EXAMPLE
#   az vm repair run -g MyRG -n MyVM --run-id linux-detect-mana-readiness --run-on-repair --verbose
#
########################################################################################################

# Initialize script
. ./src/linux/common/setup/init.sh

DEVICE_OVERRIDE="${1:-}"
TIMESTAMP=$(date +%Y%m%d%H%M%S)
STATUS=$STATUS_SUCCESS

# The run driver executes this script under `bash -e`, so every command that may legitimately return
# non-zero is guarded; an unguarded failure would abort the run before the evidence is written.

# This runs as root in a world-writable /tmp. mktemp -d creates each directory atomically and private to root,
# so another local user cannot pre-create it or plant symlinks that redirect the evidence writes, and
# concurrent runs never share a mount point.
EVIDENCE_DIR=$(mktemp -d "/tmp/mana-evidence-${TIMESTAMP}.XXXXXX" 2>/dev/null) || EVIDENCE_DIR=""
MOUNT_POINT=$(mktemp -d "/tmp/mana-detect-root-${TIMESTAMP}.XXXXXX" 2>/dev/null) || MOUNT_POINT=""
if [ -z "$EVIDENCE_DIR" ] || [ -z "$MOUNT_POINT" ]; then
    Log-Error "Could not create private working directories under /tmp."
    [ -n "$EVIDENCE_DIR" ] && rmdir "$EVIDENCE_DIR" 2>/dev/null
    [ -n "$MOUNT_POINT" ] && rmdir "$MOUNT_POINT" 2>/dev/null
    exit "$STATUS_ERROR"
fi

Log-Output "START: Running script linux-detect-mana-readiness (read-only)"
Log-Output "Evidence directory: $EVIDENCE_DIR"

cleanup() {
    release_efi_mount
    release_boot_mount
    release_mount
    rmdir "$MOUNT_POINT" 2>/dev/null || true
}

trap cleanup EXIT

# The attached disk is usually a copy of a VM that was running, so its journal (ext4) or log (XFS) holds
# changes that are not yet in place. Mounting it directly would either replay that journal onto the disk or,
# with replay disabled, show a stale view that can miss recently installed kernels. Instead the disk is
# write-protected and mounted through a non-persistent device-mapper snapshot: replay and orphan cleanup go to
# a temporary copy-on-write file, the disk is never written, and the view is current. If a snapshot cannot be
# created, the disk is mounted with replay disabled and the evidence records mountMode "no-replay".
PROTECTED_DEVICE=""
SNAPSHOT_NAME="mana-detect-${TIMESTAMP}-$$"
SNAPSHOT_DEVICE=""
COW_FILE=""
COW_LOOP=""
MOUNT_MODE="none"

protect_device() {
    local part="$1" was_ro
    was_ro=$(blockdev --getro "$part" 2>/dev/null || echo "unknown")
    if [ "$was_ro" = "0" ] && blockdev --setro "$part" 2>/dev/null; then
        PROTECTED_DEVICE="$part"
        return 0
    fi
    # Already read-only is fine; if it cannot be made read-only, the partition is not mounted.
    [ "$was_ro" = "1" ]
}

restore_device_write_state() {
    if [ -n "$PROTECTED_DEVICE" ]; then
        blockdev --setrw "$PROTECTED_DEVICE" 2>/dev/null || true
        PROTECTED_DEVICE=""
    fi
}

close_snapshot() {
    if [ -n "$SNAPSHOT_DEVICE" ]; then
        dmsetup remove "$SNAPSHOT_NAME" 2>/dev/null || dmsetup remove --retry "$SNAPSHOT_NAME" 2>/dev/null || true
        SNAPSHOT_DEVICE=""
    fi
    if [ -n "$COW_LOOP" ]; then
        losetup -d "$COW_LOOP" 2>/dev/null || true
        COW_LOOP=""
    fi
    if [ -n "$COW_FILE" ]; then
        rm -f "$COW_FILE" 2>/dev/null || true
        COW_FILE=""
    fi
}

open_snapshot() {
    local part="$1" sectors
    command -v dmsetup >/dev/null 2>&1 || return 1
    modprobe dm_snapshot 2>/dev/null || true
    sectors=$(blockdev --getsz "$part" 2>/dev/null) || return 1
    # Sparse: only blocks rewritten by journal replay consume space.
    COW_FILE=$(mktemp "/tmp/mana-detect-cow-${TIMESTAMP}.XXXXXX" 2>/dev/null) || { COW_FILE=""; return 1; }
    truncate -s 1G "$COW_FILE" 2>/dev/null || { close_snapshot; return 1; }
    COW_LOOP=$(losetup -f --show "$COW_FILE" 2>/dev/null) || { COW_LOOP=""; close_snapshot; return 1; }
    if ! echo "0 $sectors snapshot $part $COW_LOOP N 8" | dmsetup create "$SNAPSHOT_NAME" 2>/dev/null; then
        close_snapshot
        return 1
    fi
    SNAPSHOT_DEVICE="/dev/mapper/$SNAPSHOT_NAME"
    udevadm settle 2>/dev/null || true
    [ -b "$SNAPSHOT_DEVICE" ] || { close_snapshot; return 1; }
}

release_mount() {
    if mountpoint -q "$MOUNT_POINT" 2>/dev/null; then
        umount "$MOUNT_POINT" 2>/dev/null || umount -l "$MOUNT_POINT" 2>/dev/null || true
    fi
    close_snapshot
    restore_device_write_state
    MOUNT_MODE="none"
}

json_escape() {
    local value="$1"
    value=${value//\\/\\\\}
    value=${value//\"/\\\"}
    value=${value//$'\n'/\\n}
    value=${value//$'\r'/\\r}
    value=${value//$'\t'/\\t}
    # Every other U+0001-U+001F control character (valid in Linux file names) as \u00XX, so the JSON stays valid.
    if [[ "$value" == *[[:cntrl:]]* ]]; then
        local code oct ch hex
        for code in {1..31}; do
            printf -v oct '%03o' "$code"
            printf -v ch '%b' "\\0$oct"
            printf -v hex '\\u%04x' "$code"
            value=${value//"$ch"/$hex}
        done
    fi
    printf '%s' "$value"
}

# nouuid lets XFS mount when the repair VM's own root filesystem has the same UUID.
mount_read_only() {
    local part="$1" fstype="$2" xfs_opts=""
    if ! protect_device "$part"; then
        Log-Warning "Could not mark $part read-only at the block level; skipping it rather than risking a write."
        return 1
    fi
    [ "$fstype" = "xfs" ] && xfs_opts=",nouuid"

    if open_snapshot "$part"; then
        if mount -t "$fstype" -o "ro${xfs_opts}" "$SNAPSHOT_DEVICE" "$MOUNT_POINT" 2>/dev/null; then
            MOUNT_MODE="snapshot-replayed"
            return 0
        fi
        close_snapshot
    fi

    case "$fstype" in
        ext3|ext4) mount -t "$fstype" -o ro,noload "$part" "$MOUNT_POINT" 2>/dev/null && MOUNT_MODE="no-replay" ;;
        xfs)       mount -t xfs -o ro,norecovery,nouuid "$part" "$MOUNT_POINT" 2>/dev/null && MOUNT_MODE="no-replay" ;;
        *)         mount -t "$fstype" -o ro "$part" "$MOUNT_POINT" 2>/dev/null && MOUNT_MODE="no-replay" ;;
    esac
    if [ "$MOUNT_MODE" = "no-replay" ]; then
        return 0
    fi
    restore_device_write_state
    return 1
}

# Prints the repair-VM path for $1, an absolute path inside the attached filesystem. Symlinks are followed within
# the attached filesystem only: an absolute link target such as /lib -> /usr/lib is re-rooted at $MOUNT_POINT
# instead of resolving against the repair VM's own /. The last component is resolved too.
# Prints the repair-VM path of a resolved guest path. Once a separate /boot partition is mounted, the guest's /boot
# lives there rather than under the root filesystem.
guest_to_host() {
    local p="${1:-/}"
    if [ -n "${EFI_MOUNT:-}" ]; then
        case "$p" in
            /boot/efi) printf '%s\n' "$EFI_MOUNT"; return ;;
            /boot/efi/*) printf '%s%s\n' "$EFI_MOUNT" "${p#/boot/efi}"; return ;;
        esac
    fi
    if [ -n "${BOOT_MOUNT:-}" ]; then
        case "$p" in
            /boot) printf '%s\n' "$BOOT_MOUNT"; return ;;
            /boot/*) printf '%s%s\n' "$BOOT_MOUNT" "${p#/boot}"; return ;;
        esac
    fi
    printf '%s%s\n' "$MOUNT_POINT" "$p"
}

resolve_in_root() {
    local rest="${1#/}" resolved="" part target hops=0 host
    while [ -n "$rest" ]; do
        part="${rest%%/*}"
        if [ "$part" = "$rest" ]; then rest=""; else rest="${rest#*/}"; fi
        case "$part" in
            ''|.) continue ;;
            ..) resolved="${resolved%/*}"; continue ;;
        esac
        host=$(guest_to_host "$resolved/$part")
        if [ -L "$host" ]; then
            hops=$((hops + 1))
            [ "$hops" -le 40 ] || return 1
            target=$(readlink "$host") || return 1
            case "$target" in /*) resolved="" ;; esac
            if [ -n "$rest" ]; then rest="${target#/}/$rest"; else rest="${target#/}"; fi
        else
            resolved="$resolved/$part"
        fi
    done
    guest_to_host "${resolved:-/}"
}

# A separate /boot partition holds grub.cfg or the BLS entries that carry the effective kernel command line.
# It is write-protected and mounted read-only without journal replay, which /boot rarely needs.
BOOT_MOUNT=""
BOOT_PROTECTED=""
BOOT_MOUNT_MODE="not-separate"

release_boot_mount() {
    if [ -n "$BOOT_MOUNT" ]; then
        if mountpoint -q "$BOOT_MOUNT" 2>/dev/null; then
            umount "$BOOT_MOUNT" 2>/dev/null || umount -l "$BOOT_MOUNT" 2>/dev/null || true
        fi
        rmdir "$BOOT_MOUNT" 2>/dev/null || true
        BOOT_MOUNT=""
    fi
    if [ -n "$BOOT_PROTECTED" ]; then
        blockdev --setrw "$BOOT_PROTECTED" 2>/dev/null || true
        BOOT_PROTECTED=""
    fi
}

mount_boot_read_only() {
    local part="$1" fstype opts was_ro
    fstype=$(blkid -s TYPE -o value "$part" 2>/dev/null || echo "")
    case "$fstype" in
        ext2|ext3|ext4) opts="ro,noload" ;;
        xfs) opts="ro,norecovery,nouuid" ;;
        *) return 1 ;;
    esac
    # A partition already mounted on this machine is left alone: changing its write state would disturb that mount.
    if findmnt -rn -S "$part" >/dev/null 2>&1; then
        return 1
    fi
    was_ro=$(blockdev --getro "$part" 2>/dev/null || echo "unknown")
    if [ "$was_ro" = "0" ]; then
        blockdev --setro "$part" 2>/dev/null || return 1
        BOOT_PROTECTED="$part"
    elif [ "$was_ro" != "1" ]; then
        return 1
    fi
    BOOT_MOUNT=$(mktemp -d "/tmp/mana-detect-boot-${TIMESTAMP}.XXXXXX" 2>/dev/null) || { BOOT_MOUNT=""; release_boot_mount; return 1; }
    if ! mount -t "$fstype" -o "$opts" "$part" "$BOOT_MOUNT" 2>/dev/null; then
        release_boot_mount
        return 1
    fi
    BOOT_MOUNT_MODE="no-replay"
}

# The EFI system partition. On RHEL-family 8 UEFI systems (and others) the real grub.cfg and grubenv live there
# (/boot/efi/EFI/<vendor>/), and /boot/grub2/grubenv is a link to it. It is FAT, which has no journal, so it is
# write-protected and mounted plain read-only, the same way as /boot.
EFI_MOUNT=""
EFI_PROTECTED=""
EFI_MOUNT_MODE="none"

release_efi_mount() {
    if [ -n "$EFI_MOUNT" ]; then
        if mountpoint -q "$EFI_MOUNT" 2>/dev/null; then
            umount "$EFI_MOUNT" 2>/dev/null || umount -l "$EFI_MOUNT" 2>/dev/null || true
        fi
        rmdir "$EFI_MOUNT" 2>/dev/null || true
        EFI_MOUNT=""
    fi
    if [ -n "$EFI_PROTECTED" ]; then
        blockdev --setrw "$EFI_PROTECTED" 2>/dev/null || true
        EFI_PROTECTED=""
    fi
}

mount_efi_read_only() {
    local part="$1" was_ro
    [ "$(blkid -s TYPE -o value "$part" 2>/dev/null || echo "")" = "vfat" ] || return 1
    # A partition already mounted on this machine is left alone: changing its write state would disturb that mount.
    if findmnt -rn -S "$part" >/dev/null 2>&1; then
        return 1
    fi
    was_ro=$(blockdev --getro "$part" 2>/dev/null || echo "unknown")
    if [ "$was_ro" = "0" ]; then
        blockdev --setro "$part" 2>/dev/null || return 1
        EFI_PROTECTED="$part"
    elif [ "$was_ro" != "1" ]; then
        return 1
    fi
    EFI_MOUNT=$(mktemp -d "/tmp/mana-detect-boot-efi-${TIMESTAMP}.XXXXXX" 2>/dev/null) || { EFI_MOUNT=""; release_efi_mount; return 1; }
    if ! mount -t vfat -o ro "$part" "$EFI_MOUNT" 2>/dev/null; then
        release_efi_mount
        return 1
    fi
    EFI_MOUNT_MODE="read-only"
}

# Prints the repair-VM path of $1, a path relative to the guest's /boot. Symlinks are followed inside the guest,
# with /boot mapped to the separate partition when there is one.
boot_path() {
    resolve_in_root "/boot/$1"
}

# Prints present-builtin, present-module, missing, or unknown for one module in one kernel's module tree.
# Only regular files with a loadable-module suffix count: leftovers such as mana.ko.bak or mana.ko.disabled, and
# directories, do not. A symlinked module counts only if it resolves to a regular file inside the attached disk.
# "missing" requires both the built-in list and the module tree to have been read without error.
module_status() {
    local kernel_dir="$1" module="$2" builtin_status builtin_list files find_status f real
    # An absolute symlink for modules.builtin must not resolve to the repair VM's own list.
    builtin_list=$(resolve_in_root "${kernel_dir#"$MOUNT_POINT"}/modules.builtin" || echo "")
    if [ -n "$builtin_list" ]; then
        grep -q "/${module}\.ko" "$builtin_list" 2>/dev/null && builtin_status=0 || builtin_status=$?
    else
        builtin_status=2
    fi
    if [ "$builtin_status" -eq 0 ]; then
        echo "present-builtin"
        return
    fi
    files=$(find "$kernel_dir" \( -type f -o -type l \) \( -name "${module}.ko" -o -name "${module}.ko.xz" \
        -o -name "${module}.ko.zst" -o -name "${module}.ko.gz" \) 2>/dev/null) && find_status=0 || find_status=$?
    while IFS= read -r f; do
        [ -n "$f" ] || continue
        if [ -L "$f" ]; then
            real=$(resolve_in_root "${f#"$MOUNT_POINT"}") || continue
            [ -f "$real" ] || continue
        fi
        echo "present-module"
        return
    done <<EOF
$files
EOF
    if [ "$builtin_status" -eq 1 ] && [ "$find_status" -eq 0 ]; then
        echo "missing"
    else
        echo "unknown"
    fi
}

# Classifies one simple command of an install rule: "loads" for modprobe itself with --ignore-install and the module
# (optionally -q/-v, $CMDLINE_OPTS and module parameters after the name), "ok" or "fail" for a command known to only
# succeed or fail (true, :, echo, printf, logger / false, exit), and "unknown" for anything else.
classify_install_command() {
    local module="$1" word saw_module=0 saw_ignore=0
    local -a words
    read -r -a words <<< "$2"
    set -- "${words[@]}"
    [ "${1:-}" = "exec" ] && shift
    case "${1:-}" in
        /bin/false|/usr/bin/false|false|exit) echo "fail"; return ;;
        /bin/true|/usr/bin/true|true|:|echo|/bin/echo|/usr/bin/echo|printf|/usr/bin/printf|logger|/usr/bin/logger|/bin/logger)
            echo "ok"; return ;;
        modprobe|/sbin/modprobe|/usr/sbin/modprobe|/bin/modprobe|/usr/bin/modprobe) shift ;;
        *) echo "unknown"; return ;;
    esac
    for word in "$@"; do
        case "$word" in
            --ignore-install|-i) saw_ignore=1 ;;
            -q|--quiet|-v|--verbose|"\$CMDLINE_OPTS"|"\${CMDLINE_OPTS}") ;;
            -*) echo "unknown"; return ;;
            *=*) [ "$saw_module" -eq 1 ] || { echo "unknown"; return; } ;;
            *)
                if [ "$saw_module" -eq 0 ] && [ "${word//-/_}" = "$module" ]; then saw_module=1
                else echo "unknown"; return; fi
                ;;
        esac
    done
    if [ "$saw_ignore" -eq 1 ] && [ "$saw_module" -eq 1 ]; then echo "loads"; else echo "unknown"; fi
}

# Prints "blocks", "loads", or "unknown" for the command of an `install <module> <command>` modprobe rule. The command
# is split at ;, &&, || and | and run symbolically: a simple command is classified by classify_install_command, && and
# || follow its known exit status, and the rule loads the module only if the loading modprobe actually runs. Any
# command this check does not know (modprobe -r, a script, a subshell) makes the whole rule unknown, so a compound rule
# such as "modprobe --ignore-install mana && modprobe -r mana" is never counted as loading.
classify_install() {
    local module="$1" op segment kind status=0 loaded=0 run
    case "$2" in *"\$("*|*"\`"*|*'('*|*'{'*|*'<'*|*'>'*) echo "unknown"; return ;; esac
    while IFS=$'\037' read -r op segment; do
        kind=$(classify_install_command "$module" "$segment")
        [ "$kind" = "unknown" ] && { echo "unknown"; return; }
        run=1
        case "$op" in
            '&&') [ "$status" -eq 0 ] || run=0 ;;
            '||') [ "$status" -ne 0 ] || run=0 ;;
        esac
        [ "$run" -eq 1 ] || continue
        case "$kind" in
            loads) loaded=1; status=0 ;;
            ok) status=0 ;;
            fail) status=1 ;;
        esac
    done < <(printf '%s' "$2" | awk '{ s = $0; op = ""
        while (match(s, /&&|\|\||;|\|/)) { print op "\037" substr(s, 1, RSTART - 1); op = substr(s, RSTART, RLENGTH); s = substr(s, RSTART + RLENGTH) }
        print op "\037" s }')
    if [ "$loaded" -eq 1 ]; then echo "loads"; else echo "blocks"; fi
}

# --- Inventory -------------------------------------------------------------------------------------
lsblk -f -o NAME,FSTYPE,LABEL,UUID,SIZE,TYPE,MOUNTPOINT > "$EVIDENCE_DIR/lsblk.txt" 2>/dev/null || true
Log-Info "Block device inventory:"
cat "$EVIDENCE_DIR/lsblk.txt" 2>/dev/null || true

# The repair VM's own disks must never be candidates: write-protecting a live root partition would break the
# repair VM. findmnt reports Btrfs subvolumes as /dev/sda2[/@] and some kernels as /dev/root, so the root device is
# resolved through its major:minor number where possible. Every disk below it (through LVM, RAID or dm layers) is
# excluded, as is every disk with a mounted partition (/boot, /boot/efi, the resource disk). If the root device
# cannot be identified, discovery stops rather than guess.
ROOT_SOURCE=$(findmnt -n -o SOURCE / 2>/dev/null || echo "")
ROOT_MAJMIN=$(findmnt -n -o MAJ:MIN / 2>/dev/null || echo "")
ROOT_DEVICE=""
if [ -n "$ROOT_MAJMIN" ] && [ -b "/dev/block/$ROOT_MAJMIN" ]; then
    ROOT_DEVICE=$(readlink -f "/dev/block/$ROOT_MAJMIN" 2>/dev/null || echo "")
fi
if [ -z "$ROOT_DEVICE" ]; then
    candidate="${ROOT_SOURCE%%\[*}"
    [ -b "$candidate" ] && ROOT_DEVICE="$candidate"
fi
ROOT_DISKS=""
if [ -n "$ROOT_DEVICE" ]; then
    ROOT_DISKS=$(lsblk -nsr -o NAME,TYPE "$ROOT_DEVICE" 2>/dev/null | awk '$2=="disk"{print $1}' | sort -u | tr '\n' ' ' || echo "")
fi
Log-Info "Repair VM root device: ${ROOT_SOURCE:-unknown} (resolved: ${ROOT_DEVICE:-unknown}; disks: ${ROOT_DISKS:-unknown})"

disk_has_mounts() {
    lsblk -nr -o MOUNTPOINT "/dev/$1" 2>/dev/null | grep -q . && return 0
    return 1
}

# --- Locate the attached OS root partition ---------------------------------------------------------
CANDIDATES=""
if [ -n "$DEVICE_OVERRIDE" ]; then
    CANDIDATES=$(lsblk -ln -o NAME,TYPE "$DEVICE_OVERRIDE" 2>/dev/null | awk '$2=="part"{print "/dev/"$1}' || echo "")
    Log-Info "Using device override: $DEVICE_OVERRIDE"
else
    if [ -z "$ROOT_DISKS" ]; then
        Log-Error "Could not identify the repair VM's own disk, so no disk can be inspected safely. Pass the attached disk explicitly with --parameters ++/dev/sdc"
        exit "$STATUS_ERROR"
    fi
    for d in $(lsblk -dn -o NAME,TYPE 2>/dev/null | awk '$2=="disk"{print $1}'); do
        case " $ROOT_DISKS " in *" $d "*) continue ;; esac
        if disk_has_mounts "$d"; then
            Log-Info "Skipping /dev/$d: it has mounted partitions, so it belongs to the repair VM."
            continue
        fi
        parts=$(lsblk -ln -o NAME,TYPE "/dev/$d" 2>/dev/null | awk '$2=="part"{print "/dev/"$1}' || echo "")
        CANDIDATES="$CANDIDATES $parts"
    done
fi

OS_PARTITION=""
for part in $CANDIDATES; do
    if findmnt -rn -S "$part" >/dev/null 2>&1; then
        Log-Warning "$part is mounted on this repair VM; skipping it."
        continue
    fi
    fstype=$(lsblk -no FSTYPE "$part" 2>/dev/null | head -n1 || echo "")
    case "$fstype" in
        ext2|ext3|ext4|xfs|btrfs) ;;
        LVM2_member)
            Log-Warning "$part is an LVM physical volume. LVM layouts are out of scope for this detector."
            SKIPPED_LVM="true"
            continue
            ;;
        crypto_LUKS)
            Log-Warning "$part is LUKS-encrypted (ADE). Encrypted disks are out of scope for this detector."
            continue
            ;;
        *) continue ;;
    esac

    if mount_read_only "$part" "$fstype"; then
        if [ -d "$MOUNT_POINT/etc" ] && { [ -d "$(resolve_in_root /lib/modules)" ] || [ -d "$(resolve_in_root /usr/lib/modules)" ]; }; then
            OS_PARTITION="$part"
            Log-Output "Found attached root filesystem on $part (mounted read-only, mode: $MOUNT_MODE)"
            if [ "$MOUNT_MODE" = "no-replay" ]; then
                Log-Warning "A device-mapper snapshot could not be created, so the journal was not replayed. Changes written shortly before the VM stopped, such as a newly installed kernel, may not be visible."
            fi
            break
        fi
        release_mount
    fi
done

if [ -z "$OS_PARTITION" ]; then
    if [ "${SKIPPED_LVM:-false}" = "true" ]; then
        Log-Error "The attached disk uses LVM for its root filesystem, which this detector does not support yet. No verdict was produced."
    else
        Log-Error "No attached Linux root filesystem found. Pass a device explicitly with --parameters ++/dev/sdc"
    fi
    exit "$STATUS_ERROR"
fi

# --- Distro identity -------------------------------------------------------------------------------
DISTRO_ID=""
DISTRO_VER=""
OS_RELEASE=$(resolve_in_root /etc/os-release || echo "")
[ -f "$OS_RELEASE" ] || OS_RELEASE=$(resolve_in_root /usr/lib/os-release || echo "")
if [ -f "$OS_RELEASE" ]; then
    cp "$OS_RELEASE" "$EVIDENCE_DIR/os-release" 2>/dev/null || true
    DISTRO_ID=$(grep -E '^ID=' "$OS_RELEASE" | head -n1 | cut -d= -f2 | tr -d '"' || echo "")
    DISTRO_VER=$(grep -E '^VERSION_ID=' "$OS_RELEASE" | head -n1 | cut -d= -f2 | tr -d '"' || echo "")
fi
Log-Output "Attached OS: ${DISTRO_ID:-unknown} ${DISTRO_VER:-}"

# --- Kernels: mana and hv_netvsc per installed kernel -----------------------------------------------
# /lib is a symlink to /usr/lib on merged-/usr distributions; resolve_in_root follows it inside the disk.
MODULES_ROOT=$(resolve_in_root /lib/modules || echo "")
[ -d "$MODULES_ROOT" ] || MODULES_ROOT=$(resolve_in_root /usr/lib/modules || echo "")

KERNELS=$(find "$MODULES_ROOT" -mindepth 1 -maxdepth 1 -printf '%f\n' 2>/dev/null | sort -V || true)
# A RHEL-family debug kernel (<version>+debug) sorts after its normal kernel but is never made the default, so it is
# not the kernel assessed unless it is the only one installed.
NEWEST_KERNEL=$(printf '%s\n' "$KERNELS" | grep -v '^$' | grep -v '+debug$' | tail -n1 || true)
[ -n "$NEWEST_KERNEL" ] || NEWEST_KERNEL=$(printf '%s\n' "$KERNELS" | grep -v '^$' | tail -n1 || true)
KERNELS_JSON=""
NEWEST_MANA="unknown"
NEWEST_NETVSC="unknown"
ANY_KERNEL_MANA="false"

if [ -z "$KERNELS" ]; then
    Log-Warning "No kernel module directories found under /lib/modules on the attached disk."
fi
for kernel in $KERNELS; do
    kernel_dir=$(resolve_in_root "${MODULES_ROOT#"$MOUNT_POINT"}/$kernel" || echo "")
    [ -d "$kernel_dir" ] || continue
    mana=$(module_status "$kernel_dir" mana)
    netvsc=$(module_status "$kernel_dir" hv_netvsc)
    case "$mana" in present-*) ANY_KERNEL_MANA="true" ;; esac
    if [ "$kernel" = "$NEWEST_KERNEL" ]; then
        NEWEST_MANA="$mana"
        NEWEST_NETVSC="$netvsc"
    fi
    Log-Output "Kernel $kernel: mana=$mana hv_netvsc=$netvsc"
    [ -n "$KERNELS_JSON" ] && KERNELS_JSON="${KERNELS_JSON},"
    KERNELS_JSON="${KERNELS_JSON}{\"version\":\"$(json_escape "$kernel")\",\"mana\":\"$mana\",\"hvNetvsc\":\"$netvsc\"}"
done

# --- Rules that disable the drivers ----------------------------------------------------------------
# modprobe reads *.conf from these directories, and a file in an earlier directory replaces every later file with
# the same name (an empty or /dev/null file masks it). Module names are compared with hyphens and underscores
# treated as the same character, as modprobe does.
MANA_RULE="none"       # none | disabled | unknown
NETVSC_RULE="none"
RULE_EVIDENCE=""

note_rule() {   # $1=module (normalized) $2=effect blocks|unknown $3=evidence text
    local state="disabled"
    [ "$2" = "unknown" ] && state="unknown"
    RULE_EVIDENCE="${RULE_EVIDENCE}$3;"
    case "$1" in
        mana)
            [ "$MANA_RULE" = "disabled" ] || MANA_RULE="$state" ;;
        hv_netvsc)
            [ "$NETVSC_RULE" = "disabled" ] || NETVSC_RULE="$state" ;;
    esac
}

declare -A SEEN_CONF=()
SEEN_DIRS=""
EFFECTIVE_CONFS=""
for dir in /etc/modprobe.d /run/modprobe.d /usr/local/lib/modprobe.d /lib/modprobe.d /usr/lib/modprobe.d; do
    host_dir=$(resolve_in_root "$dir" || echo "")
    [ -d "$host_dir" ] || continue
    case " $SEEN_DIRS " in *" $host_dir "*) continue ;; esac
    SEEN_DIRS="$SEEN_DIRS $host_dir"
    for f in "$host_dir"/*.conf; do
        [ -e "$f" ] || [ -L "$f" ] || continue
        name=$(basename "$f")
        [ -n "${SEEN_CONF[$name]:-}" ] && continue
        SEEN_CONF[$name]=1
        EFFECTIVE_CONFS="${EFFECTIVE_CONFS}$dir/$name"$'\n'
    done
done

while IFS= read -r conf; do
    [ -n "$conf" ] || continue
    real=$(resolve_in_root "$conf" || echo "")
    [ -f "$real" ] || continue
    # Join backslash-continued lines, as modprobe does.
    while read -r directive module command; do
        case "$directive" in blacklist|install) ;; *) continue ;; esac
        module="${module//-/_}"
        case "$module" in mana|hv_netvsc) ;; *) continue ;; esac
        if [ "$directive" = "blacklist" ]; then
            note_rule "$module" blocks "$conf: blacklist $module"
        else
            effect=$(classify_install "$module" "$command")
            [ "$effect" = "loads" ] && continue
            note_rule "$module" "$effect" "$conf: install $module ($effect)"
        fi
    done < <(sed -e ':a' -e '/\\$/N; s/\\\n//; ta' "$real" 2>/dev/null | grep -vE '^[[:space:]]*#' || true)
done <<EOF
$EFFECTIVE_CONFS
EOF

# --- Effective kernel command line -----------------------------------------------------------------
# /etc/default/grub is only the input to grub-mkconfig; the arguments that boot the kernel are in the generated
# grub.cfg or, on RHEL-family systems, in BLS entries under /boot/loader/entries with grubenv's kernelopts. All are
# collected for the newest kernel. When no boot entry for it can be found, the command line is reported unknown.
FSTAB=$(resolve_in_root /etc/fstab || echo "")
BOOT_SPEC=""
[ -f "$FSTAB" ] && BOOT_SPEC=$(awk '$1 !~ /^#/ && $2 == "/boot" { print $1; exit }' "$FSTAB" 2>/dev/null || echo "")
if [ -n "$BOOT_SPEC" ]; then
    BOOT_MOUNT_MODE="not-mounted"
    os_disk=$(lsblk -ndo PKNAME "$OS_PARTITION" 2>/dev/null | head -n1 || echo "")
    for p in $(lsblk -ln -o NAME,TYPE "/dev/$os_disk" 2>/dev/null | awk '$2=="part"{print "/dev/"$1}'); do
        [ "$p" = "$OS_PARTITION" ] && continue
        match=0
        case "$BOOT_SPEC" in
            UUID=*|/dev/disk/by-uuid/*) [ "$(blkid -s UUID -o value "$p" 2>/dev/null)" = "${BOOT_SPEC##*[=/]}" ] && match=1 ;;
            LABEL=*|/dev/disk/by-label/*) [ "$(blkid -s LABEL -o value "$p" 2>/dev/null)" = "${BOOT_SPEC##*[=/]}" ] && match=1 ;;
            PARTUUID=*|/dev/disk/by-partuuid/*) [ "$(blkid -s PARTUUID -o value "$p" 2>/dev/null)" = "${BOOT_SPEC##*[=/]}" ] && match=1 ;;
        esac
        if [ "$match" -eq 1 ]; then
            if mount_boot_read_only "$p"; then
                Log-Output "Mounted the separate /boot partition $p read-only (no journal replay)."
            else
                Log-Warning "Could not mount the separate /boot partition $p read-only; the kernel command line is unknown."
            fi
            break
        fi
    done
fi

# The EFI system partition: from the /boot/efi line in fstab, or else the single EFI-type partition on the disk.
EFI_SPEC=""
[ -f "$FSTAB" ] && EFI_SPEC=$(awk '$1 !~ /^#/ && $2 == "/boot/efi" { print $1; exit }' "$FSTAB" 2>/dev/null || echo "")
os_disk=$(lsblk -ndo PKNAME "$OS_PARTITION" 2>/dev/null | head -n1 || echo "")
EFI_PART=""
efi_candidates=0
for p in $(lsblk -ln -o NAME,TYPE "/dev/$os_disk" 2>/dev/null | awk '$2=="part"{print "/dev/"$1}'); do
    [ "$p" = "$OS_PARTITION" ] && continue
    if [ -n "$EFI_SPEC" ]; then
        case "$EFI_SPEC" in
            UUID=*|/dev/disk/by-uuid/*) [ "$(blkid -s UUID -o value "$p" 2>/dev/null)" = "${EFI_SPEC##*[=/]}" ] && { EFI_PART="$p"; break; } ;;
            LABEL=*|/dev/disk/by-label/*) [ "$(blkid -s LABEL -o value "$p" 2>/dev/null)" = "${EFI_SPEC##*[=/]}" ] && { EFI_PART="$p"; break; } ;;
            PARTUUID=*|/dev/disk/by-partuuid/*) [ "$(blkid -s PARTUUID -o value "$p" 2>/dev/null)" = "${EFI_SPEC##*[=/]}" ] && { EFI_PART="$p"; break; } ;;
        esac
    elif [ "$(lsblk -ndo PARTTYPE "$p" 2>/dev/null | tr '[:upper:]' '[:lower:]')" = "c12a7328-f81f-11d2-ba4b-00a0c93ec93b" ]; then
        efi_candidates=$((efi_candidates + 1))
        EFI_PART="$p"
    fi
done
[ -z "$EFI_SPEC" ] && [ "$efi_candidates" -gt 1 ] && EFI_PART=""
if [ -n "$EFI_PART" ]; then
    if mount_efi_read_only "$EFI_PART"; then
        Log-Output "Mounted the EFI system partition $EFI_PART read-only."
    else
        EFI_MOUNT_MODE="not-mounted"
        Log-Warning "Could not mount the EFI system partition $EFI_PART read-only; GRUB settings kept there could not be read."
    fi
elif [ -n "$EFI_SPEC" ]; then
    EFI_MOUNT_MODE="not-found"
    Log-Warning "fstab names an EFI system partition ($EFI_SPEC) that is not on the attached disk; GRUB settings kept there could not be read."
fi

BOOT_ARGS_SOURCES=""
BOOT_ENTRY_FOUND="false"
BOOT_ARGS_UNRESOLVED=""

# Prints "guest-path<TAB>repair-VM-path" for each regular file matching glob $2 in guest directory $1. Every file is
# resolved inside the guest, so an absolute symlink never reads the repair VM's own file.
guest_files() {
    local dir="$1" pattern="$2" host_dir f name real
    host_dir=$(resolve_in_root "$dir" || echo "")
    [ -d "$host_dir" ] || return 0
    for f in "$host_dir"/$pattern; do
        [ -e "$f" ] || [ -L "$f" ] || continue
        name=$(basename "$f")
        real=$(resolve_in_root "$dir/$name" || echo "")
        [ -f "$real" ] || continue
        printf '%s\t%s\n' "$dir/$name" "$real"
    done
}

GRUB_CFG_FILES=""
for cfg in grub/grub.cfg grub2/grub.cfg; do
    file=$(boot_path "$cfg" || echo "")
    [ -f "$file" ] && GRUB_CFG_FILES="${GRUB_CFG_FILES}${file}"$'\n'
done
GRUBENV=""
# A grub.cfg on the EFI system partition is used only when it is the real configuration. Most distributions put a
# stub there that hands over to /boot/grub*/grub.cfg with configfile; that stub defines nothing of its own. When the
# real configuration is on the EFI partition, the grubenv beside it is the one GRUB loads.
while IFS=$'\t' read -r guest cfg; do
    [ -n "$cfg" ] || continue
    grep -qE '^[[:space:]]*configfile[[:space:]]' "$cfg" 2>/dev/null && continue
    GRUB_CFG_FILES="${GRUB_CFG_FILES}${cfg}"$'\n'
    if [ -z "$GRUBENV" ]; then
        env_file=$(resolve_in_root "${guest%/grub.cfg}/grubenv" || echo "")
        [ -f "$env_file" ] && GRUBENV="$env_file"
    fi
done < <(efi_dir=$(resolve_in_root /boot/efi/EFI || echo ""); [ -d "$efi_dir" ] && for vendor_dir in "$efi_dir"/*/; do guest_files "/boot/efi/EFI/$(basename "$vendor_dir")" grub.cfg; done)
if [ -z "$GRUBENV" ]; then
    for env in grub2/grubenv grub/grubenv; do
        file=$(boot_path "$env" || echo "")
        if [ -f "$file" ]; then GRUBENV="$file"; break; fi
    done
fi

# GRUB_ENV_AWK runs a generated grub.cfg symbolically, without executing it, and prints every variable it can define as
# "name<TAB>status<TAB>values" with the possible values separated by \034. Status 0 is one value, 3 several, 2 unknown.
# GRUB expands "..." and bare values when the "set" runs, so references are expanded with the environment at that
# statement; '...' values are literal. load_env applies grubenv (GV_ENV) at its position, or at the start when the
# file has no load_env. A "set" guarded only by [ -z "${name}" ] applies where the value is still empty (the RHEL
# kernelopts fallback); a "set" or "unset" under any other condition, or inside a menuentry or function, adds its value
# as a possibility. A reference to a variable that is not defined at that statement, or more than 32 combinations of
# possibilities, makes the assigned variable unknown.
GRUB_ENV_AWK=$(cat <<'AWK'
function trim(s) { sub(/^[ \t]+/, "", s); sub(/[ \t]+$/, "", s); return s }
function value_of(s,   q, i, c, out) {
    q = substr(s, 1, 1); VQ = ""
    if (q == "\"" || q == "\047") {
        VQ = q; out = ""
        for (i = 2; i <= length(s); i++) {
            c = substr(s, i, 1)
            if (c == q) return out
            if (q == "\"" && c == "\\" && i < length(s)) { i++; c = substr(s, i, 1); if (c == "$") c = "\035" }
            out = out c
        }
        return out
    }
    sub(/[ \t].*$/, "", s)
    return s
}
function expand(text,   res, n, i, j, k, m, rest, name, lit, a, cnt, newres, nn) {
    EXP_UNRES = 0; n = 1; res[1] = ""; rest = text
    while (match(rest, /\$(\{[A-Za-z_][A-Za-z0-9_]*\}|[A-Za-z_][A-Za-z0-9_]*)/)) {
        lit = substr(rest, 1, RSTART - 1); name = substr(rest, RSTART + 1, RLENGTH - 1)
        gsub(/[{}]/, "", name); rest = substr(rest, RSTART + RLENGTH)
        for (i = 1; i <= n; i++) res[i] = res[i] lit
        if (!(name in vals) || unres[name]) { EXP_UNRES = 1; continue }
        cnt = split(vals[name], a, SEP); nn = 0
        for (i = 1; i <= n; i++) for (j = 1; j <= cnt; j++) { nn++; newres[nn] = res[i] a[j] }
        if (nn > 32) { EXP_UNRES = 1; nn = 32 }
        for (k = 1; k <= nn; k++) res[k] = newres[k]
        n = nn
    }
    m = res[1] rest
    for (i = 2; i <= n; i++) m = m SEP res[i] rest
    gsub(/\035/, "$", m)
    return m
}
function union(name, v,   cur) {
    cur = (name in vals) ? vals[name] : ""
    vals[name] = cur SEP v
}
function apply_env(only,   v) {
    for (v in envval) if (only == "" || index(" " only " ", " " v " ")) { vals[v] = envval[v]; unres[v] = 0 }
}
function statement(s,   w, n, i, listed, all, v, nm, raw, cnt, a, out) {
    s = trim(s)
    if (s == "") return
    if (s ~ /^then([ \t]|$)/) { s = trim(substr(s, 5)); if (s == "") return }
    if (s ~ /^(menuentry|submenu|function)[ \t]/) { if (s ~ /\{[ \t]*$/) brace++; return }
    if (s ~ /^\}/) { if (brace > 0) brace--; return }
    if (s ~ /^if[ \t]/) {
        depth++; guard[depth] = "other"
        if (match(trim(substr(s, 3)), /^\[[ \t]+-z[ \t]+"?\$\{?[A-Za-z_][A-Za-z0-9_]*\}?"?[ \t]+\]$/)) {
            nm = trim(substr(s, 3)); sub(/^\[[ \t]+-z[ \t]+"?\$\{?/, "", nm); sub(/\}?"?[ \t]+\]$/, "", nm)
            guard[depth] = "z:" nm
        }
        return
    }
    if (s ~ /^elif[ \t]/ || s ~ /^else([ \t]|$)/) { if (depth > 0) guard[depth] = "other"; return }
    if (s ~ /^fi([ \t]|$)/) { if (depth > 0) depth--; return }
    if (s ~ /^load_env([ \t]|$)/) {
        if (brace > 0) return
        n = split(s, w, /[ \t]+/); listed = ""
        for (i = 2; i <= n; i++) {
            if (w[i] == "-f" || w[i] == "--file") { i++; continue }
            if (w[i] ~ /^-/) continue
            listed = listed " " w[i]
        }
        apply_env(trim(listed))
        return
    }
    if (match(s, /^set[ \t]+[A-Za-z_][A-Za-z0-9_]*=/)) {
        nm = substr(s, 1, RLENGTH - 1); sub(/^set[ \t]+/, "", nm)
        raw = value_of(substr(s, RLENGTH + 1))
        if (VQ == "\047") { v = raw; EXP_UNRES = 0 } else v = expand(raw)
        if (brace > 0) { union(nm, v); unres[nm] = unres[nm] || EXP_UNRES; return }
        if (depth == 0) { vals[nm] = v; unres[nm] = EXP_UNRES; return }
        all = 1
        for (i = 1; i <= depth; i++) if (guard[i] != "z:" nm) all = 0
        if (all) {
            cnt = split((nm in vals) ? vals[nm] : "", a, SEP); out = ""
            if (cnt == 0) { cnt = 1; a[1] = "" }
            for (i = 1; i <= cnt; i++) out = out (i > 1 ? SEP : "") (a[i] == "" ? v : a[i])
            vals[nm] = out; unres[nm] = unres[nm] || EXP_UNRES
            return
        }
        union(nm, v); unres[nm] = unres[nm] || EXP_UNRES
        return
    }
    if (match(s, /^unset[ \t]+[A-Za-z_][A-Za-z0-9_]*/)) {
        nm = substr(s, 1, RLENGTH); sub(/^unset[ \t]+/, "", nm)
        if (brace == 0 && depth == 0) { delete vals[nm]; unres[nm] = 0 } else union(nm, "")
    }
}
BEGIN { SEP = "\034"; envfile = ENVIRON["GV_ENV"]; started = 0 }
FILENAME == envfile {
    if ($0 ~ /^[A-Za-z_][A-Za-z0-9_]*=/) { i = index($0, "="); envval[substr($0, 1, i - 1)] = substr($0, i + 1) }
    next
}
{
    if (!started) { started = 1; if (!(ENVIRON["GV_HASLOAD"] + 0)) apply_env("") }
    line = $0; cur = ""; q = ""
    for (i = 1; i <= length(line); i++) {
        c = substr(line, i, 1)
        if (q != "") {
            if (c == q) q = ""
            else if (q == "\"" && c == "\\" && i < length(line)) { cur = cur c; i++; c = substr(line, i, 1) }
            cur = cur c
            continue
        }
        if (c == "\"" || c == "\047") { q = c; cur = cur c; continue }
        if (c == "#" && trim(cur) == "") break
        if (c == ";") { statement(cur); cur = ""; continue }
        cur = cur c
    }
    statement(cur)
}
END {
    if (!started && !(ENVIRON["GV_HASLOAD"] + 0)) apply_env("")
    for (v in vals) {
        n = split(vals[v], a, SEP)
        printf "%s\t%s\t%s\n", v, (unres[v] ? 2 : (n > 1 ? 3 : 0)), vals[v]
    }
}
AWK
)

# GRUB variables as GRUB sees them when a menu entry runs, from every generated grub.cfg (see GRUB_ENV_AWK) or, with no
# grub.cfg, from grubenv alone. GV_STATUS[name] is 0 (one value), 3 (several possibilities, \034-separated in
# GV_VALUE) or 2 (unknown); a name that is absent is not defined. grub.cfg files that disagree give several values.
declare -A GV_VALUE=() GV_STATUS=()
GV_LOADED=0
load_grub_variables() {
    local cfg has_load name status values files=0 env_file="${GRUBENV:-/dev/null}"
    declare -A seen_in=()
    GV_LOADED=1
    while IFS= read -r cfg; do
        [ -n "$cfg" ] || continue
        files=$((files + 1))
        has_load=0
        grep -qE '(^|[;[:space:]])load_env([[:space:]]|;|$)' "$cfg" 2>/dev/null && has_load=1
        while IFS=$'\t' read -r name status values; do
            [ -n "$name" ] || continue
            seen_in[$name]=$(( ${seen_in[$name]:-0} + 1 ))
            if [ -z "${GV_STATUS[$name]+set}" ]; then
                GV_STATUS[$name]="$status"; GV_VALUE[$name]="$values"
            elif [ "${GV_VALUE[$name]}" != "$values" ] || [ "${GV_STATUS[$name]}" != "$status" ]; then
                if [ "${GV_STATUS[$name]}" = 2 ] || [ "$status" = 2 ]; then GV_STATUS[$name]=2; else GV_STATUS[$name]=3; fi
                GV_VALUE[$name]="${GV_VALUE[$name]}"$'\034'"$values"
            fi
        done < <(GV_ENV="$env_file" GV_HASLOAD="$has_load" awk "$GRUB_ENV_AWK" "$env_file" "$cfg" 2>/dev/null || echo "")
    done <<EOF
$GRUB_CFG_FILES
EOF
    if [ "$files" -eq 0 ] && [ -n "$GRUBENV" ]; then
        while IFS= read -r line; do
            [[ "$line" =~ ^([A-Za-z_][A-Za-z0-9_]*)=(.*)$ ]] || continue
            GV_STATUS[${BASH_REMATCH[1]}]=0; GV_VALUE[${BASH_REMATCH[1]}]="${BASH_REMATCH[2]}"
        done < "$GRUBENV"
    fi
    # Defined in one grub.cfg but not another: undefined is one more possibility.
    for name in "${!seen_in[@]}"; do
        if [ "${seen_in[$name]}" -lt "$files" ] && [ "${GV_STATUS[$name]}" != 2 ]; then
            GV_STATUS[$name]=3; GV_VALUE[$name]="${GV_VALUE[$name]}"$'\034'
        fi
    done
}

# True when every place GRUB could take a variable from was read: at least one generated grub.cfg, grubenv whenever
# the disk has one (a dangling link means it is on a partition that could not be read), no eval, and no sourced file
# that exists (grub.cfg sources ${config_directory}/custom.cfg only if it is there). Computed once.
GRUB_SOURCES_COMPLETE=""
grub_sources_complete() {
    local cfg env host dir target
    if [ -z "$GRUB_SOURCES_COMPLETE" ]; then
        GRUB_SOURCES_COMPLETE=1
        [ -n "$GRUB_CFG_FILES" ] || GRUB_SOURCES_COMPLETE=0
        for env in /boot/grub2/grubenv /boot/grub/grubenv; do
            host=$(guest_to_host "$env")
            if { [ -e "$host" ] || [ -L "$host" ]; } && [ -z "$GRUBENV" ]; then GRUB_SOURCES_COMPLETE=0; fi
        done
        while IFS= read -r cfg; do
            if [ -z "$cfg" ] || [ "$GRUB_SOURCES_COMPLETE" != 1 ]; then continue; fi
            grep -qE '(^|[;[:space:]])eval([[:space:]]|$)' "$cfg" 2>/dev/null && GRUB_SOURCES_COMPLETE=0
            dir=$(dirname "$cfg")
            while IFS= read -r target; do
                [ -n "$target" ] || continue
                target="${target//\"/}"
                case "$target" in
                    "\${config_directory}/"*|"\$config_directory/"*|"\${prefix}/"*|"\$prefix/"*)
                        if [ -e "$dir/${target##*/}" ]; then GRUB_SOURCES_COMPLETE=0; fi ;;
                    *) GRUB_SOURCES_COMPLETE=0 ;;
                esac
            done < <(grep -oE '(^|[;[:space:]])(source|\.)[[:space:]]+[^;[:space:]]+' "$cfg" 2>/dev/null | awk '{ print $NF }' || true)
        done <<EOF
$GRUB_CFG_FILES
EOF
    fi
    [ "$GRUB_SOURCES_COMPLETE" = 1 ]
}

# Sets LOOKUP_VALUE for GRUB variable $1 and returns 0 (one value), 1 (not defined), 2 (unknown) or 3 (possibilities,
# \034-separated). GRUB expands a variable that is never set to an empty string: when every source of GRUB variables
# was read and nothing sets this one dynamically (search/regexp/probe --set), it is defined and empty. Otherwise it
# stays not defined, which leaves the command line unknown rather than guessing.
grub_lookup() {
    local cfg dynamic=0
    [ "$GV_LOADED" -eq 1 ] || load_grub_variables
    LOOKUP_VALUE=""
    if [ -z "${GV_STATUS[$1]+set}" ]; then
        grub_sources_complete || return 1
        while IFS= read -r cfg; do
            [ -n "$cfg" ] || continue
            grep -qE -- "--set(=|[[:space:]]+)$1([[:space:];]|\$)" "$cfg" 2>/dev/null && dynamic=1
        done <<EOF
$GRUB_CFG_FILES
EOF
        [ "$dynamic" -eq 0 ] || return 1
        return 0
    fi
    LOOKUP_VALUE="${GV_VALUE[$1]}"
    return "${GV_STATUS[$1]}"
}

# Expands the GRUB variable references in boot arguments $1 the way the menu entry does - once, in place - into the
# array EXPANSIONS, one element per combination of possible values (at most 64). References that cannot be resolved
# are listed in EXPAND_UNRESOLVED as "$name;" and dropped; a value that still contains a reference after expansion (a
# '...' or grubenv literal) is listed there too rather than guessed. EXPAND_AMBIGUOUS lists references with several
# possible values.
expand_args() {
    local rest="$1" lit after ref name rc alt i
    local -a alts next
    EXPANSIONS=("")
    EXPAND_UNRESOLVED=""
    EXPAND_AMBIGUOUS=""
    while [[ "$rest" == *'$'* ]]; do
        lit="${rest%%\$*}"; after="${rest#*\$}"
        for i in "${!EXPANSIONS[@]}"; do EXPANSIONS[$i]="${EXPANSIONS[$i]}$lit"; done
        if [[ "$after" =~ ^(\{([A-Za-z_][A-Za-z0-9_]*)\}|([A-Za-z_][A-Za-z0-9_]*))(.*)$ ]]; then
            ref="\$${BASH_REMATCH[1]}"; name="${BASH_REMATCH[2]}${BASH_REMATCH[3]}"; rest="${BASH_REMATCH[4]}"
        else
            for i in "${!EXPANSIONS[@]}"; do EXPANSIONS[$i]="${EXPANSIONS[$i]}\$"; done
            rest="$after"
            continue
        fi
        if grub_lookup "$name"; then rc=0; else rc=$?; fi
        case "$rc" in
            0) for i in "${!EXPANSIONS[@]}"; do EXPANSIONS[$i]="${EXPANSIONS[$i]}$LOOKUP_VALUE"; done ;;
            3)
                case "$EXPAND_AMBIGUOUS" in *"$ref;"*) ;; *) EXPAND_AMBIGUOUS="${EXPAND_AMBIGUOUS}${ref};" ;; esac
                IFS=$'\034' read -r -d '' -a alts < <(printf '%s\034' "$LOOKUP_VALUE") || true
                next=()
                for i in "${!EXPANSIONS[@]}"; do for alt in "${alts[@]}"; do next+=("${EXPANSIONS[$i]}$alt"); done; done
                if [ "${#next[@]}" -gt 64 ]; then
                    EXPAND_UNRESOLVED="${EXPAND_UNRESOLVED}${ref};"
                    next=("${next[@]:0:64}")
                fi
                EXPANSIONS=("${next[@]}")
                ;;
            *) case "$EXPAND_UNRESOLVED" in *"$ref;"*) ;; *) EXPAND_UNRESOLVED="${EXPAND_UNRESOLVED}${ref};" ;; esac ;;
        esac
    done
    for i in "${!EXPANSIONS[@]}"; do
        EXPANSIONS[$i]="${EXPANSIONS[$i]}$rest"
        while [[ "${EXPANSIONS[$i]}" =~ (\$(\{[A-Za-z_][A-Za-z0-9_]*\}|[A-Za-z_][A-Za-z0-9_]*)) ]]; do
            ref="${BASH_REMATCH[1]}"
            case "$EXPAND_UNRESOLVED" in *"$ref;"*) ;; *) EXPAND_UNRESOLVED="${EXPAND_UNRESOLVED}${ref};" ;; esac
            EXPANSIONS[$i]="${EXPANSIONS[$i]//"$ref"/}"
        done
    done
}

# Boot entries for the newest kernel, kept separately: a recovery or custom entry must not decide the verdict for the
# entry GRUB boots. ENTRY_BLOCKS holds the driver blocks present in every possible expansion of the entry's arguments;
# ENTRY_ID is the BLS entry ID; ENTRY_FIRST is 1 for the first linux line of a grub.cfg (entry 0).
ENTRY_SOURCE=()
ENTRY_BLOCKS=()
ENTRY_UNRESOLVED=()
ENTRY_ID=()
ENTRY_FIRST=()
add_boot_entry() {   # $1=source $2=raw arguments $3=BLS id $4=first linux line of its grub.cfg (0|1)
    local source="$1" unresolved blocks common="" i ref list="" differ=0
    expand_args "$2"
    unresolved="$EXPAND_UNRESOLVED"
    for i in "${!EXPANSIONS[@]}"; do
        blocks=$(cmdline_blocks "${EXPANSIONS[$i]}" | sort -u)
        if [ "$i" -eq 0 ]; then common="$blocks"
        elif [ "$blocks" != "$common" ]; then
            differ=1
            common=$(comm -12 <(printf '%s\n' "$common") <(printf '%s\n' "$blocks") || true)
        fi
    done
    # A value that depends on a condition matters only if one of its possibilities changes what is blocked.
    [ "$differ" -eq 1 ] && unresolved="${unresolved}${EXPAND_AMBIGUOUS}"
    for ref in ${unresolved//;/ }; do list="${list}${source}:${ref};"; done
    ENTRY_SOURCE+=("$source")
    ENTRY_BLOCKS+=("$common")
    ENTRY_UNRESOLVED+=("$list")
    ENTRY_ID+=("$3")
    ENTRY_FIRST+=("$4")
}

# /etc/default/grub and /etc/default/grub.d/*.cfg are only inputs to grub-mkconfig. They take effect the next time it
# runs (a kernel update does), so they are evaluated the way grub-mkconfig sources them - in order, later assignments
# replacing earlier ones and $VAR references expanded - and reported as pending, never as the current boot state.
declare -A GRUB_SETTING=([GRUB_CMDLINE_LINUX_DEFAULT]="" [GRUB_CMDLINE_LINUX]="" [GRUB_DEFAULT]="")
GRUB_DEFAULT_SOURCES=""
read_grub_defaults() {
    local line name value v quoted='^"([^"]*)"' single="^'([^']*)'"
    while IFS= read -r line || [ -n "$line" ]; do
        [[ "$line" =~ ^[[:space:]]*(GRUB_CMDLINE_LINUX_DEFAULT|GRUB_CMDLINE_LINUX|GRUB_DEFAULT)=(.*)$ ]] || continue
        name="${BASH_REMATCH[1]}"
        value="${BASH_REMATCH[2]}"
        if [[ "$value" =~ $quoted ]] || [[ "$value" =~ $single ]]; then
            value="${BASH_REMATCH[1]}"
        else
            value="${value%%[[:space:]]*}"
        fi
        for v in GRUB_CMDLINE_LINUX_DEFAULT GRUB_CMDLINE_LINUX GRUB_DEFAULT; do
            value="${value//"\${$v}"/${GRUB_SETTING[$v]}}"
            value="${value//"\$$v"/${GRUB_SETTING[$v]}}"
        done
        GRUB_SETTING[$name]="$value"
    done < "$1"
}
file=$(resolve_in_root /etc/default/grub || echo "")
if [ -f "$file" ]; then
    read_grub_defaults "$file"
    GRUB_DEFAULT_SOURCES="/etc/default/grub;"
fi
while IFS=$'\t' read -r guest defaults; do
    [ -n "$defaults" ] || continue
    read_grub_defaults "$defaults"
    GRUB_DEFAULT_SOURCES="${GRUB_DEFAULT_SOURCES}${guest};"
done < <(guest_files /etc/default/grub.d '*.cfg')
PENDING_ARGS="${GRUB_SETTING[GRUB_CMDLINE_LINUX]} ${GRUB_SETTING[GRUB_CMDLINE_LINUX_DEFAULT]}"

# Prints the words of kernel arguments $1 one per line, with syntactic quoting removed the way GRUB passes them to the
# kernel: '...' is literal, "..." honours \" \\ and \$, a backslash outside quotes escapes the next character, and a
# quote character inside the other kind of quotes is kept. Nothing is expanded or executed.
grub_words() {
    printf '%s' "$1" | awk 'BEGIN { RS = "\001" } {
        n = length($0); tok = ""; has = 0; q = ""
        for (i = 1; i <= n; i++) {
            c = substr($0, i, 1)
            if (q == "\047") { if (c == "\047") q = ""; else tok = tok c; continue }
            if (q == "\"") {
                if (c == "\\" && i < n && substr($0, i + 1, 1) ~ /["\\$]/) { i++; tok = tok substr($0, i, 1); continue }
                if (c == "\"") q = ""; else tok = tok c
                continue
            }
            if (c == "\047" || c == "\"") { q = c; has = 1; continue }
            if (c == "\\" && i < n) { i++; tok = tok substr($0, i, 1); has = 1; continue }
            if (c ~ /[ \t\n]/) { if (has) print tok; tok = ""; has = 0; continue }
            tok = tok c; has = 1
        }
        if (has) print tok
    }'
}

# Prints "<module> <token>" for each kernel argument in $1 that stops mana or hv_netvsc from loading.
# module_blacklist= is matched by the kernel against the exact module name; modprobe.blacklist= is read by modprobe,
# which treats hyphens and underscores alike.
cmdline_blocks() {
    local token list normalize module
    local -a modules
    while IFS= read -r token; do
        case "$token" in
            module_blacklist=*) list="${token#module_blacklist=}"; normalize=0 ;;
            modprobe.blacklist=*) list="${token#modprobe.blacklist=}"; normalize=1 ;;
            *) continue ;;
        esac
        IFS=',' read -r -a modules <<< "$list"
        for module in "${modules[@]}"; do
            [ "$normalize" -eq 1 ] && module="${module//-/_}"
            case "$module" in mana|hv_netvsc) printf '%s %s\n' "$module" "$token" ;; esac
        done
    done < <(grub_words "$1")
}

if [ "$BOOT_MOUNT_MODE" != "not-mounted" ] && [ -n "$NEWEST_KERNEL" ]; then
    while IFS= read -r file; do
        [ -n "$file" ] || continue
        guest="/boot${file#"$(guest_to_host /boot)"}"
        while IFS=$'\t' read -r index args; do
            [ -n "$index" ] || continue
            first=0; [ "$index" = "1" ] && first=1
            add_boot_entry "$guest" "$args" "" "$first"
        done < <(K="vmlinuz-$NEWEST_KERNEL" awk '$1 ~ /^linux(efi|16)?$/ { n++; c = split($2, p, "/"); if (p[c] == ENVIRON["K"]) { $1 = ""; $2 = ""; print n "\t" $0 } }' "$file" 2>/dev/null || true)
    done <<EOF
$GRUB_CFG_FILES
EOF
    while IFS=$'\t' read -r guest entry; do
        [ -n "$entry" ] || continue
        K="vmlinuz-$NEWEST_KERNEL" awk '$1 == "linux" { c = split($2, p, "/"); if (p[c] == ENVIRON["K"]) found = 1 } END { exit !found }' "$entry" 2>/dev/null || continue
        options=$(sed -n 's/^options[[:space:]]\{1,\}//p' "$entry" 2>/dev/null | head -n1 || echo "")
        id=$(basename "$guest"); id="${id%.conf}"
        add_boot_entry "$guest" "$options" "$id" 0
    done < <(guest_files /boot/loader/entries '*.conf')
fi
if [ "${#ENTRY_BLOCKS[@]}" -gt 0 ]; then BOOT_ENTRY_FOUND="true"; fi

# The kernel of GRUB's entry 0: the first linux line of grub.cfg, or with BLS (blscfg lists entries newest first) the
# newest kernel with an entry. Empty when it cannot be established.
FIRST_ENTRY_KERNEL=""
if [ "$BOOT_MOUNT_MODE" != "not-mounted" ]; then
    while IFS= read -r file; do
        [ -n "$file" ] || continue
        FIRST_ENTRY_KERNEL=$(awk '$1 ~ /^linux(efi|16)?$/ { n = split($2, p, "/"); k = p[n]; sub(/^vmlinuz-/, "", k); print k; exit }' "$file" 2>/dev/null || true)
        [ -n "$FIRST_ENTRY_KERNEL" ] && break
    done <<EOF
$GRUB_CFG_FILES
EOF
    if [ -z "$FIRST_ENTRY_KERNEL" ]; then
        FIRST_ENTRY_KERNEL=$(while IFS=$'\t' read -r _ entry; do
            [ -n "$entry" ] && awk '$1 == "linux" { n = split($2, p, "/"); k = p[n]; sub(/^vmlinuz-/, "", k); print k; exit }' "$entry" 2>/dev/null
        done < <(guest_files /boot/loader/entries '*.conf') | grep -v -- '-rescue' | sort -V | tail -n1 || true)
    fi
fi

PENDING_BLOCKS=""
while read -r module token; do
    [ -n "$module" ] || continue
    PENDING_BLOCKS="${PENDING_BLOCKS}${module};"
    RULE_EVIDENCE="${RULE_EVIDENCE}pending at next grub-mkconfig: $token;"
done < <(cmdline_blocks "$PENDING_ARGS")

# --- Boot default ----------------------------------------------------------------------------------
# The verdict describes the newest installed kernel, which is GRUB's first menu entry. The entry GRUB actually boots
# comes from the generated grub.cfg ("set default=...") and grubenv (saved_entry, and a one-time next_entry), not from
# GRUB_DEFAULT in /etc/default/grub, which only takes effect at the next grub-mkconfig and is reported as pending.
# A default that names another installed kernel makes the result unknown and is reported. Any other default except
# the first entry (empty or 0) - a numeric submenu path such as 1>2, or a title without a version - may select an
# older kernel and cannot be resolved reliably offline, so it also makes the result unknown. When neither grub.cfg
# nor grubenv can be read, the default cannot be established and is unknown.

# Prints "<status> <kernel>" for boot target $1: newest, older <kernel>, or unknown. An empty target or 0 is GRUB's
# first menu entry, whose kernel is FIRST_ENTRY_KERNEL; with $2=pending it is the entry the next grub-mkconfig writes
# first, which is the newest kernel.
classify_boot_target() {
    local target="$1" kernel best=""
    [ -n "$NEWEST_KERNEL" ] || { echo newest; return; }
    case "$target" in
        ''|0)
            [ "${2:-}" = "pending" ] && { echo newest; return; }
            [ -n "$FIRST_ENTRY_KERNEL" ] || { echo unknown; return; }
            target="vmlinuz-$FIRST_ENTRY_KERNEL"
            ;;
    esac
    # The kernel the target names, matched as a whole version: 5.14.0-427.el9.x86_64 does not match inside
    # 5.14.0-427.el9.x86_64+debug. When several installed versions match, the longest one is the one named.
    for kernel in $KERNELS; do
        if names_kernel "$target" "$kernel" && [ "${#kernel}" -gt "${#best}" ]; then best="$kernel"; fi
    done
    if [ -z "$best" ]; then echo unknown
    elif [ "$best" = "$NEWEST_KERNEL" ]; then echo newest
    else echo "older $best"; fi
}

# True when $1 contains kernel version $2 bounded on both sides by a character that cannot be part of a version.
names_kernel() {
    local text="$1" kernel="$2" before after next
    while [[ "$text" == *"$kernel"* ]]; do
        before="${text%%"$kernel"*}"
        after="${text#*"$kernel"}"
        if [[ ! "${before: -1}" =~ [A-Za-z0-9._+~] ]] && [[ ! "${after:0:1}" =~ [A-Za-z0-9._+~] ]]; then return 0; fi
        # Keep the character before the next occurrence, so its left boundary is checked too.
        next="${kernel: -1}${after}"
        [ "$next" != "$text" ] || break
        text="$next"
    done
    return 1
}

# Replaces $saved_entry / ${saved_entry} style references in $1 with their grubenv or grub.cfg values.
expand_grub_target() {
    local value="$1" var name resolved
    for var in $(printf '%s' "$value" | grep -oE '\$\{?[A-Za-z_][A-Za-z0-9_]*\}?' | sort -ru || true); do
        name="${var#\$}"; name="${name#\{}"; name="${name%\}}"
        if grub_lookup "$name"; then resolved="$LOOKUP_VALUE"
        elif [ "$?" -eq 3 ]; then resolved="<ambiguous>"    # matches no kernel, so the default is unknown
        else resolved=""; fi
        value=${value//"$var"/"$resolved"}
    done
    printf '%s' "$value"
}

BOOT_DEFAULT_SOURCE=""
BOOT_DEFAULT_TARGET=""
GENERATED_DEFAULT=""
GENERATED_DEFAULT_FOUND="false"
while IFS= read -r cfg; do
    [ -n "$cfg" ] || continue
    # 00_header writes set default="${next_entry}" for one-time boots and set default="<GRUB_DEFAULT>" otherwise.
    value=$(sed -nE 's/^[[:space:]]*set[[:space:]]+default=["'"'"']?([^"'"'"']*).*/\1/p' "$cfg" 2>/dev/null | grep -v 'next_entry' | head -n1 || true)
    if grep -qE '^[[:space:]]*set[[:space:]]+default=' "$cfg" 2>/dev/null; then
        GENERATED_DEFAULT="$value"
        GENERATED_DEFAULT_FOUND="true"
        break
    fi
done <<EOF
$GRUB_CFG_FILES
EOF
NEXT_ENTRY=""
[ -n "$GRUBENV" ] && NEXT_ENTRY=$(sed -n 's/^next_entry=//p' "$GRUBENV" 2>/dev/null | head -n1 || true)

if [ -n "$NEXT_ENTRY" ]; then
    BOOT_DEFAULT_TARGET="$NEXT_ENTRY"; BOOT_DEFAULT_SOURCE="grubenv next_entry"
elif [ "$GENERATED_DEFAULT_FOUND" = "true" ]; then
    BOOT_DEFAULT_TARGET=$(expand_grub_target "$GENERATED_DEFAULT"); BOOT_DEFAULT_SOURCE="grub.cfg"
elif [ -n "$GRUB_CFG_FILES" ]; then
    BOOT_DEFAULT_TARGET=""; BOOT_DEFAULT_SOURCE="grub.cfg"    # no "set default": GRUB boots the first entry
elif [ -n "$GRUBENV" ] && grep -q '^saved_entry=' "$GRUBENV" 2>/dev/null; then
    BOOT_DEFAULT_TARGET=$(expand_grub_target "\${saved_entry}"); BOOT_DEFAULT_SOURCE="grubenv saved_entry"
fi

BOOT_DEFAULT_KERNEL=""
if [ -z "$BOOT_DEFAULT_SOURCE" ]; then
    BOOT_DEFAULT_STATUS="unknown"
    [ -n "$NEWEST_KERNEL" ] || BOOT_DEFAULT_STATUS="newest"
else
    read -r BOOT_DEFAULT_STATUS BOOT_DEFAULT_KERNEL <<< "$(classify_boot_target "$BOOT_DEFAULT_TARGET")"
fi
if [ -n "$BOOT_DEFAULT_KERNEL" ]; then
    Log-Warning "GRUB is set to boot kernel $BOOT_DEFAULT_KERNEL ($BOOT_DEFAULT_SOURCE), not the newest installed kernel ${NEWEST_KERNEL}; the readiness of the kernel that boots was not assessed."
elif [ "$BOOT_DEFAULT_STATUS" = "unknown" ] && [ -z "$BOOT_DEFAULT_SOURCE" ]; then
    Log-Warning "Neither the generated grub.cfg nor grubenv could be read, so the kernel GRUB boots could not be established."
elif [ "$BOOT_DEFAULT_STATUS" = "unknown" ]; then
    Log-Warning "GRUB's default boot entry ($BOOT_DEFAULT_TARGET, from $BOOT_DEFAULT_SOURCE) could not be matched to an installed kernel, so the kernel that boots may not be the newest one."
fi

# Report-only: the default grub-mkconfig will write next time.
PENDING_BOOT_DEFAULT="${GRUB_SETTING[GRUB_DEFAULT]}"
if [ -n "$PENDING_BOOT_DEFAULT" ] && [ "$PENDING_BOOT_DEFAULT" != "saved" ]; then
    read -r pending_status _ <<< "$(classify_boot_target "$PENDING_BOOT_DEFAULT" pending)"
    if [ "$pending_status" != "$BOOT_DEFAULT_STATUS" ]; then
        Log-Warning "GRUB_DEFAULT=$PENDING_BOOT_DEFAULT in the grub defaults takes effect at the next grub-mkconfig and would select a different entry ($pending_status) than the current one."
    fi
fi
# --- Effective kernel command line -------------------------------------------------------------------
# The entry GRUB boots for the newest kernel: the only one, the BLS entry the default names, or the first linux line of
# grub.cfg when the default is entry 0. Otherwise every entry for the kernel is considered: arguments that block a
# driver in all of them are established, and entries that disagree make the command line unknown.
SELECTED_ENTRIES=()
entry_count=${#ENTRY_BLOCKS[@]}
if [ "$entry_count" -eq 1 ]; then
    SELECTED_ENTRIES=(0)
elif [ "$entry_count" -gt 1 ]; then
    for i in "${!ENTRY_BLOCKS[@]}"; do
        if [ -n "${ENTRY_ID[$i]}" ] && [ "${ENTRY_ID[$i]}" = "$BOOT_DEFAULT_TARGET" ]; then SELECTED_ENTRIES=("$i"); break; fi
    done
    if [ "${#SELECTED_ENTRIES[@]}" -eq 0 ] && [ -n "$BOOT_DEFAULT_SOURCE" ]; then
        case "$BOOT_DEFAULT_TARGET" in
            ''|0)
                for i in "${!ENTRY_BLOCKS[@]}"; do
                    if [ "${ENTRY_FIRST[$i]}" = "1" ]; then SELECTED_ENTRIES=("$i"); break; fi
                done
                ;;
        esac
    fi
    if [ "${#SELECTED_ENTRIES[@]}" -eq 0 ]; then SELECTED_ENTRIES=("${!ENTRY_BLOCKS[@]}"); fi
fi
BOOT_ENTRY_STATUS="none"
COMMON_BLOCKS=""
if [ "${#SELECTED_ENTRIES[@]}" -gt 0 ]; then
    BOOT_ENTRY_STATUS="selected"
    if [ "${#SELECTED_ENTRIES[@]}" -gt 1 ]; then BOOT_ENTRY_STATUS="all-agree"; fi
    first_blocks=""
    for n in "${!SELECTED_ENTRIES[@]}"; do
        i="${SELECTED_ENTRIES[$n]}"
        case "$BOOT_ARGS_SOURCES" in *"${ENTRY_SOURCE[$i]};"*) ;; *) BOOT_ARGS_SOURCES="${BOOT_ARGS_SOURCES}${ENTRY_SOURCE[$i]};" ;; esac
        BOOT_ARGS_UNRESOLVED="${BOOT_ARGS_UNRESOLVED}${ENTRY_UNRESOLVED[$i]}"
        blocks="${ENTRY_BLOCKS[$i]}"
        if [ "$n" -eq 0 ]; then
            first_blocks="$blocks"; COMMON_BLOCKS="$blocks"
        else
            if [ "$blocks" != "$first_blocks" ]; then BOOT_ENTRY_STATUS="disagree"; fi
            COMMON_BLOCKS=$(comm -12 <(printf '%s\n' "$COMMON_BLOCKS") <(printf '%s\n' "$blocks") || true)
        fi
    done
fi
while read -r module token; do
    [ -n "$module" ] && note_rule "$module" blocks "kernel command line: $token"
done <<EOF
$COMMON_BLOCKS
EOF

BOOT_ARGS_STATUS="unknown"
if [ "$BOOT_ENTRY_FOUND" = "true" ] && [ -z "$BOOT_ARGS_UNRESOLVED" ] && [ "$BOOT_ENTRY_STATUS" != "disagree" ]; then
    BOOT_ARGS_STATUS="established"
fi
if [ "$BOOT_ENTRY_FOUND" != "true" ]; then
    Log-Warning "No boot entry for kernel ${NEWEST_KERNEL:-none} was found, so the effective kernel command line could not be checked."
elif [ -n "$BOOT_ARGS_UNRESOLVED" ]; then
    Log-Warning "Boot entry variables could not be resolved (${BOOT_ARGS_UNRESOLVED}), so the effective kernel command line could not be checked."
elif [ "$BOOT_ENTRY_STATUS" = "disagree" ]; then
    Log-Warning "Boot entries for kernel $NEWEST_KERNEL ($BOOT_ARGS_SOURCES) disable different drivers and the entry GRUB boots could not be established, so the effective kernel command line is unknown."
fi

MANA_DISABLED="false"
NETVSC_DISABLED="false"
[ "$MANA_RULE" = "disabled" ] && MANA_DISABLED="true"
[ "$NETVSC_RULE" = "disabled" ] && NETVSC_DISABLED="true"
[ -n "$RULE_EVIDENCE" ] && Log-Warning "Rules affecting MANA/synthetic networking: $RULE_EVIDENCE"

# --- Network configuration pinned to a virtual function (report-only) -----------------------------------
# File names only: configuration contents can include addresses. Each directory and file is resolved inside the
# attached filesystem, so an absolute symlink (for example a netplan file linked to /run) is never read from the
# repair VM's own configuration.
PINNED_FILES=""
for spec in '/etc/netplan|*.yaml' '/etc/netplan|*.yml' '/etc/sysconfig/network-scripts|ifcfg-*' \
    '/etc/sysconfig/network|ifcfg-*' '/etc/NetworkManager/system-connections|*' '/etc/systemd/network|*' \
    '/etc/udev/rules.d|*.rules'; do
    dir="${spec%%|*}"
    pattern="${spec#*|}"
    host_dir=$(resolve_in_root "$dir" || echo "")
    [ -d "$host_dir" ] || continue
    for f in "$host_dir"/$pattern; do
        [ -e "$f" ] || [ -L "$f" ] || continue
        guest_file="$dir/$(basename "$f")"
        real=$(resolve_in_root "$guest_file" || echo "")
        [ -f "$real" ] || continue
        if grep -qsE 'mlx4_core|mlx4_en|mlx5_core|(^|[^A-Za-z0-9])enP[0-9]+' "$real"; then
            PINNED_FILES="${PINNED_FILES}${guest_file}"$'\n'
        fi
    done
done
PINNED_FILES=$(printf '%s' "$PINNED_FILES" | sort -u || true)
PINNED_COUNT=$(printf '%s\n' "$PINNED_FILES" | grep -c . || true)
if [ "${PINNED_COUNT:-0}" -gt 0 ]; then
    Log-Warning "Network configuration referencing Mellanox drivers or VF interface names (report-only): $(echo "$PINNED_FILES" | tr '\n' ' ')"
fi

# --- Informational: newest initramfs -------------------------------------------------------------
# The mana module does not need to be in the initramfs for boot; this is recorded to inform repair design.
INITRAMFS_HAS_MANA="not-checked"
INITRAMFS_METHOD="none"
NEWEST_IMAGE=""
while IFS=$'\t' read -r _guest image; do
    [ -n "$image" ] || continue
    if [ -z "$NEWEST_IMAGE" ] || [ "$image" -nt "$NEWEST_IMAGE" ]; then NEWEST_IMAGE="$image"; fi
done < <(guest_files /boot 'init*')
if [ -n "$NEWEST_IMAGE" ]; then
    if command -v lsinitrd >/dev/null 2>&1; then
        INITRAMFS_METHOD="lsinitrd"
        CONTENTS=$(lsinitrd "$NEWEST_IMAGE" 2>/dev/null) || CONTENTS=""
    elif command -v lsinitramfs >/dev/null 2>&1; then
        INITRAMFS_METHOD="lsinitramfs"
        CONTENTS=$(lsinitramfs "$NEWEST_IMAGE" 2>/dev/null) || CONTENTS=""
    else
        CONTENTS=""
    fi
    if [ "$INITRAMFS_METHOD" != "none" ]; then
        if [ -z "$CONTENTS" ]; then
            INITRAMFS_HAS_MANA="unknown"
        elif printf '%s\n' "$CONTENTS" | grep -qE '/mana\.ko'; then
            INITRAMFS_HAS_MANA="true"
        else
            INITRAMFS_HAS_MANA="false"
        fi
    fi
fi
Log-Info "Informational: newest initramfs contains mana: $INITRAMFS_HAS_MANA (method: $INITRAMFS_METHOD)"

# --- Verdict ---------------------------------------------------------------------------------------
# blacklist/install rules and the module-blacklist options only stop a module from being loaded; they cannot disable
# a driver compiled into the kernel. The rule stays in the evidence but is not a problem for a built-in driver.
PROBLEMS=""
UNKNOWNS=""
case "$NEWEST_NETVSC" in missing) PROBLEMS="${PROBLEMS}synthetic-driver-missing;" ;; esac
# A rule only disables a driver that is a loadable module. When the driver type is unknown it may be built in, so the
# rule cannot make it NOT_READY; the driver itself is already reported unknown.
if [ "$NEWEST_NETVSC" = "present-module" ] && [ "$NETVSC_RULE" = "disabled" ]; then PROBLEMS="${PROBLEMS}synthetic-driver-disabled;"; fi
if [ "$NEWEST_NETVSC" != "present-builtin" ] && [ "$NETVSC_RULE" = "unknown" ]; then UNKNOWNS="${UNKNOWNS}hv-netvsc-rule-effect-unknown;"; fi
case "$NEWEST_MANA" in missing) PROBLEMS="${PROBLEMS}mana-driver-missing;" ;; esac
if [ "$NEWEST_MANA" = "present-module" ] && [ "$MANA_RULE" = "disabled" ]; then PROBLEMS="${PROBLEMS}mana-driver-disabled;"; fi
if [ "$NEWEST_MANA" != "present-builtin" ] && [ "$MANA_RULE" = "unknown" ]; then UNKNOWNS="${UNKNOWNS}mana-rule-effect-unknown;"; fi
[ "$NEWEST_MANA" = "unknown" ] && UNKNOWNS="${UNKNOWNS}mana-driver-unknown;"
[ "$NEWEST_NETVSC" = "unknown" ] && UNKNOWNS="${UNKNOWNS}hv-netvsc-driver-unknown;"
[ "$BOOT_ARGS_STATUS" = "unknown" ] && UNKNOWNS="${UNKNOWNS}kernel-command-line-unknown;"
[ -n "$BOOT_DEFAULT_KERNEL" ] && UNKNOWNS="${UNKNOWNS}boot-default-kernel-not-newest;"
[ "$BOOT_DEFAULT_STATUS" = "unknown" ] && UNKNOWNS="${UNKNOWNS}boot-default-kernel-unknown;"
# Report-only: a reference is a risk indicator, not proof that networking is bound to the virtual function.
RISK_INDICATORS=""
[ "${PINNED_COUNT:-0}" -gt 0 ] && RISK_INDICATORS="network-config-references-vf;"
# A pending grub default only matters for a driver that is a module; a built-in driver cannot be blacklisted.
case "$PENDING_BLOCKS" in *mana\;*) [ "$NEWEST_MANA" != "present-builtin" ] && RISK_INDICATORS="${RISK_INDICATORS}pending-boot-config-disables-mana;" ;; esac
case "$PENDING_BLOCKS" in *hv_netvsc\;*) [ "$NEWEST_NETVSC" != "present-builtin" ] && RISK_INDICATORS="${RISK_INDICATORS}pending-boot-config-disables-hv-netvsc;" ;; esac

if [ -n "$PROBLEMS" ]; then
    VERDICT="NOT_READY"
    Log-Warning "Attached OS is NOT ready for MANA hosts. Problems: $PROBLEMS"
elif [ -n "$UNKNOWNS" ]; then
    VERDICT="UNKNOWN"
    Log-Warning "MANA readiness could not be established for the newest kernel (${NEWEST_KERNEL:-none found}): $UNKNOWNS"
else
    VERDICT="READY"
    Log-Output "Attached OS appears READY for MANA hosts (newest kernel ${NEWEST_KERNEL} includes mana and hv_netvsc)."
fi
if [ "$NEWEST_MANA" = "missing" ] && [ "$ANY_KERNEL_MANA" = "true" ]; then
    Log-Info "An older installed kernel includes mana; the newest kernel does not."
fi

PINNED_JSON=""
while IFS= read -r file; do
    [ -z "$file" ] && continue
    [ -n "$PINNED_JSON" ] && PINNED_JSON="${PINNED_JSON},"
    PINNED_JSON="${PINNED_JSON}\"$(json_escape "$file")\""
done <<EOF
$PINNED_FILES
EOF

cat > "$EVIDENCE_DIR/evidence.json" <<EOF
{"schemaVersion":"1.0","scenario":"mana-readiness","producedBy":"linux-detect-mana-readiness","producedAtUtc":"$(date -u +%Y-%m-%dT%H:%M:%SZ)","verdict":"$VERDICT","problems":"$PROBLEMS","riskIndicators":"$RISK_INDICATORS","unknowns":"$UNKNOWNS","os":{"family":"linux","distro":"$(json_escape "$DISTRO_ID")","version":"$(json_escape "$DISTRO_VER")"},"guest":{"osPartition":"$(json_escape "$OS_PARTITION")","mountMode":"$MOUNT_MODE","newestKernel":"$(json_escape "$NEWEST_KERNEL")","newestKernelMana":"$NEWEST_MANA","newestKernelHvNetvsc":"$NEWEST_NETVSC","anyKernelHasMana":$ANY_KERNEL_MANA,"kernels":[${KERNELS_JSON}],"manaDisabledByRule":$MANA_DISABLED,"hvNetvscDisabledByRule":$NETVSC_DISABLED,"manaRule":"$MANA_RULE","hvNetvscRule":"$NETVSC_RULE","ruleEvidence":"$(json_escape "$RULE_EVIDENCE")","kernelCommandLine":"$BOOT_ARGS_STATUS","kernelCommandLineSources":"$(json_escape "$BOOT_ARGS_SOURCES")","bootDefaultKernel":"$(json_escape "$BOOT_DEFAULT_KERNEL")","bootMountMode":"$BOOT_MOUNT_MODE","efiMountMode":"$EFI_MOUNT_MODE","kernelCommandLineUnresolved":"$(json_escape "$BOOT_ARGS_UNRESOLVED")","kernelCommandLineEntries":"$BOOT_ENTRY_STATUS","pendingBootConfigSources":"$(json_escape "$GRUB_DEFAULT_SOURCES")","bootDefaultStatus":"$BOOT_DEFAULT_STATUS","bootDefaultSource":"$(json_escape "$BOOT_DEFAULT_SOURCE")","pendingBootDefault":"$(json_escape "$PENDING_BOOT_DEFAULT")","vfPinnedConfigFiles":[${PINNED_JSON}],"initramfsHasMana":"$INITRAMFS_HAS_MANA","initramfsCheckMethod":"$INITRAMFS_METHOD"},"evidencePath":"$(json_escape "$EVIDENCE_DIR")"}
EOF

Log-Output "[MANA-EVIDENCE-JSON]$(cat "$EVIDENCE_DIR/evidence.json")"

trap - EXIT
cleanup
Log-Output "END: Detection complete. Evidence at $EVIDENCE_DIR"
exit "$STATUS"
