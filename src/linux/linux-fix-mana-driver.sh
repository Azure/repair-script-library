#!/bin/bash
########################################################################################################
#
# .SYNOPSIS
#   Repairs a Linux OS disk whose configuration disables the MANA (Microsoft Azure Network Adapter) or synthetic
#   (hv_netvsc) network driver. v1.0.0
#
# .DESCRIPTION
#   Runs on the repair VM against the source VM's OS disk attached as a data disk. NOTE: use the option
#   --run-on-repair. Decides what to change from linux-detect-mana-readiness, which it runs first, and runs it again
#   after a repair to verify the result. Repairs only what that check reports:
#
#     mana-driver-disabled / synthetic-driver-disabled
#       A modprobe blacklist or install rule. A rule in /etc/modprobe.d is commented out in place. A rule in a
#       package-owned directory (/usr/lib, /lib or /usr/local/lib modprobe.d) is overridden by a file of the same
#       name in /etc/modprobe.d: a copy of the vendor file with only the offending lines commented out, so every other
#       setting in it still applies and a package update does not bring the rule back. The initramfs of the kernel
#       that boots is then rebuilt in a chroot, because the image carries its own copy of the modprobe configuration.
#       The rebuild keeps the guest's own initramfs settings and adds the Hyper-V storage, NVMe and synthetic network
#       drivers, so an image built on the repair VM still boots on a VM size with a different disk controller.
#     module_blacklist= / modprobe.blacklist= on the kernel command line, current or pending
#       mana and hv_netvsc are removed from the list (the argument is dropped when nothing is left) in every place
#       the command line comes from: grub.cfg, BLS entries, grubenv kernelopts, /etc/kernel/cmdline and the grub
#       defaults in /etc/default/grub and /etc/default/grub.d. Nothing is regenerated with grub-mkconfig, which could
#       pick up the repair VM's own operating system.
#
#   A newest kernel without the mana or hv_netvsc driver cannot be fixed by configuration. Repair refuses, and the
#   report names the kernel package to install for the distribution and any installed kernel that already has mana.
#   A rule against a driver built into the kernel (mana is built in on current Ubuntu Azure kernels) has no effect; it
#   is reported as NOT CHANGED and left alone. An assessment with unknowns, an LVM or encrypted disk, or a rule this
#   script does not recognise makes Repair refuse before any change.
#
#   Mode Report (default) changes nothing and prints the plan. Repair first works out and checks every change, writing
#   nothing until all of them can be made: a rule or boot file reached through a symbolic link, a linked boot source it
#   does not edit, or a value it cannot parse makes it refuse with the guest unchanged. It then backs up every file
#   before changing it, writes a rollback manifest (manifest.tsv) that is saved before each write, and replaces each
#   file through a temporary file and a rename, so a failed write never leaves a file half written. The backups and
#   the manifest are kept on the repair VM and copied to the same path on the guest disk when it has room, so Rollback
#   still works if the repair VM is deleted: /var/lib/azure-vm-repair/mana-repair-<timestamp>-<id>. Rollback restores
#   exactly the files the manifest names, only while each still holds what Repair wrote (or already holds the
#   original, so Rollback can be run again), and refuses before any change otherwise, including when a backup is
#   missing from the copy it uses. On a guest that uses SELinux, every file Repair writes keeps or gets the label of
#   the file it replaces (a created /etc/modprobe.d override gets the label of an existing modprobe.d file), because
#   the repair VM cannot label it and an unlabeled file is unreadable to the confined guest services. Each label is
#   read back before the file is put in place. On an enforcing guest a label that cannot be read or set refuses Repair
#   before any change, and one that fails while writing fails Repair; on a permissive guest it is a warning. The mode
#   is read from /etc/selinux/config, made enforcing when a boot source sets enforcing=1. The result
#   reports guestBackup (complete, incomplete, stale or none): when the guest-disk copy is not complete, the rollback
#   guidance says to roll back on the repair VM, and a guest manifest that could not be updated is removed.
#
#   Only the repair VM's attached data disk is changed: a partition that shares any device (disk, LVM or RAID) with
#   the repair VM's own root, /boot or /boot/efi is refused, as is a run where the repair VM's root cannot be
#   identified. The guest's /boot/efi is mounted from fstab, or else from the disk's only EFI system partition, the
#   same one the assessment reads.
#
#   Emits one machine-readable JSON line prefixed with [MANA-REPAIR-JSON].
#
# .PARAMETERS (positional, any order)
#   Report | Repair                      Mode. Default Report.
#   rollback=<directory>                 Rollback from the mana-repair-... directory Repair printed. The directory alone
#                                        (what az vm repair run passes for rollback=<directory>) also means Rollback.
#   /dev/sdX                             Optional device override for the attached OS disk.
#   az vm repair run passes a Linux script's parameters as one value that must not contain spaces, so give one token,
#   or several joined by commas:
#     --parameters Repair      --parameters rollback=/var/lib/azure-vm-repair/mana-repair-...      --parameters Repair,/dev/sdc
#   Run directly, "Rollback backup=<directory>" is accepted as well.
#
# .EXAMPLE
#   az vm repair run -g MyRG -n MyVM --run-id linux-fix-mana-driver --run-on-repair --parameters Repair --verbose
#
########################################################################################################

SCRIPT_NAME="linux-fix-mana-driver"
MANIFEST_SCHEMA="linux-fix-mana-driver/1"
DETECTOR="./src/linux/linux-detect-mana-readiness.sh"
STATE_ROOT="/var/lib/azure-vm-repair"
COMMENT_MARK="# linux-fix-mana-driver:"
BACKUP_PATTERN='^/var/lib/azure-vm-repair/mana-repair-[0-9]{14}-[a-z0-9]{6}$'

# Guest paths Repair may change and Rollback may restore.
ALLOWED_PATH_PATTERN='^(/etc/modprobe\.d/[A-Za-z0-9._@+-]+\.conf|/etc/default/grub|/etc/default/grub\.d/[A-Za-z0-9._@+-]+\.cfg|/etc/kernel/cmdline|/boot/grub2?/grub\.cfg|/boot/grub2?/grubenv|/boot/efi/EFI/[A-Za-z0-9._-]+/grub\.cfg|/boot/efi/EFI/[A-Za-z0-9._-]+/grubenv|/boot/loader/entries/[A-Za-z0-9._@+-]+\.conf|/boot/(initrd\.img-|initramfs-|initrd-)[A-Za-z0-9._+~-]+)$'

MODE="Report"
DEVICE=""
BACKUP_DIR=""
ROOT=""
MOUNTS=()
WORK_DIR=""
DET_JSON=""
OUTCOME="Failed"
ERROR_TEXT=""
CHANGES=""
GUIDANCE=""

# ---------------------------------------------------------------------------------------------------------------
# Parameters
# ---------------------------------------------------------------------------------------------------------------
parse_parameters() {
    local arg lower explicit_mode=0 part
    local -a tokens=() parts
    # az vm repair run hands a Linux script its parameters as one Run Command value, which must not contain spaces, so
    # several parameters can also be given as one comma-separated token.
    for arg in "$@"; do
        IFS=',' read -r -a parts <<< "$arg"
        for part in "${parts[@]}"; do tokens+=("$part"); done
    done
    for arg in "${tokens[@]}"; do
        lower="${arg,,}"
        case "$lower" in
            report|mode=report) MODE="Report"; explicit_mode=1 ;;
            repair|mode=repair) MODE="Repair"; explicit_mode=1 ;;
            rollback|mode=rollback) MODE="Rollback"; explicit_mode=1 ;;
            rollback=*) MODE="Rollback"; explicit_mode=1; BACKUP_DIR="${arg#*=}"; BACKUP_DIR="${BACKUP_DIR%/}"; BACKUP_DIR="${BACKUP_DIR%/manifest.tsv}" ;;
            backup=*|backupfile=*|backupdir=*) BACKUP_DIR="${arg#*=}"; BACKUP_DIR="${BACKUP_DIR%/}"; BACKUP_DIR="${BACKUP_DIR%/manifest.tsv}" ;;
            # az vm repair run turns rollback=<directory> into <directory>.
            "$STATE_ROOT"/*) BACKUP_DIR="${arg%/}"; BACKUP_DIR="${BACKUP_DIR%/manifest.tsv}" ;;
            /dev/*) DEVICE="$arg" ;;
            '') ;;
            *) ERROR_TEXT="Unknown parameter '$arg'. Use Report, Repair, rollback=<directory> or a /dev device."; return 1 ;;
        esac
    done
    # A backup directory on its own means Rollback.
    if [ -n "$BACKUP_DIR" ] && [ "$explicit_mode" -eq 0 ]; then MODE="Rollback"; fi
    if [ -n "$BACKUP_DIR" ] && [ "$MODE" != "Rollback" ]; then ERROR_TEXT="A backup directory is used only by Rollback, not $MODE."; return 1; fi
    if [ -n "$DEVICE" ] && ! [[ "$DEVICE" =~ ^/dev/[A-Za-z0-9/_-]+$ ]]; then ERROR_TEXT="Invalid device '$DEVICE'."; return 1; fi
    if [ "$MODE" = "Rollback" ] && ! [[ "$BACKUP_DIR" =~ $BACKUP_PATTERN ]]; then
        ERROR_TEXT="Rollback needs rollback=<directory> naming the $STATE_ROOT/mana-repair-<timestamp>-<id> directory Repair printed. Got '$BACKUP_DIR'."
        return 1
    fi
    return 0
}

# ---------------------------------------------------------------------------------------------------------------
# Detector evidence
# ---------------------------------------------------------------------------------------------------------------
json_escape() {
    local s="$1"
    s="${s//\\/\\\\}"; s="${s//\"/\\\"}"; s="${s//$'\n'/\\n}"; s="${s//$'\r'/}"; s="${s//$'\t'/\\t}"
    printf '%s' "$s"
}

# The value of string field $1 of evidence JSON $2. Field names are unique in the detector's evidence except
# "version", which is read through os_version.
json_field() { printf '%s' "$2" | sed -n "s/.*\"$1\":\"\([^\"]*\)\".*/\1/p" | head -n1; }
json_bool() { printf '%s' "$2" | sed -n "s/.*\"$1\":\(true\|false\).*/\1/p" | head -n1; }
os_version() { printf '%s' "$1" | sed -n 's/.*"os":{[^}]*"version":"\([^"]*\)".*/\1/p' | head -n1; }
# "<kernel> <mana-status> <hv_netvsc-status>" for each installed kernel.
kernel_list() { printf '%s' "$1" | grep -o '{"version":"[^"]*","mana":"[^"]*","hvNetvsc":"[^"]*"' | sed 's/{"version":"\([^"]*\)","mana":"\([^"]*\)","hvNetvsc":"\([^"]*\)"/\1 \2 \3/' || true; }

run_detector() {   # $1=label; sets DET_JSON
    local out
    out=$(bash -e "$DETECTOR" ${DEVICE:+"$DEVICE"} 2>&1) || true
    [ -n "$WORK_DIR" ] && printf '%s\n' "$out" > "$WORK_DIR/detector-$1.log"
    printf '%s\n' "$out" | grep -E '^\[(Warning|Error) ' | sed "s/^/  detector ($1): /" || true
    DET_JSON=$(printf '%s\n' "$out" | sed -n 's/.*\[MANA-EVIDENCE-JSON\]//p' | tail -n1)
}

# ---------------------------------------------------------------------------------------------------------------
# Planning (pure: reads only the evidence)
# ---------------------------------------------------------------------------------------------------------------
PLAN_MODPROBE=""     # lines "<guest file>|<directive>|<module>"
PLAN_CMDLINE=""      # modules to remove from module_blacklist=/modprobe.blacklist=, ";"-separated
PLAN_BLOCKERS=""
PLAN_ACTIONS=""
# Rules the assessment found that have no effect today (the driver is built into the kernel), left unchanged.
PLAN_LATENT=""

plan_repair() {   # $1=evidence JSON
    local json="$1" verdict problems unknowns risks evidence item path directive module rest u p
    local rule_modules="" cmdline_targets=""
    PLAN_MODPROBE=""; PLAN_CMDLINE=""; PLAN_BLOCKERS=""; PLAN_ACTIONS=""; PLAN_LATENT=""
    verdict=$(json_field verdict "$json")
    problems=$(json_field problems "$json")
    unknowns=$(json_field unknowns "$json")
    risks=$(json_field riskIndicators "$json")
    evidence=$(json_field ruleEvidence "$json")

    if [ -z "$verdict" ]; then PLAN_BLOCKERS="detector-produced-no-verdict;"; return 0; fi
    for u in ${unknowns//;/ }; do PLAN_BLOCKERS="${PLAN_BLOCKERS}assessment-incomplete:$u;"; done
    for p in ${problems//;/ }; do
        case "$p" in
            mana-driver-disabled) rule_modules="${rule_modules}mana;" ;;
            synthetic-driver-disabled) rule_modules="${rule_modules}hv_netvsc;" ;;
            mana-driver-missing|synthetic-driver-missing) PLAN_BLOCKERS="${PLAN_BLOCKERS}$p;" ;;
            *) PLAN_BLOCKERS="${PLAN_BLOCKERS}unsupported-problem:$p;" ;;
        esac
    done
    # Only a driver the assessment reports as disabled, or one a pending grub default would disable, is changed. A rule
    # against a built-in driver has no effect and is left alone.
    cmdline_targets="$rule_modules"
    [[ "$risks" == *pending-boot-config-disables-mana\;* ]] && cmdline_targets="${cmdline_targets}mana;"
    [[ "$risks" == *pending-boot-config-disables-hv-netvsc\;* ]] && cmdline_targets="${cmdline_targets}hv_netvsc;"

    while IFS= read -r item; do
        item="${item#"${item%%[![:space:]]*}"}"
        [ -n "$item" ] || continue
        case "$item" in
            "kernel command line: "*|"pending at next grub-mkconfig: "*)
                rest="${item#*: }"
                local used=0
                for module in mana hv_netvsc; do
                    [ -n "$(cmdline_modules "$rest" "$module")" ] || continue
                    [[ ";$cmdline_targets" == *";$module;"* ]] || continue
                    used=1
                    case ";$PLAN_CMDLINE" in *";$module;"*) ;; *) PLAN_CMDLINE="${PLAN_CMDLINE}$module;" ;; esac
                done
                [ "$used" -eq 1 ] || PLAN_LATENT="${PLAN_LATENT}${item};"
                ;;
            /*": blacklist "*|/*": install "*)
                path="${item%%: *}"; rest="${item#*: }"
                directive="${rest%% *}"; module="${rest#* }"; module="${module%% *}"
                [[ ";$rule_modules" == *";$module;"* ]] || { PLAN_LATENT="${PLAN_LATENT}${item};"; continue; }
                if [ "$directive" = "install" ] && [[ "$rest" != *"(blocks)" ]]; then
                    PLAN_BLOCKERS="${PLAN_BLOCKERS}modprobe-rule-effect-unknown:$path;"
                elif ! [[ "$path" =~ ^/(etc|usr/lib|lib|usr/local/lib)/modprobe\.d/[A-Za-z0-9._@+-]+\.conf$ ]]; then
                    PLAN_BLOCKERS="${PLAN_BLOCKERS}modprobe-rule-location-unsupported:$path;"
                else
                    PLAN_MODPROBE="${PLAN_MODPROBE}${path}|${directive}|${module}"$'\n'
                fi
                ;;
            *) PLAN_BLOCKERS="${PLAN_BLOCKERS}unrecognised-rule-evidence;" ;;
        esac
    done <<< "${evidence//;/$'\n'}"
    PLAN_MODPROBE=$(printf '%s' "$PLAN_MODPROBE" | sort -u)

    # A disabled driver with nothing to change means the evidence and the plan disagree; never claim a fix.
    if [ -n "$rule_modules" ] && [ -z "$PLAN_MODPROBE" ] && [ -z "$PLAN_CMDLINE" ]; then
        PLAN_BLOCKERS="${PLAN_BLOCKERS}no-rule-found-for-disabled-driver;"
    fi
    while IFS='|' read -r path directive module; do
        [ -n "$path" ] || continue
        case "$path" in
            /etc/*) PLAN_ACTIONS="${PLAN_ACTIONS}comment out '$directive $module' in $path;" ;;
            *) PLAN_ACTIONS="${PLAN_ACTIONS}override $path with /etc/modprobe.d/$(basename "$path") without '$directive $module';" ;;
        esac
    done <<< "$PLAN_MODPROBE"
    [ -n "$PLAN_MODPROBE" ] && PLAN_ACTIONS="${PLAN_ACTIONS}rebuild the initramfs of kernel $(json_field newestKernel "$json");"
    for module in ${PLAN_CMDLINE//;/ }; do
        PLAN_ACTIONS="${PLAN_ACTIONS}remove $module from module_blacklist=/modprobe.blacklist= on the kernel command line;"
    done
    return 0
}

# Prints the modules of $2 that kernel-argument text $1 blocks (one word per argument; quotes and the backslashes that
# escape them in /etc/default/grub are removed).
cmdline_modules() {
    local token list module target="$2"
    for token in $1; do
        case "$token" in
            module_blacklist=*) list="${token#module_blacklist=}"; list="${list//[\"\'\\]/}" ;;
            modprobe.blacklist=*) list="${token#modprobe.blacklist=}"; list="${list//[\"\'\\]/}"; list="${list//-/_}" ;;
            *) continue ;;
        esac
        for module in ${list//,/ }; do [ "$module" = "$target" ] && echo "$module"; done
    done
    return 0
}

# Clear, copyable next steps for a newest kernel without the mana or hv_netvsc driver, from the problems reported.
missing_driver_guidance() {   # $1=evidence JSON
    local json="$1" distro version kernels newest k mana netvsc alt="" cmd minimum="" problems need_mana=0 need_netvsc=0 names
    distro=$(json_field distro "$json"); version=$(os_version "$json"); newest=$(json_field newestKernel "$json")
    problems=$(json_field problems "$json")
    [[ "$problems" == *mana-driver-missing* ]] && need_mana=1
    [[ "$problems" == *synthetic-driver-missing* ]] && need_netvsc=1
    if [ "$need_mana" -eq 1 ] && [ "$need_netvsc" -eq 1 ]; then names="mana or hv_netvsc driver"
    elif [ "$need_netvsc" -eq 1 ]; then names="hv_netvsc (synthetic network) driver"
    else names="MANA driver"; fi
    kernels=$(kernel_list "$json")
    # Another installed kernel is suggested only when it has every driver the newest one lacks.
    while read -r k mana netvsc; do
        { [ -n "$k" ] && [ "$k" != "$newest" ]; } || continue
        [ "$need_mana" -eq 0 ] || [[ "$mana" == present-* ]] || continue
        [ "$need_netvsc" -eq 0 ] || [[ "$netvsc" == present-* ]] || continue
        alt="$k"
    done <<< "$kernels"
    case "$distro" in
        ubuntu)
            cmd="sudo apt-get update && sudo apt-get install -y linux-azure"
            case "$version" in 22.04) minimum="5.15.0-1096.105" ;; 24.04) minimum="6.8.0-1041.47" ;; esac ;;
        debian) cmd="sudo apt-get update && sudo apt-get install -y linux-image-cloud-amd64" ;;
        sles|sles_sap|sle_hpc)
            cmd="sudo zypper refresh && sudo zypper install -y kernel-azure"
            case "$version" in 15-SP5|15.5) minimum="5.14.21-150500.55.121.2" ;; 15-SP6|15.6) minimum="6.4.0-150600.23.73.1" ;; 15-SP7|15.7) minimum="6.4.0-150700.53.16.1" ;; esac ;;
        rhel|almalinux|rocky|ol|centos) cmd="sudo dnf -y update kernel" ;;
        azurelinux|mariner) cmd="sudo tdnf -y update kernel" ;;
        *) cmd="update the kernel with the distribution's package manager" ;;
    esac
    GUIDANCE="The newest kernel ($newest) has no $names, so no configuration change can make this disk ready for MANA hosts."
    if [ -n "$alt" ]; then
        GUIDANCE="$GUIDANCE Installed kernel $alt already includes it; booting it is the fastest fix (set it as the GRUB default)."
    fi
    if [ "$need_netvsc" -eq 1 ]; then
        # Without hv_netvsc the VM has no network on any size, so the kernel cannot be installed from inside the VM.
        GUIDANCE="$GUIDANCE Without hv_netvsc the VM has no network on any VM size: install the distribution's Azure kernel into this disk from a chroot on the repair VM ($cmd), or from the serial console with local packages, then confirm 'find /lib/modules/<kernel> -name \"hv_netvsc.ko*\"' finds the driver."
    else
        GUIDANCE="$GUIDANCE To install a kernel with MANA support: resize the VM to a size with a Mellanox adapter (for example a v5 size) or turn off Accelerated Networking, start it, run: $cmd ; reboot, confirm 'find /lib/modules/\$(uname -r) -name \"mana.ko*\"' finds the driver, then move back to the MANA size."
    fi
    [ -n "$minimum" ] && GUIDANCE="$GUIDANCE Minimum recommended kernel for $distro $version: $minimum."
    GUIDANCE="$GUIDANCE Kernel requirements: https://learn.microsoft.com/azure/virtual-network/accelerated-networking-overview"
}

# ---------------------------------------------------------------------------------------------------------------
# File transforms (pure: input file -> output file)
# ---------------------------------------------------------------------------------------------------------------
# Comments out the "<directive> <module>" directives listed in $3 ("directive module" per line, module names with
# underscores) in modprobe file $1, writing $2. A backslash-continued line is joined to the next before it is matched,
# as modprobe reads it, and a matching directive is commented on every physical line.
comment_modprobe_rules() {
    awk -v targets="$3" -v mark="$COMMENT_MARK" '
        BEGIN { n = split(targets, t, "\n"); for (i = 1; i <= n; i++) if (t[i] != "") want[t[i]] = 1 }
        function flush(   f, k, d, m, i) {
            if (np == 0) return
            split(joined, f, /[ \t]+/)
            k = (f[1] == "") ? 2 : 1
            d = f[k]; m = f[k + 1]; gsub(/-/, "_", m)
            hit = (joined !~ /^[ \t]*#/) && (d == "blacklist" || d == "install") && ((d " " m) in want)
            for (i = 1; i <= np; i++) print (hit ? mark " " phys[i] : phys[i])
            np = 0; joined = ""
        }
        {
            phys[++np] = $0
            if ($0 ~ /\\$/) { joined = joined substr($0, 1, length($0) - 1); next }
            joined = joined $0
            flush()
        }
        END { flush() }' "$1" > "$2"
}

# Removes the modules in $3 (";"-separated) from every module_blacklist= and modprobe.blacklist= argument in text
# file $1, writing $2. A quoted value ("a,b", 'a,b' or the \"a,b\" of /etc/default/grub) keeps its quotes. An argument
# left empty is dropped with one adjacent blank. Comment lines are kept as they are. Fails, writing nothing usable, on
# an argument whose value it cannot delimit (an unterminated quote), rather than guess.
strip_cmdline_file() {
    awk -v mods="$3" '
        BEGIN { n = split(mods, a, ";"); for (i = 1; i <= n; i++) if (a[i] != "") drop[a[i]] = 1 }
        function fix(tok,   key, list, q, n, p, i, out, m) {
            key = substr(tok, 1, index(tok, "=") - 1); list = substr(tok, index(tok, "=") + 1); q = ""
            if (substr(list, 1, 2) == "\\\"") { q = "\\\""; list = substr(list, 3, length(list) - 4) }
            else if (substr(list, 1, 1) == "\"" || substr(list, 1, 1) == "\047") { q = substr(list, 1, 1); list = substr(list, 2, length(list) - 2) }
            n = split(list, p, ","); out = ""
            for (i = 1; i <= n; i++) {
                m = p[i]; if (key == "modprobe.blacklist") gsub(/-/, "_", m)
                if (p[i] == "" || (m in drop)) continue
                out = (out == "") ? p[i] : out "," p[i]
            }
            return (out == "") ? "" : key "=" q out q
        }
        /^[ \t]*#/ { print; next }
        {
            line = $0; res = ""
            while (match(line, /(module_blacklist|modprobe\.blacklist)=(\\"[^"\\]*\\"|"[^"]*"|\047[^\047]*\047|[^ \t"\047\\]*)/)) {
                pre = substr(line, 1, RSTART - 1); tok = substr(line, RSTART, RLENGTH); rest = substr(line, RSTART + RLENGTH)
                if (pre != "" && pre !~ /[ \t"\047=]$/) { res = res pre tok; line = rest; continue }
                if (tok ~ /=$/ && rest ~ /^["\047\\]/) bad = 1
                new = fix(tok)
                if (new == "") {
                    if (pre ~ /[ \t]$/) pre = substr(pre, 1, length(pre) - 1)
                    else if (rest ~ /^[ \t]/) rest = substr(rest, 2)
                }
                res = res pre new; line = rest
            }
            print res line
        }
        END { exit bad }' "$1" > "$2"
}

# grubenv is a fixed 1024-byte block: a header line, name=value lines, then # padding. Applies strip_cmdline_file to
# its variables and pads the result back to 1024 bytes. Fails on a file that is not a well-formed environment block.
strip_cmdline_grubenv() {
    local in="$1" out="$2" mods="$3" body size pad
    size=$(stat -c %s "$in" 2>/dev/null || echo 0)
    [ "$size" -eq 1024 ] || return 1
    [ "$(head -n1 "$in")" = "# GRUB Environment Block" ] || return 1
    body="$out.body"
    LC_ALL=C awk 'NR == 1 { print; next } /^#+$/ { exit } { print }' "$in" > "$body.in"
    { head -n1 "$body.in"; tail -n +2 "$body.in" | sed 's/^/X/'; } > "$body.marked"
    # Variables are never comments; mark them so the transform does not skip a value that starts with #.
    strip_cmdline_file "$body.marked" "$body.stripped" "$mods" || { rm -f "$body.in" "$body.marked" "$body.stripped"; return 1; }
    { head -n1 "$body.stripped"; tail -n +2 "$body.stripped" | sed 's/^X//'; } > "$body"
    pad=$((1024 - $(wc -c < "$body")))
    [ "$pad" -ge 0 ] || { rm -f "$body" "$body.in" "$body.marked" "$body.stripped"; return 1; }
    { cat "$body"; head -c "$pad" /dev/zero | tr '\0' '#'; } > "$out"
    rm -f "$body" "$body.in" "$body.marked" "$body.stripped"
    [ "$(stat -c %s "$out")" -eq 1024 ]
}

# ---------------------------------------------------------------------------------------------------------------
# Guest access
# ---------------------------------------------------------------------------------------------------------------
# The repair-VM path of guest path $1, or failure when any component of it inside the guest is a symbolic link.
# Writes never follow a link, so a guest link can never redirect a write to the repair VM or another guest file.
guest_path() {
    local guest="$1" host="$ROOT" part
    local -a parts
    [[ "$guest" == /* ]] && [[ "$guest" != *"/../"* ]] && [[ "$guest" != *"/./"* ]] || return 1
    IFS='/' read -r -a parts <<< "${guest#/}"
    for part in "${parts[@]}"; do
        [ -n "$part" ] || continue
        host="$host/$part"
        [ -L "$host" ] && return 1
    done
    printf '%s' "$host"
}

sha_of() { if [ -e "$1" ]; then sha256sum "$1" | cut -d' ' -f1; else echo "-"; fi; }

# --- SELinux labels -----------------------------------------------------------------------------------------
# A file Repair creates on the repair VM (which usually has no SELinux) gets no label, and an enforcing guest then
# denies access to it: modprobe cannot read an unlabeled /etc/modprobe.d file. Created files therefore take the label
# of a reference file; a file rewritten in place keeps its inode and its label.
# On an enforcing guest a file without its label is unreadable to confined services, so a label that cannot be set
# and verified is a failure; on a permissive guest it is a warning (restorecon fixes it after boot).
guest_selinux_mode() {   # prints enforcing, permissive or nothing
    local c mode g h
    c=$(guest_path /etc/selinux/config) || return 0
    mode=$(sed -n 's/^[[:space:]]*SELINUX=\(enforcing\|permissive\).*/\1/p' "$c" 2>/dev/null | tail -n1)
    # enforcing=1 on the kernel command line overrides a permissive config. Only ever made stricter: selinux=0 or
    # enforcing=0 in some boot source is not trusted to relax the policy, since another entry may not carry it.
    if [ "$mode" = permissive ]; then
        while IFS= read -r g; do
            h=$(guest_path "$g") || continue
            [ -f "$h" ] || continue
            if grep -vE '^[[:space:]]*#' "$h" 2>/dev/null | grep -qE '(^|[^A-Za-z0-9_.])enforcing=1([^0-9]|$)'; then
                mode=enforcing; break
            fi
        done < <(cmdline_candidates)
    fi
    printf '%s' "$mode"
    return 0
}
guest_selinux() { [ -n "$(guest_selinux_mode)" ]; }
guest_enforcing() { [ "$(guest_selinux_mode)" = enforcing ]; }
can_label() { command -v setfattr >/dev/null 2>&1 || command -v python3 >/dev/null 2>&1; }

read_label() {   # $1=repair-VM path; prints the security.selinux value, or nothing
    if command -v getfattr >/dev/null 2>&1; then
        getfattr -n security.selinux --only-values "$1" 2>/dev/null | tr -d '\0'
    elif command -v python3 >/dev/null 2>&1; then
        python3 -c 'import os, sys
try:
    sys.stdout.write(os.getxattr(sys.argv[1], "security.selinux").rstrip(b"\0").decode())
except OSError:
    pass' "$1" 2>/dev/null
    fi
    return 0
}

write_label() {   # $1=repair-VM path $2=label
    [[ "$2" =~ ^[a-z0-9_]+:[a-z0-9_]+:[a-z0-9_]+:s[0-9]+(-s[0-9]+)?(:c[0-9.,]+)?$ ]] || return 1
    if command -v setfattr >/dev/null 2>&1; then
        setfattr -n security.selinux -v "$2" "$1" 2>/dev/null
    elif command -v python3 >/dev/null 2>&1; then
        python3 -c 'import os, sys; os.setxattr(sys.argv[1], "security.selinux", sys.argv[2].encode() + b"\0")' "$1" "$2" 2>/dev/null
    else
        return 1
    fi
}

# The label a file Repair creates must get, read from reference $1, decided before anything is written. Sets NEW_LABEL
# (empty when the guest has no SELinux). Fails on an enforcing guest when the label cannot be read or set here; on a
# permissive guest it warns and leaves NEW_LABEL empty.
NEW_LABEL=""
label_for_new_file() {   # $1=reference repair-VM path $2=guest path of the file to create
    NEW_LABEL=""
    guest_selinux || return 0
    can_label && NEW_LABEL=$(read_label "$1")
    if [ -z "$NEW_LABEL" ]; then
        if guest_enforcing; then
            ERROR_TEXT="The guest enforces SELinux and $2 would be written without a label (the reference label could not be read, or the repair VM has neither setfattr nor python3), so confined services could not read it. Install the attr package on the repair VM, or fix the rule on the guest."
            return 1
        fi
        Log-Warning "The guest uses SELinux (permissive) and no label could be set for $2; run 'restorecon -v $2' on the guest after it boots."
    fi
    return 0
}

# The repair-VM path of the file guest path $1 refers to, following links the way the guest would but never leaving
# the guest: an absolute link restarts at the guest root and ".." stops there. For reading only; writes use guest_path.
guest_read_path() {
    local out="" comp target hops=0 i=0
    local -a todo rest tcomps
    IFS='/' read -r -a todo <<< "${1#/}"
    while [ "$i" -lt "${#todo[@]}" ]; do
        comp="${todo[$i]}"; i=$((i + 1))
        case "$comp" in ''|.) continue ;; ..) out="${out%/*}"; continue ;; esac
        if [ -L "$ROOT$out/$comp" ]; then
            hops=$((hops + 1)); [ "$hops" -le 40 ] || return 1
            target=$(readlink "$ROOT$out/$comp") || return 1
            case "$target" in /*) out="" ;; esac
            rest=("${todo[@]:$i}")
            IFS='/' read -r -a tcomps <<< "${target#/}"
            todo=("${tcomps[@]}" "${rest[@]}"); i=0
        else
            out="$out/$comp"
        fi
    done
    printf '%s' "$ROOT$out"
}

kill_chroot_processes() {
    # Only this script's chroot commands can have their root inside the private mount; one left running (a dracut
    # helper, for example) keeps the guest filesystem busy.
    local p r
    [ -n "$ROOT" ] || return 0
    for p in /proc/[0-9]*; do
        r=$(readlink "$p/root" 2>/dev/null) || continue
        case "$r" in "$ROOT"|"$ROOT"/*) kill "-$1" "${p#/proc/}" 2>/dev/null || true ;; esac
    done
    return 0
}

cleanup_mounts() {
    local i m failed=0 try
    for ((i = ${#MOUNTS[@]} - 1; i >= 0; i--)); do
        m="${MOUNTS[$i]}"
        mountpoint -q "$m" 2>/dev/null || continue
        for try in 1 2 3 4 5 6 7 8 9 10; do
            umount "$m" 2>/dev/null && break
            case "$try" in 1) kill_chroot_processes TERM ;; 5) kill_chroot_processes KILL ;; esac
            sleep 3
        done
        if mountpoint -q "$m" 2>/dev/null; then Log-Error "Could not unmount $m: $(fuser -vm "$m" 2>&1 | tail -n +2 | tr -s ' \n' ' ')"; failed=1; fi
    done
    MOUNTS=()
    sync
    if [ -n "$ROOT" ] && [ "$failed" -eq 0 ]; then rmdir "$ROOT" 2>/dev/null || true; ROOT=""; fi
    return "$failed"
}

partition_for_spec() {   # $1=fstab spec $2=disk name; prints the partition of disk $2 it names
    local spec="$1" disk="$2" p key
    case "$spec" in
        UUID=*|/dev/disk/by-uuid/*) key=UUID ;;
        LABEL=*|/dev/disk/by-label/*) key=LABEL ;;
        PARTUUID=*|/dev/disk/by-partuuid/*) key=PARTUUID ;;
        *) return 1 ;;
    esac
    for p in $(lsblk -ln -o NAME,TYPE "/dev/$disk" 2>/dev/null | awk '$2=="part"{print "/dev/"$1}'); do
        [ "$(blkid -s "$key" -o value "$p" 2>/dev/null)" = "${spec##*[=/]}" ] && { echo "$p"; return 0; }
    done
    return 1
}

mount_rw() {   # $1=device $2=mount point
    local fstype opts=""
    fstype=$(blkid -s TYPE -o value "$1" 2>/dev/null || echo "")
    # A repair VM built from the same image has an XFS filesystem with the same UUID; nouuid lets both mount.
    [ "$fstype" = "xfs" ] && opts="-o nouuid"
    # shellcheck disable=SC2086
    mount $opts "$1" "$2" 2>/dev/null || return 1
    MOUNTS+=("$2")
}

# Every block device name under the filesystem mounted at $1 on the repair VM: the partition and whatever it is built
# on (LVM, RAID, disk). Found from the mount's MAJ:MIN, or from its source for a filesystem without one (btrfs).
device_stack() {
    local mm dev="" src
    mm=$(findmnt -rno MAJ:MIN --mountpoint "$1" 2>/dev/null | head -n1)
    [ -n "$mm" ] && dev=$(sed -n 's/^DEVNAME=//p' "/sys/dev/block/$mm/uevent" 2>/dev/null || true)
    if [ -n "$dev" ]; then dev="/dev/$dev"
    else
        src=$(findmnt -rno SOURCE --mountpoint "$1" 2>/dev/null | head -n1); dev="${src%%\[*}"
    fi
    [ -b "$dev" ] || return 1
    lsblk -nrso NAME "$dev" 2>/dev/null | grep .
}

# The single EFI-type partition of disk $1 other than partition $2, as the detector finds it without an fstab line.
single_esp() {
    local p found="" count=0
    for p in $(lsblk -ln -o NAME,TYPE "/dev/$1" 2>/dev/null | awk '$2=="part"{print "/dev/"$1}'); do
        [ "$p" = "$2" ] && continue
        if [ "$(lsblk -ndo PARTTYPE "$p" 2>/dev/null | tr '[:upper:]' '[:lower:]')" = "c12a7328-f81f-11d2-ba4b-00a0c93ec93b" ]; then
            count=$((count + 1)); found="$p"
        fi
    done
    [ "$count" -eq 1 ] && echo "$found"
}

# Mounts the OS partition the detector assessed, with its /boot and /boot/efi, writable at a private directory.
mount_guest() {   # $1=OS partition
    local part="$1" disk own name fstab spec p target mp
    if ! { [[ "$part" =~ ^/dev/[A-Za-z0-9/_-]+$ ]] && [ -b "$part" ]; }; then ERROR_TEXT="The OS partition '$part' from the assessment is not a block device."; return 1; fi
    disk=$(lsblk -ndo PKNAME "$part" 2>/dev/null | head -n1)
    [ -n "$disk" ] || { ERROR_TEXT="Refusing to modify $part: it is not a partition of an attached disk."; return 1; }
    # Nothing that the repair VM's own root, /boot or /boot/efi is built on may be written; an unknown root refuses.
    own=$(device_stack /) || { ERROR_TEXT="Refusing to modify $part: the repair VM's own root device could not be identified."; return 1; }
    own="$own"$'\n'"$(device_stack /boot || true)"$'\n'"$(device_stack /boot/efi || true)"
    while IFS= read -r name; do
        [ -n "$name" ] || continue
        if printf '%s\n' "$own" | grep -qxF "$name"; then ERROR_TEXT="Refusing to modify $part: it shares $name with the repair VM's own disks."; return 1; fi
    done < <(lsblk -nrso NAME "$part" 2>/dev/null)
    if findmnt -rn -S "$part" >/dev/null 2>&1; then ERROR_TEXT="$part is already mounted; unmount it first."; return 1; fi
    [ "$(blockdev --getro "$part" 2>/dev/null)" = "0" ] || { ERROR_TEXT="$part is read-only at the block level."; return 1; }
    ROOT=$(mktemp -d "/tmp/mana-fix-root-$(date +%Y%m%d%H%M%S).XXXXXX") || { ERROR_TEXT="Could not create a mount directory."; return 1; }
    mount_rw "$part" "$ROOT" || { ERROR_TEXT="Could not mount $part writable."; return 1; }
    fstab=$(guest_path /etc/fstab || echo "")
    for target in /boot /boot/efi; do
        spec=""; p=""
        [ -f "$fstab" ] && spec=$(awk -v t="$target" '$1 !~ /^#/ && $2 == t { print $1; exit }' "$fstab" 2>/dev/null || echo "")
        if [ -n "$spec" ]; then
            p=$(partition_for_spec "$spec" "$disk") || { ERROR_TEXT="fstab names $target ($spec), which is not on the attached disk."; return 1; }
        elif [ "$target" = /boot/efi ]; then
            # Without an fstab line the detector still reads the disk's only EFI partition, so Repair edits the same one.
            p=$(single_esp "$disk" "$part") || continue
            [ -n "$p" ] || continue
        else
            continue
        fi
        # The whole mount point is checked: a link anywhere on it (a /boot -> /boot link, for example) would mount the
        # guest's partition over the repair VM's own directory.
        mp=$(guest_path "$target") || { ERROR_TEXT="The mount point $target goes through a symbolic link on the guest."; return 1; }
        if [ ! -d "$mp" ]; then
            [ -n "$spec" ] && { ERROR_TEXT="The mount point $target is missing on the guest."; return 1; }
            continue
        fi
        mount_rw "$p" "$mp" || { ERROR_TEXT="Could not mount $target ($p) writable."; return 1; }
        [ -n "$spec" ] || Log-Info "Mounted the EFI system partition $p at $target (no fstab line names it)."
    done
    GUEST_UUID=$(blkid -s UUID -o value "$part" 2>/dev/null || echo "")
    return 0
}

bind_for_chroot() {
    local d
    for d in /dev /dev/pts /proc /sys; do
        [ -d "$ROOT$d" ] && [ ! -L "$ROOT$d" ] || return 1
        mount --bind "$d" "$ROOT$d" 2>/dev/null || return 1
        MOUNTS+=("$ROOT$d")
    done
}

# ---------------------------------------------------------------------------------------------------------------
# Backups and the manifest
# ---------------------------------------------------------------------------------------------------------------
MANIFEST_ENTRIES=""
GUEST_BACKUP=""
GUEST_UUID=""

write_manifest() {   # $1=state
    local m="$BACKUP_DIR/manifest.tsv"
    {
        printf '#schema\t%s\n#created\t%s\n#state\t%s\n#osPartitionUuid\t%s\n#kernel\t%s\n' \
            "$MANIFEST_SCHEMA" "${MANIFEST_CREATED}" "$1" "$GUEST_UUID" "$(json_field newestKernel "$DET_JSON")"
        printf '%s' "$MANIFEST_ENTRIES"
    } > "$m.tmp" && mv -f "$m.tmp" "$m" || return 1
    sync
    if [ -n "$GUEST_BACKUP" ]; then
        if cp -f "$m" "$GUEST_BACKUP/manifest.tsv.tmp" 2>/dev/null && mv -f "$GUEST_BACKUP/manifest.tsv.tmp" "$GUEST_BACKUP/manifest.tsv" 2>/dev/null; then
            sync
        else
            # A guest manifest that no longer lists every change would make Rollback from it restore too little.
            GUEST_COPY_INCOMPLETE=1
            rm -f "$GUEST_BACKUP/manifest.tsv.tmp" 2>/dev/null
            if rm -f "$GUEST_BACKUP/manifest.tsv" 2>/dev/null && [ ! -e "$GUEST_BACKUP/manifest.tsv" ]; then
                Log-Warning "Could not update the manifest copy on the guest disk; it was removed so it cannot be used. Roll back on this repair VM."
            else
                GUEST_MANIFEST_STALE=1
                Log-Warning "Could not update or remove the manifest copy on the guest disk; it is out of date. Roll back on this repair VM, never from the guest copy."
            fi
        fi
    fi
    return 0
}

# complete, incomplete, stale (an out-of-date guest manifest could not be removed) or none.
guest_copy_status() {
    if [ -z "$GUEST_BACKUP" ]; then echo none
    elif [ "$GUEST_MANIFEST_STALE" -eq 1 ]; then echo stale
    elif [ "$GUEST_COPY_INCOMPLETE" -eq 1 ]; then echo incomplete
    else echo complete; fi
}

# Backs up guest file $1 (if it exists) and records the change before it is made. $2=sha256 of the content to write.
# Sets JOURNAL_BACKUP to the repair-VM backup of the original (empty for a created file).
JOURNAL_BACKUP=""
GUEST_COPY_INCOMPLETE=0
GUEST_MANIFEST_STALE=0
journal_change() {
    local guest="$1" after="$2" host index name before action="modified"
    JOURNAL_BACKUP=""
    host=$(guest_path "$guest") || return 1
    index=$(printf '%03d' $(( $(printf '%s' "$MANIFEST_ENTRIES" | grep -c . || true) + 1 )))
    name="$index.bak"
    before=$(sha_of "$host")
    if [ "$before" = "-" ]; then action="created"
    else
        cp -p "$host" "$BACKUP_DIR/$name" || return 1
        JOURNAL_BACKUP="$BACKUP_DIR/$name"
        if [ -n "$GUEST_BACKUP" ]; then
            local size avail
            size=$(stat -c %s "$host" 2>/dev/null || echo 0)
            avail=$(df --output=avail -B1 "$GUEST_BACKUP" 2>/dev/null | tail -n1 | tr -d ' ')
            # Never fill the guest's root filesystem with a backup: keep at least twice the file's size free.
            if [ -z "$avail" ] || [ "$avail" -lt $((size * 3)) ]; then
                GUEST_COPY_INCOMPLETE=1
                Log-Warning "Not enough free space on the guest disk to copy the backup of $guest; it is kept on the repair VM only."
            elif ! cp -p "$host" "$GUEST_BACKUP/$name" 2>/dev/null; then
                GUEST_COPY_INCOMPLETE=1
                Log-Warning "Could not copy the backup of $guest to the guest disk; it is kept on the repair VM only."
            fi
        fi
    fi
    MANIFEST_ENTRIES="${MANIFEST_ENTRIES}${action}"$'\t'"${guest}"$'\t'"${name}"$'\t'"${before}"$'\t'"${after}"$'\n'
    write_manifest in-progress
}

# Replaces repair-VM file $1 with the content of $2 so that a failure never leaves it partly written: the content goes
# to a temporary file in the same directory, which takes the original's mode, owner and SELinux label (or label $4
# for a file that does not exist yet), is checked, and is renamed over it. A label that cannot be set and read back
# fails the write. On an SELinux guest whose label cannot be read here, an existing file is rewritten in place instead
# (keeping its inode and label) and $3, the original content, is put back if that write fails.
replace_file() {   # $1=repair-VM path $2=new content $3=original content (optional) $4=label for a new file (optional)
    local host="$1" staged="$2" original="${3:-}" tmp label=""
    if [ -e "$host" ] && guest_selinux; then
        label=$(read_label "$host")
        if [ -z "$label" ]; then
            if cat "$staged" > "$host" && [ "$(sha_of "$host")" = "$(sha_of "$staged")" ]; then sync; return 0; fi
            [ -n "$original" ] && cat "$original" > "$host" 2>/dev/null; sync
            return 1
        fi
    elif [ ! -e "$host" ]; then
        label="${4:-}"
    fi
    tmp="${host%/*}/.${host##*/}.mana-fix-$$"
    if [ -e "$host" ]; then cp -p "$host" "$tmp" 2>/dev/null || cp "$host" "$tmp" 2>/dev/null || { rm -f "$tmp"; return 1; }
    else install -m 0644 /dev/null "$tmp" 2>/dev/null || { rm -f "$tmp"; return 1; }
    fi
    if cat "$staged" > "$tmp" && [ "$(sha_of "$tmp")" = "$(sha_of "$staged")" ] \
        && { [ -z "$label" ] || { write_label "$tmp" "$label" && [ "$(read_label "$tmp")" = "$label" ]; }; } \
        && sync && mv -f "$tmp" "$host"; then
        sync; return 0
    fi
    rm -f "$tmp"
    return 1
}

# Replaces guest file $1 with staged file $2 after journaling it. Keeps the mode, owner and label of an existing file;
# a created file gets label $3.
apply_file() {
    local guest="$1" staged="$2" label="${3:-}" host
    host=$(guest_path "$guest") || { ERROR_TEXT="$guest goes through a symbolic link; refusing to write it."; return 1; }
    journal_change "$guest" "$(sha_of "$staged")" || { ERROR_TEXT="Could not back up $guest."; return 1; }
    if ! replace_file "$host" "$staged" "$JOURNAL_BACKUP" "$label"; then
        ERROR_TEXT="Could not write $guest${label:+ with SELinux label $label}; it still holds its original content."
        return 1
    fi
    CHANGES="${CHANGES}${guest};"
    Log-Output "Changed $guest (backup in $BACKUP_DIR)."
    [ -n "$label" ] && Log-Output "Labeled $guest $label for SELinux."
    return 0
}

prepare_backup_dirs() {
    local name guest_state
    name="mana-repair-$(date +%Y%m%d%H%M%S)-$(tr -dc 'a-z0-9' < /dev/urandom 2>/dev/null | head -c 6)"
    BACKUP_DIR="$STATE_ROOT/$name"
    MANIFEST_CREATED=$(date -u +%Y-%m-%dT%H:%M:%SZ)
    if ! { mkdir -p "$STATE_ROOT" && chmod 0700 "$STATE_ROOT" && mkdir -m 0700 "$BACKUP_DIR"; }; then ERROR_TEXT="Could not create $BACKUP_DIR on the repair VM."; return 1; fi
    # The guest copy lives at the same path inside the guest. A link anywhere on that path is not followed.
    guest_state=$(guest_path /var/lib) || guest_state=""
    if [ -n "$guest_state" ] && [ -d "$guest_state" ] && { [ ! -e "$guest_state/azure-vm-repair" ] || guest_path "$STATE_ROOT" >/dev/null; }; then
        mkdir -p "$guest_state/azure-vm-repair" && chmod 0700 "$guest_state/azure-vm-repair" && mkdir -m 0700 "$guest_state/azure-vm-repair/$name" && GUEST_BACKUP="$guest_state/azure-vm-repair/$name"
    fi
    [ -n "$GUEST_BACKUP" ] || Log-Warning "Could not create the backup copy on the guest disk; Rollback will need this repair VM."
    write_manifest in-progress
}

# ---------------------------------------------------------------------------------------------------------------
# Repair steps. Every change is worked out and checked first (stage_*), with nothing written; only when all of them
# can be made does apply_staged write them, so a refusal leaves the guest exactly as it was.
# ---------------------------------------------------------------------------------------------------------------
STAGE_DIR=""
MODPROBE_CHANGED=0
STAGED=""          # lines "<kind>|<guest path>|<staged file>|<SELinux label for a created file>"
INITRAMFS_IMAGE=""
INITRAMFS_LABEL=""

stage_modprobe_rules() {
    local file targets target host staged existing ref f2 label
    for file in $(printf '%s\n' "$PLAN_MODPROBE" | cut -d'|' -f1 | sort -u); do
        targets=$(printf '%s\n' "$PLAN_MODPROBE" | awk -F'|' -v f="$file" '$1 == f { print $2 " " $3 }')
        case "$file" in
            /etc/*) target="$file"
                host=$(guest_path "$file") || { ERROR_TEXT="$file goes through a symbolic link; refusing to change it."; return 1; } ;;
            *) target="/etc/modprobe.d/$(basename "$file")"
                # A vendor file is only read; on merged-/usr systems /lib/modprobe.d is a link to /usr/lib/modprobe.d.
                host=$(guest_read_path "$file") || { ERROR_TEXT="$file could not be resolved inside the guest."; return 1; } ;;
        esac
        [ -f "$host" ] || { ERROR_TEXT="$file named by the assessment is not on the guest."; return 1; }
        ref=""
        if [ "$target" != "$file" ]; then
            existing=$(guest_path "$target") || { ERROR_TEXT="$target goes through a symbolic link."; return 1; }
            [ ! -e "$existing" ] || { ERROR_TEXT="$target already exists, so $file is not the effective rule file; reassess."; return 1; }
            # The override takes the label of a file already in /etc/modprobe.d, or else of the vendor file.
            for f2 in "$ROOT"/etc/modprobe.d/*.conf; do
                [ -f "$f2" ] && [ ! -L "$f2" ] && { ref="$f2"; break; }
            done
            ref="${ref:-$host}"
        fi
        staged="$STAGE_DIR/$(basename "$file").$RANDOM"
        comment_modprobe_rules "$host" "$staged" "$targets" || { ERROR_TEXT="Could not edit $file."; return 1; }
        if cmp -s "$host" "$staged"; then ERROR_TEXT="No '$targets' directive found in $file to comment out."; return 1; fi
        label=""
        if [ -n "$ref" ]; then label_for_new_file "$ref" "$target" || return 1; label="$NEW_LABEL"; fi
        STAGED="${STAGED}modprobe|${target}|${staged}|${label}"$'\n'
    done
}

cmdline_candidates() {
    local g
    for g in /etc/default/grub /etc/kernel/cmdline /boot/grub/grub.cfg /boot/grub2/grub.cfg /boot/grub/grubenv /boot/grub2/grubenv; do echo "$g"; done
    for g in "$ROOT"/etc/default/grub.d/*.cfg "$ROOT"/boot/loader/entries/*.conf "$ROOT"/boot/efi/EFI/*/grub.cfg "$ROOT"/boot/efi/EFI/*/grubenv; do
        [ -e "$g" ] && echo "${g#"$ROOT"}"
    done
    return 0
}

strip_into() {   # $1=guest path $2=repair-VM file to read $3=output
    if [[ "$1" == */grubenv ]]; then
        strip_cmdline_grubenv "$2" "$3" "$PLAN_CMDLINE" || { ERROR_TEXT="$1 is not a well-formed GRUB environment block."; return 1; }
    else
        strip_cmdline_file "$2" "$3" "$PLAN_CMDLINE" || { ERROR_TEXT="Could not edit $1: a module_blacklist= or modprobe.blacklist= value in it has an unterminated quote; fix it by hand."; return 1; }
    fi
}

stage_kernel_cmdline() {
    local guest host staged found=0 candidates real rel
    candidates=$(cmdline_candidates)
    while IFS= read -r guest; do
        [ -n "$guest" ] || continue
        [[ "$guest" =~ $ALLOWED_PATH_PATTERN ]] || continue
        if ! host=$(guest_path "$guest"); then
            # A linked source is never written through. Its target is fine when it is itself a file Repair edits;
            # otherwise a blocking argument in it would survive, so Repair refuses.
            real=$(guest_read_path "$guest") || { ERROR_TEXT="$guest is a symbolic link that cannot be resolved inside the guest."; return 1; }
            [ -f "$real" ] || continue
            staged="$STAGE_DIR/$(basename "$guest").link.$RANDOM"
            strip_into "$guest" "$real" "$staged" || return 1
            cmp -s "$real" "$staged" && continue
            rel="${real#"$ROOT"}"
            if ! printf '%s\n' "$candidates" | grep -qxF "$rel" || ! guest_path "$rel" >/dev/null; then
                ERROR_TEXT="$guest links to $rel, which Repair does not edit, and it disables ${PLAN_CMDLINE//;/ }. Remove the argument from $rel by hand."
                return 1
            fi
            Log-Info "$guest is a link to $rel, which is edited directly."
            continue
        fi
        [ -f "$host" ] || continue
        staged="$STAGE_DIR/$(basename "$guest").$RANDOM"
        strip_into "$guest" "$host" "$staged" || return 1
        cmp -s "$host" "$staged" && continue
        STAGED="${STAGED}cmdline|${guest}|${staged}|"$'\n'
        found=1
    done <<< "$candidates"
    [ "$found" -eq 1 ] || { ERROR_TEXT="The assessment reported a kernel argument disabling ${PLAN_CMDLINE//;/ }, but no boot configuration file contains it."; return 1; }
}

# The initramfs of the boot kernel, found before anything is written. An image reached through a symbolic link is
# refused: it cannot be rebuilt safely, and skipping it would leave the old rule in the image the guest boots.
stage_initramfs() {
    local kernel g host
    INITRAMFS_IMAGE=""; INITRAMFS_LABEL=""
    kernel=$(json_field newestKernel "$DET_JSON")
    [[ "$kernel" =~ ^[A-Za-z0-9._+~-]+$ ]] || { ERROR_TEXT="Invalid kernel version '$kernel'."; return 1; }
    for g in "/boot/initrd.img-$kernel" "/boot/initramfs-$kernel.img" "/boot/initrd-$kernel"; do
        if ! host=$(guest_path "$g"); then
            [ -e "$(guest_read_path "$g" || echo /nonexistent)" ] || continue
            ERROR_TEXT="The initramfs $g is reached through a symbolic link; refusing to rebuild it. Rebuild it on the guest after removing the rule by hand."
            return 1
        fi
        if [ -f "$host" ]; then
            INITRAMFS_IMAGE="$g"
            # The rebuilt image is a new file and must get the original's label back.
            label_for_new_file "$host" "$g" || return 1
            INITRAMFS_LABEL="$NEW_LABEL"
            return 0
        fi
    done
    return 0
}

apply_staged() {
    local kind guest staged label
    while IFS='|' read -r kind guest staged label; do
        [ -n "$kind" ] || continue
        apply_file "$guest" "$staged" "$label" || return 1
        [ "$kind" = modprobe ] && MODPROBE_CHANGED=1
    done <<< "$STAGED"
    return 0
}

module_exists() {   # $1=kernel $2=module name; true when the module is a loadable file (not built in)
    local d host
    # /lib is a link to /usr/lib on merged-/usr distributions, so only real directories are searched; on others both
    # can exist and either may hold the module, so every candidate is checked before answering no.
    for d in "/usr/lib/modules/$1" "/lib/modules/$1"; do
        host=$(guest_path "$d") || continue
        [ -d "$host" ] || continue
        find "$host" -name "$2.ko*" -print -quit 2>/dev/null | grep -q . && return 0
    done
    return 1
}

rebuild_initramfs() {
    local kernel image="$INITRAMFS_IMAGE" host listing drivers="" m tool others="" k
    kernel=$(json_field newestKernel "$DET_JSON")
    if [ -z "$image" ]; then
        Log-Warning "No initramfs image of kernel $kernel was found; nothing to rebuild."
        return 0
    fi
    bind_for_chroot || { ERROR_TEXT="Could not prepare the chroot."; return 1; }
    if chroot "$ROOT" /bin/sh -c 'command -v update-initramfs' >/dev/null 2>&1; then tool=update-initramfs
    elif chroot "$ROOT" /bin/sh -c 'command -v dracut' >/dev/null 2>&1; then tool=dracut
    else ERROR_TEXT="The guest has neither update-initramfs nor dracut."; return 1
    fi
    # Journal the image first: the backup is the image the guest boots today.
    local image_label="$INITRAMFS_LABEL"
    journal_change "$image" "rebuilt" || { ERROR_TEXT="Could not back up $image."; return 1; }
    Log-Output "Rebuilding the initramfs of kernel $kernel with $tool in a chroot."
    if [ "$tool" = "update-initramfs" ]; then
        chroot "$ROOT" update-initramfs -u -k "$kernel" > "$WORK_DIR/initramfs.log" 2>&1 || { ERROR_TEXT="update-initramfs failed: $(tail -n3 "$WORK_DIR/initramfs.log" | tr '\n' ' ')"; restore_image "$image" "$image_label"; return 1; }
    else
        # dracut builds a host-only image from the hardware it sees, which in a chroot is the repair VM's. The storage
        # and network drivers of both Azure disk controllers are added so the image boots on either.
        for m in hv_vmbus hv_storvsc hv_netvsc nvme nvme_core; do module_exists "$kernel" "$m" && drivers="$drivers $m"; done
        chroot "$ROOT" dracut -f ${drivers:+--add-drivers "${drivers# }"} "$image" "$kernel" > "$WORK_DIR/initramfs.log" 2>&1 || { ERROR_TEXT="dracut failed: $(tail -n3 "$WORK_DIR/initramfs.log" | tr '\n' ' ')"; restore_image "$image" "$image_label"; return 1; }
    fi
    sync
    host=$(guest_path "$image")
    [ -s "$host" ] || { ERROR_TEXT="The rebuilt $image is empty."; restore_image "$image" "$image_label"; return 1; }
    if chroot "$ROOT" /bin/sh -c 'command -v lsinitrd' >/dev/null 2>&1; then listing=$(chroot "$ROOT" lsinitrd "$image" 2>/dev/null || true)
    else listing=$(chroot "$ROOT" lsinitramfs "$image" 2>/dev/null || true); fi
    if ! printf '%s\n' "$listing" | grep -q "lib/modules/$kernel"; then
        ERROR_TEXT="The rebuilt $image does not contain the modules of kernel $kernel."; restore_image "$image" "$image_label"; return 1
    fi
    for m in hv_storvsc nvme; do
        if module_exists "$kernel" "$m" && ! printf '%s\n' "$listing" | grep -q "/$m\.ko"; then
            ERROR_TEXT="The rebuilt $image is missing the $m storage driver."; restore_image "$image" "$image_label"; return 1
        fi
    done
    # The rebuilt image is a new file: it takes the original image's label, checked by reading it back.
    if [ -n "$image_label" ]; then
        if write_label "$host" "$image_label" && [ "$(read_label "$host")" = "$image_label" ]; then
            Log-Output "Labeled $image $image_label for SELinux."
        elif guest_enforcing; then
            ERROR_TEXT="Could not set the SELinux label $image_label on the rebuilt $image."; restore_image "$image" "$image_label"; return 1
        else
            Log-Warning "Could not set the SELinux label of $image; run 'restorecon -v $image' on the guest after it boots."
        fi
    fi
    # Record what was written now that it exists.
    MANIFEST_ENTRIES=$(printf '%s' "$MANIFEST_ENTRIES" | awk -F'\t' -v OFS='\t' -v g="$image" -v s="$(sha_of "$host")" '$2 == g && $5 == "rebuilt" { $5 = s } { print }')$'\n'
    write_manifest in-progress
    CHANGES="${CHANGES}${image};"
    Log-Output "Rebuilt $image; it contains mana: $(printf '%s\n' "$listing" | grep -q '/mana\.ko' && echo yes || echo no) (informational)."
    # Only the boot kernel's image is rebuilt; an older kernel's image still carries the rule it was built with.
    while read -r k _; do [ -n "$k" ] && [ "$k" != "$kernel" ] && others="$others $k"; done <<< "$(kernel_list "$DET_JSON")"
    if [ -n "$others" ]; then
        local regen="update-initramfs -u -k all"
        [ "$tool" = dracut ] && regen="dracut --regenerate-all -f"
        Log-Warning "Only the initramfs of kernel $kernel was rebuilt. The images of the other installed kernels ($others ) still carry the old modprobe rule; if the VM boots one of them, rebuild them on the guest with '$regen'."
    fi
}

restore_image() {   # $1=guest image path $2=SELinux label of the original image; puts back the image journaled for it
    local name host
    name=$(printf '%s' "$MANIFEST_ENTRIES" | awk -F'\t' -v g="$1" '$2 == g { print $3 }' | tail -n1)
    if host=$(guest_path "$1") && [ -n "$name" ] && [ -f "$BACKUP_DIR/$name" ] \
        && replace_file "$host" "$BACKUP_DIR/$name" "$BACKUP_DIR/$name" && [ "$(sha_of "$host")" = "$(sha_of "$BACKUP_DIR/$name")" ]; then
        # The image the tool wrote is a new file; the original's label goes back with the original content.
        if [ -n "${2:-}" ] && guest_selinux; then
            if ! { write_label "$host" "$2" && [ "$(read_label "$host")" = "$2" ]; }; then
                if guest_enforcing; then
                    ERROR_TEXT="$ERROR_TEXT The original $1 is back but without its SELinux label $2: after the guest boots, run 'restorecon -v $1' (GRUB reads the image without SELinux, so boot is not affected)."
                fi
                Log-Warning "Could not set the SELinux label of $1; run 'restorecon -v $1' on the guest after it boots."
            fi
        fi
        Log-Warning "Restored the original $1."
        MANIFEST_ENTRIES=$(printf '%s' "$MANIFEST_ENTRIES" | awk -F'\t' -v g="$1" '$2 != g')
        [ -n "$MANIFEST_ENTRIES" ] && MANIFEST_ENTRIES="${MANIFEST_ENTRIES}"$'\n'
        write_manifest in-progress
        return 0
    fi
    # The entry stays in the manifest (marked "rebuilt"), so Rollback still puts the original back.
    ERROR_TEXT="$ERROR_TEXT The original $1 could not be put back now; it is restored by Rollback."
    return 1
}

# ---------------------------------------------------------------------------------------------------------------
# Rollback
# ---------------------------------------------------------------------------------------------------------------
# Validates manifest $1 against backup directory $2 and the mounted guest. Prints "<restore|done> <entry line>" per
# entry; returns 1 with ERROR_TEXT on the first problem. Nothing is written.
check_manifest() {
    local manifest="$1" dir="$2" schema uuid action guest name before after host current n=0
    schema=$(awk -F'\t' '$1 == "#schema" { print $2 }' "$manifest")
    [ "$schema" = "$MANIFEST_SCHEMA" ] || { ERROR_TEXT="The manifest schema '$schema' is not $MANIFEST_SCHEMA."; return 1; }
    uuid=$(awk -F'\t' '$1 == "#osPartitionUuid" { print $2 }' "$manifest")
    if [ -z "$uuid" ] || [ "$uuid" != "$GUEST_UUID" ]; then ERROR_TEXT="The manifest belongs to filesystem '$uuid', not the attached '$GUEST_UUID'."; return 1; fi
    while IFS=$'\t' read -r action guest name before after; do
        [ -n "$action" ] || continue
        [[ "$action" == \#* ]] && continue
        n=$((n + 1))
        case "$action" in modified|created) ;; *) ERROR_TEXT="Unknown manifest action '$action'."; return 1 ;; esac
        [[ "$guest" =~ $ALLOWED_PATH_PATTERN ]] || { ERROR_TEXT="The manifest names '$guest', which Repair never changes."; return 1; }
        [[ "$name" =~ ^[0-9]{3}\.bak$ ]] || { ERROR_TEXT="Invalid backup name '$name'."; return 1; }
        # "rebuilt" marks an initramfs whose rebuild did not finish; its content is unknown, so it is restored.
        [[ "$after" =~ ^[0-9a-f]{64}$ ]] || { [ "$after" = "rebuilt" ] && [[ "$guest" == /boot/initr* ]]; } || { ERROR_TEXT="The manifest entry for $guest is incomplete."; return 1; }
        host=$(guest_path "$guest") || { ERROR_TEXT="$guest goes through a symbolic link."; return 1; }
        current=$(sha_of "$host")
        if [ "$action" = "modified" ]; then
            [[ "$before" =~ ^[0-9a-f]{64}$ ]] || { ERROR_TEXT="The manifest entry for $guest has no original hash."; return 1; }
            # Repair copies a backup to the guest disk only when the guest has room for it; Rollback is all or nothing.
            [ -f "$dir/$name" ] || { ERROR_TEXT="The backup $name of $guest is not in $dir (Repair keeps a guest-disk copy of a backup only when the guest has room for it). Nothing was restored: run Rollback on the repair VM that made the backup, or restore $guest by hand."; return 1; }
            [ "$(sha_of "$dir/$name")" = "$before" ] || { ERROR_TEXT="The backup $name of $guest was altered: it does not match its recorded hash."; return 1; }
            if [ "$current" = "$before" ]; then echo "done $action $guest $name"
            elif [ "$current" = "$after" ] || [ "$after" = "rebuilt" ]; then echo "restore $action $guest $name"
            else ERROR_TEXT="$guest changed after Repair; restore it by hand from $dir/$name."; return 1; fi
        else
            # Repair only ever creates an override in /etc/modprobe.d, so that is all Rollback may delete.
            [[ "$guest" =~ ^/etc/modprobe\.d/ ]] || { ERROR_TEXT="The manifest asks to delete $guest, which Repair never creates."; return 1; }
            if [ "$current" = "-" ]; then echo "done $action $guest $name"
            elif [ "$current" = "$after" ]; then echo "restore $action $guest $name"
            else ERROR_TEXT="$guest changed after Repair created it; remove it by hand."; return 1; fi
        fi
    done < "$manifest"
    [ "$n" -gt 0 ] || { ERROR_TEXT="The manifest records no changes."; return 1; }
}

do_rollback() {
    local dir manifest plan verb action guest name host
    dir="$BACKUP_DIR"; manifest="$dir/manifest.tsv"
    if [ ! -f "$manifest" ]; then
        # The repair VM copy is gone: use the copy Repair left on the guest disk.
        dir=$(guest_path "$BACKUP_DIR") || { ERROR_TEXT="$BACKUP_DIR on the guest goes through a symbolic link."; return 1; }
        manifest="$dir/manifest.tsv"
        [ -f "$manifest" ] || { ERROR_TEXT="No manifest at $BACKUP_DIR on the repair VM or on the guest disk."; return 1; }
        Log-Output "Using the backup copy on the guest disk ($BACKUP_DIR)."
    fi
    check_manifest "$manifest" "$dir" > "$WORK_DIR/rollback-plan.txt" || return 1
    plan=$(cat "$WORK_DIR/rollback-plan.txt")
    while read -r verb action guest name; do
        [ -n "$verb" ] || continue
        if [ "$verb" = "done" ]; then Log-Output "$guest already holds its original content."; continue; fi
        host=$(guest_path "$guest") || { ERROR_TEXT="$guest goes through a symbolic link."; return 1; }
        if [ "$action" = "created" ]; then rm -f "$host" || { ERROR_TEXT="Could not remove $guest."; return 1; }; Log-Output "Removed $guest."
        else replace_file "$host" "$dir/$name" || { ERROR_TEXT="Could not restore $guest."; return 1; }; Log-Output "Restored $guest."
        fi
        CHANGES="${CHANGES}${guest};"
    done <<< "$plan"
    sync
}

# ---------------------------------------------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------------------------------------------
emit_result() {
    local after_json="${AFTER_JSON:-}" guest_copy=""
    [ -n "${BACKUP_DIR:-}" ] && [ "$MODE" = Repair ] && guest_copy=$(guest_copy_status)
    printf '[MANA-REPAIR-JSON]{"schemaVersion":"1.0","scenario":"mana-readiness","producedBy":"%s","mode":"%s","outcome":"%s","before":{"verdict":"%s","problems":"%s","unknowns":"%s","riskIndicators":"%s"},"plan":{"actions":"%s","blockers":"%s","notChanged":"%s"},"changes":"%s","after":{"verdict":"%s","problems":"%s"},"backupDir":"%s","guestBackup":"%s","guidance":"%s","error":"%s"}\n' \
        "$SCRIPT_NAME" "$MODE" "$OUTCOME" \
        "$(json_field verdict "$BEFORE_JSON")" "$(json_field problems "$BEFORE_JSON")" "$(json_field unknowns "$BEFORE_JSON")" "$(json_field riskIndicators "$BEFORE_JSON")" \
        "$(json_escape "$PLAN_ACTIONS")" "$(json_escape "$PLAN_BLOCKERS")" "$(json_escape "$PLAN_LATENT")" "$(json_escape "$CHANGES")" \
        "$(json_field verdict "$after_json")" "$(json_field problems "$after_json")" \
        "$(json_escape "${BACKUP_DIR:-}")" "$guest_copy" "$(json_escape "$GUIDANCE")" "$(json_escape "$ERROR_TEXT")"
}

on_exit() {
    cleanup_mounts || { OUTCOME="Failed"; ERROR_TEXT="${ERROR_TEXT:+$ERROR_TEXT; }the guest disk could not be unmounted cleanly."; }
    [ -n "$STAGE_DIR" ] && rm -rf "$STAGE_DIR"
}

main() {
    . ./src/linux/common/setup/init.sh
    BEFORE_JSON=""; AFTER_JSON=""
    trap on_exit EXIT
    WORK_DIR=$(mktemp -d "/tmp/mana-fix-$(date +%Y%m%d%H%M%S).XXXXXX") || { echo "Could not create a work directory."; exit 1; }
    STAGE_DIR="$WORK_DIR/stage"; mkdir -p "$STAGE_DIR"
    if ! parse_parameters "$@"; then Log-Error "$ERROR_TEXT"; emit_result; exit "$STATUS_ERROR"; fi
    Log-Output "START: $SCRIPT_NAME Mode=$MODE (logs in $WORK_DIR)"

    run_detector before
    BEFORE_JSON="$DET_JSON"
    if [ -z "$BEFORE_JSON" ]; then
        ERROR_TEXT="linux-detect-mana-readiness produced no assessment (see $WORK_DIR/detector-before.log). No changes were made."
        Log-Error "$ERROR_TEXT"; emit_result; exit "$STATUS_ERROR"
    fi
    Log-Output "Before: verdict $(json_field verdict "$BEFORE_JSON"). Problems: $(json_field problems "$BEFORE_JSON") Unknown: $(json_field unknowns "$BEFORE_JSON") Risks: $(json_field riskIndicators "$BEFORE_JSON")"

    if [ "$MODE" = "Rollback" ]; then
        if ! mount_guest "$(json_field osPartition "$BEFORE_JSON")" || ! do_rollback; then
            Log-Error "Rollback failed: $ERROR_TEXT"; cleanup_mounts || true; emit_result; exit "$STATUS_ERROR"
        fi
        cleanup_mounts || { ERROR_TEXT="Could not unmount the guest disk."; Log-Error "$ERROR_TEXT"; emit_result; exit "$STATUS_ERROR"; }
        run_detector after; AFTER_JSON="$DET_JSON"
        OUTCOME="RolledBack"
        Log-Output "Rolled back from $BACKUP_DIR. After: verdict $(json_field verdict "$AFTER_JSON"). Problems: $(json_field problems "$AFTER_JSON")"
        emit_result; exit "$STATUS_SUCCESS"
    fi

    plan_repair "$BEFORE_JSON"
    case "$PLAN_BLOCKERS" in *driver-missing*) missing_driver_guidance "$BEFORE_JSON"; Log-Warning "$GUIDANCE" ;; esac
    local action
    while IFS= read -r action; do [ -n "$action" ] && Log-Output "PLAN: $action"; done <<< "${PLAN_ACTIONS//;/$'\n'}"
    while IFS= read -r action; do [ -n "$action" ] && Log-Warning "BLOCKED: $action"; done <<< "${PLAN_BLOCKERS//;/$'\n'}"
    while IFS= read -r action; do
        [ -n "$action" ] && Log-Info "NOT CHANGED (no effect: the driver is built into the kernel; it would apply only if a future kernel built it as a module): $action"
    done <<< "${PLAN_LATENT//;/$'\n'}"

    if [ "$MODE" = "Report" ]; then
        OUTCOME="Report"
        Log-Output "Report only: $(printf '%s' "$PLAN_ACTIONS" | tr -cd ';' | wc -c) change(s) planned, $(printf '%s' "$PLAN_BLOCKERS" | tr -cd ';' | wc -c) blocker(s). No changes were made."
        emit_result; exit "$STATUS_SUCCESS"
    fi
    if [ -n "$PLAN_BLOCKERS" ]; then
        OUTCOME="Refused"; ERROR_TEXT="Repair refused: ${PLAN_BLOCKERS}. No changes were made."
        Log-Error "$ERROR_TEXT"; emit_result; exit "$STATUS_ERROR"
    fi
    if [ -z "$PLAN_ACTIONS" ]; then
        OUTCOME="NoChangeNeeded"; Log-Output "NoChangeNeeded: nothing disables mana or hv_netvsc."
        emit_result; exit "$STATUS_SUCCESS"
    fi

    if ! mount_guest "$(json_field osPartition "$BEFORE_JSON")"; then
        Log-Error "$ERROR_TEXT No changes were made."; cleanup_mounts || true; emit_result; exit "$STATUS_ERROR"
    fi
    # Every change is checked and staged before the first write.
    local staged_ok=1
    [ -n "$PLAN_MODPROBE" ] && { stage_modprobe_rules && stage_initramfs || staged_ok=0; }
    [ "$staged_ok" -eq 1 ] && [ -n "$PLAN_CMDLINE" ] && { stage_kernel_cmdline || staged_ok=0; }
    if [ "$staged_ok" -ne 1 ] || ! prepare_backup_dirs; then
        OUTCOME="Refused"
        Log-Error "$ERROR_TEXT No changes were made."; cleanup_mounts || true; emit_result; exit "$STATUS_ERROR"
    fi
    if [ -n "$GUEST_BACKUP" ]; then Log-Output "Backups and rollback manifest: $BACKUP_DIR (copy on the guest disk at the same path)."
    else Log-Output "Backups and rollback manifest: $BACKUP_DIR (on this repair VM only)."; fi
    local ok=1
    apply_staged || ok=0
    [ "$ok" -eq 1 ] && [ "$MODPROBE_CHANGED" -eq 1 ] && { rebuild_initramfs || ok=0; }
    if [ "$ok" -eq 1 ]; then write_manifest applied || ok=0; fi
    cleanup_mounts || { ok=0; ERROR_TEXT="${ERROR_TEXT:+$ERROR_TEXT; }could not unmount the guest disk"; }
    local rollback_hint="Roll back with: --parameters rollback=$BACKUP_DIR"
    case "$(guest_copy_status)" in
        incomplete) rollback_hint="$rollback_hint, run on this repair VM: the copy on the guest disk is incomplete, so Rollback after this repair VM is deleted is not possible" ;;
        stale) rollback_hint="$rollback_hint, run on this repair VM: the manifest copy on the guest disk is out of date and must not be used" ;;
        none) rollback_hint="$rollback_hint, run on this repair VM: there is no copy on the guest disk" ;;
    esac
    [ "$(guest_copy_status)" = complete ] || Log-Warning "Keep this repair VM until the repair is confirmed. $rollback_hint."
    if [ "$ok" -ne 1 ]; then
        ERROR_TEXT="$ERROR_TEXT Every change made is in the manifest. $rollback_hint"
        Log-Error "$ERROR_TEXT"; emit_result; exit "$STATUS_ERROR"
    fi

    run_detector after
    AFTER_JSON="$DET_JSON"
    # READY alone does not cover a pending grub default; one that still disables a repaired driver is a failure.
    local pending="" risks_after
    risks_after=$(json_field riskIndicators "$AFTER_JSON")
    [[ ";$PLAN_CMDLINE" == *";mana;"* ]] && [[ "$risks_after" == *pending-boot-config-disables-mana\;* ]] && pending="${pending}mana "
    [[ ";$PLAN_CMDLINE" == *";hv_netvsc;"* ]] && [[ "$risks_after" == *pending-boot-config-disables-hv-netvsc\;* ]] && pending="${pending}hv_netvsc "
    if [ "$(json_field verdict "$AFTER_JSON")" = "READY" ] && [ -z "$pending" ]; then
        OUTCOME="Repaired"
        Log-Output "VERIFIED: after repair the verdict is READY. $rollback_hint"
        emit_result; exit "$STATUS_SUCCESS"
    fi
    OUTCOME="Failed"
    ERROR_TEXT="After repair the verdict is $(json_field verdict "$AFTER_JSON") ($(json_field problems "$AFTER_JSON")$(json_field unknowns "$AFTER_JSON")${pending:+ a pending grub default still disables $pending}). $rollback_hint"
    Log-Error "$ERROR_TEXT"; emit_result; exit "$STATUS_ERROR"
}

if [ "${MANA_FIX_SOURCE_ONLY:-0}" != "1" ]; then
    main "$@"
fi
