#!/bin/bash
#
# SPDX-License-Identifier: GPL-2.0-or-later
#
# Automate Windows golden-image creation for the storage error injection
# harnesses using AutoHCK (without modifying the AutoHCK checkout).
#
# Generates an AutoHCK --config override file and stages extra_software
# packages (virtio-win drivers + qemu-guest-agent, diskspd, fio, and
# optionally GetVioScsiTelemetry.ps1) so AutoHCK performs an unattended
# Windows installation with AutoReboot=0 and all guest tools preinstalled.
#
# Usage:
#   ./scripts/setup-windows-autohck.sh prepare-iso <in.iso> [out.iso]
#   ./scripts/setup-windows-autohck.sh config
#   ./scripts/setup-windows-autohck.sh build [--force] [--no-import]
#   ./scripts/setup-windows-autohck.sh import <client.qcow2> [--copy]
#   ./scripts/setup-windows-autohck.sh status

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
QEMU_SRC="${QEMU_SRC:-$(cd "${SCRIPT_DIR}/.." && pwd)}"
QEMU_BUILD="${QEMU_BUILD:-${QEMU_SRC}/build}"
QEMU_BIN="${QEMU_BUILD}/qemu-system-x86_64"
QEMU_IMG="${QEMU_BUILD}/qemu-img"

AUTOHCK_DIR="${AUTOHCK_DIR:-$HOME/projects/AutoHCK}"
VM_DIR="${VM_DIR:-$HOME/VirtualMachines/qemu/windows_inject}"
AUTOHCK_WORK_DIR="${AUTOHCK_WORK_DIR:-${VM_DIR}/autohck}"

ISO_DIR="${ISO_DIR:-${AUTOHCK_WORK_DIR}/iso}"
IMAGES_DIR="${IMAGES_DIR:-${AUTOHCK_WORK_DIR}/images}"
WORKSPACE_DIR="${WORKSPACE_DIR:-${AUTOHCK_WORK_DIR}/workspace}"
EXTRA_SW_STAGE="${AUTOHCK_WORK_DIR}/extra-software"
OVERRIDE_JSON="${AUTOHCK_WORK_DIR}/override.json"

EXTRA_SW_SRC="${SCRIPT_DIR}/autohck/extra-software"

PLATFORM="${PLATFORM:-Win2022x64}"
WIN_ISO="${WIN_ISO:-}"
WIN_IMAGE_NAME="${WIN_IMAGE_NAME:-Windows Server 2022 SERVERSTANDARDCORE}"
WIN_PRODUCT_KEY="${WIN_PRODUCT_KEY:-}"

VIRTIO_ISO="${VIRTIO_ISO:-${VM_DIR}/virtio-win.iso}"
TELEMETRY_SCRIPT="${TELEMETRY_SCRIPT:-$HOME/projects/kvm-guest-drivers-windows/Tools/debug/GetVioScsiTelemetry.ps1}"

OVMF_VARS_TEMPLATE="${OVMF_VARS_TEMPLATE:-/usr/share/edk2/ovmf/OVMF_VARS_4M.secboot.qcow2}"

# Optional AutoHCK driver injection during install
DRIVERS="${DRIVERS:-}"
DRIVER_PATH="${DRIVER_PATH:-}"

usage() {
    cat <<EOF
Usage: $0 <command> [options]

Commands:
  prepare-iso <in.iso> [out.iso]
      Patch a UEFI Windows installer ISO to use efisys_noprompt.bin (no
      "Press any key to boot from CD/DVD" prompt), as required by AutoHCK.
      Uses xorriso without requiring root or mount. Defaults to writing
      <ISO_DIR>/<basename>-noprompt.iso.

  config
      Stage the extra-software packages and generate AutoHCK's override.json
      under ${AUTOHCK_WORK_DIR} without launching AutoHCK.

  build [--force] [--no-import]
      Stage config, run AutoHCK unattended install (kit-less, client-only,
      with --no-reboot-after-bugcheck and all configured guest tools), and
      import the resulting CL1 image into ${VM_DIR} (unless --no-import).

  import <qcow2_path> [--copy]
      Wire an AutoHCK-built client .qcow2 into ${VM_DIR} as boot.qcow2
      (symlink by default, or copy with --copy), plus OVMF_VARS.qcow2 and
      an empty tpm/ directory if missing, so all fuzz-windows-inject-*.py
      harnesses can run against it directly.

  status
      Show host prerequisites, AutoHCK paths, staged config, and VM_DIR state.

Environment variables:
  AUTOHCK_DIR       Path to AutoHCK checkout (default: ${AUTOHCK_DIR})
  QEMU_BUILD        Path to QEMU build dir (default: ${QEMU_BUILD})
  VM_DIR            Target golden-image directory (default: ${VM_DIR})
  AUTOHCK_WORK_DIR  AutoHCK staging/images/workspace dir (default: ${AUTOHCK_WORK_DIR})
  PLATFORM          AutoHCK platform name (default: ${PLATFORM})
  WIN_ISO           Path to noprompt Windows installer ISO.  Defaults to the
                    staged SERVER_EVAL_x64FRE_en-us-noprompt.iso (Server 2022
                    eval, matching PLATFORM), else any staged *-noprompt.iso.
  WIN_IMAGE_NAME    Image name in install.wim (default: "${WIN_IMAGE_NAME}")
  WIN_PRODUCT_KEY   Optional Windows product key (default: empty)
  VIRTIO_ISO        Optional local virtio-win.iso; if present,
                    virtio-win-guest-tools.exe is extracted from it instead
                    of being downloaded by AutoHCK (default: ${VIRTIO_ISO})
  TELEMETRY_SCRIPT  Path to GetVioScsiTelemetry.ps1 on host
                    (default: ${TELEMETRY_SCRIPT})
  DRIVERS           Optional comma-separated AutoHCK driver names (-d)
  DRIVER_PATH       Optional host path to driver package (--driver-path)
EOF
    exit 1
}

require_cmd() {
    local cmd="$1"
    if ! command -v "${cmd}" >/dev/null 2>&1; then
        echo "Error: required command not found in PATH: ${cmd}" >&2
        return 1
    fi
}

platform_json_path() {
    echo "${AUTOHCK_DIR}/lib/engines/hcktest/platforms/${PLATFORM}.json"
}

resolve_platform_fields() {
    local pjson
    pjson="$(platform_json_path)"
    if [ ! -f "${pjson}" ]; then
        echo "Error: AutoHCK platform file not found: ${pjson}" >&2
        exit 1
    fi
    python3 - "${pjson}" <<'PY'
import json, sys
data = json.load(open(sys.argv[1]))
client_iso = data.get("client_iso", data.get("name", ""))
c1 = data.get("clients", {}).get("c1", {})
c1_image = c1.get("image", "")
print(client_iso)
print(c1_image)
PY
}

# Given an installer ISO path, return the path to a noprompt-patched copy:
# the ISO itself when already patched, else a staged <base>-noprompt.iso,
# created on the fly via prepare-iso when missing.
ensure_noprompt_iso() {
    local iso="$1"
    case "$(basename "${iso}")" in
        *-noprompt.iso) printf '%s\n' "${iso}"; return ;;
    esac
    local base out_iso
    base="$(basename "${iso}" .iso)"
    out_iso="${ISO_DIR}/${base}-noprompt.iso"
    if [ ! -f "${out_iso}" ]; then
        echo "Patching ${iso} to skip the El Torito boot prompt..."
        cmd_prepare_iso "${iso}" "${out_iso}"
    else
        echo "Unpatched ISO given; using staged ${out_iso} instead."
    fi
    printf '%s\n' "${out_iso}"
}

cmd_prepare_iso() {
    if [ $# -lt 1 ] || [ $# -gt 2 ]; then
        echo "Usage: $0 prepare-iso <in.iso> [out.iso]" >&2
        exit 1
    fi
    require_cmd xorriso

    local in_iso="$1"
    if [ ! -f "${in_iso}" ]; then
        echo "Error: input ISO not found: ${in_iso}" >&2
        exit 1
    fi

    local out_iso="${2:-}"
    if [ -z "${out_iso}" ]; then
        mkdir -p "${ISO_DIR}"
        local base
        base="$(basename "${in_iso}" .iso)"
        out_iso="${ISO_DIR}/${base}-noprompt.iso"
    else
        mkdir -p "$(dirname "${out_iso}")"
    fi

    local tmpdir
    tmpdir="$(mktemp -d "${TMPDIR:-/tmp}/win-iso-patch.XXXXXX")"
    trap 'chmod -R u+w "${tmpdir:-}" 2>/dev/null || true; rm -rf "${tmpdir:-}"' EXIT

    echo "Extracting ${in_iso} to ${tmpdir}..."
    xorriso -osirrox on -indev "${in_iso}" -extract / "${tmpdir}"
    chmod -R u+w "${tmpdir}"

    # ISOs larger than 4 GiB (e.g. Windows 11 24H2+) are UDF-only: the
    # ISO9660 bridge tree that xorriso reads holds just a README stub, so
    # the extraction above comes up nearly empty. bsdtar also picks the
    # ISO9660 bridge, but 7z reads the UDF filesystem; retry with it.
    if [ ! -f "${tmpdir}/efi/microsoft/boot/efisys_noprompt.bin" ]; then
        if ! command -v 7z >/dev/null 2>&1; then
            echo "Error: efi/microsoft/boot/efisys_noprompt.bin not found in ${in_iso}" >&2
            echo "(ISO9660 extraction came up empty and 7z, needed to read" >&2
            echo " UDF-only ISOs, is not installed; on Fedora: dnf install 7zip)" >&2
            exit 1
        fi
        echo "ISO9660 tree is a stub; re-extracting UDF filesystem with 7z..."
        rm -rf "${tmpdir}"
        mkdir "${tmpdir}"
        7z x -y -o"${tmpdir}" "${in_iso}" >/dev/null
        chmod -R u+w "${tmpdir}"
    fi

    if [ ! -f "${tmpdir}/efi/microsoft/boot/efisys_noprompt.bin" ]; then
        echo "Error: efi/microsoft/boot/efisys_noprompt.bin not found in ${in_iso}" >&2
        exit 1
    fi

    echo "Building UEFI noprompt ISO at ${out_iso}..."
    rm -f "${out_iso}"
    xorriso -as mkisofs \
        -iso-level 4 \
        -J -l -D -N \
        -joliet-long \
        -relaxed-filenames \
        -V "WINDOWS" \
        -b "boot/etfsboot.com" \
        -no-emul-boot \
        -boot-load-size 8 \
        -hide boot.catalog \
        -eltorito-alt-boot \
        -no-emul-boot \
        -e "efi/microsoft/boot/efisys_noprompt.bin" \
        -o "${out_iso}" \
        "${tmpdir}"

    echo ""
    echo "Patched ISO created: ${out_iso}"
    echo "Next step:"
    echo "  WIN_ISO=${out_iso} $0 build"
    trap - EXIT
    chmod -R u+w "${tmpdir}" 2>/dev/null || true
    rm -rf "${tmpdir}"
}

stage_config() {
    if [ ! -d "${AUTOHCK_DIR}" ]; then
        echo "Error: AutoHCK directory not found at ${AUTOHCK_DIR}" >&2
        exit 1
    fi
    if [ ! -d "${EXTRA_SW_SRC}" ]; then
        echo "Error: extra-software templates not found at ${EXTRA_SW_SRC}" >&2
        exit 1
    fi

    local pinfo client_iso_key c1_image
    pinfo="$(resolve_platform_fields)"
    client_iso_key="$(printf '%s\n' "${pinfo}" | sed -n '1p')"
    c1_image="$(printf '%s\n' "${pinfo}" | sed -n '2p')"

    mkdir -p "${ISO_DIR}" "${IMAGES_DIR}" "${WORKSPACE_DIR}" "${EXTRA_SW_STAGE}"

    # Refresh package definitions from repo while preserving any cached
    # downloaded binaries already present in EXTRA_SW_STAGE.
    local pkg_list=("virtio-win-guest-tools" "diskspd" "fio")
    for pkg in virtio-win-guest-tools diskspd fio vioscsi-telemetry; do
        mkdir -p "${EXTRA_SW_STAGE}/${pkg}"
        cp -f "${EXTRA_SW_SRC}/${pkg}/"* "${EXTRA_SW_STAGE}/${pkg}/"
    done

    # If a local virtio-win.iso exists and virtio-win-guest-tools.exe isn't
    # cached yet, extract it so AutoHCK doesn't need to re-download it.
    local gt_exe="${EXTRA_SW_STAGE}/virtio-win-guest-tools/virtio-win-guest-tools.exe"
    if [ ! -f "${gt_exe}" ] && [ -f "${VIRTIO_ISO}" ] && command -v xorriso >/dev/null 2>&1; then
        echo "Extracting virtio-win-guest-tools.exe from ${VIRTIO_ISO}..."
        xorriso -osirrox on -indev "${VIRTIO_ISO}" \
            -extract /virtio-win-guest-tools.exe "${gt_exe}" 2>/dev/null || \
            echo "Warning: could not extract virtio-win-guest-tools.exe; AutoHCK will download it."
        chmod u+w "${gt_exe}" 2>/dev/null || true
    fi

    # AutoHCK's downloader rejects https->http redirects (fedorapeople
    # issues one), so fetch virtio-win-guest-tools.exe with curl instead;
    # AutoHCK skips the download once the file is present.
    if [ ! -f "${gt_exe}" ]; then
        if command -v curl >/dev/null 2>&1; then
            echo "Downloading virtio-win-guest-tools.exe with curl..."
            curl -fL --retry 3 -o "${gt_exe}" \
                "https://fedorapeople.org/groups/virt/virtio-win/direct-downloads/stable-virtio/virtio-win-guest-tools.exe" \
                || echo "Warning: download failed; AutoHCK will try itself (and may fail on the redirect)."
        else
            echo "Warning: curl not found and no cached virtio-win-guest-tools.exe;" >&2
            echo "AutoHCK's own download may fail on the https->http redirect." >&2
            echo "Fetch it manually into ${gt_exe} or place virtio-win.iso at ${VIRTIO_ISO}." >&2
        fi
    fi

    # Stage GetVioScsiTelemetry.ps1 if available on the host.
    if [ -f "${TELEMETRY_SCRIPT}" ]; then
        cp -f "${TELEMETRY_SCRIPT}" "${EXTRA_SW_STAGE}/vioscsi-telemetry/GetVioScsiTelemetry.ps1"
        pkg_list+=("vioscsi-telemetry")
    else
        echo "Warning: telemetry script not found at ${TELEMETRY_SCRIPT}; skipping vioscsi-telemetry package."
    fi

    # Link WIN_ISO into ISO_DIR if provided outside ISO_DIR.
    local iso_filename=""
    if [ -n "${WIN_ISO}" ]; then
        if [ ! -f "${WIN_ISO}" ]; then
            echo "Error: WIN_ISO not found: ${WIN_ISO}" >&2
            exit 1
        fi
        iso_filename="$(basename "${WIN_ISO}")"
        local target_iso="${ISO_DIR}/${iso_filename}"
        if [ "$(realpath "${WIN_ISO}")" != "$(realpath -m "${target_iso}")" ]; then
            ln -sf "$(realpath "${WIN_ISO}")" "${target_iso}"
        fi
    else
        # No WIN_ISO given: prefer the Server 2022 eval ISO matching the
        # default PLATFORM, else pick a previously prepared noprompt ISO
        # from ISO_DIR by name (prepare-iso writes <orig basename>-noprompt.iso).
        local default_iso="${ISO_DIR}/SERVER_EVAL_x64FRE_en-us-noprompt.iso"
        if [ -f "${default_iso}" ]; then
            iso_filename="SERVER_EVAL_x64FRE_en-us-noprompt.iso"
        else
            iso_filename="$(find_staged_iso)"
        fi
        if [ -z "${iso_filename}" ]; then
            echo "Error: no noprompt installer ISO found in ${ISO_DIR}." >&2
            echo "Run '$0 prepare-iso <Win11.iso>' first, or set WIN_ISO." >&2
            exit 1
        fi
    fi

    # Build override.json cleanly via Python.
    python3 - "${OVERRIDE_JSON}" \
        "${ISO_DIR}" "${EXTRA_SW_STAGE}" "${WORKSPACE_DIR}" \
        "${QEMU_BIN}" "${QEMU_IMG}" "${IMAGES_DIR}" \
        "${PLATFORM}" "${client_iso_key}" "${iso_filename}" \
        "${WIN_IMAGE_NAME}" "${WIN_PRODUCT_KEY}" \
        "${pkg_list[@]}" <<'PY'
import json, sys

(
    out_path,
    iso_dir, extra_sw_dir, workspace_dir,
    qemu_bin, qemu_img, images_dir,
    platform, client_iso_key, iso_filename,
    win_image_name, win_product_key,
    *extra_sw_list,
) = sys.argv[1:]

override = {
    "config.json": {
        "iso_path": iso_dir,
        "extra_software": extra_sw_dir,
        "workspace_path": workspace_dir,
        "result_uploaders": [],
    },
    "lib/setupmanagers/qemuhck/qemu_machine.json": {
        "qemu_bin": qemu_bin,
        "qemu_img_bin": qemu_img,
        "images_path": images_dir,
    },
    "lib/engines/hckinstall/iso.json": {
        client_iso_key: {
            "path": iso_filename,
            "client": {
                "windows_image_names": win_image_name,
                "product_key": win_product_key,
            },
        }
    },
    f"lib/engines/hcktest/platforms/{platform}.json": {
        "kit": "",
        "extra_software": extra_sw_list,
    },
}

with open(out_path, "w") as f:
    json.dump(override, f, indent=2)
    f.write("\n")
PY

    echo "Staged AutoHCK configuration:"
    echo "  override.json:   ${OVERRIDE_JSON}"
    echo "  extra_software:  ${EXTRA_SW_STAGE} (${pkg_list[*]})"
    echo "  images_path:     ${IMAGES_DIR} (CL1 -> ${c1_image})"
    echo "  iso_path:        ${ISO_DIR} (${iso_filename})"
}

cmd_config() {
    stage_config
}

cmd_import() {
    local src_img=""
    local copy_mode=0

    while [ $# -gt 0 ]; do
        case "$1" in
            --copy) copy_mode=1 ;;
            -*) echo "Unknown option for import: $1" >&2; exit 1 ;;
            *)
                if [ -z "${src_img}" ]; then
                    src_img="$1"
                else
                    echo "Unexpected extra argument: $1" >&2
                    exit 1
                fi
                ;;
        esac
        shift
    done

    if [ -z "${src_img}" ]; then
        echo "Usage: $0 import <qcow2_path> [--copy]" >&2
        exit 1
    fi
    if [ ! -f "${src_img}" ]; then
        echo "Error: source image not found: ${src_img}" >&2
        exit 1
    fi

    mkdir -p "${VM_DIR}" "${VM_DIR}/tpm"

    local dst_boot="${VM_DIR}/boot.qcow2"
    if [ "${copy_mode}" -eq 1 ]; then
        echo "Copying ${src_img} -> ${dst_boot}..."
        cp -f "${src_img}" "${dst_boot}"
    else
        local abs_src
        abs_src="$(realpath "${src_img}")"
        echo "Linking ${dst_boot} -> ${abs_src}"
        ln -sfn "${abs_src}" "${dst_boot}"
    fi

    local dst_vars="${VM_DIR}/OVMF_VARS.qcow2"
    if [ ! -f "${dst_vars}" ]; then
        if [ -f "${OVMF_VARS_TEMPLATE}" ]; then
            echo "Copying UEFI NVRAM template -> ${dst_vars}"
            cp "${OVMF_VARS_TEMPLATE}" "${dst_vars}"
        else
            echo "Warning: OVMF_VARS template not found at ${OVMF_VARS_TEMPLATE}"
        fi
    fi

    echo "Golden image ready in ${VM_DIR}."
    echo "You can now run any fuzz-windows-inject-*.py harness against it."
}

# Latest prepared noprompt ISO in ISO_DIR, or empty if none.
find_staged_iso() {
    find "${ISO_DIR}" -maxdepth 1 -name '*-noprompt.iso' -printf '%f\n' 2>/dev/null | sort | tail -1 || true
}

cmd_build() {
    local force_flag=()
    local do_import=1

    while [ $# -gt 0 ]; do
        case "$1" in
            --force|-f) force_flag=("--force") ;;
            --no-import) do_import=0 ;;
            *) echo "Unknown option for build: $1" >&2; exit 1 ;;
        esac
        shift
    done

    if [ -z "${WIN_ISO}" ]; then
        local default_iso="${ISO_DIR}/SERVER_EVAL_x64FRE_en-us-noprompt.iso"
        if [ -f "${default_iso}" ]; then
            WIN_ISO="${default_iso}"
        else
            WIN_ISO="$(find_staged_iso)"
        fi
        if [ -z "${WIN_ISO}" ]; then
            # No patched ISO staged: try to find the original Server 2022
            # eval ISO and patch it on the fly.
            local src_iso
            for src_iso in "${ISO_DIR}/SERVER_EVAL_x64FRE_en-us.iso" \
                           "${HOME}/Downloads/SERVER_EVAL_x64FRE_en-us.iso"; do
                if [ -f "${src_iso}" ]; then
                    echo "No patched installer ISO staged; patching ${src_iso}..."
                    cmd_prepare_iso "${src_iso}"
                    WIN_ISO="${ISO_DIR}/$(basename "${src_iso}" .iso)-noprompt.iso"
                    break
                fi
            done
        fi
        if [ -z "${WIN_ISO}" ]; then
            echo "Error: no UEFI noprompt Windows installer ISO found in ${ISO_DIR}." >&2
            echo "Run '$0 prepare-iso /path/to/Win11.iso' first, or set WIN_ISO." >&2
            exit 1
        fi
        [ -f "${WIN_ISO}" ] || WIN_ISO="${ISO_DIR}/${WIN_ISO}"
        echo "Using installer ISO: ${WIN_ISO}"
    else
        # Explicit WIN_ISO: patch it first when it is not already noprompt.
        WIN_ISO="$(ensure_noprompt_iso "${WIN_ISO}")"
    fi

    local missing=0
    for cmd in ruby bundle swtpm swtpm_setup xorriso; do
        require_cmd "${cmd}" || missing=1
    done
    if [ ! -x "${QEMU_BIN}" ]; then
        echo "Error: QEMU binary not found at ${QEMU_BIN}" >&2
        missing=1
    fi
    if [ ! -x "${QEMU_IMG}" ]; then
        echo "Error: qemu-img not found at ${QEMU_IMG}" >&2
        missing=1
    fi
    if [ "${missing}" -ne 0 ]; then
        exit 1
    fi

    stage_config

    local pinfo c1_image
    pinfo="$(resolve_platform_fields)"
    c1_image="$(printf '%s\n' "${pinfo}" | sed -n '2p')"

    local ahck_args=(
        --config "${OVERRIDE_JSON}"
        install
        -p "${PLATFORM}"
        --no-reboot-after-bugcheck
    )
    if [ "${#force_flag[@]}" -gt 0 ]; then
        ahck_args+=("${force_flag[@]}")
    fi
    if [ -n "${DRIVERS}" ]; then
        ahck_args+=(-d "${DRIVERS}")
    fi
    if [ -n "${DRIVER_PATH}" ]; then
        ahck_args+=(--driver-path "${DRIVER_PATH}")
    fi

    echo ""
    echo "Running AutoHCK unattended install in ${AUTOHCK_DIR}:"
    echo "  bundle exec bin/auto_hck ${ahck_args[*]}"
    echo ""
    (
        cd "${AUTOHCK_DIR}"
        bundle exec bin/auto_hck "${ahck_args[@]}"
    )

    local built_img="${IMAGES_DIR}/${c1_image}"
    if [ ! -f "${built_img}" ]; then
        echo "Error: expected client image not found after install: ${built_img}" >&2
        exit 1
    fi

    echo ""
    echo "AutoHCK client image built: ${built_img}"
    if [ "${do_import}" -eq 1 ]; then
        cmd_import "${built_img}"
    else
        echo "Skipping import (--no-import). To run harnesses directly:"
        echo "  BOOT_DISK=${built_img} ./scripts/fuzz-windows-inject-tail-latency.py ..."
    fi
}

cmd_status() {
    echo "AutoHCK Integration Status"
    echo "=========================="
    echo "  QEMU_BUILD:       ${QEMU_BUILD} ($( [ -x "${QEMU_BIN}" ] && echo 'ok' || echo 'MISSING qemu-system-x86_64' ))"
    echo "  AUTOHCK_DIR:      ${AUTOHCK_DIR} ($( [ -d "${AUTOHCK_DIR}" ] && echo 'ok' || echo 'MISSING' ))"
    echo "  PLATFORM:         ${PLATFORM} ($( [ -f "$(platform_json_path)" ] && echo 'ok' || echo 'MISSING' ))"
    echo "  AUTOHCK_WORK_DIR: ${AUTOHCK_WORK_DIR}"
    echo "  VM_DIR:           ${VM_DIR}"
    echo "  VIRTIO_ISO:       ${VIRTIO_ISO} ($( [ -f "${VIRTIO_ISO}" ] && echo 'present' || echo 'not found; will download' ))"
    echo "  TELEMETRY_SCRIPT: ${TELEMETRY_SCRIPT} ($( [ -f "${TELEMETRY_SCRIPT}" ] && echo 'present' || echo 'not found' ))"
    echo ""
    echo "Host tools:"
    for cmd in ruby bundle xorriso swtpm swtpm_setup; do
        if command -v "${cmd}" >/dev/null 2>&1; then
            printf "  %-14s %s\n" "${cmd}:" "$(command -v "${cmd}")"
        else
            printf "  %-14s %s\n" "${cmd}:" "MISSING"
        fi
    done
    echo ""
    echo "Staged files:"
    echo "  override.json: $( [ -f "${OVERRIDE_JSON}" ] && echo "${OVERRIDE_JSON}" || echo 'not generated yet' )"
    if [ -d "${IMAGES_DIR}" ]; then
        echo "  AutoHCK images in ${IMAGES_DIR}:"
        ls -lh "${IMAGES_DIR}"/*.qcow2 2>/dev/null | sed 's/^/    /' || echo "    (none)"
    fi
    echo ""
    echo "VM_DIR golden image:"
    if [ -L "${VM_DIR}/boot.qcow2" ]; then
        echo "  boot.qcow2: symlink -> $(readlink -f "${VM_DIR}/boot.qcow2")"
    elif [ -f "${VM_DIR}/boot.qcow2" ]; then
        echo "  boot.qcow2: regular file ($(du -h "${VM_DIR}/boot.qcow2" | cut -f1))"
    else
        echo "  boot.qcow2: MISSING"
    fi
    echo "  OVMF_VARS:  $( [ -f "${VM_DIR}/OVMF_VARS.qcow2" ] && echo 'present' || echo 'missing (harnesses will fall back to template)' )"
    echo "  tpm/:       $( [ -d "${VM_DIR}/tpm" ] && echo 'present' || echo 'missing (harnesses will init fresh TPM)' )"
}

if [ $# -lt 1 ]; then
    usage
fi

cmd="$1"
shift

case "${cmd}" in
    prepare-iso) cmd_prepare_iso "$@" ;;
    config)      cmd_config "$@" ;;
    build|install) cmd_build "$@" ;;
    import)      cmd_import "$@" ;;
    status)      cmd_status "$@" ;;
    *)           usage ;;
esac
