//! ABANTO-KERNEL v8.0 Cargo xtask Build & Hybrid Disk Image Synthesizer
//!
//! Invoked via:
//!   cargo xtask build --release [--only-kernel] [--only-os] [--only-gui]
//!   cargo xtask run
//!   cargo xtask kani
//!
//! Compiles the independent crates (`abanto-kernel.akb`, `abanto-os.aos`, `asutra-gui.aui`,
//! `abantofs.adm`, `abantofs_v25.adm`, `abanto-bios-boot`, and `abanto-uefi-boot`) and
//! constructs a 192 MiB dual-GPT hybrid bootable raw disk image `build/abanto.img`:
//! - GPT Partition 1 (`ABANTO-ESP`, FAT32): LBA 2048..=133119 (64 MiB)
//! - GPT Partition 2 (`ABANTO-AFS24`, AbantoFS v24): LBA 133120..=393182 (~127 MiB)
//! compatible with both QEMU `-machine pc -vga std` and real x86_64 UEFI hardware.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, exit};

const SECTOR_SIZE: usize = 512;
const DISK_SIZE_BYTES: usize = 192 * 1024 * 1024; // 192 MiB
const TOTAL_SECTORS: usize = DISK_SIZE_BYTES / SECTOR_SIZE; // 393,216
const BACKUP_GPT_SECTORS: usize = 33;

const ESP_START_LBA: usize = 2048;
const ESP_SECTORS: usize = 131_072; // 64 MiB
const ESP_END_LBA: usize = ESP_START_LBA + ESP_SECTORS - 1; // 133,119

const AFS24_PART_START_LBA: usize = ESP_END_LBA + 1; // 133,120
const AFS24_PART_END_LBA: usize = TOTAL_SECTORS - BACKUP_GPT_SECTORS - 1; // 393,182
const AFS24_PART_SECTORS: usize = AFS24_PART_END_LBA - AFS24_PART_START_LBA + 1; // 260,063

const FAT_RESERVED_SECTORS: usize = 32;
const FAT_NUM_FATS: usize = 2;
const FAT_SECTORS_PER_FAT: usize = 1024;
const FAT_SECTORS_PER_CLUSTER: usize = 8; // 4096 B clusters -> ~16,124 clusters
const FAT_DATA_REL_SECTOR: usize = FAT_RESERVED_SECTORS + FAT_NUM_FATS * FAT_SECTORS_PER_FAT; // 2080
const FAT_DATA_START_LBA: usize = ESP_START_LBA + FAT_DATA_REL_SECTOR; // 4128

const MANIFEST_LBA: usize = 34;
const STAGE2_LBA: usize = 35;
const MANIFEST_MAGIC: u64 = 0x5446_4E4D_544E_4241; // "ABANTMFT"

const AFS_V24_MAGIC_SUPERBLOCK: u32 = 0xAF24_0001;
const AFS_V24_MAGIC_ULTIMA: u32 = 0xCE24_0000;
const AFS_V24_FORMAT_VERSION: u16 = 0x2400;
const AFS_V24_ETERNITY_HORIZON: u32 = 2426;
const AFS_V24_DB_START_LBA: u64 = 24_576;
const AFS_V24_DATA_START_LBA: u64 = 32_768;
const SUPERBLOCK_MIRROR_LBAS: [u64; 3] = [0, 16_384, 32_766];
const DESCRIPTOR_MIRROR_LBAS: [u64; 3] = [32_000, 32_001, 32_767];
const VFS_ROOT_MAGIC: u32 = 0x5646_5324; // "VFS$"
const VFS_DIR_PAGE_MAGIC: u32 = 0x5644_5031; // "VDP1"
const VFS_SNAP_PAGE_MAGIC: u32 = 0x5653_5031; // "VSP1"
const DB_ROOT_MAGIC: u32 = 0x444D_4532; // "DME2"
const DB_DIR_PAGE_MAGIC: u32 = 0x4442_4450; // "DBDP"
const ADM_ID_ABANTOFS: u16 = 200;
const AFS24_PCI_VENDOR: u16 = 0xFFFF;
const AFS24_PCI_DEVICE: u16 = 0xAF24;
const ADM_ID_ATA_AHCI: u16 = 210;
const ADM_ID_ACPI_POWER: u16 = 211;
const ADM_ID_NETSTACK: u16 = 212;
const ADM_ID_PS2_MOUSE: u16 = 213;
const ADM_ID_USB_XHCI_HID: u16 = 214;
const ADM_ID_HYBRID_INPUT: u16 = 215;
const ADM_ID_ASUTRA_GPU: u16 = 217;
const AEP_ID_CHROME: u16 = 203;
const AEP_ID_KEYBOARD: u16 = 204;

struct BuildOptions {
    release: bool,
    only_kernel: bool,
    only_os: bool,
    only_gui: bool,
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    let subcmd = args.first().map(|s| s.as_str()).unwrap_or("build");

    let root = workspace_root();

    match subcmd {
        "build" => {
            let opts = parse_build_opts(&args[1..]);
            run_build(&root, &opts);
        }
        "run" => {
            let opts = parse_build_opts(&args[1..]);
            run_build(&root, &opts);
            run_qemu(&root);
        }
        "kani" => {
            run_kani(&root);
        }
        "pack" => {
            if args.len() != 4 {
                eprintln!("[xtask] Usage: cargo xtask pack <input_elf> <output_bin> <kernel|os|gui>");
                exit(1);
            }
            let (magic, mtype, base_va) = match args[3].as_str() {
                "kernel" => (MAGIC_AKB8, MODULE_TYPE_KERNEL, ABANTO_KERNEL_BASE_VA),
                "os" => (MAGIC_AOS8, MODULE_TYPE_OS, ABANTO_OS_BASE_VA),
                "gui" => (MAGIC_AUI8, MODULE_TYPE_GUI, ASUTRA_GUI_BASE_VA),
                other => {
                    eprintln!("[xtask] Unknown module kind: {other}");
                    exit(1);
                }
            };
            pack_abanto_file(Path::new(&args[1]), Path::new(&args[2]), magic, mtype, base_va);
        }
        "pack-adm" => {
            if args.len() != 6 {
                eprintln!("[xtask] Usage: cargo xtask pack-adm <input_elf> <output_adm> <module_id> <vid_hex> <did_hex>");
                exit(1);
            }
            let mod_id = args[3].parse::<u16>().unwrap_or(101);
            let vid = u16::from_str_radix(args[4].trim_start_matches("0x"), 16).unwrap_or(0x8086);
            let did = u16::from_str_radix(args[5].trim_start_matches("0x"), 16).unwrap_or(0x2668);
            pack_adm_file(Path::new(&args[1]), Path::new(&args[2]), mod_id, vid, did);
        }
        "pack-aep" => {
            if args.len() != 5 {
                eprintln!("[xtask] Usage: cargo xtask pack-aep <input_elf> <output_aep> <app_id> <app_rev>");
                exit(1);
            }
            let app_id = args[3].parse::<u16>().unwrap_or(201);
            let app_rev = args[4].parse::<u16>().unwrap_or(1);
            pack_aep_file(Path::new(&args[1]), Path::new(&args[2]), app_id, app_rev, 1);
        }
        "format-afs24" => {
            if args.len() < 4 {
                eprintln!("[xtask] Usage: cargo xtask format-afs24 <img_path> <part_start_lba> <part_sectors> [vfs_path=host_file ...]");
                exit(1);
            }
            let img_path = Path::new(&args[1]);
            let part_start = args[2].parse::<usize>().expect("part_start_lba");
            let part_sectors = args[3].parse::<usize>().expect("part_sectors");
            let mut disk = fs::read(img_path).expect("read disk image");
            let mut files_owned: Vec<(String, Vec<u8>)> = Vec::new();
            for spec in &args[4..] {
                if let Some((vfs_path, host_path)) = spec.split_once('=') {
                    let bytes = fs::read(host_path).unwrap_or_else(|e| {
                        eprintln!("[xtask] Failed to read {host_path}: {e}");
                        exit(1);
                    });
                    files_owned.push((vfs_path.to_string(), bytes));
                }
            }
            let refs: Vec<(&str, &[u8])> = files_owned.iter().map(|(p, b)| (p.as_str(), b.as_slice())).collect();
            format_afs24_partition(&mut disk, part_start, part_sectors, &refs);
            fs::write(img_path, &disk).expect("write disk image");
            println!("[xtask] Formatted GPT Partition 2 (ABANTO-AFS24) at LBA {part_start} ({part_sectors} sectors, {} files)", refs.len());
        }
        "-h" | "--help" | "help" => {
            print_usage();
        }
        other => {
            eprintln!("[xtask] Unknown subcommand: {other}");
            print_usage();
            exit(1);
        }
    }
}

const ABANTO_BIN_VERSION: u16 = 0x0800;
const MAGIC_AKB8: [u8; 4] = *b"AKB8";
const MAGIC_AOS8: [u8; 4] = *b"AOS8";
const MAGIC_AUI8: [u8; 4] = *b"AUI8";
const MAGIC_ADM8: [u8; 4] = *b"ADM8";
const MAGIC_AEP8: [u8; 4] = *b"AEP8";
const MODULE_TYPE_KERNEL: u16 = 1;
const MODULE_TYPE_OS: u16 = 2;
const MODULE_TYPE_GUI: u16 = 3;
const ABANTO_KERNEL_BASE_VA: u64 = 0xFFFF_FFFF_8000_0000;
const ABANTO_OS_BASE_VA: u64 = 0x0000_0000_0040_0000;
const ASUTRA_GUI_BASE_VA: u64 = 0x0000_0000_0080_0000;
const ADM_MODULE_BASE_VA: u64 = 0x0000_0000_0200_0000;
const AEP_APP_BASE_VA: u64 = 0x0000_0000_0300_0000;

fn print_usage() {
    println!(
        "ABANTO-KERNEL v8.0 xtask Builder\n\
         Usage:\n\
           cargo xtask build --release [--only-kernel] [--only-os] [--only-gui]\n\
           cargo xtask run   [--release]\n\
           cargo xtask kani\n"
    );
}

fn parse_build_opts(args: &[String]) -> BuildOptions {
    let mut opts = BuildOptions {
        release: true,
        only_kernel: false,
        only_os: false,
        only_gui: false,
    };
    for a in args {
        match a.as_str() {
            "--release" => opts.release = true,
            "--debug" => opts.release = false,
            "--only-kernel" => opts.only_kernel = true,
            "--only-os" => opts.only_os = true,
            "--only-gui" => opts.only_gui = true,
            _ => {
                eprintln!("[xtask] Unknown flag: {a}");
                exit(1);
            }
        }
    }
    opts
}

fn workspace_root() -> PathBuf {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    manifest_dir.parent().unwrap_or(&manifest_dir).to_path_buf()
}

fn cargo_build_crate(
    root: &Path,
    pkg: &str,
    target: &str,
    release: bool,
    rustflags: &str,
) -> PathBuf {
    cargo_build_crate_features(root, pkg, target, release, rustflags, None)
}

fn cargo_build_crate_features(
    root: &Path,
    pkg: &str,
    target: &str,
    release: bool,
    rustflags: &str,
    features: Option<&str>,
) -> PathBuf {
    let profile_dir = if release { "release" } else { "debug" };
    println!("[xtask] Compiling {pkg} ({target}, {profile_dir})...");

    let mut cmd = Command::new("cargo");
    cmd.current_dir(root)
        .arg("build")
        .arg("-p")
        .arg(pkg)
        .arg("--target")
        .arg(target)
        .arg("-Z")
        .arg("build-std=core,compiler_builtins")
        .arg("-Z")
        .arg("build-std-features=compiler-builtins-mem");

    if release {
        cmd.arg("--release");
    }
    if let Some(feat) = features {
        cmd.arg("--features").arg(feat);
    }
    if !rustflags.is_empty() {
        cmd.env("RUSTFLAGS", rustflags);
    }

    let status = cmd.status().unwrap_or_else(|e| {
        eprintln!("[xtask] Failed to spawn cargo for {pkg}: {e}");
        exit(1);
    });
    if !status.success() {
        eprintln!("[xtask] Cargo build failed for {pkg}");
        exit(1);
    }

    let bin_name = if target == "x86_64-unknown-uefi" {
        format!("{pkg}.efi")
    } else {
        pkg.to_string()
    };
    root.join("target").join(target).join(profile_dir).join(bin_name)
}

fn run_build(root: &Path, opts: &BuildOptions) {
    let build_dir = root.join("build");
    fs::create_dir_all(&build_dir).expect("create build/");

    let incremental = opts.only_kernel || opts.only_os || opts.only_gui;
    let build_kernel = !incremental || opts.only_kernel || !build_dir.join("abanto-kernel.akb").exists();
    let build_os = !incremental || opts.only_os || !build_dir.join("abanto-os.aos").exists();
    let build_gui = !incremental || opts.only_gui || !build_dir.join("asutra-gui.aui").exists();
    let build_bios = !incremental || !build_dir.join("abanto-bios-boot.elf").exists();
    let build_uefi = !incremental || !build_dir.join("BOOTX64.EFI").exists();

    if build_os {
        let ld = root.join("crates/abanto-os/user-os.ld");
        let flags = format!(
            "-C link-arg=-T{} -C relocation-model=static -C code-model=small",
            ld.display()
        );
        let src = cargo_build_crate(root, "abanto-os", "x86_64-unknown-none", opts.release, &flags);
        pack_abanto_file(
            &src,
            &build_dir.join("abanto-os.aos"),
            MAGIC_AOS8,
            MODULE_TYPE_OS,
            ABANTO_OS_BASE_VA,
        );
    }

    if build_gui {
        let ld = root.join("crates/asutra-gui/user-gui.ld");
        let flags = format!(
            "-C link-arg=-T{} -C relocation-model=static -C code-model=small",
            ld.display()
        );
        let src = cargo_build_crate(root, "asutra-gui", "x86_64-unknown-none", opts.release, &flags);
        pack_abanto_file(
            &src,
            &build_dir.join("asutra-gui.aui"),
            MAGIC_AUI8,
            MODULE_TYPE_GUI,
            ASUTRA_GUI_BASE_VA,
        );
    }

    if build_kernel {
        let ld = root.join("crates/abanto-kernel/kernel.ld");
        let flags = format!(
            "-C link-arg=-T{} -C relocation-model=static -C code-model=kernel -C no-redzone=yes -C target-feature=-mmx,-sse,-sse2,+soft-float",
            ld.display()
        );
        let src = cargo_build_crate(root, "abanto-kernel", "x86_64-unknown-none", opts.release, &flags);
        pack_abanto_file(
            &src,
            &build_dir.join("abanto-kernel.akb"),
            MAGIC_AKB8,
            MODULE_TYPE_KERNEL,
            ABANTO_KERNEL_BASE_VA,
        );
    }

    if build_bios {
        let ld = root.join("crates/abanto-bios-boot/bios.ld");
        let flags = format!(
            "-C link-arg=-T{} -C relocation-model=static -C code-model=small -C no-redzone=yes -C target-feature=-mmx,-sse,-sse2,+soft-float",
            ld.display()
        );
        let src = cargo_build_crate(root, "abanto-bios-boot", "x86_64-unknown-none", opts.release, &flags);
        fs::copy(&src, build_dir.join("abanto-bios-boot.elf")).expect("copy abanto-bios-boot.elf");
    }

    if build_uefi {
        let src = cargo_build_crate(root, "abanto-uefi-boot", "x86_64-unknown-uefi", opts.release, "");
        fs::copy(&src, build_dir.join("BOOTX64.EFI")).expect("copy BOOTX64.EFI");
    }

    if !incremental || !build_dir.join("audio.adm").exists() || !build_dir.join("audio_v2.adm").exists() {
        let adm_ld = root.join("crates/sample-audio-driver/driver-adm.ld");
        let adm_flags = format!(
            "-C link-arg=-T{} -C relocation-model=static -C code-model=small",
            adm_ld.display()
        );
        let v1_elf = cargo_build_crate_features(
            root,
            "sample-audio-driver",
            "x86_64-unknown-none",
            opts.release,
            &adm_flags,
            None,
        );
        pack_adm_file(&v1_elf, &build_dir.join("audio.adm"), 101, 0x8086, 0x2668);

        let v2_elf = cargo_build_crate_features(
            root,
            "sample-audio-driver",
            "x86_64-unknown-none",
            opts.release,
            &adm_flags,
            Some("v2"),
        );
        pack_adm_file(&v2_elf, &build_dir.join("audio_v2.adm"), 101, 0x8086, 0x2668);
    }

    if !incremental || !build_dir.join("videoplayer.aep").exists() || !build_dir.join("firefox.aep").exists() {
        let vid_ld = root.join("crates/sample-videoplayer-app/app-aep.ld");
        let vid_flags = format!(
            "-C link-arg=-T{} -C relocation-model=static -C code-model=small",
            vid_ld.display()
        );
        let vid_elf = cargo_build_crate(root, "sample-videoplayer-app", "x86_64-unknown-none", opts.release, &vid_flags);
        pack_aep_file(&vid_elf, &build_dir.join("videoplayer.aep"), 201, 1, 1);

        let ff_ld = root.join("crates/sample-firefox-app/app-aep.ld");
        let ff_flags = format!(
            "-C link-arg=-T{} -C relocation-model=static -C code-model=small",
            ff_ld.display()
        );
        let ff_elf = cargo_build_crate(root, "sample-firefox-app", "x86_64-unknown-none", opts.release, &ff_flags);
        pack_aep_file(&ff_elf, &build_dir.join("firefox.aep"), 202, 1, 1);
    }

    if !incremental || !build_dir.join("abantofs.adm").exists() || !build_dir.join("abantofs_v25.adm").exists() {
        let afs_ld = root.join("crates/abantofs-v24/driver-adm.ld");
        let afs_flags = format!(
            "-C link-arg=-T{} -C relocation-model=static -C code-model=small",
            afs_ld.display()
        );
        let afs_v1_elf = cargo_build_crate_features(
            root,
            "abantofs-v24",
            "x86_64-unknown-none",
            opts.release,
            &afs_flags,
            None,
        );
        pack_adm_file(
            &afs_v1_elf,
            &build_dir.join("abantofs.adm"),
            ADM_ID_ABANTOFS,
            AFS24_PCI_VENDOR,
            AFS24_PCI_DEVICE,
        );

        let afs_v2_elf = cargo_build_crate_features(
            root,
            "abantofs-v24",
            "x86_64-unknown-none",
            opts.release,
            &afs_flags,
            Some("v2"),
        );
        pack_adm_file(
            &afs_v2_elf,
            &build_dir.join("abantofs_v25.adm"),
            ADM_ID_ABANTOFS,
            AFS24_PCI_VENDOR,
            AFS24_PCI_DEVICE,
        );
    }

    if !incremental || !build_dir.join("ata_ahci.adm").exists() {
        let ata_ld = root.join("crates/driver-ata-ahci/driver-adm.ld");
        let ata_flags = format!(
            "-C link-arg=-T{} -C relocation-model=static -C code-model=small",
            ata_ld.display()
        );
        let ata_elf = cargo_build_crate(
            root,
            "driver-ata-ahci",
            "x86_64-unknown-none",
            opts.release,
            &ata_flags,
        );
        pack_adm_file(
            &ata_elf,
            &build_dir.join("ata_ahci.adm"),
            ADM_ID_ATA_AHCI,
            0x8086,
            0x7010,
        );
    }

    if !incremental || !build_dir.join("acpi_power.adm").exists() {
        let pwr_ld = root.join("crates/driver-acpi-power/driver-adm.ld");
        let pwr_flags = format!(
            "-C link-arg=-T{} -C relocation-model=static -C code-model=small",
            pwr_ld.display()
        );
        let pwr_elf = cargo_build_crate(
            root,
            "driver-acpi-power",
            "x86_64-unknown-none",
            opts.release,
            &pwr_flags,
        );
        pack_adm_file(
            &pwr_elf,
            &build_dir.join("acpi_power.adm"),
            ADM_ID_ACPI_POWER,
            0x8086,
            0x7113,
        );
    }

    if !incremental || !build_dir.join("netstack.adm").exists() {
        let net_ld = root.join("crates/driver-netstack/driver-adm.ld");
        let net_flags = format!(
            "-C link-arg=-T{} -C relocation-model=static -C code-model=small",
            net_ld.display()
        );
        let net_elf = cargo_build_crate(
            root,
            "driver-netstack",
            "x86_64-unknown-none",
            opts.release,
            &net_flags,
        );
        pack_adm_file(
            &net_elf,
            &build_dir.join("netstack.adm"),
            ADM_ID_NETSTACK,
            0x8086,
            0x10D3,
        );
    }

    if !incremental || !build_dir.join("ps2_mouse.adm").exists() {
        let ps2_ld = root.join("crates/driver-ps2-mouse/driver-adm.ld");
        let ps2_flags = format!(
            "-C link-arg=-T{} -C relocation-model=static -C code-model=small",
            ps2_ld.display()
        );
        let ps2_elf = cargo_build_crate(
            root,
            "driver-ps2-mouse",
            "x86_64-unknown-none",
            opts.release,
            &ps2_flags,
        );
        pack_adm_file(
            &ps2_elf,
            &build_dir.join("ps2_mouse.adm"),
            ADM_ID_PS2_MOUSE,
            0xFFFF,
            0x0001,
        );
    }

    if !incremental || !build_dir.join("usb_xhci_hid.adm").exists() {
        let hid_ld = root.join("crates/driver-usb-hid/driver-adm.ld");
        let hid_flags = format!(
            "-C link-arg=-T{} -C relocation-model=static -C code-model=small",
            hid_ld.display()
        );
        let hid_elf = cargo_build_crate(
            root,
            "driver-usb-hid",
            "x86_64-unknown-none",
            opts.release,
            &hid_flags,
        );
        pack_adm_file(
            &hid_elf,
            &build_dir.join("usb_xhci_hid.adm"),
            ADM_ID_USB_XHCI_HID,
            0x1B36,
            0x000D,
        );
    }

    if !incremental || !build_dir.join("hybrid_input.adm").exists() {
        let hi_ld = root.join("crates/driver-hybrid-input/driver-adm.ld");
        let hi_flags = format!(
            "-C link-arg=-T{} -C relocation-model=static -C code-model=small",
            hi_ld.display()
        );
        let hi_elf = cargo_build_crate(
            root,
            "driver-hybrid-input",
            "x86_64-unknown-none",
            opts.release,
            &hi_flags,
        );
        pack_adm_file(
            &hi_elf,
            &build_dir.join("hybrid_input.adm"),
            ADM_ID_HYBRID_INPUT,
            0xFFFF,
            0x0002,
        );
    }

    if !incremental || !build_dir.join("asutra_gpu.adm").exists() {
        let gpu_ld = root.join("crates/driver-asutra-gpu/driver-adm.ld");
        let gpu_flags = format!(
            "-C link-arg=-T{} -C relocation-model=static -C code-model=small",
            gpu_ld.display()
        );
        let gpu_elf = cargo_build_crate(
            root,
            "driver-asutra-gpu",
            "x86_64-unknown-none",
            opts.release,
            &gpu_flags,
        );
        pack_adm_file(
            &gpu_elf,
            &build_dir.join("asutra_gpu.adm"),
            ADM_ID_ASUTRA_GPU,
            0x1AF4,
            0x1050,
        );
    }

    if !incremental || !build_dir.join("chrome.aep").exists() {
        let chr_ld = root.join("crates/app-chrome/app-aep.ld");
        let chr_flags = format!(
            "-C link-arg=-T{} -C relocation-model=static -C code-model=small",
            chr_ld.display()
        );
        let chr_elf = cargo_build_crate(
            root,
            "app-chrome",
            "x86_64-unknown-none",
            opts.release,
            &chr_flags,
        );
        pack_aep_file(
            &chr_elf,
            &build_dir.join("chrome.aep"),
            AEP_ID_CHROME,
            1,
            1,
        );
    }

    if !incremental || !build_dir.join("keyboard.aep").exists() {
        let kb_ld = root.join("crates/app-keyboard/app-aep.ld");
        let kb_flags = format!(
            "-C link-arg=-T{} -C relocation-model=static -C code-model=small",
            kb_ld.display()
        );
        let kb_elf = cargo_build_crate(
            root,
            "app-keyboard",
            "x86_64-unknown-none",
            opts.release,
            &kb_flags,
        );
        pack_aep_file(
            &kb_elf,
            &build_dir.join("keyboard.aep"),
            AEP_ID_KEYBOARD,
            1,
            1,
        );
    }

    let kernel_bytes = fs::read(build_dir.join("abanto-kernel.akb")).expect("read abanto-kernel.akb");
    let os_bytes = fs::read(build_dir.join("abanto-os.aos")).expect("read abanto-os.aos");
    let gui_bytes = fs::read(build_dir.join("asutra-gui.aui")).expect("read asutra-gui.aui");
    let adm_v1_bytes = fs::read(build_dir.join("audio.adm")).expect("read audio.adm");
    let adm_v2_bytes = fs::read(build_dir.join("audio_v2.adm")).expect("read audio_v2.adm");
    let aep_video_bytes = fs::read(build_dir.join("videoplayer.aep")).expect("read videoplayer.aep");
    let aep_firefox_bytes = fs::read(build_dir.join("firefox.aep")).expect("read firefox.aep");
    let adm_abantofs_bytes = fs::read(build_dir.join("abantofs.adm")).expect("read abantofs.adm");
    let adm_abantofs_v25_bytes = fs::read(build_dir.join("abantofs_v25.adm")).expect("read abantofs_v25.adm");
    let adm_ata_ahci_bytes = fs::read(build_dir.join("ata_ahci.adm")).expect("read ata_ahci.adm");
    let adm_acpi_power_bytes = fs::read(build_dir.join("acpi_power.adm")).expect("read acpi_power.adm");
    let adm_netstack_bytes = fs::read(build_dir.join("netstack.adm")).expect("read netstack.adm");
    let adm_ps2_mouse_bytes = fs::read(build_dir.join("ps2_mouse.adm")).expect("read ps2_mouse.adm");
    let adm_usb_hid_bytes = fs::read(build_dir.join("usb_xhci_hid.adm")).expect("read usb_xhci_hid.adm");
    let adm_hybrid_input_bytes = fs::read(build_dir.join("hybrid_input.adm")).expect("read hybrid_input.adm");
    let adm_asutra_gpu_bytes = fs::read(build_dir.join("asutra_gpu.adm")).expect("read asutra_gpu.adm");
    let aep_chrome_bytes = fs::read(build_dir.join("chrome.aep")).expect("read chrome.aep");
    let aep_keyboard_bytes = fs::read(build_dir.join("keyboard.aep")).expect("read keyboard.aep");
    let bios_elf = fs::read(build_dir.join("abanto-bios-boot.elf")).expect("read abanto-bios-boot.elf");
    let uefi_bytes = fs::read(build_dir.join("BOOTX64.EFI")).expect("read BOOTX64.EFI");
    let limine_conf = fs::read(root.join("limine.conf")).unwrap_or_default();

    let (mbr_code, stage2_bin) = extract_bios_segments(&bios_elf);
    let img_path = build_dir.join("abanto.img");

    assemble_hybrid_disk_image(
        &img_path,
        &mbr_code,
        &stage2_bin,
        &uefi_bytes,
        &limine_conf,
        &kernel_bytes,
        &os_bytes,
        &gui_bytes,
        &adm_v1_bytes,
        &adm_v2_bytes,
        &aep_video_bytes,
        &aep_firefox_bytes,
        &adm_abantofs_bytes,
        &adm_abantofs_v25_bytes,
        &adm_ata_ahci_bytes,
        &adm_acpi_power_bytes,
        &adm_netstack_bytes,
        &adm_ps2_mouse_bytes,
        &adm_usb_hid_bytes,
        &adm_hybrid_input_bytes,
        &adm_asutra_gpu_bytes,
        &aep_chrome_bytes,
        &aep_keyboard_bytes,
    );

    println!(
        "[xtask] Build complete (Custom 32-Byte ABANTO Formats + ADM8 Drivers + AEP8 Apps + Dual-GPT AFS24):\n  \
         - build/abanto-kernel.akb ({} bytes, magic=AKB8, fnv64={:#018x})\n  \
         - build/abanto-os.aos     ({} bytes, magic=AOS8, fnv64={:#018x})\n  \
         - build/asutra-gui.aui    ({} bytes, magic=AUI8, fnv64={:#018x})\n  \
         - build/abantofs.adm      ({} bytes, magic=ADM8, id=200, fnv64={:#018x})\n  \
         - build/abantofs_v25.adm  ({} bytes, magic=ADM8, id=200, fnv64={:#018x})\n  \
         - build/ata_ahci.adm      ({} bytes, magic=ADM8, id=210, fnv64={:#018x})\n  \
         - build/acpi_power.adm    ({} bytes, magic=ADM8, id=211, fnv64={:#018x})\n  \
         - build/netstack.adm      ({} bytes, magic=ADM8, id=212, fnv64={:#018x})\n  \
         - build/ps2_mouse.adm     ({} bytes, magic=ADM8, id=213, fnv64={:#018x})\n  \
         - build/usb_xhci_hid.adm  ({} bytes, magic=ADM8, id=214, fnv64={:#018x})\n  \
         - build/hybrid_input.adm  ({} bytes, magic=ADM8, id=215, fnv64={:#018x})\n  \
         - build/asutra_gpu.adm    ({} bytes, magic=ADM8, id=217, fnv64={:#018x})\n  \
         - build/audio.adm         ({} bytes, magic=ADM8, fnv64={:#018x})\n  \
         - build/audio_v2.adm      ({} bytes, magic=ADM8, fnv64={:#018x})\n  \
         - build/videoplayer.aep   ({} bytes, magic=AEP8, fnv64={:#018x})\n  \
         - build/firefox.aep       ({} bytes, magic=AEP8, fnv64={:#018x})\n  \
         - build/chrome.aep        ({} bytes, magic=AEP8, id=203, fnv64={:#018x})\n  \
         - build/keyboard.aep      ({} bytes, magic=AEP8, id=204, fnv64={:#018x})\n  \
         - build/BOOTX64.EFI       ({} bytes)\n  \
         - build/abanto.img        ({} MiB Dual-GPT: Part1=ABANTO-ESP FAT32, Part2=ABANTO-AFS24)",
        kernel_bytes.len(),
        read_u64_le(&kernel_bytes, 24),
        os_bytes.len(),
        read_u64_le(&os_bytes, 24),
        gui_bytes.len(),
        read_u64_le(&gui_bytes, 24),
        adm_abantofs_bytes.len(),
        read_u64_le(&adm_abantofs_bytes, 24),
        adm_abantofs_v25_bytes.len(),
        read_u64_le(&adm_abantofs_v25_bytes, 24),
        adm_ata_ahci_bytes.len(),
        read_u64_le(&adm_ata_ahci_bytes, 24),
        adm_acpi_power_bytes.len(),
        read_u64_le(&adm_acpi_power_bytes, 24),
        adm_netstack_bytes.len(),
        read_u64_le(&adm_netstack_bytes, 24),
        adm_ps2_mouse_bytes.len(),
        read_u64_le(&adm_ps2_mouse_bytes, 24),
        adm_usb_hid_bytes.len(),
        read_u64_le(&adm_usb_hid_bytes, 24),
        adm_hybrid_input_bytes.len(),
        read_u64_le(&adm_hybrid_input_bytes, 24),
        adm_asutra_gpu_bytes.len(),
        read_u64_le(&adm_asutra_gpu_bytes, 24),
        adm_v1_bytes.len(),
        read_u64_le(&adm_v1_bytes, 24),
        adm_v2_bytes.len(),
        read_u64_le(&adm_v2_bytes, 24),
        aep_video_bytes.len(),
        read_u64_le(&aep_video_bytes, 24),
        aep_firefox_bytes.len(),
        read_u64_le(&aep_firefox_bytes, 24),
        aep_chrome_bytes.len(),
        read_u64_le(&aep_chrome_bytes, 24),
        aep_keyboard_bytes.len(),
        read_u64_le(&aep_keyboard_bytes, 24),
        uefi_bytes.len(),
        DISK_SIZE_BYTES / (1024 * 1024)
    );
}

fn run_qemu(root: &Path) {
    let img = root.join("build/abanto.img");
    let use_std_vga = env::var("ABANTO_QEMU_VGA")
        .map(|v| v == "std")
        .unwrap_or(false);
    let mut args: Vec<String> = vec![
        "-machine".into(),
        "pc".into(),
        "-cpu".into(),
        "Skylake-Server,+pku".into(),
    ];
    if use_std_vga {
        args.extend(["-vga".into(), "std".into()]);
    } else {
        args.extend(["-vga".into(), "none".into(), "-device".into(), "virtio-gpu-pci".into()]);
    }
    args.extend([
        "-m".into(),
        "256M".into(),
        "-smp".into(),
        "4".into(),
        "-drive".into(),
        format!("format=raw,file={}", img.display()),
        "-netdev".into(),
        "user,id=n0".into(),
        "-device".into(),
        "e1000e,netdev=n0".into(),
        "-device".into(),
        "qemu-xhci".into(),
        "-device".into(),
        "usb-tablet".into(),
        "-boot".into(),
        "c".into(),
        "-serial".into(),
        "stdio".into(),
        "-no-reboot".into(),
    ]);
    let status = Command::new("qemu-system-x86_64")
        .current_dir(root)
        .args(&args)
        .status()
        .unwrap_or_else(|e| {
            eprintln!("[xtask] Failed to start qemu-system-x86_64: {e}");
            exit(1);
        });
    if !status.success() {
        exit(status.code().unwrap_or(1));
    }
}

fn run_kani(root: &Path) {
    for pkg in ["abanto-abi", "abanto-kernel"] {
        println!("[xtask] Running Kani formal verification on {pkg}...");
        let status = Command::new("cargo")
            .current_dir(root)
            .args(["kani", "-p", pkg])
            .status()
            .unwrap_or_else(|e| {
                eprintln!("[xtask] Failed running cargo kani: {e}");
                exit(1);
            });
        if !status.success() {
            exit(status.code().unwrap_or(1));
        }
    }
}

fn read_u16_le(buf: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([buf[off], buf[off + 1]])
}
fn read_u32_le(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}
fn read_u64_le(buf: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([
        buf[off], buf[off + 1], buf[off + 2], buf[off + 3],
        buf[off + 4], buf[off + 5], buf[off + 6], buf[off + 7],
    ])
}

fn fnv1a_64(bytes: &[u8]) -> u64 {
    const OFFSET: u64 = 0xCBF2_9CE4_8422_2325;
    const PRIME: u64 = 0x0000_0100_0000_01B3;
    let mut h = OFFSET;
    for &b in bytes {
        h ^= b as u64;
        h = h.wrapping_mul(PRIME);
    }
    h
}

/// Strips the intermediate ELF64 container produced by rustc/lld into a flat
/// position-fixed machine-code + rodata + data + zeroed `.bss` payload anchored
/// at `expected_base_va`, prepended by the custom 32-byte `AbantoModuleHeader`.
fn pack_abanto_file(
    elf_path: &Path,
    out_path: &Path,
    magic: [u8; 4],
    module_type: u16,
    expected_base_va: u64,
) {
    let elf = fs::read(elf_path).unwrap_or_else(|e| {
        eprintln!("[xtask] Failed to read {}: {e}", elf_path.display());
        exit(1);
    });
    assert!(
        elf.len() >= 64 && &elf[0..4] == b"\x7FELF",
        "Intermediate linker artifact {} is not ELF64",
        elf_path.display()
    );

    let e_entry = read_u64_le(&elf, 24);
    let e_phoff = read_u64_le(&elf, 32) as usize;
    let e_phentsize = read_u16_le(&elf, 54) as usize;
    let e_phnum = read_u16_le(&elf, 56) as usize;

    let mut max_vaddr = expected_base_va;
    let mut segments: Vec<(usize, u64, usize, usize)> = Vec::new();

    for i in 0..e_phnum {
        let off = e_phoff + i * e_phentsize;
        let p_type = read_u32_le(&elf, off);
        if p_type != 1 {
            continue;
        }
        let p_offset = read_u64_le(&elf, off + 8) as usize;
        let p_vaddr = read_u64_le(&elf, off + 16);
        let p_filesz = read_u64_le(&elf, off + 32) as usize;
        let p_memsz = read_u64_le(&elf, off + 40) as usize;
        if p_memsz == 0 {
            continue;
        }
        assert!(
            p_vaddr >= expected_base_va,
            "Segment VA {:#x} below canonical base {:#x} in {}",
            p_vaddr,
            expected_base_va,
            elf_path.display()
        );
        let seg_end = p_vaddr + (p_memsz as u64);
        if seg_end > max_vaddr {
            max_vaddr = seg_end;
        }
        segments.push((p_offset, p_vaddr, p_filesz, p_memsz));
    }

    assert!(!segments.is_empty(), "No PT_LOAD segments in {}", elf_path.display());
    let payload_size = (max_vaddr - expected_base_va) as usize;
    assert!(
        e_entry >= expected_base_va && e_entry < max_vaddr,
        "Entry VA {:#x} outside [{:#x}..{:#x})",
        e_entry,
        expected_base_va,
        max_vaddr
    );
    let entry_offset = e_entry - expected_base_va;

    let mut payload = vec![0u8; payload_size];
    for (p_offset, p_vaddr, p_filesz, _p_memsz) in segments {
        if p_filesz > 0 {
            let rel = (p_vaddr - expected_base_va) as usize;
            payload[rel..rel + p_filesz].copy_from_slice(&elf[p_offset..p_offset + p_filesz]);
        }
    }

    let checksum = fnv1a_64(&payload);
    let mut out = Vec::with_capacity(32 + payload.len());
    out.extend_from_slice(&magic);
    out.extend_from_slice(&ABANTO_BIN_VERSION.to_le_bytes());
    out.extend_from_slice(&module_type.to_le_bytes());
    out.extend_from_slice(&entry_offset.to_le_bytes());
    out.extend_from_slice(&(payload.len() as u64).to_le_bytes());
    out.extend_from_slice(&checksum.to_le_bytes());
    out.extend_from_slice(&payload);

    fs::write(out_path, &out).unwrap_or_else(|e| {
        eprintln!("[xtask] Failed to write {}: {e}", out_path.display());
        exit(1);
    });
    println!(
        "[xtask] Packed {} -> {} (magic={}, entry=+{:#x}, payload={}B, fnv64={:#018x})",
        elf_path.display(),
        out_path.display(),
        core::str::from_utf8(&magic).unwrap_or("????"),
        entry_offset,
        payload.len(),
        checksum
    );
}

fn find_elf64_symbol_vaddr(elf: &[u8], sym_name: &str) -> Option<u64> {
    let e_shoff = read_u64_le(elf, 40) as usize;
    let e_shentsize = read_u16_le(elf, 58) as usize;
    let e_shnum = read_u16_le(elf, 60) as usize;
    if e_shoff == 0 || e_shentsize < 64 {
        return None;
    }

    for s in 0..e_shnum {
        let sh_off = e_shoff + s * e_shentsize;
        if sh_off + e_shentsize > elf.len() {
            break;
        }
        let sh_type = read_u32_le(elf, sh_off + 4);
        if sh_type != 2 {
            // SHT_SYMTAB = 2
            continue;
        }
        let sym_off = read_u64_le(elf, sh_off + 24) as usize;
        let sym_size = read_u64_le(elf, sh_off + 32) as usize;
        let str_sh_idx = read_u32_le(elf, sh_off + 40) as usize;
        let sym_entsize = (read_u64_le(elf, sh_off + 56) as usize).max(24);
        if str_sh_idx >= e_shnum {
            continue;
        }
        let str_sh_off = e_shoff + str_sh_idx * e_shentsize;
        let str_off = read_u64_le(elf, str_sh_off + 24) as usize;
        let str_size = read_u64_le(elf, str_sh_off + 32) as usize;
        let strtab = &elf[str_off..(str_off + str_size).min(elf.len())];

        let count = sym_size / sym_entsize;
        for i in 0..count {
            let ent = sym_off + i * sym_entsize;
            if ent + 24 > elf.len() {
                break;
            }
            let st_name = read_u32_le(elf, ent) as usize;
            let st_value = read_u64_le(elf, ent + 8);
            if st_name < strtab.len() {
                let tail = &strtab[st_name..];
                let end = tail.iter().position(|&b| b == 0).unwrap_or(tail.len());
                if &tail[..end] == sym_name.as_bytes() && st_value != 0 {
                    return Some(st_value);
                }
            }
        }
    }
    None
}

/// Packs a `#![no_std]` driver ELF64 into a 32-byte `ADM8` `.adm` binary containing
/// both `module_init` and `module_unload` offsets + PCI VID/DID + FNV-1a checksum.
fn pack_adm_file(
    elf_path: &Path,
    out_path: &Path,
    module_id: u16,
    pci_vendor_id: u16,
    pci_device_id: u16,
) {
    let elf = fs::read(elf_path).unwrap_or_else(|e| {
        eprintln!("[xtask] Failed to read {}: {e}", elf_path.display());
        exit(1);
    });
    assert!(elf.len() >= 64 && &elf[0..4] == b"\x7FELF", "Driver {} is not ELF64", elf_path.display());

    let e_entry = read_u64_le(&elf, 24);
    let init_va = find_elf64_symbol_vaddr(&elf, "module_init").unwrap_or(e_entry);
    let unload_va = find_elf64_symbol_vaddr(&elf, "module_unload")
        .expect("Driver missing exported module_unload(ctx) symbol");

    let e_phoff = read_u64_le(&elf, 32) as usize;
    let e_phentsize = read_u16_le(&elf, 54) as usize;
    let e_phnum = read_u16_le(&elf, 56) as usize;

    let mut max_vaddr = ADM_MODULE_BASE_VA;
    let mut segments: Vec<(usize, u64, usize, usize)> = Vec::new();
    for i in 0..e_phnum {
        let off = e_phoff + i * e_phentsize;
        if read_u32_le(&elf, off) != 1 {
            continue;
        }
        let p_offset = read_u64_le(&elf, off + 8) as usize;
        let p_vaddr = read_u64_le(&elf, off + 16);
        let p_filesz = read_u64_le(&elf, off + 32) as usize;
        let p_memsz = read_u64_le(&elf, off + 40) as usize;
        if p_memsz == 0 {
            continue;
        }
        assert!(p_vaddr >= ADM_MODULE_BASE_VA, "Driver VA below ADM_MODULE_BASE_VA");
        max_vaddr = max_vaddr.max(p_vaddr + p_memsz as u64);
        segments.push((p_offset, p_vaddr, p_filesz, p_memsz));
    }

    let payload_size = (max_vaddr - ADM_MODULE_BASE_VA) as usize;
    let mut payload = vec![0u8; payload_size];
    for (p_offset, p_vaddr, p_filesz, _) in segments {
        if p_filesz > 0 {
            let rel = (p_vaddr - ADM_MODULE_BASE_VA) as usize;
            payload[rel..rel + p_filesz].copy_from_slice(&elf[p_offset..p_offset + p_filesz]);
        }
    }

    let entry_offset = (init_va - ADM_MODULE_BASE_VA) as u32;
    let unload_offset = (unload_va - ADM_MODULE_BASE_VA) as u32;
    let checksum = fnv1a_64(&payload);

    let mut out = Vec::with_capacity(32 + payload.len());
    out.extend_from_slice(&MAGIC_ADM8);
    out.extend_from_slice(&ABANTO_BIN_VERSION.to_le_bytes());
    out.extend_from_slice(&module_id.to_le_bytes());
    out.extend_from_slice(&pci_vendor_id.to_le_bytes());
    out.extend_from_slice(&pci_device_id.to_le_bytes());
    out.extend_from_slice(&entry_offset.to_le_bytes());
    out.extend_from_slice(&unload_offset.to_le_bytes());
    out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    out.extend_from_slice(&checksum.to_le_bytes());
    out.extend_from_slice(&payload);

    fs::write(out_path, &out).unwrap_or_else(|e| {
        eprintln!("[xtask] Failed to write {}: {e}", out_path.display());
        exit(1);
    });
    println!(
        "[xtask] Packed ADM8 {} -> {} (id={}, vid:did={:04x}:{:04x}, init=+{:#x}, unload=+{:#x}, {}B)",
        elf_path.display(),
        out_path.display(),
        module_id,
        pci_vendor_id,
        pci_device_id,
        entry_offset,
        unload_offset,
        payload.len()
    );
}

/// Packs a `#![no_std]` user application ELF64 into a 32-byte `AEP8` `.aep` binary
/// exporting `app_main` and `app_close` + FNV-1a checksum anchored at `AEP_APP_BASE_VA`.
fn pack_aep_file(
    elf_path: &Path,
    out_path: &Path,
    app_id: u16,
    app_rev: u16,
    window_flags: u16,
) {
    let elf = fs::read(elf_path).unwrap_or_else(|e| {
        eprintln!("[xtask] Failed to read {}: {e}", elf_path.display());
        exit(1);
    });
    assert!(elf.len() >= 64 && &elf[0..4] == b"\x7FELF", "App {} is not ELF64", elf_path.display());

    let e_entry = read_u64_le(&elf, 24);
    let main_va = find_elf64_symbol_vaddr(&elf, "app_main").unwrap_or(e_entry);
    let close_va = find_elf64_symbol_vaddr(&elf, "app_close")
        .expect("User app missing exported app_close(ctx) symbol");

    let e_phoff = read_u64_le(&elf, 32) as usize;
    let e_phentsize = read_u16_le(&elf, 54) as usize;
    let e_phnum = read_u16_le(&elf, 56) as usize;

    let mut max_vaddr = AEP_APP_BASE_VA;
    let mut segments: Vec<(usize, u64, usize, usize)> = Vec::new();
    for i in 0..e_phnum {
        let off = e_phoff + i * e_phentsize;
        if read_u32_le(&elf, off) != 1 {
            continue;
        }
        let p_offset = read_u64_le(&elf, off + 8) as usize;
        let p_vaddr = read_u64_le(&elf, off + 16);
        let p_filesz = read_u64_le(&elf, off + 32) as usize;
        let p_memsz = read_u64_le(&elf, off + 40) as usize;
        if p_memsz == 0 {
            continue;
        }
        assert!(p_vaddr >= AEP_APP_BASE_VA, "App VA below AEP_APP_BASE_VA");
        max_vaddr = max_vaddr.max(p_vaddr + p_memsz as u64);
        segments.push((p_offset, p_vaddr, p_filesz, p_memsz));
    }

    let payload_size = (max_vaddr - AEP_APP_BASE_VA) as usize;
    let mut payload = vec![0u8; payload_size];
    for (p_offset, p_vaddr, p_filesz, _) in segments {
        if p_filesz > 0 {
            let rel = (p_vaddr - AEP_APP_BASE_VA) as usize;
            payload[rel..rel + p_filesz].copy_from_slice(&elf[p_offset..p_offset + p_filesz]);
        }
    }

    let entry_offset = (main_va - AEP_APP_BASE_VA) as u32;
    let exit_offset = (close_va - AEP_APP_BASE_VA) as u32;
    let checksum = fnv1a_64(&payload);

    let mut out = Vec::with_capacity(32 + payload.len());
    out.extend_from_slice(&MAGIC_AEP8);
    out.extend_from_slice(&ABANTO_BIN_VERSION.to_le_bytes());
    out.extend_from_slice(&app_id.to_le_bytes());
    out.extend_from_slice(&app_rev.to_le_bytes());
    out.extend_from_slice(&window_flags.to_le_bytes());
    out.extend_from_slice(&entry_offset.to_le_bytes());
    out.extend_from_slice(&exit_offset.to_le_bytes());
    out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    out.extend_from_slice(&checksum.to_le_bytes());
    out.extend_from_slice(&payload);

    fs::write(out_path, &out).unwrap_or_else(|e| {
        eprintln!("[xtask] Failed to write {}: {e}", out_path.display());
        exit(1);
    });
    println!(
        "[xtask] Packed AEP8 {} -> {} (app_id={}, rev={}, main=+{:#x}, close=+{:#x}, {}B)",
        elf_path.display(),
        out_path.display(),
        app_id,
        app_rev,
        entry_offset,
        exit_offset,
        payload.len()
    );
}

fn extract_bios_segments(elf: &[u8]) -> (Vec<u8>, Vec<u8>) {
    assert!(&elf[0..4] == b"\x7FELF", "Invalid abanto-bios-boot ELF");
    let phoff = read_u64_le(elf, 32) as usize;
    let phentsize = read_u16_le(elf, 54) as usize;
    let phnum = read_u16_le(elf, 56) as usize;

    let mut mbr = Vec::new();
    let mut stage2 = Vec::new();

    for i in 0..phnum {
        let off = phoff + i * phentsize;
        let p_type = read_u32_le(elf, off);
        if p_type != 1 {
            continue;
        }
        let p_offset = read_u64_le(elf, off + 8) as usize;
        let p_vaddr = read_u64_le(elf, off + 16);
        let p_filesz = read_u64_le(elf, off + 32) as usize;
        if p_filesz == 0 {
            continue;
        }
        let slice = &elf[p_offset..p_offset + p_filesz];
        if p_vaddr == 0x7C00 {
            assert!(
                slice.len() <= 440,
                "Stage-1 MBR exceeded 440 bytes ({})",
                slice.len()
            );
            mbr = slice.to_vec();
        } else if p_vaddr >= 0x8000 {
            let rel = (p_vaddr - 0x8000) as usize;
            if stage2.len() < rel + slice.len() {
                stage2.resize(rel + slice.len(), 0);
            }
            stage2[rel..rel + slice.len()].copy_from_slice(slice);
        }
    }

    assert!(!mbr.is_empty(), "Missing Stage-1 MBR segment at 0x7C00");
    assert!(!stage2.is_empty(), "Missing Stage-2 segment at 0x8000");
    assert!(
        stage2.len() <= 128 * 512,
        "Stage-2 ({} bytes) exceeded 64 KiB load window",
        stage2.len()
    );
    (mbr, stage2)
}

fn crc32(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

struct Fat32Builder<'a> {
    disk: &'a mut [u8],
    next_cluster: u32,
}

impl<'a> Fat32Builder<'a> {
    fn new(disk: &'a mut [u8]) -> Self {
        Self {
            disk,
            next_cluster: 2,
        }
    }

    fn fat_set(&mut self, cluster: u32, val: u32) {
        let entry_off = (cluster as usize) * 4;
        for f in 0..FAT_NUM_FATS {
            let fat_base = (ESP_START_LBA + FAT_RESERVED_SECTORS + f * FAT_SECTORS_PER_FAT) * SECTOR_SIZE;
            self.disk[fat_base + entry_off..fat_base + entry_off + 4]
                .copy_from_slice(&val.to_le_bytes());
        }
    }

    fn alloc_clusters(&mut self, count: u32) -> u32 {
        let start = self.next_cluster;
        for i in 0..count {
            let cur = start + i;
            let next = if i + 1 < count { cur + 1 } else { 0x0FFF_FFF8 };
            self.fat_set(cur, next);
        }
        self.next_cluster += count;
        start
    }

    fn cluster_disk_lba(cluster: u32) -> usize {
        FAT_DATA_START_LBA + ((cluster as usize) - 2) * FAT_SECTORS_PER_CLUSTER
    }

    fn write_cluster_bytes(&mut self, start_cluster: u32, data: &[u8]) {
        let base_off = Self::cluster_disk_lba(start_cluster) * SECTOR_SIZE;
        self.disk[base_off..base_off + data.len()].copy_from_slice(data);
    }

    fn write_file(&mut self, data: &[u8]) -> (u32, usize) {
        let cluster_bytes = FAT_SECTORS_PER_CLUSTER * SECTOR_SIZE;
        let clusters = ((data.len().max(1) + cluster_bytes - 1) / cluster_bytes) as u32;
        let start_cluster = self.alloc_clusters(clusters);
        let start_lba = Self::cluster_disk_lba(start_cluster);
        self.write_cluster_bytes(start_cluster, data);
        (start_cluster, start_lba)
    }

    fn format_headers(&mut self) {
        let bpb_off = ESP_START_LBA * SECTOR_SIZE;
        let mut bpb = [0u8; 512];
        bpb[0..3].copy_from_slice(&[0xEB, 0x58, 0x90]);
        bpb[3..11].copy_from_slice(b"ABANTO80");
        bpb[11..13].copy_from_slice(&(SECTOR_SIZE as u16).to_le_bytes());
        bpb[13] = FAT_SECTORS_PER_CLUSTER as u8;
        bpb[14..16].copy_from_slice(&(FAT_RESERVED_SECTORS as u16).to_le_bytes());
        bpb[16] = FAT_NUM_FATS as u8;
        bpb[21] = 0xF8; // Fixed disk
        bpb[24..26].copy_from_slice(&63u16.to_le_bytes());
        bpb[26..28].copy_from_slice(&255u16.to_le_bytes());
        bpb[28..32].copy_from_slice(&(ESP_START_LBA as u32).to_le_bytes());
        bpb[32..36].copy_from_slice(&(ESP_SECTORS as u32).to_le_bytes());
        bpb[36..40].copy_from_slice(&(FAT_SECTORS_PER_FAT as u32).to_le_bytes());
        bpb[44..48].copy_from_slice(&2u32.to_le_bytes()); // Root cluster = 2
        bpb[48..50].copy_from_slice(&1u16.to_le_bytes()); // FSInfo sector = 1
        bpb[50..52].copy_from_slice(&6u16.to_le_bytes()); // Backup boot = 6
        bpb[64] = 0x80;
        bpb[66] = 0x29;
        bpb[67..71].copy_from_slice(&0xAB80_0001u32.to_le_bytes());
        bpb[71..82].copy_from_slice(b"ABANTO_ESP ");
        bpb[82..90].copy_from_slice(b"FAT32   ");
        bpb[510..512].copy_from_slice(&[0x55, 0xAA]);

        self.disk[bpb_off..bpb_off + 512].copy_from_slice(&bpb);
        let backup_off = (ESP_START_LBA + 6) * SECTOR_SIZE;
        self.disk[backup_off..backup_off + 512].copy_from_slice(&bpb);

        // FSInfo sector
        let mut fsi = [0u8; 512];
        fsi[0..4].copy_from_slice(&0x4161_5252u32.to_le_bytes());
        fsi[484..488].copy_from_slice(&0x6141_7272u32.to_le_bytes());
        fsi[488..492].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
        fsi[492..496].copy_from_slice(&self.next_cluster.to_le_bytes());
        fsi[510..512].copy_from_slice(&[0x55, 0xAA]);
        let fsi_off = (ESP_START_LBA + 1) * SECTOR_SIZE;
        self.disk[fsi_off..fsi_off + 512].copy_from_slice(&fsi);

        // Reserved FAT entries 0 & 1
        self.fat_set(0, 0x0FFF_FFF8);
        self.fat_set(1, 0x0FFF_FFFF);
    }

    fn write_dir_entries(&mut self, dir_cluster: u32, items: &[FatDirItem]) {
        let mut buf = [0u8; 4096];
        let mut cursor = 0usize;

        for item in items {
            let sfn = make_sfn(&item.name, item.sfn_idx);
            let sum = sfn_checksum(&sfn);
            let utf16: Vec<u16> = item.name.encode_utf16().collect();
            let lfn_count = (utf16.len() + 12) / 13;

            for seq in (1..=lfn_count).rev() {
                let mut lfn = [0u8; 32];
                let ord = if seq == lfn_count { seq as u8 | 0x40 } else { seq as u8 };
                lfn[0] = ord;
                lfn[11] = 0x0F; // LFN attr
                lfn[13] = sum;
                let base_idx = (seq - 1) * 13;
                let mut chars = [0xFFFFu16; 13];
                for j in 0..13 {
                    let idx = base_idx + j;
                    if idx < utf16.len() {
                        chars[j] = utf16[idx];
                    } else if idx == utf16.len() {
                        chars[j] = 0x0000;
                    }
                }
                for j in 0..5 {
                    lfn[1 + j * 2..3 + j * 2].copy_from_slice(&chars[j].to_le_bytes());
                }
                for j in 0..6 {
                    lfn[14 + j * 2..16 + j * 2].copy_from_slice(&chars[5 + j].to_le_bytes());
                }
                for j in 0..2 {
                    lfn[28 + j * 2..30 + j * 2].copy_from_slice(&chars[11 + j].to_le_bytes());
                }
                assert!(cursor + 32 <= buf.len(), "FAT32 directory cluster overflow ({} > {} bytes)", cursor + 32, buf.len());
                buf[cursor..cursor + 32].copy_from_slice(&lfn);
                cursor += 32;
            }

            let mut ent = [0u8; 32];
            ent[0..11].copy_from_slice(&sfn);
            ent[11] = if item.is_dir { 0x10 } else { 0x20 };
            ent[20..22].copy_from_slice(&((item.cluster >> 16) as u16).to_le_bytes());
            ent[26..28].copy_from_slice(&((item.cluster & 0xFFFF) as u16).to_le_bytes());
            let sz = if item.is_dir { 0 } else { item.size };
            ent[28..32].copy_from_slice(&sz.to_le_bytes());
            assert!(cursor + 32 <= buf.len(), "FAT32 directory cluster overflow ({} > {} bytes)", cursor + 32, buf.len());
            buf[cursor..cursor + 32].copy_from_slice(&ent);
            cursor += 32;
        }

        let dir_lba = Self::cluster_disk_lba(dir_cluster);
        let dir_off = dir_lba * SECTOR_SIZE;
        let max_dir = FAT_SECTORS_PER_CLUSTER * SECTOR_SIZE;
        assert!(
            cursor <= max_dir,
            "FAT32 directory cluster overflow ({cursor} > {max_dir} bytes)"
        );
        self.disk[dir_off..dir_off + max_dir].copy_from_slice(&buf[..max_dir]);
    }
}

struct FatDirItem {
    name: String,
    sfn_idx: u8,
    is_dir: bool,
    cluster: u32,
    size: u32,
}

fn sfn_checksum(sfn: &[u8; 11]) -> u8 {
    let mut sum = 0u8;
    for &b in sfn {
        sum = sum.rotate_right(1).wrapping_add(b);
    }
    sum
}

fn make_sfn(name: &str, idx: u8) -> [u8; 11] {
    let mut out = [b' '; 11];
    if name == "." {
        out[0] = b'.';
        return out;
    }
    if name == ".." {
        out[0] = b'.';
        out[1] = b'.';
        return out;
    }
    let upper = name.to_ascii_uppercase();
    let (stem, ext) = match upper.rfind('.') {
        Some(pos) => (&upper[..pos], &upper[pos + 1..]),
        None => (upper.as_str(), ""),
    };
    let clean_stem: Vec<u8> = stem
        .bytes()
        .filter(|b| b.is_ascii_alphanumeric() || *b == b'_' || *b == b'-')
        .collect();
    if clean_stem.len() <= 8 && ext.len() <= 3 && !name.contains(' ') {
        for (i, &b) in clean_stem.iter().take(8).enumerate() {
            out[i] = b;
        }
        for (i, b) in ext.bytes().take(3).enumerate() {
            out[8 + i] = b;
        }
    } else {
        for (i, &b) in clean_stem.iter().take(6).enumerate() {
            out[i] = b;
        }
        out[6] = b'~';
        out[7] = b'0' + (idx % 9) + 1;
        for (i, b) in ext.bytes().take(3).enumerate() {
            out[8 + i] = b;
        }
    }
    out
}

// ============================================================================
// Pure-Rust AbantoFS v24 (AFS-ULTIMA) Formatter for GPT Partition 2
// Bit-for-bit identical to `crates/abantofs-v24/src/afs/{security,format,vfs,database}`
// ============================================================================

const KECCAK_RC: [u64; 24] = [
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
    0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
];
const KECCAK_RHO: [u32; 25] = [
    0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56, 14,
];
const KECCAK_PI: [usize; 25] = [
    0, 10, 20, 5, 15, 16, 1, 11, 21, 6, 7, 17, 2, 12, 22, 23, 8, 18, 3, 13, 14, 24, 9, 19, 4,
];

fn keccak_f1600(state: &mut [u64; 25]) {
    for &rc in KECCAK_RC.iter() {
        let mut c = [0u64; 5];
        for x in 0..5 {
            c[x] = state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20];
        }
        let mut d = [0u64; 5];
        for x in 0..5 {
            d[x] = c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1);
        }
        for y in 0..5 {
            let y5 = y * 5;
            for x in 0..5 {
                state[y5 + x] ^= d[x];
            }
        }
        let mut b = [0u64; 25];
        for i in 0..25 {
            b[KECCAK_PI[i]] = state[i].rotate_left(KECCAK_RHO[i]);
        }
        for y in 0..5 {
            let y5 = y * 5;
            for x in 0..5 {
                state[y5 + x] = b[y5 + x] ^ ((!b[y5 + ((x + 1) % 5)]) & b[y5 + ((x + 2) % 5)]);
            }
        }
        state[0] ^= rc;
    }
}

fn sha3_256(input: &[u8]) -> [u8; 32] {
    let rate = 136usize;
    let mut state = [0u64; 25];
    let mut offset = 0usize;
    while offset + rate <= input.len() {
        for i in (0..rate).step_by(8) {
            state[i >> 3] ^= read_u64_le(input, offset + i);
        }
        keccak_f1600(&mut state);
        offset += rate;
    }
    let rem = input.len() - offset;
    let mut block = [0u8; 136];
    block[..rem].copy_from_slice(&input[offset..]);
    block[rem] ^= 0x06;
    block[rate - 1] ^= 0x80;
    for i in (0..rate).step_by(8) {
        state[i >> 3] ^= read_u64_le(&block, i);
    }
    keccak_f1600(&mut state);
    let mut out = [0u8; 32];
    for (idx, byte) in out.iter_mut().enumerate() {
        *byte = ((state[idx >> 3] >> ((idx & 7) * 8)) & 0xFF) as u8;
    }
    out
}

fn chacha_qr(s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    s[a] = s[a].wrapping_add(s[b]); s[d] = (s[d] ^ s[a]).rotate_left(16);
    s[c] = s[c].wrapping_add(s[d]); s[b] = (s[b] ^ s[c]).rotate_left(12);
    s[a] = s[a].wrapping_add(s[b]); s[d] = (s[d] ^ s[a]).rotate_left(8);
    s[c] = s[c].wrapping_add(s[d]); s[b] = (s[b] ^ s[c]).rotate_left(7);
}

fn chacha20_block(key: &[u8; 32], counter: u32, nonce: &[u8; 12]) -> [u8; 64] {
    let st = [
        0x6170_7865, 0x3320_646e, 0x7962_2d32, 0x6b20_6574,
        read_u32_le(key, 0), read_u32_le(key, 4), read_u32_le(key, 8), read_u32_le(key, 12),
        read_u32_le(key, 16), read_u32_le(key, 20), read_u32_le(key, 24), read_u32_le(key, 28),
        counter,
        read_u32_le(nonce, 0), read_u32_le(nonce, 4), read_u32_le(nonce, 8),
    ];
    let mut w = st;
    for _ in 0..10 {
        chacha_qr(&mut w, 0, 4, 8, 12); chacha_qr(&mut w, 1, 5, 9, 13);
        chacha_qr(&mut w, 2, 6, 10, 14); chacha_qr(&mut w, 3, 7, 11, 15);
        chacha_qr(&mut w, 0, 5, 10, 15); chacha_qr(&mut w, 1, 6, 11, 12);
        chacha_qr(&mut w, 2, 7, 8, 13); chacha_qr(&mut w, 3, 4, 9, 14);
    }
    let mut out = [0u8; 64];
    for i in 0..16 {
        out[i * 4..(i + 1) * 4].copy_from_slice(&w[i].wrapping_add(st[i]).to_le_bytes());
    }
    out
}

fn poly1305_mac(key: &[u8; 32], aad: &[u8], data: &[u8]) -> [u8; 16] {
    let t0 = read_u32_le(key, 0) as u64;
    let t1 = read_u32_le(key, 4) as u64;
    let t2 = read_u32_le(key, 8) as u64;
    let t3 = read_u32_le(key, 12) as u64;
    let r = [
        t0 & 0x3FF_FFFF,
        ((t0 >> 26) | (t1 << 6)) & 0x3FF_FF03,
        ((t1 >> 20) | (t2 << 12)) & 0x3FF_C0FF,
        ((t2 >> 14) | (t3 << 18)) & 0x3F0_3FFF,
        (t3 >> 8) & 0x00F_FFFF,
    ];
    let s = [0, r[1] * 5, r[2] * 5, r[3] * 5, r[4] * 5];
    let pad = [
        read_u32_le(key, 16) as u64,
        read_u32_le(key, 20) as u64,
        read_u32_le(key, 24) as u64,
        read_u32_le(key, 28) as u64,
    ];
    let mut h = [0u64; 5];
    let mut msg = Vec::with_capacity(aad.len() + data.len() + 48);
    msg.extend_from_slice(aad);
    while msg.len() % 16 != 0 { msg.push(0); }
    msg.extend_from_slice(data);
    while msg.len() % 16 != 0 { msg.push(0); }
    msg.extend_from_slice(&(aad.len() as u64).to_le_bytes());
    msg.extend_from_slice(&(data.len() as u64).to_le_bytes());

    let mut idx = 0usize;
    while idx < msg.len() {
        let take = (msg.len() - idx).min(16);
        let mut padded = [0u8; 17];
        padded[..take].copy_from_slice(&msg[idx..idx + take]);
        padded[take] = 1;
        let w0 = read_u32_le(&padded, 0) as u64;
        let w1 = read_u32_le(&padded, 4) as u64;
        let w2 = read_u32_le(&padded, 8) as u64;
        let w3 = read_u32_le(&padded, 12) as u64;
        let hib = padded[16] as u64;
        h[0] += w0 & 0x3FF_FFFF;
        h[1] += ((w0 >> 26) | (w1 << 6)) & 0x3FF_FFFF;
        h[2] += ((w1 >> 20) | (w2 << 12)) & 0x3FF_FFFF;
        h[3] += ((w2 >> 14) | (w3 << 18)) & 0x3FF_FFFF;
        h[4] += (w3 >> 8) | (hib << 24);

        let d0 = h[0] * r[0] + h[1] * s[4] + h[2] * s[3] + h[3] * s[2] + h[4] * s[1];
        let mut d1 = h[0] * r[1] + h[1] * r[0] + h[2] * s[4] + h[3] * s[3] + h[4] * s[2];
        let mut d2 = h[0] * r[2] + h[1] * r[1] + h[2] * r[0] + h[3] * s[4] + h[4] * s[3];
        let mut d3 = h[0] * r[3] + h[1] * r[2] + h[2] * r[1] + h[3] * r[0] + h[4] * s[4];
        let mut d4 = h[0] * r[4] + h[1] * r[3] + h[2] * r[2] + h[3] * r[1] + h[4] * r[0];
        let mut c = d0 >> 26; h[0] = d0 & 0x3FF_FFFF;
        d1 += c; c = d1 >> 26; h[1] = d1 & 0x3FF_FFFF;
        d2 += c; c = d2 >> 26; h[2] = d2 & 0x3FF_FFFF;
        d3 += c; c = d3 >> 26; h[3] = d3 & 0x3FF_FFFF;
        d4 += c; c = d4 >> 26; h[4] = d4 & 0x3FF_FFFF;
        h[0] += c * 5; c = h[0] >> 26; h[0] &= 0x3FF_FFFF; h[1] += c;
        idx += 16;
    }

    let mut c = h[1] >> 26; h[1] &= 0x3FF_FFFF; h[2] += c;
    c = h[2] >> 26; h[2] &= 0x3FF_FFFF; h[3] += c;
    c = h[3] >> 26; h[3] &= 0x3FF_FFFF; h[4] += c;
    c = h[4] >> 26; h[4] &= 0x3FF_FFFF; h[0] += c * 5;
    c = h[0] >> 26; h[0] &= 0x3FF_FFFF; h[1] += c;

    let mut g0 = h[0] + 5; c = g0 >> 26; g0 &= 0x3FF_FFFF;
    let mut g1 = h[1] + c; c = g1 >> 26; g1 &= 0x3FF_FFFF;
    let mut g2 = h[2] + c; c = g2 >> 26; g2 &= 0x3FF_FFFF;
    let mut g3 = h[3] + c; c = g3 >> 26; g3 &= 0x3FF_FFFF;
    let g4 = (h[4] + c) as i64 - (1i64 << 26);
    if g4 >= 0 { h = [g0, g1, g2, g3, g4 as u64]; }

    let mut f0 = (h[0] | (h[1] << 26)) & 0xFFFF_FFFF;
    let mut f1 = ((h[1] >> 6) | (h[2] << 20)) & 0xFFFF_FFFF;
    let mut f2 = ((h[2] >> 12) | (h[3] << 14)) & 0xFFFF_FFFF;
    let mut f3 = ((h[3] >> 18) | (h[4] << 8)) & 0xFFFF_FFFF;
    f0 += pad[0];
    f1 += (f0 >> 32) + pad[1]; f0 &= 0xFFFF_FFFF;
    f2 += (f1 >> 32) + pad[2]; f1 &= 0xFFFF_FFFF;
    f3 += (f2 >> 32) + pad[3]; f2 &= 0xFFFF_FFFF;
    f3 &= 0xFFFF_FFFF;
    let mut tag = [0u8; 16];
    tag[0..4].copy_from_slice(&(f0 as u32).to_le_bytes());
    tag[4..8].copy_from_slice(&(f1 as u32).to_le_bytes());
    tag[8..12].copy_from_slice(&(f2 as u32).to_le_bytes());
    tag[12..16].copy_from_slice(&(f3 as u32).to_le_bytes());
    tag
}

fn seal_sector_aead(key: &[u8; 32], rel_lba: u64, payload_496: &[u8; 496]) -> [u8; 512] {
    let mut nonce = [0u8; 12]; // generation = 0
    nonce[4..12].copy_from_slice(&rel_lba.to_le_bytes());
    let otk_block = chacha20_block(key, 0, &nonce);
    let mut otk = [0u8; 32];
    otk.copy_from_slice(&otk_block[..32]);

    let mut sector = [0u8; 512];
    sector[..496].copy_from_slice(payload_496);
    let mut off = 0usize;
    let mut ctr = 1u32;
    while off < 496 {
        let stream = chacha20_block(key, ctr, &nonce);
        let take = (496 - off).min(64);
        for j in 0..take { sector[off + j] ^= stream[j]; }
        off += take;
        ctr += 1;
    }
    let tag = poly1305_mac(&otk, &rel_lba.to_le_bytes(), &sector[..496]);
    sector[496..512].copy_from_slice(&tag);
    sector
}

fn format_afs24_partition(
    disk: &mut [u8],
    part_start_lba: usize,
    part_sectors: usize,
    files: &[(&str, &[u8])],
) {
    assert!(
        part_sectors > (AFS_V24_DATA_START_LBA as usize) + 64,
        "ABANTO-AFS24 partition too small"
    );
    let write_rel = |buf: &mut [u8], rel_lba: u64, sec: &[u8; 512]| {
        let off = (part_start_lba + rel_lba as usize) * SECTOR_SIZE;
        buf[off..off + 512].copy_from_slice(sec);
    };

    // Build inode list: standard directories + pre-populated files
    let dirs = ["/", "/system", "/system/drivers", "/apps", "/samples", "/updates"];
    struct RawInode { kind: u8, path: [u8; 64], start_lba: u64, size_bytes: u32, sha3: [u8; 32] }
    let mut inodes: Vec<RawInode> = Vec::new();
    for d in dirs {
        let mut p = [0u8; 64];
        p[..d.len()].copy_from_slice(d.as_bytes());
        inodes.push(RawInode { kind: 2, path: p, start_lba: 0, size_bytes: 0, sha3: [0u8; 32] });
    }

    let qse_key = [0x42u8; 32];
    let mut cursor = AFS_V24_DATA_START_LBA + 2; // +0/+1 are ping-pong VfsRootHeader slots

    for &(vfs_path, data) in files {
        let sectors_needed = ((data.len() + 495) / 496).max(1) as u64;
        let start_lba = cursor;
        cursor += sectors_needed;
        assert!(cursor < part_sectors as u64, "ABANTO-AFS24 partition overflow");
        for s in 0..sectors_needed as usize {
            let mut raw = [0u8; 496];
            let begin = s * 496;
            if begin < data.len() {
                let take = (data.len() - begin).min(496);
                raw[..take].copy_from_slice(&data[begin..begin + take]);
            }
            let sealed = seal_sector_aead(&qse_key, start_lba + s as u64, &raw);
            write_rel(disk, start_lba + s as u64, &sealed);
        }
        let mut p = [0u8; 64];
        let take = vfs_path.len().min(64);
        p[..take].copy_from_slice(&vfs_path.as_bytes()[..take]);
        inodes.push(RawInode {
            kind: 1,
            path: p,
            start_lba,
            size_bytes: data.len() as u32,
            sha3: sha3_256(data),
        });
    }

    // Write VFS leaf pages (4 inodes/page) & compute streaming SHA3-256 Merkle root
    let mut leaf_lbas: Vec<u64> = Vec::new();
    let mut merkle_acc = [0u8; 32];
    for chunk in inodes.chunks(4) {
        let mut leaf = [0u8; 512];
        for (slot, node) in chunk.iter().enumerate() {
            let off = slot * 128;
            leaf[off] = node.kind;
            leaf[off + 1..off + 65].copy_from_slice(&node.path);
            leaf[off + 65..off + 73].copy_from_slice(&node.start_lba.to_le_bytes());
            leaf[off + 73..off + 77].copy_from_slice(&node.size_bytes.to_le_bytes());
            leaf[off + 77..off + 109].copy_from_slice(&node.sha3);

            let mut h_in = [0u8; 128];
            h_in[0..32].copy_from_slice(&merkle_acc);
            h_in[32..96].copy_from_slice(&node.path);
            h_in[96..128].copy_from_slice(&node.sha3);
            merkle_acc = sha3_256(&h_in);
        }
        let lba = cursor;
        cursor += 1;
        write_rel(disk, lba, &leaf);
        leaf_lbas.push(lba);
    }
    assert!(leaf_lbas.len() <= 60, "Too many initial VFS leaves for single DirPage");

    // VfsDirPage
    let mut vfs_dir = [0u8; 512];
    vfs_dir[0..4].copy_from_slice(&VFS_DIR_PAGE_MAGIC.to_le_bytes());
    vfs_dir[4..8].copy_from_slice(&(leaf_lbas.len() as u32).to_le_bytes());
    for (i, &ll) in leaf_lbas.iter().enumerate() {
        vfs_dir[16 + i * 8..24 + i * 8].copy_from_slice(&ll.to_le_bytes());
    }
    let dir_crc = crc32(&vfs_dir[0..508]);
    vfs_dir[508..512].copy_from_slice(&dir_crc.to_le_bytes());
    let vfs_dir_head_lba = cursor;
    cursor += 1;
    write_rel(disk, vfs_dir_head_lba, &vfs_dir);

    // Empty VfsSnapPage
    let mut vfs_snap = [0u8; 512];
    vfs_snap[0..4].copy_from_slice(&VFS_SNAP_PAGE_MAGIC.to_le_bytes());
    let snap_crc = crc32(&vfs_snap[0..508]);
    vfs_snap[508..512].copy_from_slice(&snap_crc.to_le_bytes());
    let vfs_snap_head_lba = cursor;
    cursor += 1;
    write_rel(disk, vfs_snap_head_lba, &vfs_snap);

    // PersistentDatabase (DME2) initial empty leaf + DbDirPage (sharing `cursor` floor)
    let db_leaf0_lba = cursor;
    cursor += 1;
    let db_leaf0 = [0u8; 512];
    write_rel(disk, db_leaf0_lba, &db_leaf0);
    let mut db_h_in = [0u8; 544];
    db_h_in[32..544].copy_from_slice(&db_leaf0);
    let db_table_sha3 = sha3_256(&db_h_in);

    let mut db_dir = [0u8; 512];
    db_dir[0..4].copy_from_slice(&DB_DIR_PAGE_MAGIC.to_le_bytes());
    db_dir[4..8].copy_from_slice(&1u32.to_le_bytes());
    db_dir[16..24].copy_from_slice(&db_leaf0_lba.to_le_bytes());
    let db_dir_crc = crc32(&db_dir[0..508]);
    db_dir[508..512].copy_from_slice(&db_dir_crc.to_le_bytes());
    let db_dir_head_lba = cursor;
    cursor += 1;
    write_rel(disk, db_dir_head_lba, &db_dir);

    // Write DbRootHeader (epoch 1 -> slot base_lba + 0 = 24576)
    let mut db_root = [0u8; 512];
    db_root[0..4].copy_from_slice(&DB_ROOT_MAGIC.to_le_bytes());
    db_root[4..12].copy_from_slice(&1u64.to_le_bytes()); // epoch
    db_root[12..20].copy_from_slice(&1u64.to_le_bytes()); // next_id
    db_root[20..28].copy_from_slice(&db_dir_head_lba.to_le_bytes());
    db_root[28..36].copy_from_slice(&cursor.to_le_bytes());
    db_root[36..40].copy_from_slice(&0u32.to_le_bytes()); // active_count
    db_root[40..72].copy_from_slice(&db_table_sha3);
    let db_root_crc = crc32(&db_root[0..508]);
    db_root[508..512].copy_from_slice(&db_root_crc.to_le_bytes());
    write_rel(disk, AFS_V24_DB_START_LBA, &db_root);

    // Write VfsRootHeader (epoch 1 -> slot base_lba + 0 = 32768)
    let mut vfs_root = [0u8; 512];
    vfs_root[0..4].copy_from_slice(&VFS_ROOT_MAGIC.to_le_bytes());
    vfs_root[4..12].copy_from_slice(&1u64.to_le_bytes()); // epoch
    vfs_root[12..20].copy_from_slice(&vfs_dir_head_lba.to_le_bytes());
    vfs_root[20..28].copy_from_slice(&vfs_snap_head_lba.to_le_bytes());
    vfs_root[28..36].copy_from_slice(&cursor.to_le_bytes());
    vfs_root[36..40].copy_from_slice(&(inodes.len() as u32).to_le_bytes());
    vfs_root[40..44].copy_from_slice(&0u32.to_le_bytes()); // snap_count
    vfs_root[44..76].copy_from_slice(&merkle_acc);
    let vfs_root_crc = crc32(&vfs_root[0..508]);
    vfs_root[508..512].copy_from_slice(&vfs_root_crc.to_le_bytes());
    write_rel(disk, AFS_V24_DATA_START_LBA, &vfs_root);

    // Triple-mirrored Afs24UltimaSuperBlock at [0, 16384, 32766]
    let label = b"ABANTO-AFS24";
    let root_obj = sha3_256(label);
    let mut sb = [0u8; 512];
    sb[0..4].copy_from_slice(&AFS_V24_MAGIC_SUPERBLOCK.to_le_bytes());
    sb[4..6].copy_from_slice(&AFS_V24_FORMAT_VERSION.to_le_bytes());
    sb[6..8].copy_from_slice(&512u16.to_le_bytes());
    sb[8..16].copy_from_slice(&(part_sectors as u64).to_le_bytes());
    sb[16..24].copy_from_slice(&((part_sectors as u64).saturating_sub(cursor)).to_le_bytes());
    sb[24..40].copy_from_slice(&root_obj[..16]);
    sb[40..48].copy_from_slice(&32_000u64.to_le_bytes());
    sb[48..48 + label.len()].copy_from_slice(label);
    let sb_crc = crc32(&sb);
    sb[112..116].copy_from_slice(&sb_crc.to_le_bytes());
    for &lba in SUPERBLOCK_MIRROR_LBAS.iter() {
        write_rel(disk, lba, &sb);
    }

    // Triple-mirrored Afs24UltimaDescriptor at [32000, 32001, 32767]
    let mut desc = [0u8; 512];
    desc[0..4].copy_from_slice(&AFS_V24_MAGIC_ULTIMA.to_le_bytes());
    desc[4..6].copy_from_slice(&AFS_V24_FORMAT_VERSION.to_le_bytes());
    desc[6..10].copy_from_slice(&AFS_V24_ETERNITY_HORIZON.to_le_bytes());
    desc[10..12].copy_from_slice(&16u16.to_le_bytes());
    desc[12..16].copy_from_slice(&0x0000_0408u32.to_le_bytes());
    desc[16..18].copy_from_slice(&480u16.to_le_bytes());
    desc[18..20].copy_from_slice(&512u16.to_le_bytes());
    desc[20..52].copy_from_slice(&merkle_acc);
    let desc_crc = crc32(&desc[0..508]);
    desc[508..512].copy_from_slice(&desc_crc.to_le_bytes());
    for &lba in DESCRIPTOR_MIRROR_LBAS.iter() {
        write_rel(disk, lba, &desc);
    }

    // Strict self-check: confirm 3x 0xAF240001 superblocks and 3x 2426 CE descriptors
    // with valid IEEE CRC32 are persisted in Partition 2 (`abanto://`).
    let mut sb_ok = 0u8;
    for &lba in SUPERBLOCK_MIRROR_LBAS.iter() {
        let off = (part_start_lba + lba as usize) * SECTOR_SIZE;
        let sec = &disk[off..off + 512];
        let magic = u32::from_le_bytes([sec[0], sec[1], sec[2], sec[3]]);
        let stored = u32::from_le_bytes([sec[112], sec[113], sec[114], sec[115]]);
        let mut check = [0u8; 512];
        check.copy_from_slice(sec);
        check[112..116].copy_from_slice(&0u32.to_le_bytes());
        if magic == AFS_V24_MAGIC_SUPERBLOCK && crc32(&check) == stored {
            sb_ok += 1;
        }
    }
    let mut desc_ok = 0u8;
    for &lba in DESCRIPTOR_MIRROR_LBAS.iter() {
        let off = (part_start_lba + lba as usize) * SECTOR_SIZE;
        let sec = &disk[off..off + 512];
        let magic = u32::from_le_bytes([sec[0], sec[1], sec[2], sec[3]]);
        let horizon = u32::from_le_bytes([sec[6], sec[7], sec[8], sec[9]]);
        let stored = u32::from_le_bytes([sec[508], sec[509], sec[510], sec[511]]);
        if magic == AFS_V24_MAGIC_ULTIMA && horizon == AFS_V24_ETERNITY_HORIZON && crc32(&sec[0..508]) == stored {
            desc_ok += 1;
        }
    }
    assert!(
        sb_ok == 3 && desc_ok == 3,
        "[ERROR] AbantoFS v24 format verification failed (sb={sb_ok}/3, desc={desc_ok}/3)"
    );
    println!(
        "[xtask] Verified ABANTO-AFS24 (abanto://): 0xAF240001 SB {sb_ok}/3, 2426 CE Desc {desc_ok}/3"
    );
}

#[allow(clippy::too_many_arguments)]
fn assemble_hybrid_disk_image(
    img_path: &Path,
    mbr_code: &[u8],
    stage2_bin: &[u8],
    uefi_bytes: &[u8],
    limine_conf: &[u8],
    kernel_bytes: &[u8],
    os_bytes: &[u8],
    gui_bytes: &[u8],
    adm_v1_bytes: &[u8],
    adm_v2_bytes: &[u8],
    aep_video_bytes: &[u8],
    aep_firefox_bytes: &[u8],
    adm_abantofs_bytes: &[u8],
    adm_abantofs_v25_bytes: &[u8],
    adm_ata_ahci_bytes: &[u8],
    adm_acpi_power_bytes: &[u8],
    adm_netstack_bytes: &[u8],
    adm_ps2_mouse_bytes: &[u8],
    adm_usb_hid_bytes: &[u8],
    adm_hybrid_input_bytes: &[u8],
    adm_asutra_gpu_bytes: &[u8],
    aep_chrome_bytes: &[u8],
    aep_keyboard_bytes: &[u8],
) {
    let mut disk = vec![0u8; DISK_SIZE_BYTES];

    // 1. Format FAT32 ESP (Partition 1: LBA 2048..=133119)
    let (
        kernel_lba,
        os_lba,
        gui_lba,
        adm_v1_lba,
        adm_v2_lba,
        aep_video_lba,
        aep_firefox_lba,
        adm_abantofs_lba,
        adm_abantofs_v25_lba,
        adm_ata_ahci_lba,
        adm_netstack_lba,
        adm_asutra_gpu_lba,
    ) = {
        let mut fat = Fat32Builder::new(&mut disk);
        fat.format_headers();

        let root_c = fat.alloc_clusters(1);
        let efi_c = fat.alloc_clusters(1);
        let efi_boot_c = fat.alloc_clusters(1);
        let boot_c = fat.alloc_clusters(1);
        let samples_c = fat.alloc_clusters(1);
        let updates_c = fat.alloc_clusters(1);
        let system_c = fat.alloc_clusters(1);
        let drivers_c = fat.alloc_clusters(1);
        let apps_c = fat.alloc_clusters(1);

        let (bootx64_c, _) = fat.write_file(uefi_bytes);
        let (lim_c, _) = fat.write_file(limine_conf);
        let (akb_c, akb_lba) = fat.write_file(kernel_bytes);
        let (aos_c, aos_lba) = fat.write_file(os_bytes);
        let (aui_c, aui_lba) = fat.write_file(gui_bytes);
        let (adm1_c, adm1_lba) = fat.write_file(adm_v1_bytes);
        let (adm2_c, adm2_lba) = fat.write_file(adm_v2_bytes);
        let (vid_c, vid_lba) = fat.write_file(aep_video_bytes);
        let (ff_c, ff_lba) = fat.write_file(aep_firefox_bytes);
        let (afs1_c, afs1_lba) = fat.write_file(adm_abantofs_bytes);
        let (afs2_c, afs2_lba) = fat.write_file(adm_abantofs_v25_bytes);
        let (ata_c, ata_lba) = fat.write_file(adm_ata_ahci_bytes);
        let (pwr_c, _) = fat.write_file(adm_acpi_power_bytes);
        let (net_c, net_lba) = fat.write_file(adm_netstack_bytes);
        let (ps2_c, _) = fat.write_file(adm_ps2_mouse_bytes);
        let (hid_c, _) = fat.write_file(adm_usb_hid_bytes);
        let (hyb_c, _) = fat.write_file(adm_hybrid_input_bytes);
        let (gpu_c, gpu_lba) = fat.write_file(adm_asutra_gpu_bytes);
        let (chr_c, _) = fat.write_file(aep_chrome_bytes);
        let (kb_c, _) = fat.write_file(aep_keyboard_bytes);

        fat.write_dir_entries(
            root_c,
            &[
                FatDirItem { name: "EFI".into(), sfn_idx: 1, is_dir: true, cluster: efi_c, size: 0 },
                FatDirItem { name: "boot".into(), sfn_idx: 2, is_dir: true, cluster: boot_c, size: 0 },
                FatDirItem { name: "samples".into(), sfn_idx: 3, is_dir: true, cluster: samples_c, size: 0 },
                FatDirItem { name: "updates".into(), sfn_idx: 4, is_dir: true, cluster: updates_c, size: 0 },
                FatDirItem { name: "system".into(), sfn_idx: 5, is_dir: true, cluster: system_c, size: 0 },
                FatDirItem { name: "apps".into(), sfn_idx: 6, is_dir: true, cluster: apps_c, size: 0 },
                FatDirItem { name: "limine.conf".into(), sfn_idx: 7, is_dir: false, cluster: lim_c, size: limine_conf.len() as u32 },
            ],
        );
        fat.write_dir_entries(
            efi_c,
            &[
                FatDirItem { name: ".".into(), sfn_idx: 0, is_dir: true, cluster: efi_c, size: 0 },
                FatDirItem { name: "..".into(), sfn_idx: 0, is_dir: true, cluster: root_c, size: 0 },
                FatDirItem { name: "BOOT".into(), sfn_idx: 1, is_dir: true, cluster: efi_boot_c, size: 0 },
            ],
        );
        fat.write_dir_entries(
            efi_boot_c,
            &[
                FatDirItem { name: ".".into(), sfn_idx: 0, is_dir: true, cluster: efi_boot_c, size: 0 },
                FatDirItem { name: "..".into(), sfn_idx: 0, is_dir: true, cluster: efi_c, size: 0 },
                FatDirItem { name: "BOOTX64.EFI".into(), sfn_idx: 1, is_dir: false, cluster: bootx64_c, size: uefi_bytes.len() as u32 },
            ],
        );
        fat.write_dir_entries(
            boot_c,
            &[
                FatDirItem { name: ".".into(), sfn_idx: 0, is_dir: true, cluster: boot_c, size: 0 },
                FatDirItem { name: "..".into(), sfn_idx: 0, is_dir: true, cluster: root_c, size: 0 },
                FatDirItem { name: "abanto-kernel.akb".into(), sfn_idx: 1, is_dir: false, cluster: akb_c, size: kernel_bytes.len() as u32 },
                FatDirItem { name: "abanto-os.aos".into(), sfn_idx: 2, is_dir: false, cluster: aos_c, size: os_bytes.len() as u32 },
                FatDirItem { name: "asutra-gui.aui".into(), sfn_idx: 3, is_dir: false, cluster: aui_c, size: gui_bytes.len() as u32 },
                FatDirItem { name: "limine.conf".into(), sfn_idx: 4, is_dir: false, cluster: lim_c, size: limine_conf.len() as u32 },
            ],
        );
        fat.write_dir_entries(
            samples_c,
            &[
                FatDirItem { name: ".".into(), sfn_idx: 0, is_dir: true, cluster: samples_c, size: 0 },
                FatDirItem { name: "..".into(), sfn_idx: 0, is_dir: true, cluster: root_c, size: 0 },
                FatDirItem { name: "audio.adm".into(), sfn_idx: 1, is_dir: false, cluster: adm1_c, size: adm_v1_bytes.len() as u32 },
                FatDirItem { name: "audio_v2.adm".into(), sfn_idx: 2, is_dir: false, cluster: adm2_c, size: adm_v2_bytes.len() as u32 },
                FatDirItem { name: "videoplayer.aep".into(), sfn_idx: 3, is_dir: false, cluster: vid_c, size: aep_video_bytes.len() as u32 },
                FatDirItem { name: "firefox.aep".into(), sfn_idx: 4, is_dir: false, cluster: ff_c, size: aep_firefox_bytes.len() as u32 },
                FatDirItem { name: "abantofs.adm".into(), sfn_idx: 5, is_dir: false, cluster: afs1_c, size: adm_abantofs_bytes.len() as u32 },
                FatDirItem { name: "ata_ahci.adm".into(), sfn_idx: 6, is_dir: false, cluster: ata_c, size: adm_ata_ahci_bytes.len() as u32 },
                FatDirItem { name: "acpi_power.adm".into(), sfn_idx: 7, is_dir: false, cluster: pwr_c, size: adm_acpi_power_bytes.len() as u32 },
                FatDirItem { name: "netstack.adm".into(), sfn_idx: 8, is_dir: false, cluster: net_c, size: adm_netstack_bytes.len() as u32 },
                FatDirItem { name: "ps2_mouse.adm".into(), sfn_idx: 9, is_dir: false, cluster: ps2_c, size: adm_ps2_mouse_bytes.len() as u32 },
                FatDirItem { name: "usb_xhci_hid.adm".into(), sfn_idx: 10, is_dir: false, cluster: hid_c, size: adm_usb_hid_bytes.len() as u32 },
                FatDirItem { name: "chrome.aep".into(), sfn_idx: 11, is_dir: false, cluster: chr_c, size: aep_chrome_bytes.len() as u32 },
                FatDirItem { name: "keyboard.aep".into(), sfn_idx: 12, is_dir: false, cluster: kb_c, size: aep_keyboard_bytes.len() as u32 },
                FatDirItem { name: "hybrid_input.adm".into(), sfn_idx: 13, is_dir: false, cluster: hyb_c, size: adm_hybrid_input_bytes.len() as u32 },
                FatDirItem { name: "asutra_gpu.adm".into(), sfn_idx: 14, is_dir: false, cluster: gpu_c, size: adm_asutra_gpu_bytes.len() as u32 },
            ],
        );
        fat.write_dir_entries(
            updates_c,
            &[
                FatDirItem { name: ".".into(), sfn_idx: 0, is_dir: true, cluster: updates_c, size: 0 },
                FatDirItem { name: "..".into(), sfn_idx: 0, is_dir: true, cluster: root_c, size: 0 },
                FatDirItem { name: "abantofs_v25.adm".into(), sfn_idx: 1, is_dir: false, cluster: afs2_c, size: adm_abantofs_v25_bytes.len() as u32 },
            ],
        );
        fat.write_dir_entries(
            system_c,
            &[
                FatDirItem { name: ".".into(), sfn_idx: 0, is_dir: true, cluster: system_c, size: 0 },
                FatDirItem { name: "..".into(), sfn_idx: 0, is_dir: true, cluster: root_c, size: 0 },
                FatDirItem { name: "drivers".into(), sfn_idx: 1, is_dir: true, cluster: drivers_c, size: 0 },
            ],
        );
        fat.write_dir_entries(
            drivers_c,
            &[
                FatDirItem { name: ".".into(), sfn_idx: 0, is_dir: true, cluster: drivers_c, size: 0 },
                FatDirItem { name: "..".into(), sfn_idx: 0, is_dir: true, cluster: system_c, size: 0 },
                FatDirItem { name: "abantofs.adm".into(), sfn_idx: 1, is_dir: false, cluster: afs1_c, size: adm_abantofs_bytes.len() as u32 },
                FatDirItem { name: "ata_ahci.adm".into(), sfn_idx: 2, is_dir: false, cluster: ata_c, size: adm_ata_ahci_bytes.len() as u32 },
                FatDirItem { name: "acpi_power.adm".into(), sfn_idx: 3, is_dir: false, cluster: pwr_c, size: adm_acpi_power_bytes.len() as u32 },
                FatDirItem { name: "netstack.adm".into(), sfn_idx: 4, is_dir: false, cluster: net_c, size: adm_netstack_bytes.len() as u32 },
                FatDirItem { name: "ps2_mouse.adm".into(), sfn_idx: 5, is_dir: false, cluster: ps2_c, size: adm_ps2_mouse_bytes.len() as u32 },
                FatDirItem { name: "usb_xhci_hid.adm".into(), sfn_idx: 6, is_dir: false, cluster: hid_c, size: adm_usb_hid_bytes.len() as u32 },
                FatDirItem { name: "hybrid_input.adm".into(), sfn_idx: 7, is_dir: false, cluster: hyb_c, size: adm_hybrid_input_bytes.len() as u32 },
                FatDirItem { name: "asutra_gpu.adm".into(), sfn_idx: 8, is_dir: false, cluster: gpu_c, size: adm_asutra_gpu_bytes.len() as u32 },
            ],
        );
        fat.write_dir_entries(
            apps_c,
            &[
                FatDirItem { name: ".".into(), sfn_idx: 0, is_dir: true, cluster: apps_c, size: 0 },
                FatDirItem { name: "..".into(), sfn_idx: 0, is_dir: true, cluster: root_c, size: 0 },
            ],
        );

        let fsi_off = (ESP_START_LBA + 1) * SECTOR_SIZE + 492;
        fat.disk[fsi_off..fsi_off + 4].copy_from_slice(&fat.next_cluster.to_le_bytes());

        (
            akb_lba as u64,
            aos_lba as u64,
            aui_lba as u64,
            adm1_lba as u64,
            adm2_lba as u64,
            vid_lba as u64,
            ff_lba as u64,
            afs1_lba as u64,
            afs2_lba as u64,
            ata_lba as u64,
            net_lba as u64,
            gpu_lba as u64,
        )
    };

    // 2. Format GPT Partition 2 (`ABANTO-AFS24`, AbantoFS v24, LBA 133120..=393182)
    format_afs24_partition(
        &mut disk,
        AFS24_PART_START_LBA,
        AFS24_PART_SECTORS,
        &[
            ("/samples/audio.adm", adm_v1_bytes),
            ("/samples/audio_v2.adm", adm_v2_bytes),
            ("/samples/videoplayer.aep", aep_video_bytes),
            ("/samples/firefox.aep", aep_firefox_bytes),
            ("/samples/abantofs.adm", adm_abantofs_bytes),
            ("/samples/ata_ahci.adm", adm_ata_ahci_bytes),
            ("/samples/acpi_power.adm", adm_acpi_power_bytes),
            ("/samples/netstack.adm", adm_netstack_bytes),
            ("/samples/ps2_mouse.adm", adm_ps2_mouse_bytes),
            ("/samples/usb_xhci_hid.adm", adm_usb_hid_bytes),
            ("/samples/hybrid_input.adm", adm_hybrid_input_bytes),
            ("/samples/asutra_gpu.adm", adm_asutra_gpu_bytes),
            ("/samples/chrome.aep", aep_chrome_bytes),
            ("/samples/keyboard.aep", aep_keyboard_bytes),
            ("/system/drivers/abantofs.adm", adm_abantofs_bytes),
            ("/system/drivers/ata_ahci.adm", adm_ata_ahci_bytes),
            ("/system/drivers/acpi_power.adm", adm_acpi_power_bytes),
            ("/system/drivers/netstack.adm", adm_netstack_bytes),
            ("/system/drivers/ps2_mouse.adm", adm_ps2_mouse_bytes),
            ("/system/drivers/usb_xhci_hid.adm", adm_usb_hid_bytes),
            ("/system/drivers/hybrid_input.adm", adm_hybrid_input_bytes),
            ("/system/drivers/asutra_gpu.adm", adm_asutra_gpu_bytes),
            ("/updates/abantofs_v25.adm", adm_abantofs_v25_bytes),
        ],
    );

    // 3. Write Legacy BIOS Stage-1 MBR at LBA 0 + Protective GPT Entry + 0x55AA
    disk[0..mbr_code.len()].copy_from_slice(mbr_code);
    disk[440..444].copy_from_slice(&0xAB80_0001u32.to_le_bytes());
    let part0 = &mut disk[446..462];
    part0[0] = 0x80; // Bootable flag for strict Legacy BIOSes
    part0[1..4].copy_from_slice(&[0x00, 0x02, 0x00]);
    part0[4] = 0xEE; // GPT Protective MBR
    part0[5..8].copy_from_slice(&[0xFF, 0xFF, 0xFF]);
    part0[8..12].copy_from_slice(&1u32.to_le_bytes());
    part0[12..16].copy_from_slice(&((TOTAL_SECTORS - 1) as u32).to_le_bytes());
    disk[510] = 0x55;
    disk[511] = 0xAA;

    // 4. Write Abanto Boot Manifest at LBA 34 and Stage-2 Binary at LBA 35+
    let stage2_sectors = ((stage2_bin.len() + 511) / 512) as u32;
    let m_off = MANIFEST_LBA * SECTOR_SIZE;
    disk[m_off..m_off + 8].copy_from_slice(&MANIFEST_MAGIC.to_le_bytes());
    disk[m_off + 8..m_off + 12].copy_from_slice(&stage2_sectors.to_le_bytes());
    disk[m_off + 16..m_off + 24].copy_from_slice(&kernel_lba.to_le_bytes());
    disk[m_off + 24..m_off + 32].copy_from_slice(&(kernel_bytes.len() as u64).to_le_bytes());
    disk[m_off + 32..m_off + 40].copy_from_slice(&os_lba.to_le_bytes());
    disk[m_off + 40..m_off + 48].copy_from_slice(&(os_bytes.len() as u64).to_le_bytes());
    disk[m_off + 48..m_off + 56].copy_from_slice(&gui_lba.to_le_bytes());
    disk[m_off + 56..m_off + 64].copy_from_slice(&(gui_bytes.len() as u64).to_le_bytes());
    disk[m_off + 64..m_off + 72].copy_from_slice(&adm_v1_lba.to_le_bytes());
    disk[m_off + 72..m_off + 80].copy_from_slice(&(adm_v1_bytes.len() as u64).to_le_bytes());
    disk[m_off + 80..m_off + 88].copy_from_slice(&adm_v2_lba.to_le_bytes());
    disk[m_off + 88..m_off + 96].copy_from_slice(&(adm_v2_bytes.len() as u64).to_le_bytes());
    disk[m_off + 96..m_off + 104].copy_from_slice(&aep_video_lba.to_le_bytes());
    disk[m_off + 104..m_off + 112].copy_from_slice(&(aep_video_bytes.len() as u64).to_le_bytes());
    disk[m_off + 112..m_off + 120].copy_from_slice(&aep_firefox_lba.to_le_bytes());
    disk[m_off + 120..m_off + 128].copy_from_slice(&(aep_firefox_bytes.len() as u64).to_le_bytes());
    disk[m_off + 128..m_off + 136].copy_from_slice(&adm_abantofs_lba.to_le_bytes());
    disk[m_off + 136..m_off + 144].copy_from_slice(&(adm_abantofs_bytes.len() as u64).to_le_bytes());
    disk[m_off + 144..m_off + 152].copy_from_slice(&adm_abantofs_v25_lba.to_le_bytes());
    disk[m_off + 152..m_off + 160].copy_from_slice(&(adm_abantofs_v25_bytes.len() as u64).to_le_bytes());
    disk[m_off + 160..m_off + 168].copy_from_slice(&adm_ata_ahci_lba.to_le_bytes());
    disk[m_off + 168..m_off + 176].copy_from_slice(&(adm_ata_ahci_bytes.len() as u64).to_le_bytes());
    disk[m_off + 176..m_off + 184].copy_from_slice(&adm_netstack_lba.to_le_bytes());
    disk[m_off + 184..m_off + 192].copy_from_slice(&(adm_netstack_bytes.len() as u64).to_le_bytes());
    disk[m_off + 192..m_off + 200].copy_from_slice(&adm_asutra_gpu_lba.to_le_bytes());
    disk[m_off + 200..m_off + 208].copy_from_slice(&(adm_asutra_gpu_bytes.len() as u64).to_le_bytes());

    let s2_off = STAGE2_LBA * SECTOR_SIZE;
    disk[s2_off..s2_off + stage2_bin.len()].copy_from_slice(stage2_bin);

    // 5. Write Primary & Backup GPT Partition Entries (2 Partitions) and GPT Headers
    let mut part_array = vec![0u8; 128 * 128];
    // Partition 1: EFI System Partition GUID: C12A7328-F81F-11D2-BA4B-00A0C93EC93B
    let esp_type_guid: [u8; 16] = [
        0x28, 0x73, 0x2A, 0xC1, 0x1F, 0xF8, 0xD2, 0x11,
        0xBA, 0x4B, 0x00, 0xA0, 0xC9, 0x3E, 0xC9, 0x3B,
    ];
    let esp_uniq_guid: [u8; 16] = [
        0xA8, 0xB0, 0x80, 0x00, 0x10, 0x20, 0x40, 0x80,
        0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x01,
    ];
    part_array[0..16].copy_from_slice(&esp_type_guid);
    part_array[16..32].copy_from_slice(&esp_uniq_guid);
    part_array[32..40].copy_from_slice(&(ESP_START_LBA as u64).to_le_bytes());
    part_array[40..48].copy_from_slice(&(ESP_END_LBA as u64).to_le_bytes());
    for (i, ch) in "ABANTO-ESP".encode_utf16().enumerate() {
        part_array[56 + i * 2..58 + i * 2].copy_from_slice(&ch.to_le_bytes());
    }

    // Partition 2: AbantoFS v24 Data Partition (0FC63DAF-8483-4772-8E79-3D69D8477DE4)
    let afs_type_guid: [u8; 16] = [
        0xAF, 0x3D, 0xC6, 0x0F, 0x83, 0x84, 0x72, 0x47,
        0x8E, 0x79, 0x3D, 0x69, 0xD8, 0x47, 0x7D, 0xE4,
    ];
    let afs_uniq_guid: [u8; 16] = [
        0xA8, 0xB0, 0x80, 0x00, 0x24, 0xAF, 0x40, 0x80,
        0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x02,
    ];
    let p2 = &mut part_array[128..256];
    p2[0..16].copy_from_slice(&afs_type_guid);
    p2[16..32].copy_from_slice(&afs_uniq_guid);
    p2[32..40].copy_from_slice(&(AFS24_PART_START_LBA as u64).to_le_bytes());
    p2[40..48].copy_from_slice(&(AFS24_PART_END_LBA as u64).to_le_bytes());
    for (i, ch) in "ABANTO-AFS24".encode_utf16().enumerate() {
        p2[56 + i * 2..58 + i * 2].copy_from_slice(&ch.to_le_bytes());
    }

    let part_crc = crc32(&part_array);

    disk[2 * SECTOR_SIZE..2 * SECTOR_SIZE + part_array.len()].copy_from_slice(&part_array);
    let backup_arr_lba = TOTAL_SECTORS - 33;
    disk[backup_arr_lba * SECTOR_SIZE..backup_arr_lba * SECTOR_SIZE + part_array.len()]
        .copy_from_slice(&part_array);

    let disk_guid: [u8; 16] = [
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x47, 0x88,
        0x99, 0xAA, 0xAB, 0xBA, 0x70, 0x80, 0x00, 0x08,
    ];

    let build_gpt_hdr = |my_lba: u64, alt_lba: u64, entries_lba: u64| -> [u8; 512] {
        let mut h = [0u8; 512];
        h[0..8].copy_from_slice(b"EFI PART");
        h[8..12].copy_from_slice(&0x0001_0000u32.to_le_bytes());
        h[12..16].copy_from_slice(&92u32.to_le_bytes());
        h[24..32].copy_from_slice(&my_lba.to_le_bytes());
        h[32..40].copy_from_slice(&alt_lba.to_le_bytes());
        h[40..48].copy_from_slice(&(ESP_START_LBA as u64).to_le_bytes());
        h[48..56].copy_from_slice(&(AFS24_PART_END_LBA as u64).to_le_bytes());
        h[56..72].copy_from_slice(&disk_guid);
        h[72..80].copy_from_slice(&entries_lba.to_le_bytes());
        h[80..84].copy_from_slice(&128u32.to_le_bytes());
        h[84..88].copy_from_slice(&128u32.to_le_bytes());
        h[88..92].copy_from_slice(&part_crc.to_le_bytes());
        let hcrc = crc32(&h[0..92]);
        h[16..20].copy_from_slice(&hcrc.to_le_bytes());
        h
    };

    let pri_hdr = build_gpt_hdr(1, (TOTAL_SECTORS - 1) as u64, 2);
    let bak_hdr = build_gpt_hdr((TOTAL_SECTORS - 1) as u64, 1, backup_arr_lba as u64);
    disk[SECTOR_SIZE..2 * SECTOR_SIZE].copy_from_slice(&pri_hdr);
    disk[(TOTAL_SECTORS - 1) * SECTOR_SIZE..TOTAL_SECTORS * SECTOR_SIZE].copy_from_slice(&bak_hdr);

    fs::write(img_path, &disk).expect("write build/abanto.img");
}
