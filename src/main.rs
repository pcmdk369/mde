use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    env,
    fs::{self, File},
    io::{self, Read},
    path::Path,
    process::ExitCode,
};
use walkdir::WalkDir;

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

#[derive(Debug, Serialize, Deserialize)]
struct Manifest {
    format_version: u32,
    algorithm: String,
    entries: Vec<ManifestEntry>,
}

#[derive(Debug, Serialize, Deserialize)]
struct ManifestEntry {
    path: String,
    sha256: String,
    size_bytes: u64,
}

fn sha256_file(path: &Path) -> io::Result<(String, u64)> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buffer = [0_u8; 64 * 1024];
    let mut size = 0_u64;

    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
        size += read as u64;
    }

    Ok((format!("{:x}", hasher.finalize()), size))
}

fn collect_files(root: &Path) -> io::Result<Vec<ManifestEntry>> {
    let root = root.canonicalize()?;
    let mut entries = Vec::new();

    for item in WalkDir::new(&root).follow_links(false) {
        let item = item.map_err(io::Error::other)?;
        if !item.file_type().is_file() {
            continue;
        }

        let path = item.path();
        let relative = path
            .strip_prefix(&root)
            .map_err(io::Error::other)?
            .to_string_lossy()
            .replace('\\', "/");

        let (sha256, size_bytes) = sha256_file(path)?;
        entries.push(ManifestEntry {
            path: relative,
            sha256,
            size_bytes,
        });
    }

    entries.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(entries)
}

fn create_baseline(directory: &Path, manifest_path: &Path) -> Result<(), String> {
    if !directory.is_dir() {
        return Err(format!("Not a directory: {}", directory.display()));
    }

    let entries = collect_files(directory).map_err(|e| e.to_string())?;
    let manifest = Manifest {
        format_version: 1,
        algorithm: "SHA-256".to_string(),
        entries,
    };

    let output = serde_json::to_vec_pretty(&manifest).map_err(|e| e.to_string())?;
    if let Some(parent) = manifest_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
    }
    fs::write(manifest_path, output).map_err(|e| e.to_string())?;

    println!(
        "Baseline created: {} files recorded in {}",
        manifest.entries.len(),
        manifest_path.display()
    );
    println!("Keep the manifest outside the monitored directory and protect it separately.");
    Ok(())
}

fn verify_baseline(directory: &Path, manifest_path: &Path) -> Result<bool, String> {
    let raw = fs::read(manifest_path).map_err(|e| e.to_string())?;
    let manifest: Manifest = serde_json::from_slice(&raw).map_err(|e| e.to_string())?;
    if manifest.format_version != 1 || manifest.algorithm != "SHA-256" {
        return Err("Unsupported manifest version or hash algorithm".to_string());
    }

    let current = collect_files(directory).map_err(|e| e.to_string())?;
    let expected: BTreeMap<String, (String, u64)> = manifest
        .entries
        .into_iter()
        .map(|entry| (entry.path, (entry.sha256, entry.size_bytes)))
        .collect();
    let actual: BTreeMap<String, (String, u64)> = current
        .into_iter()
        .map(|entry| (entry.path, (entry.sha256, entry.size_bytes)))
        .collect();

    let mut differences = 0usize;
    let all_paths: BTreeSet<&String> = expected.keys().chain(actual.keys()).collect();

    for path in all_paths {
        match (expected.get(path), actual.get(path)) {
            (Some((old_hash, _)), Some((new_hash, _))) if old_hash != new_hash => {
                println!("MODIFIED  {path}");
                differences += 1;
            }
            (Some(_), None) => {
                println!("MISSING   {path}");
                differences += 1;
            }
            (None, Some(_)) => {
                println!("NEW       {path}");
                differences += 1;
            }
            _ => {}
        }
    }

    if differences == 0 {
        println!(
            "PASS: all {} baseline files match; no additions detected.",
            expected.len()
        );
        Ok(true)
    } else {
        println!("FAIL: {differences} integrity difference(s) detected.");
        Ok(false)
    }
}

#[cfg(unix)]
fn apply_readonly(path: &Path, readonly: bool) -> io::Result<()> {
    let metadata = fs::metadata(path)?;
    let mut permissions = metadata.permissions();
    let mode = permissions.mode();
    // Freeze removes all write bits. Unfreeze restores owner-write only, avoiding
    // accidental group/world write access.
    permissions.set_mode(if readonly {
        mode & !0o222
    } else {
        mode | 0o200
    });
    fs::set_permissions(path, permissions)
}

#[cfg(not(unix))]
fn apply_readonly(path: &Path, readonly: bool) -> io::Result<()> {
    let metadata = fs::metadata(path)?;
    let mut permissions = metadata.permissions();
    permissions.set_readonly(readonly);
    fs::set_permissions(path, permissions)
}

fn set_file_readonly(path: &Path, readonly: bool) -> Result<(), String> {
    let metadata = fs::symlink_metadata(path).map_err(|e| e.to_string())?;
    if !metadata.is_file() {
        return Err(
            "Only regular files are supported; directories and symlinks are refused.".into(),
        );
    }

    apply_readonly(path, readonly).map_err(|e| e.to_string())?;

    if readonly {
        println!("READ-ONLY flag set: {}", path.display());
        println!("Note: this is a basic local permission, not tamper-proof protection against an administrator or privileged process.");
    } else {
        println!("READ-ONLY flag cleared: {}", path.display());
    }
    Ok(())
}

fn usage() {
    eprintln!("PCMDK369 Micro Defence Engine (MDE) v0.1.0");
    eprintln!();
    eprintln!("Usage:");
    eprintln!("  mde baseline <directory> <manifest.json>  Create a SHA-256 integrity baseline");
    eprintln!("  mde verify   <directory> <manifest.json>  Detect changed, missing and new files");
    eprintln!("  mde inspect  <file>                       Print file SHA-256 and size");
    eprintln!("  mde freeze   <file>                       Set the file read-only flag");
    eprintln!("  mde unfreeze <file>                       Clear the file read-only flag");
    eprintln!();
    eprintln!("This MVP is a local integrity/protection utility. It is not a network firewall, antivirus, or complete DLP agent.");
}

fn run(args: &[String]) -> Result<ExitCode, String> {
    match args.get(1).map(String::as_str) {
        Some("baseline") if args.len() == 4 => {
            create_baseline(Path::new(&args[2]), Path::new(&args[3]))?;
            Ok(ExitCode::SUCCESS)
        }
        Some("verify") if args.len() == 4 => {
            let passed = verify_baseline(Path::new(&args[2]), Path::new(&args[3]))?;
            Ok(if passed {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(2)
            })
        }
        Some("inspect") if args.len() == 3 => {
            let (hash, size) = sha256_file(Path::new(&args[2])).map_err(|e| e.to_string())?;
            println!("File:   {}", args[2]);
            println!("Size:   {size} bytes");
            println!("SHA256: {hash}");
            Ok(ExitCode::SUCCESS)
        }
        Some("freeze") if args.len() == 3 => {
            set_file_readonly(Path::new(&args[2]), true)?;
            Ok(ExitCode::SUCCESS)
        }
        Some("unfreeze") if args.len() == 3 => {
            set_file_readonly(Path::new(&args[2]), false)?;
            Ok(ExitCode::SUCCESS)
        }
        _ => {
            usage();
            Ok(ExitCode::from(64))
        }
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    match run(&args) {
        Ok(code) => code,
        Err(error) => {
            eprintln!("MDE error: {error}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn sha256_matches_known_vector() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("sample.txt");
        fs::write(&file, b"abc").unwrap();
        let (hash, size) = sha256_file(&file).unwrap();
        assert_eq!(
            hash,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(size, 3);
    }

    #[test]
    fn baseline_detects_modified_file() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("data");
        fs::create_dir(&root).unwrap();
        let file = root.join("record.txt");
        let mut handle = File::create(&file).unwrap();
        handle.write_all(b"original").unwrap();

        let manifest = dir.path().join("baseline.json");
        create_baseline(&root, &manifest).unwrap();
        fs::write(&file, b"changed").unwrap();

        assert!(!verify_baseline(&root, &manifest).unwrap());
    }
}
