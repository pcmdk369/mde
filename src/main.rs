use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    env,
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    path::{Component, Path, PathBuf},
    process::ExitCode,
};
use walkdir::WalkDir;

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

const MANIFEST_VERSION: u32 = 1;
const HASH_ALGORITHM: &str = "SHA-256";

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    format_version: u32,
    algorithm: String,
    entries: Vec<ManifestEntry>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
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
        if read == 0 { break; }
        hasher.update(&buffer[..read]);
        size = size.checked_add(read as u64)
            .ok_or_else(|| io::Error::other("file size overflow"))?;
    }
    Ok((format!("{:x}", hasher.finalize()), size))
}

fn collect_files(root: &Path) -> io::Result<Vec<ManifestEntry>> {
    let root = root.canonicalize()?;
    if !root.is_dir() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "monitored path is not a directory"));
    }
    let mut entries = Vec::new();
    for item in WalkDir::new(&root).follow_links(false).sort_by_file_name() {
        let item = item.map_err(io::Error::other)?;
        if !item.file_type().is_file() { continue; }
        let relative = item.path().strip_prefix(&root)
            .map_err(io::Error::other)?
            .to_string_lossy().replace('\\', "/");
        let (sha256, size_bytes) = sha256_file(item.path())?;
        entries.push(ManifestEntry { path: relative, sha256, size_bytes });
    }
    entries.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(entries)
}

fn validate_manifest(manifest: &Manifest) -> Result<(), String> {
    if manifest.format_version != MANIFEST_VERSION || manifest.algorithm != HASH_ALGORITHM {
        return Err("Unsupported manifest version or hash algorithm".into());
    }
    let mut seen = BTreeSet::new();
    for entry in &manifest.entries {
        let path = Path::new(&entry.path);
        if entry.path.is_empty()
            || path.is_absolute()
            || path.components().any(|c| !matches!(c, Component::Normal(_)))
        {
            return Err(format!("Invalid relative path in manifest: {}", entry.path));
        }
        if !seen.insert(entry.path.as_str()) {
            return Err(format!("Duplicate path in manifest: {}", entry.path));
        }
        if entry.sha256.len() != 64 || !entry.sha256.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(format!("Invalid SHA-256 digest for: {}", entry.path));
        }
    }
    Ok(())
}

fn ensure_manifest_outside(directory: &Path, manifest_path: &Path) -> Result<PathBuf, String> {
    let root = directory.canonicalize().map_err(|e| e.to_string())?;
    let parent = manifest_path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
    fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    let canonical_parent = parent.canonicalize().map_err(|e| e.to_string())?;
    if canonical_parent.starts_with(&root) {
        return Err("Manifest must be stored outside the monitored directory.".into());
    }
    let name = manifest_path.file_name().ok_or("Manifest path must include a file name")?;
    Ok(canonical_parent.join(name))
}

fn atomic_write(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let file_name = path.file_name().ok_or("Invalid manifest file name")?.to_string_lossy();
    let temp = path.with_file_name(format!(".{file_name}.{}.tmp", std::process::id()));
    let mut file = OpenOptions::new().write(true).create_new(true).open(&temp)
        .map_err(|e| format!("Cannot create temporary manifest {}: {e}", temp.display()))?;
    let result = (|| -> io::Result<()> {
        file.write_all(bytes)?;
        file.sync_all()?;
        fs::rename(&temp, path)?;
        Ok(())
    })();
    if result.is_err() { let _ = fs::remove_file(&temp); }
    result.map_err(|e| e.to_string())
}

fn create_baseline(directory: &Path, manifest_path: &Path) -> Result<(), String> {
    let target = ensure_manifest_outside(directory, manifest_path)?;
    let entries = collect_files(directory).map_err(|e| e.to_string())?;
    let manifest = Manifest { format_version: MANIFEST_VERSION, algorithm: HASH_ALGORITHM.into(), entries };
    let output = serde_json::to_vec_pretty(&manifest).map_err(|e| e.to_string())?;
    atomic_write(&target, &output)?;
    println!("Baseline created: {} files recorded in {}", manifest.entries.len(), target.display());
    println!("Protect this manifest separately; an unsigned manifest can be replaced by an attacker with write access.");
    Ok(())
}

fn verify_baseline(directory: &Path, manifest_path: &Path) -> Result<bool, String> {
    let raw = fs::read(manifest_path).map_err(|e| e.to_string())?;
    let manifest: Manifest = serde_json::from_slice(&raw).map_err(|e| format!("Invalid manifest JSON: {e}"))?;
    validate_manifest(&manifest)?;
    let current = collect_files(directory).map_err(|e| e.to_string())?;
    let expected: BTreeMap<String, (String, u64)> = manifest.entries.into_iter()
        .map(|e| (e.path, (e.sha256, e.size_bytes))).collect();
    let actual: BTreeMap<String, (String, u64)> = current.into_iter()
        .map(|e| (e.path, (e.sha256, e.size_bytes))).collect();
    let all_paths: BTreeSet<&String> = expected.keys().chain(actual.keys()).collect();
    let mut differences = 0usize;
    for path in all_paths {
        match (expected.get(path), actual.get(path)) {
            (Some((old_hash, old_size)), Some((new_hash, new_size))) if old_hash != new_hash || old_size != new_size => {
                println!("MODIFIED  {path}"); differences += 1;
            }
            (Some(_), None) => { println!("MISSING   {path}"); differences += 1; }
            (None, Some(_)) => { println!("NEW       {path}"); differences += 1; }
            _ => {}
        }
    }
    if differences == 0 {
        println!("PASS: all {} baseline files match; no additions detected.", expected.len());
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
    permissions.set_mode(if readonly { mode & !0o222 } else { mode | 0o200 });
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
    if !metadata.file_type().is_file() {
        return Err("Only regular files are supported; directories and symlinks are refused.".into());
    }
    apply_readonly(path, readonly).map_err(|e| e.to_string())?;
    println!("{}: {}", if readonly { "READ-ONLY flag set" } else { "READ-ONLY flag cleared" }, path.display());
    println!("This is a reversible OS permission, not tamper-proof protection against privileged users or processes.");
    Ok(())
}

fn usage() {
    eprintln!("PCMDK369 Micro Defence Engine (MDE) v0.2.0");
    eprintln!("Usage:");
    eprintln!("  mde baseline <directory> <manifest.json>");
    eprintln!("  mde verify <directory> <manifest.json>");
    eprintln!("  mde inspect <file>");
    eprintln!("  mde freeze <file>");
    eprintln!("  mde unfreeze <file>");
    eprintln!("Local offline integrity utility; not a firewall, antivirus, or complete DLP agent.");
}

fn run(args: &[String]) -> Result<ExitCode, String> {
    match args.get(1).map(String::as_str) {
        Some("baseline") if args.len() == 4 => { create_baseline(Path::new(&args[2]), Path::new(&args[3]))?; Ok(ExitCode::SUCCESS) }
        Some("verify") if args.len() == 4 => {
            Ok(if verify_baseline(Path::new(&args[2]), Path::new(&args[3]))? { ExitCode::SUCCESS } else { ExitCode::from(2) })
        }
        Some("inspect") if args.len() == 3 => {
            let (hash, size) = sha256_file(Path::new(&args[2])).map_err(|e| e.to_string())?;
            println!("File: {}\nSize: {} bytes\nSHA256: {}", args[2], size, hash);
            Ok(ExitCode::SUCCESS)
        }
        Some("freeze") if args.len() == 3 => { set_file_readonly(Path::new(&args[2]), true)?; Ok(ExitCode::SUCCESS) }
        Some("unfreeze") if args.len() == 3 => { set_file_readonly(Path::new(&args[2]), false)?; Ok(ExitCode::SUCCESS) }
        _ => { usage(); Ok(ExitCode::from(64)) }
    }
}

fn main() -> ExitCode {
    match run(&env::args().collect::<Vec<_>>()) {
        Ok(code) => code,
        Err(error) => { eprintln!("MDE error: {error}"); ExitCode::FAILURE }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> (tempfile::TempDir, PathBuf, PathBuf) {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("monitored");
        fs::create_dir(&root).unwrap();
        let manifest = temp.path().join("baseline.json");
        (temp, root, manifest)
    }

    #[test]
    fn sha256_matches_known_vector() {
        let (temp, _, _) = fixture();
        let file = temp.path().join("abc");
        fs::write(&file, b"abc").unwrap();
        let (hash, size) = sha256_file(&file).unwrap();
        assert_eq!(hash, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
        assert_eq!(size, 3);
    }

    #[test]
    fn baseline_passes_unchanged_directory() {
        let (_temp, root, manifest) = fixture();
        fs::write(root.join("a.txt"), b"stable").unwrap();
        create_baseline(&root, &manifest).unwrap();
        assert!(verify_baseline(&root, &manifest).unwrap());
    }

    #[test]
    fn detects_modified_file() {
        let (_temp, root, manifest) = fixture();
        fs::write(root.join("a.txt"), b"before").unwrap();
        create_baseline(&root, &manifest).unwrap();
        fs::write(root.join("a.txt"), b"after!").unwrap();
        assert!(!verify_baseline(&root, &manifest).unwrap());
    }

    #[test]
    fn detects_new_and_missing_files() {
        let (_temp, root, manifest) = fixture();
        fs::write(root.join("old.txt"), b"old").unwrap();
        create_baseline(&root, &manifest).unwrap();
        fs::remove_file(root.join("old.txt")).unwrap();
        fs::write(root.join("new.txt"), b"new").unwrap();
        assert!(!verify_baseline(&root, &manifest).unwrap());
    }

    #[test]
    fn refuses_manifest_inside_monitored_directory() {
        let (_temp, root, _) = fixture();
        assert!(create_baseline(&root, &root.join("baseline.json")).is_err());
    }

    #[test]
    fn rejects_duplicate_and_traversal_manifest_paths() {
        let duplicate = Manifest { format_version: 1, algorithm: HASH_ALGORITHM.into(), entries: vec![
            ManifestEntry { path: "a".into(), sha256: "a".repeat(64), size_bytes: 1 },
            ManifestEntry { path: "a".into(), sha256: "b".repeat(64), size_bytes: 1 },
        ]};
        assert!(validate_manifest(&duplicate).is_err());
        let traversal = Manifest { format_version: 1, algorithm: HASH_ALGORITHM.into(), entries: vec![
            ManifestEntry { path: "../outside".into(), sha256: "a".repeat(64), size_bytes: 1 },
        ]};
        assert!(validate_manifest(&traversal).is_err());
    }

    #[test]
    fn refuses_symlink_for_freeze() {
        #[cfg(unix)] {
            use std::os::unix::fs::symlink;
            let (temp, _, _) = fixture();
            let target = temp.path().join("target");
            let link = temp.path().join("link");
            fs::write(&target, b"data").unwrap();
            symlink(&target, &link).unwrap();
            assert!(set_file_readonly(&link, true).is_err());
        }
    }
}
