use std::path::{Path, PathBuf};
use std::process::Command;

fn git_stdout(manifest_dir: &Path, args: &[&str]) -> Option<String> {
    let output = Command::new("git")
        .current_dir(manifest_dir)
        .args(args)
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8(output.stdout).ok()?;
    let trimmed = text.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_owned())
    }
}

fn resolve_git_path(manifest_dir: &Path, rel: &str) -> Option<PathBuf> {
    let raw = git_stdout(manifest_dir, &["rev-parse", "--git-path", rel])?;
    let path = PathBuf::from(raw);
    Some(if path.is_absolute() {
        path
    } else {
        manifest_dir.join(path)
    })
}

fn main() {
    println!("cargo:rerun-if-changed=build.rs");

    let pkg_ver = std::env::var("CARGO_PKG_VERSION").unwrap_or_default();
    let manifest_dir =
        std::env::var_os("CARGO_MANIFEST_DIR").map_or_else(|| PathBuf::from("."), PathBuf::from);

    if let Some(head_path) = resolve_git_path(&manifest_dir, "HEAD") {
        println!("cargo:rerun-if-changed={}", head_path.display());
        if let Ok(head_contents) = std::fs::read_to_string(&head_path)
            && let Some(ref_name) = head_contents.trim().strip_prefix("ref: ")
            && let Some(ref_path) = resolve_git_path(&manifest_dir, ref_name.trim())
        {
            println!("cargo:rerun-if-changed={}", ref_path.display());
        }
    }
    if let Some(packed_refs) = resolve_git_path(&manifest_dir, "packed-refs")
        && packed_refs.exists()
    {
        println!("cargo:rerun-if-changed={}", packed_refs.display());
    }

    let build_version = match git_stdout(&manifest_dir, &["rev-parse", "--short=7", "HEAD"]) {
        Some(sha) if sha.bytes().all(|b| b.is_ascii_hexdigit()) => format!("{pkg_ver}-{sha}"),
        _ => pkg_ver,
    };
    println!("cargo:rustc-env=APP_BUILD_VERSION={build_version}");
}
