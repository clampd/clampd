//! Embeds every file under `packs/<name>/` as `(path, text)` pairs.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

fn walk(dir: &Path, out: &mut Vec<PathBuf>) {
    let mut entries: Vec<PathBuf> = std::fs::read_dir(dir)
        .unwrap_or_else(|e| panic!("{}: {e}", dir.display()))
        .map(|e| e.expect("dir entry").path())
        .collect();
    entries.sort();
    for p in entries {
        if p.is_dir() {
            walk(&p, out);
        } else if matches!(
            p.extension().and_then(|e| e.to_str()),
            Some("toml" | "md" | "json" | "txt")
        ) {
            out.push(p);
        }
    }
}

fn main() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("packs");
    let root = root.canonicalize().expect("packs directory");
    println!("cargo:rerun-if-changed={}", root.display());
    let mut code = String::from(
        "/// Every embedded pack: `(name, files)`.\npub static PACKS: &[(&str, &[(&str, &str)])] = &[\n",
    );
    let mut names: Vec<PathBuf> = std::fs::read_dir(&root)
        .expect("read packs")
        .map(|e| e.expect("entry").path())
        .filter(|p| p.is_dir())
        .collect();
    names.sort();
    for dir in names {
        let name = dir
            .file_name()
            .and_then(|n| n.to_str())
            .expect("utf-8 pack name")
            .to_owned();
        let mut files = Vec::new();
        walk(&dir, &mut files);
        writeln!(code, "    ({name:?}, &[").expect("write");
        for f in files {
            println!("cargo:rerun-if-changed={}", f.display());
            let rel = f
                .strip_prefix(&dir)
                .expect("inside pack")
                .to_str()
                .expect("utf-8 path")
                .replace('\\', "/");
            writeln!(
                code,
                "        ({rel:?}, include_str!({:?})),",
                f.display().to_string()
            )
            .expect("write");
        }
        code.push_str("    ]),\n");
    }
    code.push_str("];\n");
    let out = PathBuf::from(std::env::var("OUT_DIR").expect("OUT_DIR")).join("packs.rs");
    std::fs::write(out, code).expect("write packs.rs");
}
