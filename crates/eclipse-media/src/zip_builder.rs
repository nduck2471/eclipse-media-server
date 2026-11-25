use std::fs::{self, File};
use std::io::Cursor;
use std::path::Path;

use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipWriter};

fn append_dir_to_zip(
    root_dir: &Path,
    current_dir: &Path,
    zip: &mut ZipWriter<Cursor<Vec<u8>>>,
    options: SimpleFileOptions,
) -> Result<(), String> {
    let entries = fs::read_dir(current_dir)
        .map_err(|e| format!("Failed to read directory {}: {e}", current_dir.display()))?;

    for entry_res in entries {
        let entry = entry_res.map_err(|e| format!("Directory entry error: {e}"))?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.starts_with('.') {
            continue;
        }

        let path = entry.path();
        let ft = entry
            .file_type()
            .map_err(|e| format!("Failed to read file type for {}: {e}", path.display()))?;

        let rel = path
            .strip_prefix(root_dir)
            .map_err(|e| format!("Failed to compute relative path: {e}"))?;
        let rel_posix = rel
            .components()
            .map(|c| c.as_os_str().to_string_lossy().into_owned())
            .collect::<Vec<_>>()
            .join("/");

        if ft.is_dir() {
            append_dir_to_zip(root_dir, &path, zip, options)?;
        } else if ft.is_file() {
            zip.start_file(&rel_posix, options)
                .map_err(|e| format!("Failed to start zip entry {rel_posix}: {e}"))?;
            let mut f = File::open(&path)
                .map_err(|e| format!("Failed to open file {}: {e}", path.display()))?;
            std::io::copy(&mut f, zip)
                .map_err(|e| format!("Failed to write file {rel_posix} to zip: {e}"))?;
        }
    }

    Ok(())
}

/// Packs all non-hidden files inside `target_dir` into an uncompressed (`Stored`) in-memory ZIP archive.
pub fn build_folder_zip_bytes(target_dir: &Path) -> Result<Vec<u8>, String> {
    if !target_dir.is_dir() {
        return Err(format!("Not a directory: {}", target_dir.display()));
    }

    let cursor = Cursor::new(Vec::new());
    let mut zip = ZipWriter::new(cursor);
    let options = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);

    append_dir_to_zip(target_dir, target_dir, &mut zip, options)?;

    let cursor = zip
        .finish()
        .map_err(|e| format!("Failed to finalize zip archive: {e}"))?;
    Ok(cursor.into_inner())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;
    use zip::ZipArchive;

    #[test]
    fn test_build_folder_zip_bytes_roundtrip() {
        let tmp = std::env::temp_dir().join(format!("eclipse_zip_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(tmp.join("sub")).unwrap();
        fs::create_dir_all(tmp.join(".hidden_dir")).unwrap();

        fs::write(tmp.join("root.txt"), b"hello root").unwrap();
        fs::write(tmp.join("sub/nested.bin"), b"nested-data-123").unwrap();
        fs::write(tmp.join(".secret"), b"should-skip").unwrap();
        fs::write(tmp.join(".hidden_dir/inside.txt"), b"should-skip-dir").unwrap();

        let zip_bytes = build_folder_zip_bytes(&tmp).unwrap();
        let mut archive = ZipArchive::new(Cursor::new(zip_bytes)).unwrap();

        assert_eq!(archive.len(), 2);
        let mut names = Vec::new();
        for i in 0..archive.len() {
            let mut file = archive.by_index(i).unwrap();
            assert_eq!(file.compression(), CompressionMethod::Stored);
            let name = file.name().to_string();
            let mut content = Vec::new();
            file.read_to_end(&mut content).unwrap();
            if name == "root.txt" {
                assert_eq!(content, b"hello root");
            } else if name == "sub/nested.bin" {
                assert_eq!(content, b"nested-data-123");
            } else {
                panic!("unexpected zip entry: {name}");
            }
            names.push(name);
        }
        assert!(names.contains(&"root.txt".to_string()));
        assert!(names.contains(&"sub/nested.bin".to_string()));

        let _ = fs::remove_dir_all(&tmp);
    }
}
