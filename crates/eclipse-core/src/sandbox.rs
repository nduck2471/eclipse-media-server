use std::path::{Component, Path, PathBuf};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum SandboxError {
    #[error("Truy cập bị từ chối: đường dẫn vượt khỏi ECLIPSE_ROOT hoặc vào thư mục hệ thống")]
    Forbidden,
}

fn strip_win_verbatim(p: &Path) -> PathBuf {
    let s = p.to_string_lossy();
    if let Some(rest) = s.strip_prefix(r"\\?\") {
        PathBuf::from(rest)
    } else {
        p.to_path_buf()
    }
}

fn canonicalize_with_nonexistent_tail(target: &Path) -> Option<PathBuf> {
    if target.exists() {
        return std::fs::canonicalize(target).ok().map(|p| strip_win_verbatim(&p));
    }
    let mut existing = target.to_path_buf();
    let mut tail: Vec<std::ffi::OsString> = Vec::new();
    while !existing.exists() {
        let name = existing.file_name()?.to_os_string();
        tail.push(name);
        existing = existing.parent()?.to_path_buf();
    }
    let mut resolved = strip_win_verbatim(&std::fs::canonicalize(&existing).ok()?);
    for seg in tail.into_iter().rev() {
        resolved.push(seg);
    }
    Some(resolved)
}

fn decode_rel_repeated(rel: &str) -> Result<String, SandboxError> {
    if rel.contains('\0') {
        return Err(SandboxError::Forbidden);
    }
    let mut cur = rel.to_string();
    for _ in 0..3 {
        let Ok(next) = urlencoding::decode(&cur) else {
            break;
        };
        if next.as_ref() == cur {
            break;
        }
        cur = next.into_owned();
    }
    if cur.contains('\0') {
        return Err(SandboxError::Forbidden);
    }
    Ok(cur)
}

fn resolve_under_base(base_dir: &Path, rel_path: &str, block_system_first_segment: bool) -> Result<PathBuf, SandboxError> {
    let decoded = decode_rel_repeated(rel_path)?;
    let clean = decoded.replace('\\', "/");
    let trimmed = clean.trim_start_matches('/').trim_end_matches('/');

    let canon_base = std::fs::canonicalize(base_dir)
        .map(|p| strip_win_verbatim(&p))
        .unwrap_or_else(|_| strip_win_verbatim(base_dir));

    if trimmed.is_empty() {
        return Ok(canon_base);
    }

    let candidate_rel = Path::new(trimmed);
    let mut normalized_rel = PathBuf::new();

    for (idx, comp) in candidate_rel.components().enumerate() {
        match comp {
            Component::Normal(seg) => {
                let s = seg.to_string_lossy();
                if block_system_first_segment
                    && idx == 0
                    && (s.eq_ignore_ascii_case(".eclipse_system")
                        || s.eq_ignore_ascii_case(".lumina_system"))
                {
                    return Err(SandboxError::Forbidden);
                }
                normalized_rel.push(seg);
            }
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(SandboxError::Forbidden);
            }
        }
    }

    let joined = canon_base.join(&normalized_rel);
    let canon_target = canonicalize_with_nonexistent_tail(&joined).ok_or(SandboxError::Forbidden)?;

    if !canon_target.starts_with(&canon_base) {
        return Err(SandboxError::Forbidden);
    }
    Ok(canon_target)
}

/// Resolves a relative client path strictly inside `root_dir`, rejecting traversal or `.eclipse_system` access.
pub fn safe_resolve(root_dir: &Path, rel_path: &str) -> Result<PathBuf, SandboxError> {
    resolve_under_base(root_dir, rel_path, true)
}

/// Resolves `sub_rel` strictly within a shared base path inside `root_dir`, preventing escapes outside the shared folder/file.
pub fn resolve_within_shared_base(
    root_dir: &Path,
    base_rel_path: &str,
    sub_rel: &str,
) -> Result<PathBuf, SandboxError> {
    let base_target = safe_resolve(root_dir, base_rel_path)?;
    let resolved = resolve_under_base(&base_target, sub_rel, false)?;
    let canon_root = std::fs::canonicalize(root_dir)
        .map(|p| strip_win_verbatim(&p))
        .unwrap_or_else(|_| strip_win_verbatim(root_dir));
    if !resolved.starts_with(&canon_root) {
        return Err(SandboxError::Forbidden);
    }
    let sys_eclipse = canon_root.join(".eclipse_system");
    let sys_lumina = canon_root.join(".lumina_system");
    if resolved.starts_with(&sys_eclipse) || resolved.starts_with(&sys_lumina) {
        return Err(SandboxError::Forbidden);
    }
    Ok(resolved)
}

/// Converts a resolved filesystem path inside `root_dir` to a POSIX-style relative path (`""` for root).
pub fn to_rel_path(root_dir: &Path, target: &Path) -> Result<String, SandboxError> {
    let canon_root = std::fs::canonicalize(root_dir)
        .map(|p| strip_win_verbatim(&p))
        .unwrap_or_else(|_| strip_win_verbatim(root_dir));
    let canon_target = canonicalize_with_nonexistent_tail(target)
        .unwrap_or_else(|| strip_win_verbatim(target));

    let rel = canon_target
        .strip_prefix(&canon_root)
        .map_err(|_| SandboxError::Forbidden)?;
    let posix = rel
        .components()
        .filter_map(|c| match c {
            Component::Normal(s) => Some(s.to_string_lossy().into_owned()),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("/");
    Ok(posix)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_safe_resolve_blocks_escapes_and_system_dir() {
        let tmp = std::env::temp_dir().join(format!("eclipse_sandbox_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(tmp.join("photos")).unwrap();
        std::fs::create_dir_all(tmp.join(".eclipse_system")).unwrap();

        let root = std::fs::canonicalize(&tmp).unwrap();
        assert!(safe_resolve(&root, "").is_ok());
        assert!(safe_resolve(&root, "photos").is_ok());
        assert!(safe_resolve(&root, "photos/new_img.jpg").is_ok());

        assert!(safe_resolve(&root, "../secret").is_err());
        assert!(safe_resolve(&root, "photos/../../secret").is_err());
        assert!(safe_resolve(&root, ".eclipse_system/eclipse.db").is_err());
        assert!(safe_resolve(&root, ".lumina_system").is_err());
        assert!(safe_resolve(&root, "C:\\Windows").is_err());

        let p = safe_resolve(&root, "photos/new_img.jpg").unwrap();
        assert_eq!(to_rel_path(&root, &p).unwrap(), "photos/new_img.jpg");
        assert_eq!(to_rel_path(&root, &root).unwrap(), "");

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_resolve_within_shared_base() {
        let tmp = std::env::temp_dir().join(format!("eclipse_shared_sandbox_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(tmp.join("albums/trip")).unwrap();
        std::fs::create_dir_all(tmp.join("private")).unwrap();

        let root = std::fs::canonicalize(&tmp).unwrap();
        let ok_root = resolve_within_shared_base(&root, "albums/trip", "").unwrap();
        assert_eq!(to_rel_path(&root, &ok_root).unwrap(), "albums/trip");

        let ok_child = resolve_within_shared_base(&root, "albums/trip", "day1/pic.jpg").unwrap();
        assert_eq!(to_rel_path(&root, &ok_child).unwrap(), "albums/trip/day1/pic.jpg");

        assert!(resolve_within_shared_base(&root, "albums/trip", "../private/secret.jpg").is_err());
        assert!(resolve_within_shared_base(&root, "albums/trip", "%2e%2e/private").is_err());
        assert!(resolve_within_shared_base(&root, ".eclipse_system", "eclipse.db").is_err());

        let _ = std::fs::remove_dir_all(&tmp);
    }
}
