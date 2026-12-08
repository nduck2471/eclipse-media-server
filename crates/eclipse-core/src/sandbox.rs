use std::collections::HashSet;
use std::path::{Component, Path, PathBuf};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum SandboxError {
    #[error("Truy cập bị từ chối: đường dẫn vượt khỏi ECLIPSE_ROOT hoặc vào thư mục hệ thống")]
    Forbidden,
}

fn strip_win_verbatim(p: &Path) -> PathBuf {
    crate::config::clean_windows_path(p.to_path_buf())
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
                    && s.eq_ignore_ascii_case(".eclipse_system")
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

/// Resolves an admin relative path, following Windows `.lnk` shortcuts (up to depth 4) while still
/// rejecting path traversal, `.eclipse_system` access, broken shortcuts, and shortcut cycles.
pub fn safe_resolve_admin(root_dir: &Path, rel_path: &str) -> Result<PathBuf, SandboxError> {
    const MAX_SHORTCUT_DEPTH: usize = 4;

    let decoded = decode_rel_repeated(rel_path)?;
    let clean = decoded.replace('\\', "/");
    let trimmed = clean.trim_start_matches('/').trim_end_matches('/');

    let canon_root = std::fs::canonicalize(root_dir)
        .map(|p| strip_win_verbatim(&p))
        .unwrap_or_else(|_| strip_win_verbatim(root_dir));

    if trimmed.is_empty() {
        return Ok(canon_root);
    }

    let mut segments: Vec<std::ffi::OsString> = Vec::new();
    for comp in Path::new(trimmed).components() {
        match comp {
            Component::Normal(seg) => {
                let s = seg.to_string_lossy();
                if segments.is_empty() && s.eq_ignore_ascii_case(".eclipse_system") {
                    return Err(SandboxError::Forbidden);
                }
                segments.push(seg.to_os_string());
            }
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(SandboxError::Forbidden);
            }
        }
    }

    if segments.is_empty() {
        return Ok(canon_root);
    }

    let sys_eclipse = canon_root.join(".eclipse_system");
    let mut current = canon_root;
    let mut shortcut_depth: usize = 0;
    let mut visited_lnks: HashSet<PathBuf> = HashSet::new();

    for seg in segments {
        current.push(seg);

        if let Some(canon_cur) = canonicalize_with_nonexistent_tail(&current) {
            if canon_cur.starts_with(&sys_eclipse) {
                return Err(SandboxError::Forbidden);
            }
        }

        while current.is_file()
            && crate::shortcut::is_lnk_name(
                &current.file_name().unwrap_or_default().to_string_lossy(),
            )
        {
            if shortcut_depth >= MAX_SHORTCUT_DEPTH {
                return Err(SandboxError::Forbidden);
            }
            let canon_lnk = std::fs::canonicalize(&current)
                .map(|p| strip_win_verbatim(&p))
                .map_err(|_| SandboxError::Forbidden)?;
            if !visited_lnks.insert(canon_lnk.clone()) {
                return Err(SandboxError::Forbidden);
            }
            shortcut_depth += 1;

            let raw_target =
                crate::shortcut::parse_lnk_target(&canon_lnk).ok_or(SandboxError::Forbidden)?;
            if !raw_target.exists() {
                return Err(SandboxError::Forbidden);
            }
            let canon_target = std::fs::canonicalize(&raw_target)
                .map(|p| strip_win_verbatim(&p))
                .map_err(|_| SandboxError::Forbidden)?;
            if canon_target.starts_with(&sys_eclipse) {
                return Err(SandboxError::Forbidden);
            }
            current = canon_target;
        }
    }

    let final_path = canonicalize_with_nonexistent_tail(&current).ok_or(SandboxError::Forbidden)?;
    if final_path.starts_with(&sys_eclipse) {
        return Err(SandboxError::Forbidden);
    }
    Ok(final_path)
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
    if resolved.starts_with(&sys_eclipse) {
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

    fn make_unicode_lnk_bytes(target: &Path) -> Vec<u8> {
        let target_str = strip_win_verbatim(target).to_string_lossy().into_owned();
        let mut buf = vec![0u8; 76];
        buf[0..4].copy_from_slice(&76u32.to_le_bytes());
        buf[0x14..0x18].copy_from_slice(&0x02u32.to_le_bytes()); // HasLinkInfo

        let li_header_size: u32 = 0x24;
        let mut utf16_bytes = Vec::new();
        for u in target_str.encode_utf16() {
            utf16_bytes.extend_from_slice(&u.to_le_bytes());
        }
        utf16_bytes.extend_from_slice(&0u16.to_le_bytes());

        let link_info_size: u32 = li_header_size + utf16_bytes.len() as u32;
        buf.extend_from_slice(&link_info_size.to_le_bytes());
        buf.extend_from_slice(&li_header_size.to_le_bytes());
        buf.extend_from_slice(&1u32.to_le_bytes()); // VolumeIDAndLocalBasePath
        buf.extend_from_slice(&0u32.to_le_bytes());
        buf.extend_from_slice(&0u32.to_le_bytes());
        buf.extend_from_slice(&0u32.to_le_bytes());
        buf.extend_from_slice(&0u32.to_le_bytes());
        buf.extend_from_slice(&li_header_size.to_le_bytes()); // LocalBasePathOffsetUnicode
        buf.extend_from_slice(&0u32.to_le_bytes());
        buf.extend_from_slice(&utf16_bytes);
        buf
    }

    #[test]
    fn test_safe_resolve_admin_follows_lnk_and_blocks_cycles_and_traversal() {
        let base = std::env::temp_dir().join(format!("eclipse_admin_sandbox_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let root_raw = base.join("root");
        let ext_raw = base.join("external_media");
        std::fs::create_dir_all(root_raw.join(".eclipse_system")).unwrap();
        std::fs::create_dir_all(ext_raw.join("sub")).unwrap();
        std::fs::write(ext_raw.join("sub").join("video.mp4"), b"dummy").unwrap();

        let root = strip_win_verbatim(&std::fs::canonicalize(&root_raw).unwrap());
        let ext = strip_win_verbatim(&std::fs::canonicalize(&ext_raw).unwrap());

        // Shortcut pointing to external temp folder
        let ext_lnk = root.join("ext_link.lnk");
        std::fs::write(&ext_lnk, make_unicode_lnk_bytes(&ext)).unwrap();

        // Admin resolves through .lnk to external folder and subpath
        let resolved_dir = safe_resolve_admin(&root, "ext_link.lnk").unwrap();
        assert_eq!(resolved_dir, ext);

        let resolved_file = safe_resolve_admin(&root, "ext_link.lnk/sub/video.mp4").unwrap();
        assert_eq!(resolved_file, ext.join("sub").join("video.mp4"));

        // Non-existent tail inside resolved external folder also resolves cleanly
        let resolved_future = safe_resolve_admin(&root, "ext_link.lnk/sub/new_clip.mp4").unwrap();
        assert_eq!(resolved_future, ext.join("sub").join("new_clip.mp4"));

        // Public safe_resolve stays strict and never resolves .lnk outside root
        let public_res = safe_resolve(&root, "ext_link.lnk/sub/video.mp4").unwrap();
        assert!(public_res.starts_with(&root));
        assert_ne!(public_res, ext.join("sub").join("video.mp4"));

        // Cycle detection: a.lnk -> b.lnk -> a.lnk
        let a_lnk = root.join("a.lnk");
        let b_lnk = root.join("b.lnk");
        std::fs::write(&a_lnk, make_unicode_lnk_bytes(&b_lnk)).unwrap();
        std::fs::write(&b_lnk, make_unicode_lnk_bytes(&a_lnk)).unwrap();
        assert!(safe_resolve_admin(&root, "a.lnk").is_err());

        // Traversal & system dir blocking
        assert!(safe_resolve_admin(&root, "../external_media").is_err());
        assert!(safe_resolve_admin(&root, "ext_link.lnk/../../external_media").is_err());
        assert!(safe_resolve_admin(&root, "%2e%2e/external_media").is_err());
        assert!(safe_resolve_admin(&root, ".eclipse_system/eclipse.db").is_err());
        assert!(safe_resolve_admin(&root, "bad\0path").is_err());

        // Shortcut targeting .eclipse_system is blocked
        let sys_lnk = root.join("sys.lnk");
        std::fs::write(&sys_lnk, make_unicode_lnk_bytes(&root.join(".eclipse_system"))).unwrap();
        assert!(safe_resolve_admin(&root, "sys.lnk").is_err());

        let _ = std::fs::remove_dir_all(&base);
    }
}
