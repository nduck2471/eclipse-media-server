use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};

const MAX_LNK_READ_BYTES: u64 = 512 * 1024;
const SHELL_LINK_HEADER_SIZE: usize = 76;

const HAS_LINK_TARGET_ID_LIST: u32 = 0x01;
const HAS_LINK_INFO: u32 = 0x02;
const HAS_NAME: u32 = 0x04;
const HAS_RELATIVE_PATH: u32 = 0x08;
const IS_UNICODE: u32 = 0x80;

const VOLUME_ID_AND_LOCAL_BASE_PATH: u32 = 0x01;

/// Returns `true` if `name` ends with `.lnk` (ASCII case-insensitive).
pub fn is_lnk_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    bytes.len() >= 4 && bytes[bytes.len() - 4..].eq_ignore_ascii_case(b".lnk")
}

/// Strips a trailing `.lnk` extension (ASCII case-insensitive) from `name`.
pub fn strip_lnk_ext(name: &str) -> &str {
    if is_lnk_name(name) {
        &name[..name.len() - 4]
    } else {
        name
    }
}

fn read_u16_le(buf: &[u8], offset: usize) -> Option<u16> {
    let slice = buf.get(offset..offset.checked_add(2)?)?;
    Some(u16::from_le_bytes([slice[0], slice[1]]))
}

fn read_u32_le(buf: &[u8], offset: usize) -> Option<u32> {
    let slice = buf.get(offset..offset.checked_add(4)?)?;
    Some(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn decode_utf16le_nul(bytes: &[u8]) -> Option<String> {
    let mut units = Vec::new();
    let mut found_nul = false;
    for chunk in bytes.chunks_exact(2) {
        let u = u16::from_le_bytes([chunk[0], chunk[1]]);
        if u == 0 {
            found_nul = true;
            break;
        }
        units.push(u);
    }
    if !found_nul || units.is_empty() {
        return None;
    }
    Some(String::from_utf16_lossy(&units))
}

fn decode_cstr_nul(bytes: &[u8]) -> Option<String> {
    let nul_pos = bytes.iter().position(|&b| b == 0)?;
    if nul_pos == 0 {
        return None;
    }
    Some(String::from_utf8_lossy(&bytes[..nul_pos]).into_owned())
}

fn read_string_data(buf: &[u8], cursor: &mut usize, is_unicode: bool) -> Option<String> {
    let char_count = read_u16_le(buf, *cursor)? as usize;
    *cursor = cursor.checked_add(2)?;
    if is_unicode {
        let byte_len = char_count.checked_mul(2)?;
        let end = cursor.checked_add(byte_len)?;
        let slice = buf.get(*cursor..end)?;
        *cursor = end;
        let units: Vec<u16> = slice
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        let s = String::from_utf16_lossy(&units);
        Some(s.trim_end_matches('\0').to_string())
    } else {
        let end = cursor.checked_add(char_count)?;
        let slice = buf.get(*cursor..end)?;
        *cursor = end;
        let s = String::from_utf8_lossy(slice);
        Some(s.trim_end_matches('\0').to_string())
    }
}

/// Parses a Windows `.lnk` (`[MS-SHLLINK]`) file in pure Rust and returns its target path.
///
/// Caps file reads at 512 KiB, avoids spawning subprocesses, strips any `\\?\` verbatim prefix,
/// and returns `None` on malformed or truncated input.
pub fn parse_lnk_target(lnk_path: &Path) -> Option<PathBuf> {
    let file = File::open(lnk_path).ok()?;
    let mut buf = Vec::new();
    file.take(MAX_LNK_READ_BYTES).read_to_end(&mut buf).ok()?;

    parse_lnk_bytes(&buf, lnk_path.parent())
}

fn parse_lnk_bytes(buf: &[u8], lnk_parent: Option<&Path>) -> Option<PathBuf> {
    if buf.len() < SHELL_LINK_HEADER_SIZE {
        return None;
    }

    let header_size = read_u32_le(buf, 0)?;
    if header_size != SHELL_LINK_HEADER_SIZE as u32 {
        return None;
    }

    let link_flags = read_u32_le(buf, 0x14)?;
    let mut cursor = SHELL_LINK_HEADER_SIZE;

    if (link_flags & HAS_LINK_TARGET_ID_LIST) != 0 {
        let id_list_size = read_u16_le(buf, cursor)? as usize;
        cursor = cursor.checked_add(2)?.checked_add(id_list_size)?;
        if cursor > buf.len() {
            return None;
        }
    }

    let mut extracted_path: Option<String> = None;

    if (link_flags & HAS_LINK_INFO) != 0 {
        let link_info_size = read_u32_le(buf, cursor)? as usize;
        if link_info_size < 12 {
            return None;
        }
        let link_info_end = cursor.checked_add(link_info_size)?;
        let link_info_slice = buf.get(cursor..link_info_end)?;
        let li_header_size = read_u32_le(link_info_slice, 4)? as usize;
        let info_flags = read_u32_le(link_info_slice, 8)?;

        if (info_flags & VOLUME_ID_AND_LOCAL_BASE_PATH) != 0 {
            if li_header_size >= 0x24 && link_info_slice.len() >= 0x20 {
                let unicode_off = read_u32_le(link_info_slice, 0x1C)? as usize;
                if unicode_off >= 0x24 && unicode_off < link_info_slice.len() {
                    extracted_path = decode_utf16le_nul(&link_info_slice[unicode_off..]);
                }
            }

            if extracted_path.is_none() && li_header_size >= 0x14 && link_info_slice.len() >= 0x14 {
                let ansi_off = read_u32_le(link_info_slice, 0x10)? as usize;
                if ansi_off >= 0x14 && ansi_off < link_info_slice.len() {
                    extracted_path = decode_cstr_nul(&link_info_slice[ansi_off..]);
                }
            }
        }

        cursor = link_info_end;
    }

    let candidate_path = if let Some(p) = extracted_path.filter(|s| !s.trim().is_empty()) {
        PathBuf::from(p)
    } else if (link_flags & HAS_RELATIVE_PATH) != 0 {
        let is_unicode = (link_flags & IS_UNICODE) != 0;
        if (link_flags & HAS_NAME) != 0 {
            let _ = read_string_data(buf, &mut cursor, is_unicode)?;
        }
        let rel = read_string_data(buf, &mut cursor, is_unicode)?;
        let rel_trimmed = rel.trim();
        if rel_trimmed.is_empty() {
            return None;
        }
        let base = lnk_parent.unwrap_or_else(|| Path::new("."));
        base.join(rel_trimmed)
    } else {
        return None;
    };

    let cleaned = crate::config::clean_windows_path(candidate_path);
    if cleaned.as_os_str().is_empty() {
        None
    } else {
        Some(cleaned)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_lnk_header(flags: u32) -> Vec<u8> {
        let mut buf = vec![0u8; SHELL_LINK_HEADER_SIZE];
        buf[0..4].copy_from_slice(&(SHELL_LINK_HEADER_SIZE as u32).to_le_bytes());
        // Standard ShellLink CLSID: 00021401-0000-0000-C000-000000000046
        buf[4..20].copy_from_slice(&[
            0x01, 0x14, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x46,
        ]);
        buf[0x14..0x18].copy_from_slice(&flags.to_le_bytes());
        buf
    }

    fn build_lnk_with_ascii_local_base_path(target: &str) -> Vec<u8> {
        let mut buf = build_lnk_header(HAS_LINK_TARGET_ID_LIST | HAS_LINK_INFO);

        // LinkTargetIDList: 2-byte size + dummy IDList bytes
        let id_list = [0x04u8, 0x00, 0xEF, 0xBE];
        buf.extend_from_slice(&(id_list.len() as u16).to_le_bytes());
        buf.extend_from_slice(&id_list);

        // LinkInfo (header_size = 0x1C = 28)
        let li_header_size: u32 = 0x1C;
        let local_base_path_off: u32 = li_header_size;
        let mut path_bytes = target.as_bytes().to_vec();
        path_bytes.push(0);
        let link_info_size: u32 = li_header_size + path_bytes.len() as u32;

        buf.extend_from_slice(&link_info_size.to_le_bytes());
        buf.extend_from_slice(&li_header_size.to_le_bytes());
        buf.extend_from_slice(&VOLUME_ID_AND_LOCAL_BASE_PATH.to_le_bytes());
        buf.extend_from_slice(&0u32.to_le_bytes()); // VolumeIDOffset
        buf.extend_from_slice(&local_base_path_off.to_le_bytes());
        buf.extend_from_slice(&0u32.to_le_bytes()); // CommonNetworkRelativeLinkOffset
        buf.extend_from_slice(&0u32.to_le_bytes()); // CommonPathSuffixOffset
        buf.extend_from_slice(&path_bytes);

        buf
    }

    fn build_lnk_with_unicode_local_base_path(target: &str, ascii_fallback: &str) -> Vec<u8> {
        let mut buf = build_lnk_header(HAS_LINK_INFO);

        // LinkInfo (header_size = 0x24 = 36)
        let li_header_size: u32 = 0x24;
        let mut ansi_bytes = ascii_fallback.as_bytes().to_vec();
        ansi_bytes.push(0);

        let mut utf16_bytes = Vec::new();
        for u in target.encode_utf16() {
            utf16_bytes.extend_from_slice(&u.to_le_bytes());
        }
        utf16_bytes.extend_from_slice(&0u16.to_le_bytes());

        let local_base_path_off: u32 = li_header_size;
        let local_base_path_unicode_off: u32 = li_header_size + ansi_bytes.len() as u32;
        let link_info_size: u32 = local_base_path_unicode_off + utf16_bytes.len() as u32;

        buf.extend_from_slice(&link_info_size.to_le_bytes());
        buf.extend_from_slice(&li_header_size.to_le_bytes());
        buf.extend_from_slice(&VOLUME_ID_AND_LOCAL_BASE_PATH.to_le_bytes());
        buf.extend_from_slice(&0u32.to_le_bytes()); // VolumeIDOffset
        buf.extend_from_slice(&local_base_path_off.to_le_bytes());
        buf.extend_from_slice(&0u32.to_le_bytes()); // CommonNetworkRelativeLinkOffset
        buf.extend_from_slice(&0u32.to_le_bytes()); // CommonPathSuffixOffset
        buf.extend_from_slice(&local_base_path_unicode_off.to_le_bytes());
        buf.extend_from_slice(&0u32.to_le_bytes()); // CommonPathSuffixOffsetUnicode
        buf.extend_from_slice(&ansi_bytes);
        buf.extend_from_slice(&utf16_bytes);

        buf
    }

    #[test]
    fn test_is_lnk_name_and_strip() {
        assert!(is_lnk_name("photos.lnk"));
        assert!(is_lnk_name("ARCHIVE.LNK"));
        assert!(is_lnk_name("Thư mục.Lnk"));
        assert!(!is_lnk_name("photos.jpg"));
        assert!(!is_lnk_name("lnk"));

        assert_eq!(strip_lnk_ext("photos.lnk"), "photos");
        assert_eq!(strip_lnk_ext("ARCHIVE.LNK"), "ARCHIVE");
        assert_eq!(strip_lnk_ext("Thư mục.Lnk"), "Thư mục");
        assert_eq!(strip_lnk_ext("photos.jpg"), "photos.jpg");
    }

    #[test]
    fn test_parse_lnk_ascii_and_unicode_fixtures() {
        let tmp = std::env::temp_dir().join(format!("eclipse_lnk_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();

        let ascii_lnk = tmp.join("ascii.lnk");
        let ascii_bytes = build_lnk_with_ascii_local_base_path(r"\\?\C:\Media\Videos");
        std::fs::write(&ascii_lnk, &ascii_bytes).unwrap();
        assert_eq!(
            parse_lnk_target(&ascii_lnk),
            Some(PathBuf::from(r"C:\Media\Videos"))
        );

        let vn_target = r"D:\Thư mục\Ảnh.jpg";
        let unicode_lnk = tmp.join("unicode.lnk");
        let unicode_bytes = build_lnk_with_unicode_local_base_path(vn_target, r"D:\Thu muc\Anh.jpg");
        std::fs::write(&unicode_lnk, &unicode_bytes).unwrap();
        assert_eq!(parse_lnk_target(&unicode_lnk), Some(PathBuf::from(vn_target)));

        // RelativePath fallback (with HasName skipped)
        let mut rel_bytes = build_lnk_header(HAS_NAME | HAS_RELATIVE_PATH | IS_UNICODE);
        let name_units: Vec<u16> = "My Shortcut".encode_utf16().collect();
        rel_bytes.extend_from_slice(&(name_units.len() as u16).to_le_bytes());
        for u in name_units {
            rel_bytes.extend_from_slice(&u.to_le_bytes());
        }
        let rel_units: Vec<u16> = r"sub\clip.mp4".encode_utf16().collect();
        rel_bytes.extend_from_slice(&(rel_units.len() as u16).to_le_bytes());
        for u in rel_units {
            rel_bytes.extend_from_slice(&u.to_le_bytes());
        }
        let rel_lnk = tmp.join("rel.lnk");
        std::fs::write(&rel_lnk, &rel_bytes).unwrap();
        assert_eq!(
            parse_lnk_target(&rel_lnk),
            Some(tmp.join(r"sub\clip.mp4"))
        );

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_parse_lnk_malformed_returns_none() {
        assert_eq!(parse_lnk_bytes(&[], None), None);
        assert_eq!(parse_lnk_bytes(&[0u8; 75], None), None);

        let mut bad_header_size = vec![0u8; 80];
        bad_header_size[0..4].copy_from_slice(&64u32.to_le_bytes());
        assert_eq!(parse_lnk_bytes(&bad_header_size, None), None);

        // Truncated IDList
        let trunc_id_list = build_lnk_header(HAS_LINK_TARGET_ID_LIST);
        assert_eq!(parse_lnk_bytes(&trunc_id_list, None), None);

        let mut oversized_id_list = build_lnk_header(HAS_LINK_TARGET_ID_LIST);
        oversized_id_list.extend_from_slice(&500u16.to_le_bytes());
        oversized_id_list.extend_from_slice(&[1, 2, 3]);
        assert_eq!(parse_lnk_bytes(&oversized_id_list, None), None);

        // Truncated LinkInfo
        let mut trunc_li = build_lnk_header(HAS_LINK_INFO);
        trunc_li.extend_from_slice(&100u32.to_le_bytes());
        trunc_li.extend_from_slice(&0x1Cu32.to_le_bytes());
        trunc_li.extend_from_slice(&1u32.to_le_bytes());
        assert_eq!(parse_lnk_bytes(&trunc_li, None), None);
    }
}
