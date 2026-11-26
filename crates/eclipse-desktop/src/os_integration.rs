use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use eclipse_core::config::clean_windows_path;

static PICK_TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

#[cfg(target_os = "windows")]
use std::os::windows::process::CommandExt;

#[cfg(target_os = "windows")]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

const REG_RUN_KEY: &str = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run";
const REG_VALUE_NAME: &str = "EclipseMediaServer";
const MACOS_LAUNCH_AGENT_LABEL: &str = "com.eclipse.mediaserver";

#[cfg(target_os = "windows")]
mod win_shell {
    use std::ffi::c_void;

    #[link(name = "shell32")]
    extern "system" {
        pub fn ShellExecuteW(
            hwnd: *mut c_void,
            lp_operation: *const u16,
            lp_file: *const u16,
            lp_parameters: *const u16,
            lp_directory: *const u16,
            n_show_cmd: i32,
        ) -> isize;
    }

    pub fn to_wide_null(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }
}

/// Opens an `http://` or `https://` URL in the user's default web browser.
pub fn open_url_in_browser(url: &str) -> Result<(), String> {
    let trimmed = url.trim();
    if !trimmed.starts_with("http://") && !trimmed.starts_with("https://") {
        return Err(format!("Refusing to open non-HTTP URL: {trimmed}"));
    }

    #[cfg(target_os = "windows")]
    {
        let op = win_shell::to_wide_null("open");
        let target = win_shell::to_wide_null(trimmed);
        let rc = unsafe {
            win_shell::ShellExecuteW(
                std::ptr::null_mut(),
                op.as_ptr(),
                target.as_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                1,
            )
        };
        if rc > 32 {
            Ok(())
        } else {
            Err(format!("ShellExecuteW failed with code {rc}"))
        }
    }

    #[cfg(target_os = "macos")]
    {
        Command::new("open")
            .arg(trimmed)
            .spawn()
            .map(|_| ())
            .map_err(|e| format!("Failed to launch browser via open: {e}"))
    }

    #[cfg(all(not(target_os = "windows"), not(target_os = "macos")))]
    {
        Command::new("xdg-open")
            .arg(trimmed)
            .spawn()
            .map(|_| ())
            .map_err(|e| format!("Failed to launch browser via xdg-open: {e}"))
    }
}

/// Opens a folder in the native file manager (Explorer, Finder, or xdg-open).
pub fn open_folder_in_explorer(path: &Path) -> Result<(), String> {
    if !path.exists() {
        std::fs::create_dir_all(path)
            .map_err(|e| format!("Failed to create directory '{}': {e}", path.display()))?;
    }

    #[cfg(target_os = "windows")]
    {
        Command::new("explorer")
            .arg(path)
            .spawn()
            .map(|_| ())
            .map_err(|e| format!("Failed to open Explorer: {e}"))
    }

    #[cfg(target_os = "macos")]
    {
        Command::new("open")
            .arg(path)
            .spawn()
            .map(|_| ())
            .map_err(|e| format!("Failed to open Finder: {e}"))
    }

    #[cfg(all(not(target_os = "windows"), not(target_os = "macos")))]
    {
        Command::new("xdg-open")
            .arg(path)
            .spawn()
            .map(|_| ())
            .map_err(|e| format!("Failed to open file manager: {e}"))
    }
}

/// Builds the `reg.exe` CLI arguments for toggling Windows login auto-start.
pub fn build_windows_autostart_reg_args(enable: bool, exe_path: &Path) -> Vec<String> {
    if enable {
        vec![
            "add".to_string(),
            REG_RUN_KEY.to_string(),
            "/v".to_string(),
            REG_VALUE_NAME.to_string(),
            "/t".to_string(),
            "REG_SZ".to_string(),
            "/d".to_string(),
            format!("\"{}\" --minimized", exe_path.display()),
            "/f".to_string(),
        ]
    } else {
        vec![
            "delete".to_string(),
            REG_RUN_KEY.to_string(),
            "/v".to_string(),
            REG_VALUE_NAME.to_string(),
            "/f".to_string(),
        ]
    }
}

fn xml_escape(input: &str) -> String {
    input
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

/// Generates a macOS LaunchAgent `.plist` XML document for auto-starting Eclipse Media Server on login.
pub fn build_macos_launchagent_plist(exe_path: &Path, work_dir: &Path) -> String {
    let exe_esc = xml_escape(&exe_path.to_string_lossy());
    let work_esc = xml_escape(&work_dir.to_string_lossy());
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>{MACOS_LAUNCH_AGENT_LABEL}</string>
    <key>ProgramArguments</key>
    <array>
        <string>{exe_esc}</string>
        <string>--minimized</string>
    </array>
    <key>WorkingDirectory</key>
    <string>{work_esc}</string>
    <key>RunAtLoad</key>
    <true/>
    <key>StandardOutPath</key>
    <string>/tmp/eclipsedrive.log</string>
    <key>StandardErrorPath</key>
    <string>/tmp/eclipsedrive.log</string>
</dict>
</plist>
"#
    )
}

#[cfg(target_os = "macos")]
fn macos_launchagent_plist_path() -> PathBuf {
    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/tmp"));
    home.join("Library")
        .join("LaunchAgents")
        .join(format!("{MACOS_LAUNCH_AGENT_LABEL}.plist"))
}

/// Returns whether Eclipse Media Server is configured to launch automatically on user login.
pub fn is_autostart_enabled() -> bool {
    #[cfg(target_os = "windows")]
    {
        let mut cmd = Command::new("reg");
        cmd.args(["query", REG_RUN_KEY, "/v", REG_VALUE_NAME])
            .creation_flags(CREATE_NO_WINDOW);
        cmd.output().map(|o| o.status.success()).unwrap_or(false)
    }

    #[cfg(target_os = "macos")]
    {
        macos_launchagent_plist_path().exists()
    }

    #[cfg(all(not(target_os = "windows"), not(target_os = "macos")))]
    {
        let home = std::env::var_os("HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("/tmp"));
        home.join(".config/autostart/eclipse-media-server.desktop")
            .exists()
    }
}

/// Enables or disables login auto-start for `exe_path`.
pub fn set_autostart_enabled(enable: bool, exe_path: &Path) -> Result<(), String> {
    #[cfg(target_os = "windows")]
    {
        let args = build_windows_autostart_reg_args(enable, exe_path);
        let mut cmd = Command::new("reg");
        cmd.args(&args).creation_flags(CREATE_NO_WINDOW);
        let out = cmd
            .output()
            .map_err(|e| format!("Failed to invoke reg.exe: {e}"))?;
        if out.status.success() || !enable {
            Ok(())
        } else {
            let stderr = String::from_utf8_lossy(&out.stderr);
            Err(format!("reg.exe exited with {}: {}", out.status, stderr.trim()))
        }
    }

    #[cfg(target_os = "macos")]
    {
        let plist_path = macos_launchagent_plist_path();
        if enable {
            if let Some(parent) = plist_path.parent() {
                std::fs::create_dir_all(parent)
                    .map_err(|e| format!("Failed to create LaunchAgents dir: {e}"))?;
            }
            let work_dir = exe_path
                .parent()
                .map(Path::to_path_buf)
                .unwrap_or_else(|| PathBuf::from("/tmp"));
            let content = build_macos_launchagent_plist(exe_path, &work_dir);
            std::fs::write(&plist_path, content)
                .map_err(|e| format!("Failed to write LaunchAgent plist: {e}"))?;
        } else if plist_path.exists() {
            std::fs::remove_file(&plist_path)
                .map_err(|e| format!("Failed to remove LaunchAgent plist: {e}"))?;
        }
        Ok(())
    }

    #[cfg(all(not(target_os = "windows"), not(target_os = "macos")))]
    {
        let home = std::env::var_os("HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("/tmp"));
        let desktop_file = home.join(".config/autostart/eclipse-media-server.desktop");
        if enable {
            if let Some(parent) = desktop_file.parent() {
                std::fs::create_dir_all(parent)
                    .map_err(|e| format!("Failed to create autostart dir: {e}"))?;
            }
            let body = format!(
                "[Desktop Entry]\nType=Application\nName=Eclipse Media Server\nExec=\"{}\" --minimized\nX-GNOME-Autostart-enabled=true\n",
                exe_path.display()
            );
            std::fs::write(&desktop_file, body)
                .map_err(|e| format!("Failed to write autostart desktop entry: {e}"))?;
        } else if desktop_file.exists() {
            std::fs::remove_file(&desktop_file)
                .map_err(|e| format!("Failed to remove autostart desktop entry: {e}"))?;
        }
        Ok(())
    }
}

/// Opens the inbound TCP LAN port on the OS firewall (Windows Defender Firewall or macOS socketfilterfw).
pub fn open_lan_firewall(port: u16) -> Result<(), String> {
    #[cfg(target_os = "windows")]
    {
        let rule_name = format!("EclipseMediaServer_TCP_{port}");
        let mut check_cmd = Command::new("netsh");
        check_cmd
            .args([
                "advfirewall",
                "firewall",
                "show",
                "rule",
                &format!("name={rule_name}"),
            ])
            .creation_flags(CREATE_NO_WINDOW);
        if let Ok(out) = check_cmd.output() {
            if out.status.success() {
                return Ok(());
            }
        }

        let mut add_cmd = Command::new("netsh");
        add_cmd
            .args([
                "advfirewall",
                "firewall",
                "add",
                "rule",
                &format!("name={rule_name}"),
                "dir=in",
                "action=allow",
                "protocol=TCP",
                &format!("localport={port}"),
                "profile=any",
            ])
            .creation_flags(CREATE_NO_WINDOW);
        if let Ok(out) = add_cmd.output() {
            if out.status.success() {
                return Ok(());
            }
        }

        let args_str = format!(
            "/c netsh advfirewall firewall delete rule name=\"{rule_name}\" >nul 2>&1 & \
             netsh advfirewall firewall add rule name=\"{rule_name}\" dir=in action=allow protocol=TCP localport={port} profile=any"
        );
        let op = win_shell::to_wide_null("runas");
        let file = win_shell::to_wide_null("cmd.exe");
        let params = win_shell::to_wide_null(&args_str);
        let rc = unsafe {
            win_shell::ShellExecuteW(
                std::ptr::null_mut(),
                op.as_ptr(),
                file.as_ptr(),
                params.as_ptr(),
                std::ptr::null(),
                0,
            )
        };
        if rc > 32 {
            Ok(())
        } else {
            Err(format!("Failed to elevate netsh firewall rule (code {rc})"))
        }
    }

    #[cfg(target_os = "macos")]
    {
        let exe_path = std::env::current_exe()
            .map_err(|e| format!("Cannot resolve current executable path: {e}"))?;
        let sf = "/usr/libexec/ApplicationFirewall/socketfilterfw";
        let exe_str = exe_path.to_string_lossy().replace('\'', "'\\''");
        let shell_cmd = format!("{sf} --add '{exe_str}' && {sf} --unblockapp '{exe_str}'");
        let osa = format!(
            "do shell script \"{}\" with administrator privileges",
            shell_cmd.replace('\\', "\\\\").replace('"', "\\\"")
        );
        let out = Command::new("osascript")
            .args(["-e", &osa])
            .output()
            .map_err(|e| format!("Failed to invoke osascript: {e}"))?;
        if out.status.success() {
            Ok(())
        } else {
            Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
        }
    }

    #[cfg(all(not(target_os = "windows"), not(target_os = "macos")))]
    {
        let _ = port;
        Ok(())
    }
}

#[cfg(target_os = "windows")]
fn windows_desktop_dir() -> PathBuf {
    let mut cmd = Command::new("powershell");
    cmd.args([
        "-NoProfile",
        "-ExecutionPolicy",
        "Bypass",
        "-WindowStyle",
        "Hidden",
        "-Command",
        "[Environment]::GetFolderPath('Desktop')",
    ])
    .creation_flags(CREATE_NO_WINDOW);
    if let Ok(out) = cmd.output() {
        if out.status.success() {
            let raw = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if !raw.is_empty() {
                let shell_desktop = PathBuf::from(raw);
                if shell_desktop.is_dir() {
                    return shell_desktop;
                }
            }
        }
    }

    let profile = std::env::var_os("USERPROFILE")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."));
    let onedrive = profile.join("OneDrive").join("Desktop");
    if onedrive.is_dir() {
        return onedrive;
    }
    profile.join("Desktop")
}

/// Resolves the working directory containing `static/` for a desktop shortcut target.
fn resolve_shortcut_working_dir(target_exe: &Path) -> PathBuf {
    let Some(parent) = target_exe.parent() else {
        return PathBuf::from(".");
    };
    if parent.join("static").is_dir() {
        return parent.to_path_buf();
    }
    if let Some(repo_root) = parent.parent().and_then(|p| p.parent()) {
        if repo_root.join("static").is_dir() {
            return repo_root.to_path_buf();
        }
    }
    parent.to_path_buf()
}

/// Resolves the icon file path for a Windows shortcut, preferring `static/icons/eclipse_app.ico`.
#[cfg(any(target_os = "windows", test))]
fn resolve_shortcut_icon_path(target_exe: &Path, work_dir: &Path) -> PathBuf {
    let ico = work_dir.join("static").join("icons").join("eclipse_app.ico");
    if ico.is_file() {
        ico
    } else {
        target_exe.to_path_buf()
    }
}

/// Creates a desktop shortcut pointing to `target_exe`.
pub fn create_desktop_shortcut(target_exe: &Path) -> Result<(), String> {
    #[cfg(target_os = "windows")]
    {
        let desktop = windows_desktop_dir();
        std::fs::create_dir_all(&desktop)
            .map_err(|e| format!("Failed to create Desktop dir: {e}"))?;
        let shortcut_path = desktop.join("Eclipse Media Server.lnk");
        let work_dir = resolve_shortcut_working_dir(target_exe);
        let icon_path = resolve_shortcut_icon_path(target_exe, &work_dir);

        let ps_cmd = "$ws = New-Object -ComObject WScript.Shell; \
             $s = $ws.CreateShortcut($env:ECLIPSE_LNK_PATH); \
             $s.TargetPath = $env:ECLIPSE_TARGET_EXE; \
             $s.WorkingDirectory = $env:ECLIPSE_WORK_DIR; \
             $s.IconLocation = $env:ECLIPSE_ICON_PATH; \
             $s.Save()";

        let mut cmd = Command::new("powershell");
        cmd.args([
            "-NoProfile",
            "-ExecutionPolicy",
            "Bypass",
            "-WindowStyle",
            "Hidden",
            "-Command",
            ps_cmd,
        ])
        .env("ECLIPSE_LNK_PATH", &shortcut_path)
        .env("ECLIPSE_TARGET_EXE", target_exe)
        .env("ECLIPSE_WORK_DIR", &work_dir)
        .env("ECLIPSE_ICON_PATH", &icon_path)
        .creation_flags(CREATE_NO_WINDOW);

        let out = cmd
            .output()
            .map_err(|e| format!("Failed to create shortcut: {e}"))?;
        if out.status.success() && shortcut_path.exists() {
            Ok(())
        } else {
            let err = String::from_utf8_lossy(&out.stderr);
            Err(format!("Failed to create shortcut: {}", err.trim()))
        }
    }

    #[cfg(target_os = "macos")]
    {
        let home = std::env::var_os("HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("/tmp"));
        let desktop = home.join("Desktop");
        std::fs::create_dir_all(&desktop)
            .map_err(|e| format!("Failed to create Desktop dir: {e}"))?;

        let app_bundle = target_exe
            .ancestors()
            .find(|p| p.extension().and_then(|e| e.to_str()) == Some("app"));

        if let Some(bundle) = app_bundle {
            let link_path = desktop.join("EclipseMediaServer.app");
            if link_path.is_symlink() {
                let _ = std::fs::remove_file(&link_path);
            }
            if !link_path.exists() {
                std::os::unix::fs::symlink(bundle, &link_path)
                    .map_err(|e| format!("Failed to symlink .app bundle: {e}"))?;
            }
        } else {
            let cmd_path = desktop.join("EclipseMediaServer.command");
            let work_dir = target_exe
                .parent()
                .map(Path::to_path_buf)
                .unwrap_or_else(|| PathBuf::from("."));
            let script = format!(
                "#!/bin/bash\ncd \"{}\"\nexec \"{}\"\n",
                work_dir.display(),
                target_exe.display()
            );
            std::fs::write(&cmd_path, script)
                .map_err(|e| format!("Failed to write .command launcher: {e}"))?;
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&cmd_path, std::fs::Permissions::from_mode(0o755))
                .map_err(|e| format!("Failed to chmod .command launcher: {e}"))?;
        }
        Ok(())
    }

    #[cfg(all(not(target_os = "windows"), not(target_os = "macos")))]
    {
        let home = std::env::var_os("HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("/tmp"));
        let desktop = home.join("Desktop");
        std::fs::create_dir_all(&desktop)
            .map_err(|e| format!("Failed to create Desktop dir: {e}"))?;
        let entry = desktop.join("eclipse-media-server.desktop");
        let body = format!(
            "[Desktop Entry]\nType=Application\nName=Eclipse Media Server\nExec=\"{}\"\nTerminal=false\n",
            target_exe.display()
        );
        std::fs::write(&entry, body)
            .map_err(|e| format!("Failed to write .desktop shortcut: {e}"))?;
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, serde::Serialize)]
pub struct DiskStats {
    pub used_gb: f64,
    pub total_gb: f64,
    pub free_gb: f64,
    pub pct: f64,
}

fn round2(v: f64) -> f64 {
    (v * 100.0).round() / 100.0
}

fn round1(v: f64) -> f64 {
    (v * 10.0).round() / 10.0
}

/// Computes used, total, free GB and usage percentage for the volume backing `path`.
pub fn disk_usage_stats(path: &Path) -> DiskStats {
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::ffi::OsStrExt;
        #[link(name = "kernel32")]
        extern "system" {
            fn GetDiskFreeSpaceExW(
                lp_directory_name: *const u16,
                lp_free_bytes_available_to_caller: *mut u64,
                lp_total_number_of_bytes: *mut u64,
                lp_total_number_of_free_bytes: *mut u64,
            ) -> i32;
        }
        let target = if path.exists() {
            path
        } else {
            path.parent().unwrap_or(path)
        };
        let wide: Vec<u16> = target
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let (mut avail, mut total, mut free) = (0u64, 0u64, 0u64);
        let ok = unsafe { GetDiskFreeSpaceExW(wide.as_ptr(), &mut avail, &mut total, &mut free) };
        if ok != 0 && total > 0 {
            let gb = 1024.0 * 1024.0 * 1024.0;
            let total_gb = round2(total as f64 / gb);
            let free_gb = round2(free as f64 / gb);
            let used_gb = round2((total.saturating_sub(free)) as f64 / gb);
            let pct = round1((used_gb / total_gb) * 100.0);
            return DiskStats {
                used_gb,
                total_gb,
                free_gb,
                pct,
            };
        }
        DiskStats {
            used_gb: 0.0,
            total_gb: 0.0,
            free_gb: 0.0,
            pct: 0.0,
        }
    }

    #[cfg(not(target_os = "windows"))]
    {
        let target = if path.exists() {
            path
        } else {
            path.parent().unwrap_or_else(|| Path::new("/"))
        };
        if let Ok(out) = Command::new("df").arg("-Pk").arg(target).output() {
            if out.status.success() {
                let txt = String::from_utf8_lossy(&out.stdout);
                if let Some(line) = txt.lines().nth(1) {
                    let cols: Vec<&str> = line.split_whitespace().collect();
                    if cols.len() >= 4 {
                        let total_kb = cols[1].parse::<u64>().unwrap_or(0);
                        let used_kb = cols[2].parse::<u64>().unwrap_or(0);
                        let avail_kb = cols[3].parse::<u64>().unwrap_or(0);
                        if total_kb > 0 {
                            let kb_per_gb = 1024.0 * 1024.0;
                            let total_gb = round2(total_kb as f64 / kb_per_gb);
                            let free_gb = round2(avail_kb as f64 / kb_per_gb);
                            let used_gb = round2(used_kb as f64 / kb_per_gb);
                            let pct = round1((used_gb / total_gb) * 100.0);
                            return DiskStats {
                                used_gb,
                                total_gb,
                                free_gb,
                                pct,
                            };
                        }
                    }
                }
            }
        }
        DiskStats {
            used_gb: 0.0,
            total_gb: 0.0,
            free_gb: 0.0,
            pct: 0.0,
        }
    }
}

fn build_pick_child_args(
    flag_prefix: &str,
    out_file: &Path,
    initial_dir: Option<&Path>,
) -> Vec<OsString> {
    let mut args = vec![
        OsString::from(flag_prefix),
        OsString::from(format!("{flag_prefix}-out")),
        out_file.as_os_str().to_os_string(),
    ];
    if let Some(dir) = initial_dir.filter(|d| d.exists()) {
        args.push(OsString::from(format!("{flag_prefix}-init")));
        args.push(dir.as_os_str().to_os_string());
    }
    args
}

fn build_pick_folder_child_args(out_file: &Path, initial_dir: Option<&Path>) -> Vec<OsString> {
    build_pick_child_args("--pick-folder", out_file, initial_dir)
}

fn build_pick_file_child_args(out_file: &Path, initial_dir: Option<&Path>) -> Vec<OsString> {
    build_pick_child_args("--pick-file", out_file, initial_dir)
}

fn run_isolated_picker_dialog(
    args_builder: impl FnOnce(&Path, Option<&Path>) -> Vec<OsString>,
    initial_dir: Option<&Path>,
) -> String {
    let Ok(exe) = std::env::current_exe() else {
        return String::new();
    };

    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let seq = PICK_TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_file = std::env::temp_dir().join(format!(
        "eclipse_pick_{}_{}_{}.txt",
        std::process::id(),
        nanos,
        seq
    ));

    let args = args_builder(&tmp_file, initial_dir);
    let mut cmd = Command::new(&exe);
    cmd.args(&args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());

    #[cfg(target_os = "windows")]
    cmd.creation_flags(CREATE_NO_WINDOW);

    let status_ok = cmd.status().map(|s| s.success()).unwrap_or(false);
    let raw = if status_ok {
        std::fs::read_to_string(&tmp_file).unwrap_or_default()
    } else {
        String::new()
    };
    let _ = std::fs::remove_file(&tmp_file);

    let trimmed = raw.trim_end_matches(&['\r', '\n'][..]);
    if trimmed.is_empty() {
        String::new()
    } else {
        clean_windows_path(PathBuf::from(trimmed))
            .to_string_lossy()
            .into_owned()
    }
}

/// Opens a native OS folder selection dialog in a short-lived child process so
/// Explorer/Shell/OneDrive DLLs never stay loaded in the main tray process.
pub fn browse_folder_dialog(initial_dir: Option<&Path>) -> String {
    run_isolated_picker_dialog(build_pick_folder_child_args, initial_dir)
}

/// Opens a native OS `.json` file selection dialog in a short-lived child process
/// for picking a Firebase Service Account key without retaining Explorer DLLs.
pub fn browse_json_file_dialog(initial_dir: Option<&Path>) -> String {
    run_isolated_picker_dialog(build_pick_file_child_args, initial_dir)
}

/// Advises the OS to trim unused working set pages from the current process.
pub fn trim_process_memory() {
    #[cfg(target_os = "windows")]
    {
        use std::ffi::c_void;
        #[link(name = "kernel32")]
        extern "system" {
            fn GetCurrentProcess() -> *mut c_void;
            fn SetProcessWorkingSetSize(
                h_process: *mut c_void,
                dw_minimum_working_set_size: usize,
                dw_maximum_working_set_size: usize,
            ) -> i32;
        }
        unsafe {
            let h = GetCurrentProcess();
            let _ = SetProcessWorkingSetSize(h, usize::MAX, usize::MAX);
        }
    }
}

/// Copies `text` to the OS system clipboard.
pub fn copy_to_clipboard(text: &str) -> Result<(), String> {
    #[cfg(target_os = "windows")]
    {
        let mut cmd = Command::new("powershell");
        cmd.args([
            "-NoProfile",
            "-ExecutionPolicy",
            "Bypass",
            "-WindowStyle",
            "Hidden",
            "-Command",
            "Set-Clipboard -Value $env:ECLIPSE_CLIP_VAL",
        ])
        .env("ECLIPSE_CLIP_VAL", text)
        .creation_flags(CREATE_NO_WINDOW);
        let out = cmd
            .output()
            .map_err(|e| format!("Failed to invoke Set-Clipboard: {e}"))?;
        if out.status.success() {
            Ok(())
        } else {
            Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
        }
    }

    #[cfg(target_os = "macos")]
    {
        use std::io::Write;
        let mut child = Command::new("pbcopy")
            .stdin(std::process::Stdio::piped())
            .spawn()
            .map_err(|e| format!("Failed to invoke pbcopy: {e}"))?;
        if let Some(mut stdin) = child.stdin.take() {
            let _ = stdin.write_all(text.as_bytes());
        }
        let status = child
            .wait()
            .map_err(|e| format!("pbcopy wait error: {e}"))?;
        if status.success() {
            Ok(())
        } else {
            Err(format!("pbcopy exited with {status}"))
        }
    }

    #[cfg(all(not(target_os = "windows"), not(target_os = "macos")))]
    {
        use std::io::Write;
        for (bin, args) in [("xclip", &["-selection", "clipboard"][..]), ("xsel", &["--clipboard", "--input"][..])] {
            if let Ok(mut child) = Command::new(bin)
                .args(args)
                .stdin(std::process::Stdio::piped())
                .spawn()
            {
                if let Some(mut stdin) = child.stdin.take() {
                    let _ = stdin.write_all(text.as_bytes());
                }
                if child.wait().map(|s| s.success()).unwrap_or(false) {
                    return Ok(());
                }
            }
        }
        Err("No clipboard utility (xclip/xsel) found".to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_build_macos_launchagent_plist_and_xml_escape() {
        let exe = Path::new("/Applications/Eclipse & Drive/eclipse-desktop");
        let work = Path::new("/Users/tester/Library/Application Support/EclipseDrive");
        let plist = build_macos_launchagent_plist(exe, work);

        assert!(plist.contains("<string>com.eclipse.mediaserver</string>"));
        assert!(plist.contains("<string>/Applications/Eclipse &amp; Drive/eclipse-desktop</string>"));
        assert!(plist.contains("<string>--minimized</string>"));
        assert!(plist.contains("<string>/Users/tester/Library/Application Support/EclipseDrive</string>"));
        assert!(plist.contains("<key>RunAtLoad</key>\n    <true/>"));
    }

    #[test]
    fn test_build_windows_autostart_reg_args() {
        let exe = Path::new(r"C:\Program Files\Eclipse\eclipse-desktop.exe");
        let enable_args = build_windows_autostart_reg_args(true, exe);
        assert_eq!(enable_args[0], "add");
        assert_eq!(
            enable_args[1],
            r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run"
        );
        assert_eq!(enable_args[3], "EclipseMediaServer");
        assert_eq!(
            enable_args[7],
            r#""C:\Program Files\Eclipse\eclipse-desktop.exe" --minimized"#
        );

        let disable_args = build_windows_autostart_reg_args(false, exe);
        assert_eq!(
            disable_args,
            vec![
                "delete",
                r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
                "/v",
                "EclipseMediaServer",
                "/f",
            ]
        );
    }

    #[test]
    fn test_open_url_in_browser_rejects_non_http() {
        let err = open_url_in_browser("file:///etc/passwd").unwrap_err();
        assert!(err.contains("non-HTTP"));
    }

    #[test]
    fn test_build_pick_folder_child_args() {
        let out = Path::new("/tmp/out.txt");
        let existing = std::env::temp_dir();
        let args = build_pick_folder_child_args(out, Some(&existing));
        assert_eq!(args[0], OsString::from("--pick-folder"));
        assert_eq!(args[1], OsString::from("--pick-folder-out"));
        assert_eq!(args[2], OsString::from("/tmp/out.txt"));
        assert_eq!(args[3], OsString::from("--pick-folder-init"));
        assert_eq!(args[4], existing.as_os_str().to_os_string());

        let nonexistent = Path::new("/definitely/does/not/exist_eclipse_test_dir");
        let args_no_init = build_pick_folder_child_args(out, Some(nonexistent));
        assert_eq!(args_no_init.len(), 3);

        let file_args = build_pick_file_child_args(out, Some(&existing));
        assert_eq!(file_args[0], OsString::from("--pick-file"));
        assert_eq!(file_args[1], OsString::from("--pick-file-out"));
        assert_eq!(file_args[2], OsString::from("/tmp/out.txt"));
        assert_eq!(file_args[3], OsString::from("--pick-file-init"));
        assert_eq!(file_args[4], existing.as_os_str().to_os_string());
    }

    #[test]
    fn test_resolve_shortcut_working_dir_and_icon_target_release() {
        let base = std::env::temp_dir().join(format!("eclipse_lnk_rel_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let repo = base.join("EclipseMediaServer-Rust");
        let exe_dir = repo.join("target").join("release");
        let icons_dir = repo.join("static").join("icons");
        std::fs::create_dir_all(&exe_dir).unwrap();
        std::fs::create_dir_all(&icons_dir).unwrap();
        let exe_path = exe_dir.join("eclipse-desktop.exe");
        let ico_path = icons_dir.join("eclipse_app.ico");
        std::fs::write(&exe_path, b"").unwrap();
        std::fs::write(&ico_path, b"").unwrap();

        let work_dir = resolve_shortcut_working_dir(&exe_path);
        assert_eq!(work_dir, repo);
        assert_eq!(resolve_shortcut_icon_path(&exe_path, &work_dir), ico_path);

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn test_resolve_shortcut_working_dir_and_icon_portable() {
        let base = std::env::temp_dir().join(format!("eclipse_lnk_port_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let portable = base.join("EclipsePortable");
        let icons_dir = portable.join("static").join("icons");
        std::fs::create_dir_all(&icons_dir).unwrap();
        let exe_path = portable.join("eclipse-desktop.exe");
        let ico_path = icons_dir.join("eclipse_app.ico");
        std::fs::write(&exe_path, b"").unwrap();
        std::fs::write(&ico_path, b"").unwrap();

        let work_dir = resolve_shortcut_working_dir(&exe_path);
        assert_eq!(work_dir, portable);
        assert_eq!(resolve_shortcut_icon_path(&exe_path, &work_dir), ico_path);

        let _ = std::fs::remove_dir_all(&base);
    }
}
