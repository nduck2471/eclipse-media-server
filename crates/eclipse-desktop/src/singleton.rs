use std::fmt;
use std::path::PathBuf;

#[derive(Debug, PartialEq, Eq)]
pub enum SingletonError {
    AlreadyRunning,
    Io(String),
}

impl fmt::Display for SingletonError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SingletonError::AlreadyRunning => {
                write!(f, "Another instance of Eclipse Media Server is already running")
            }
            SingletonError::Io(msg) => write!(f, "Singleton lock I/O error: {msg}"),
        }
    }
}

impl std::error::Error for SingletonError {}

#[cfg(target_os = "windows")]
mod imp {
    use super::*;
    use std::ffi::c_void;

    const ERROR_ALREADY_EXISTS: u32 = 183;
    const WM_USER: u32 = 0x0400;
    const WM_TRAYICON: u32 = WM_USER + 20;
    const WM_LBUTTONUP: isize = 0x0202;

    #[link(name = "kernel32")]
    extern "system" {
        fn CreateMutexW(
            lp_mutex_attributes: *const c_void,
            b_initial_owner: i32,
            lp_name: *const u16,
        ) -> *mut c_void;
        fn GetLastError() -> u32;
        fn CloseHandle(h_object: *mut c_void) -> i32;
    }

    #[link(name = "user32")]
    extern "system" {
        fn FindWindowW(lp_class_name: *const u16, lp_window_name: *const u16) -> *mut c_void;
        fn PostMessageW(h_wnd: *mut c_void, msg: u32, w_param: usize, l_param: isize) -> i32;
    }

    fn to_wide_null(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    pub struct SingletonGuard {
        handle: isize,
    }

    impl Drop for SingletonGuard {
        fn drop(&mut self) {
            if self.handle != 0 {
                unsafe {
                    let _ = CloseHandle(self.handle as *mut c_void);
                }
                self.handle = 0;
            }
        }
    }

    pub fn acquire_named_mutex(name: &str) -> Result<SingletonGuard, SingletonError> {
        let wide_name = to_wide_null(name);
        unsafe {
            let handle = CreateMutexW(std::ptr::null(), 0, wide_name.as_ptr());
            if handle.is_null() {
                return Err(SingletonError::Io(
                    std::io::Error::last_os_error().to_string(),
                ));
            }
            if GetLastError() == ERROR_ALREADY_EXISTS {
                let _ = CloseHandle(handle);
                return Err(SingletonError::AlreadyRunning);
            }
            Ok(SingletonGuard {
                handle: handle as isize,
            })
        }
    }

    pub fn acquire_singleton() -> Result<SingletonGuard, SingletonError> {
        acquire_named_mutex("Local\\EclipseMediaServerTraySingleton")
    }

    pub fn bring_existing_to_front() {
        let class_w = to_wide_null("EclipseMediaServerTrayWnd");
        let title_w = to_wide_null("EclipseTrayWindow");
        unsafe {
            let hwnd = FindWindowW(class_w.as_ptr(), title_w.as_ptr());
            if !hwnd.is_null() {
                let _ = PostMessageW(hwnd, WM_TRAYICON, 1, WM_LBUTTONUP);
            }
        }
    }
}

#[cfg(not(target_os = "windows"))]
mod imp {
    use super::*;
    use std::fs::{self, File, OpenOptions};
    use std::os::unix::io::AsRawFd;

    const LOCK_EX: i32 = 2;
    const LOCK_NB: i32 = 4;

    extern "C" {
        fn flock(fd: i32, operation: i32) -> i32;
    }

    pub struct SingletonGuard {
        _file: File,
    }

    pub fn default_lock_dir() -> PathBuf {
        #[cfg(target_os = "macos")]
        {
            if let Some(home) = std::env::var_os("HOME") {
                return PathBuf::from(home)
                    .join("Library")
                    .join("Application Support")
                    .join("EclipseDrive");
            }
        }
        PathBuf::from("/tmp")
    }

    pub fn acquire_lock_in_dir(dir: &std::path::Path) -> Result<SingletonGuard, SingletonError> {
        fs::create_dir_all(dir).map_err(|e| SingletonError::Io(e.to_string()))?;
        let lock_path = dir.join("eclipse_instance.lock");
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&lock_path)
            .map_err(|e| SingletonError::Io(e.to_string()))?;

        let rc = unsafe { flock(file.as_raw_fd(), LOCK_EX | LOCK_NB) };
        if rc != 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::WouldBlock {
                return Err(SingletonError::AlreadyRunning);
            }
            return Err(SingletonError::Io(err.to_string()));
        }

        Ok(SingletonGuard { _file: file })
    }

    pub fn acquire_singleton() -> Result<SingletonGuard, SingletonError> {
        acquire_lock_in_dir(&default_lock_dir())
    }

    pub fn signal_file_path() -> PathBuf {
        default_lock_dir().join("eclipse_show.signal")
    }

    pub fn bring_existing_to_front() {
        let sig = signal_file_path();
        if let Some(parent) = sig.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let _ = fs::write(sig, "1");
    }
}

pub use imp::{acquire_singleton, bring_existing_to_front, SingletonGuard};

/// Returns the platform wake-signal path on Unix, or `None` on Windows.
pub fn unix_signal_file_path() -> Option<PathBuf> {
    #[cfg(not(target_os = "windows"))]
    {
        Some(imp::signal_file_path())
    }
    #[cfg(target_os = "windows")]
    {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_singleton_fresh_and_already_running() {
        #[cfg(target_os = "windows")]
        {
            let name = format!("Local\\EclipseTestSingleton_{}", std::process::id());
            let guard = imp::acquire_named_mutex(&name).expect("first lock should succeed");
            let second = imp::acquire_named_mutex(&name);
            assert!(
                matches!(second, Err(SingletonError::AlreadyRunning)),
                "second lock must fail with AlreadyRunning"
            );
            drop(guard);

            let third = imp::acquire_named_mutex(&name)
                .expect("lock after guard drop should succeed");
            drop(third);
        }

        #[cfg(not(target_os = "windows"))]
        {
            let dir = std::env::temp_dir().join(format!("eclipse_lock_test_{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            let guard = imp::acquire_lock_in_dir(&dir).expect("first lock should succeed");
            let second = imp::acquire_lock_in_dir(&dir);
            assert!(
                matches!(second, Err(SingletonError::AlreadyRunning)),
                "second lock must fail with AlreadyRunning"
            );
            drop(guard);

            let third = imp::acquire_lock_in_dir(&dir)
                .expect("lock after guard drop should succeed");
            drop(third);
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn test_bring_existing_to_front_does_not_panic() {
        let _unused_path: Option<PathBuf> = unix_signal_file_path();
        bring_existing_to_front();
    }
}
