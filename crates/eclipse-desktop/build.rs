fn main() {
    println!("cargo:rerun-if-changed=../../static/icons/eclipse_app.ico");

    #[cfg(windows)]
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        if let Ok(manifest_dir) = std::env::var("CARGO_MANIFEST_DIR") {
            let ico_path = std::path::Path::new(&manifest_dir)
                .join("..")
                .join("..")
                .join("static")
                .join("icons")
                .join("eclipse_app.ico");
            if ico_path.is_file() {
                let ico_str = ico_path.to_string_lossy();
                let mut res = winresource::WindowsResource::new();
                res.set_icon(&ico_str);
                res.set("ProductName", "Eclipse Media Server");
                res.set("FileDescription", "Eclipse Media Server — Control Center");
                res.compile().expect("Failed to embed Windows icon resource");
            }
        }
    }
}
