// Windows: put the RustyNotes+ icon and product details in both .exe files.
fn main() {
    println!("cargo:rerun-if-changed=assets/rustynotes.ico");
    #[cfg(windows)]
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        let mut res = tauri_winres::WindowsResource::new();
        res.set_icon("assets/rustynotes.ico")
            .set("ProductName", "RustyNotes+ Decrypt")
            .set("FileDescription", "RustyNotes+ Decrypt")
            .set("CompanyName", "WolfByte.Works")
            .set("LegalCopyright", "WolfByte.Works. MIT or Apache-2.0.")
            .set("ProductVersion", "01.00.00")
            .set("FileVersion", "01.00.00");
        res.compile_for(&["rndecrypt", "age-plugin-rustynotes"]).expect("Windows resources");
    }
}
