fn main() {
    println!("cargo:rerun-if-changed=../../assets/superdpi.ico");
    winresource::WindowsResource::new()
        .set_icon("../../assets/superdpi.ico")
        .set("ProductName", "SuperDPI-Turkey")
        .set("FileDescription", "Akıllı Oto-Pilot DPI & DoH Çözücü")
        .compile()
        .expect("Windows resources");
}
