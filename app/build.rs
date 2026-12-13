fn main() {
    println!("cargo:rerun-if-env-changed=FKC_ENGINE_ZIP");
    println!("cargo:rerun-if-changed=assets/icon.ico");
    let mut res = winresource::WindowsResource::new();
    res.set_icon_with_id("assets/icon.ico", "1");
    res.set("ProductName", "F_ckCensor Proxy");
    res.set("FileDescription", "F_ckCensor Proxy");
    res.set("FileVersion", env!("CARGO_PKG_VERSION"));
    res.set("ProductVersion", env!("CARGO_PKG_VERSION"));
    res.compile().expect("не собрались ресурсы exe");
}
