//! 为 Windows 构建的 `frpx-server.exe` 嵌入 FrpX 图标与版本元数据。
//!
//! 仅针对 Windows 目标；其他平台不调用资源编译器。`compile_for` 只把 `.res`
//! 链接进指定的可执行文件，避免污染库测试与其他辅助二进制。

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    let icon = std::path::Path::new(&std::env::var_os("CARGO_MANIFEST_DIR").unwrap())
        .parent()
        .unwrap()
        .join("assets")
        .join("icons")
        .join("frpx.ico");
    println!("cargo:rerun-if-changed={}", icon.display());
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    let mut resource = winresource::WindowsResource::new();
    resource.set_icon(icon.to_str().expect("FrpX 图标路径必须是有效 UTF-8"));
    resource.set("ProductName", "FrpX");
    resource.set("CompanyName", "FrpX contributors");
    resource.set(
        "FileDescription",
        "FrpX server (frps-compatible tunnel server)",
    );
    resource.set("OriginalFilename", "frpx-server.exe");
    resource.set("InternalName", "frpx-server");
    resource
        .compile_for("frpx-server")
        .expect("为 frpx-server.exe 编译 Windows 图标资源失败");
}
