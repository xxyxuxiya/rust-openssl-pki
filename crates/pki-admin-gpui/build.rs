fn main() {
    #[cfg(windows)]
    {
        use std::path::PathBuf;

        let manifest_dir =
            PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").expect("缺少 CARGO_MANIFEST_DIR"));
        let icon = manifest_dir.join("../pki-admin/icons/icon.ico");
        let out_dir = PathBuf::from(std::env::var("OUT_DIR").expect("缺少 OUT_DIR"));
        let rc_file = out_dir.join("app.rc");
        let icon_path = icon.to_string_lossy().replace('\\', "/");
        std::fs::write(&rc_file, format!("1 ICON \"{icon_path}\"\n"))
            .expect("写入 Windows 资源脚本失败");

        embed_resource::compile(&rc_file, embed_resource::NONE)
            .manifest_required()
            .unwrap_or_else(|error| panic!("嵌入 Windows 图标失败：{error:?}"));
    }
}
