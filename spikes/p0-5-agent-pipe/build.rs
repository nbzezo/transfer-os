// Mức UAC nằm trong manifest nhúng (link.exe của MSVC tự sinh, không cần rc.exe):
// agent luôn đòi admin, front luôn chạy quyền người gọi.
fn main() {
    for (bin, level) in [("agent", "requireAdministrator"), ("front", "asInvoker")] {
        println!("cargo:rustc-link-arg-bin={bin}=/MANIFEST:EMBED");
        println!("cargo:rustc-link-arg-bin={bin}=/MANIFESTUAC:level='{level}' uiAccess='false'");
    }
}
