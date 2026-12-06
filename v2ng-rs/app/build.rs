fn main() {
    slint_build::compile("ui/main.slint").expect("slint compile failed");

    // Skia 的 C++ 静态库会留下 libc++ 的未定义符号（_ZNSt6__ndk113__hash_memoryEPKvm），
    // 但链接行里没有 DT_NEEDED libc++_shared，运行期 dlopen 就报 "cannot locate symbol"。
    // 显式要求链接共享版 libc++，APK 里同时随包放 libc++_shared.so。
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("android") {
        println!("cargo:rustc-link-lib=dylib=c++_shared");
    }
}
