fn main() {
    println!("cargo:rerun-if-changed=objc/vz_bridge.h");
    println!("cargo:rerun-if-changed=objc/vz_bridge.m");

    #[cfg(target_os = "macos")]
    {
        cc::Build::new()
            .file("objc/vz_bridge.m")
            .include("objc")
            .flag("-fobjc-arc")
            .flag("-Wno-deprecated-declarations")
            .compile("vz_bridge");

        println!("cargo:rustc-link-lib=framework=Virtualization");
        println!("cargo:rustc-link-lib=framework=Foundation");
    }
}
