use std::path::PathBuf;

fn main() {
    let out_dir = PathBuf::from(std::env::var("OUT_DIR").unwrap());
    let aidl_root = PathBuf::from("aidl");

    println!("cargo:rerun-if-changed=aidl");

    rsbinder_aidl::Builder::new()
        .source(aidl_root.join("android/hardware/biometrics/common"))
        .source(aidl_root.join("android/hardware/biometrics/fingerprint"))
        .source(aidl_root.join("android/hardware/keymaster"))
        .include_dir(&aidl_root)
        .output(out_dir.join("aidl_gen.rs"))
        .set_crate_support(false)
        .generate()
        .expect("Gagal generate binding AIDL dengan rsbinder-aidl");
}
