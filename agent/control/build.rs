fn main() -> Result<(), Box<dyn std::error::Error>> {
    std::env::set_var("PROTOC", protoc_bin_vendored::protoc_bin_path()?);
    println!("cargo:rerun-if-changed=../../control/proto/control.proto");
    tonic_build::configure().compile_protos(&["../../control/proto/control.proto"], &["../../control/proto"])?;
    Ok(())
}
