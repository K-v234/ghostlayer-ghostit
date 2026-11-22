fn main() -> Result<(), Box<dyn std::error::Error>> {
    std::env::set_var("PROTOC", protoc_bin_vendored::protoc_bin_path()?);
    println!("cargo:rerun-if-changed=../../gateway/proto/ingest.proto");
    tonic_build::configure()
        .compile_protos(&["../../gateway/proto/ingest.proto"], &["../../gateway/proto"])?;
    Ok(())
}
