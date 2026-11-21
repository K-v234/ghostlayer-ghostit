fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Vendored protoc: no system protobuf-compiler needed (also inside Docker builds).
    std::env::set_var("PROTOC", protoc_bin_vendored::protoc_bin_path()?);
    println!("cargo:rerun-if-changed=proto/ingest.proto");
    tonic_build::compile_protos("proto/ingest.proto")?;
    Ok(())
}
