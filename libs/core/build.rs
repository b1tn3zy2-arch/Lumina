use std::path::Path;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Use vendored protoc if available
    if let Ok(path) = protoc_bin_vendored::protoc_bin_path() {
        // SAFETY: build script, no other threads running
        unsafe { std::env::set_var("PROTOC", path); }
    }

    let proto_files = &["lumina.proto"];
    let proto_dir = Path::new("../../proto");

    if proto_dir.exists() {
        let files: Vec<_> = proto_files
            .iter()
            .map(|f| proto_dir.join(f))
            .collect();
        prost_build::compile_protos(&files, &[proto_dir])?;
    } else {
        let workspace_proto = Path::new("../proto");
        if workspace_proto.exists() {
            let files: Vec<_> = proto_files
                .iter()
                .map(|f| workspace_proto.join(f))
                .collect();
            prost_build::compile_protos(&files, &[workspace_proto])?;
        }
    }
    Ok(())
}
