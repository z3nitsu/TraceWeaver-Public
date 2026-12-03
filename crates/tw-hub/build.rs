fn main() {
    std::env::set_var("PROTOC", protoc_bin_vendored::protoc_bin_path().unwrap());
    tonic_build::compile_protos("proto/registration.proto").unwrap();
    tonic_build::configure()
        .build_client(false)
        .build_server(false)
        .compile_protos(&["proto/enrollment_transport.proto"], &["proto"])
        .unwrap();
}
