//! Turns the contract of the channel into code, from the descriptor set that is
//! checked in. So building needs neither buf nor protoc.

fn main() {
    println!("cargo:rerun-if-changed=channel.binpb");
    #[cfg(feature = "channel")]
    connectrpc_build::Config::new()
        .files(&["idp/v1/channel.proto", "idp/v1/ways.proto"])
        .descriptor_set("channel.binpb")
        .include_file("_connectrpc.rs")
        .compile()
        .expect("generate code from channel.binpb");
}
