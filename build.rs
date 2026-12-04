use std::env;
use std::path::PathBuf;

fn main() {
    assert!(
        env::var("CARGO_CFG_TARGET_FAMILY")
            .is_ok_and(|family| family.split(',').any(|f| f == "unix")),
        "rgnutls requires a Unix target for its file-descriptor transport"
    );

    let gnutls = pkg_config::Config::new()
        .atleast_version("3.7.0")
        .probe("gnutls")
        .expect("GnuTLS >= 3.7.0 development files and pkg-config are required");

    let mut bindings = bindgen::Builder::default()
        .header("wrapper.h")
        .parse_callbacks(Box::new(bindgen::CargoCallbacks::new()))
        .rust_target(bindgen::RustTarget::stable(85, 0).expect("supported Rust target"))
        .rust_edition(bindgen::RustEdition::Edition2024)
        .allowlist_function(concat!(
            "gnutls_(global_init|strerror|init|deinit|set_default_priority_append|",
            "certificate_(allocate_credentials|free_credentials|set_x509_(system_trust|trust_mem|key_mem2))|",
            "credentials_set|session_set_verify_cert2|session_get_verify_cert_status|server_name_set|",
            "transport_set_int2|handshake|record_(recv|send)|bye|protocol_(get_version|get_name))"
        ))
        .allowlist_var(concat!(
            "GNUTLS_(CLIENT|SERVER|NO_SIGNAL|NO_TICKETS|KP_TLS_WWW_SERVER|E_(AGAIN|INTERRUPTED|TIMEDOUT|",
            "PREMATURE_TERMINATION|CERTIFICATE_VERIFICATION_ERROR))"
        ));

    for path in gnutls.include_paths {
        bindings = bindings
            .clang_arg("-isystem")
            .clang_arg(path.to_string_lossy());
    }

    let output = PathBuf::from(env::var_os("OUT_DIR").expect("Cargo sets OUT_DIR"));
    bindings
        .generate()
        .expect("could not generate GnuTLS bindings with libclang")
        .write_to_file(output.join("bindings.rs"))
        .expect("could not write GnuTLS bindings");
}
