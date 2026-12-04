use std::env;
use std::path::PathBuf;

fn main() {
    assert!(
        env::var("CARGO_CFG_TARGET_FAMILY")
            .is_ok_and(|family| family.split(',').any(|f| f == "unix")),
        "rgnutls requires a Unix target for its file-descriptor transport"
    );

    let hpke = env::var_os("CARGO_FEATURE_HPKE").is_some();
    let minimum = if hpke { "3.8.13" } else { "3.7.0" };
    let gnutls = pkg_config::Config::new()
        .atleast_version(minimum)
        .probe("gnutls")
        .unwrap_or_else(|error| {
            panic!("GnuTLS >= {minimum} development files and pkg-config are required: {error}")
        });

    let mut bindings = bindgen::Builder::default()
        .header("wrapper.h")
        .parse_callbacks(Box::new(bindgen::CargoCallbacks::new()))
        .rust_target(bindgen::RustTarget::stable(85, 0).expect("supported Rust target"))
        .rust_edition(bindgen::RustEdition::Edition2024)
        .allowlist_type("gnutls_alpn_flags_t")
        .allowlist_type("gnutls_session_flags_t")
        .allowlist_type("gnutls_handshake_description_t")
        .allowlist_var("gnutls_free")
        .allowlist_var("RGNUTLS_HANDSHAKE_ANY")
        .allowlist_var("E(INTR|AGAIN|IO|TIMEDOUT)")
        .allowlist_function(concat!(
            "gnutls_(global_init|strerror|init|deinit|set_default_priority_append|priority_init2|priority_deinit|",
            "certificate_(allocate_credentials|free_credentials|set_x509_(system_trust|trust_mem|key_mem2|simple_pkcs12_mem)|server_set_request|get_peers)|",
            "credentials_set|session_set_verify_cert2|session_get_verify_cert_status|server_name_set|",
            "session_(get_data2|set_data|is_resumed|get_flags|ticket_enable_client|ticket_enable_server|ticket_key_generate)|memset|",
            "alpn_(set_protocols|get_selected_protocol)|ciphersuite_get|",
            "transport_set_(int2|ptr|pull_function|push_function|pull_timeout_function|vec_push_function|errno)|",
            "handshake(_set_hook_function)?|session_(set_ptr|get_ptr)|record_(recv|send|recv_packet|get_direction|get_max_size)|packet_(get|deinit)|",
            "dtls_get_data_mtu|bye|protocol_(get_version|get_name)|prf_rfc5705|",
            "rnd|hash_(get_len|fast)|hmac_(get_len|fast)|digest_get_id|mac_get_id|",
            "hkdf_(extract|expand)|pbkdf2|cipher_get_(iv|key|tag)_size|",
            "aead_cipher_(init|deinit|encrypt|decrypt)|",
            "sign_get_id|privkey_(init|deinit|import_x509_raw|sign_data2)|",
            "psk_(allocate_client_credentials|allocate_server_credentials|free_client_credentials|free_server_credentials|set_client_credentials2|set_server_credentials_file|server_get_username2)|",
            "pubkey_(init|deinit|import|import_x509|import_privkey|export2|verify_data2)|",
            "pkcs7_(init|deinit|import|export2|get_crt_count|get_crt_raw2)|pkcs12_(init|deinit|import|export2|verify_mac)|",
            "ocsp_req_(init|deinit|import|export|add_cert|randomize_nonce)|",
            "ocsp_resp_(init|deinit|import2|export2|get_status|verify_direct|check_crt)|ocsp_status_request_get2|",
            "x509_crt_(init|deinit|import|export2|get_dn2|get_issuer_dn2|check_hostname|check_revocation)|",
            "x509_crq_(init|deinit|import|export2|get_dn2|verify|set_pubkey|set_dn|set_version|privkey_sign)|",
            "x509_crl_(init|deinit|import|export2|get_issuer_dn2|get_crt_count|verify)|",
            "x509_trust_list_(init|deinit|add_trust_mem|verify_crt))"
        ))
        .allowlist_function("gnutls_(cipher|mac|digest|protocol|sign|group|ecc_curve|kx|pk)_(list|get_name)")
        .allowlist_var(concat!(
            "GNUTLS_(CLIENT|SERVER|DATAGRAM|NONBLOCK|NO_SIGNAL|NO_TICKETS|KP_TLS_WWW_(SERVER|CLIENT)|HOOK_POST|HANDSHAKE_ANY|PRIORITY_INIT_DEF_APPEND|",
            "E_(AGAIN|INTERRUPTED|TIMEDOUT|PREMATURE_TERMINATION|CERTIFICATE_VERIFICATION_ERROR|NO_APPLICATION_PROTOCOL|REQUESTED_DATA_NOT_AVAILABLE|PK_SIG_VERIFY_FAILED|MAC_VERIFY_FAILED|UNIMPLEMENTED_FEATURE))"
        ));

    if hpke {
        bindings = bindings
            .clang_arg("-DRGNUTLS_HPKE")
            .allowlist_function("gnutls_hpke_.*");
    }

    if env::var_os("CARGO_FEATURE_PKCS11").is_some() {
        bindings = bindings.clang_arg("-DRGNUTLS_PKCS11").allowlist_function(
            "gnutls_(pkcs11_token_get_url|x509_crt_import_url|certificate_set_x509_key_file2)",
        );
    }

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
