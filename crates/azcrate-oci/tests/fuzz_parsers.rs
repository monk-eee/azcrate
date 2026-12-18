//! Bolero fuzz targets for `azcrate-oci` protocol parsers and URL rewriters.
//!
//! Runs deterministically under `cargo test` and under `libFuzzer` + ASan in
//! `.github/workflows/quality.yml`.

use azcrate_oci::acr::parse_acr_route;
use azcrate_oci::oci::{
    Origin, is_valid_repository_name, is_valid_sha256_digest, is_valid_tag, map_link, map_location,
    parse_config_platform, parse_manifest_summary,
};

#[test]
fn fuzz_oci_origin_and_location_rewriting() {
    let Ok(backend) = Origin::parse("http://127.0.0.1:5000") else {
        return;
    };
    let Ok(external) = Origin::parse("https://azcrate.local:10060") else {
        return;
    };

    bolero::check!().with_type::<String>().for_each(|input| {
        let _ = Origin::parse(input);
        let _ = is_valid_repository_name(input);
        let _ = is_valid_tag(input);
        let _ = is_valid_sha256_digest(input);

        if let Ok(rewritten) = map_location(input, &backend, &external) {
            assert!(!rewritten.starts_with("//"));
            assert!(!rewritten.contains("127.0.0.1:5000"));
        }
        if let Ok(rewritten_link) = map_link(input, &backend, &external) {
            assert!(!rewritten_link.contains("127.0.0.1:5000"));
        }
    });
}

#[test]
fn fuzz_acr_routes_and_manifest_parsers() {
    bolero::check!().with_type::<String>().for_each(|input| {
        let _ = parse_acr_route(input);
        let _ = parse_manifest_summary(input.as_bytes(), None);
        let _ = parse_config_platform(input.as_bytes());
    });
}
