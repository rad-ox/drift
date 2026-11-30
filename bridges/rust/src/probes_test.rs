use super::*;

#[test]
fn recursive_forbid_keys_and_bola_pair_validation() {
    let nested = parse_json(r#"{"status":200,"details":{"token":"leak"}}"#).unwrap();
    assert!(has_key_recursive(&nested, "token", true));
    let prose = parse_json(r#"{"status":200,"message":"token=ok"}"#).unwrap();
    assert!(!has_key_recursive(&prose, "token", true));
    let same_owner = parse_json(r#"{"actor_owner":"t1","resource_owner":"t1"}"#).unwrap();
    assert!(check_bola_variant_pair("c.deny", &same_owner).is_err());
    let cross_owner = parse_json(r#"{"actor_owner":"t1","resource_owner":"t2"}"#).unwrap();
    assert_eq!(check_bola_variant_pair("c.deny", &cross_owner).unwrap(), true);
}

#[test]
fn forbid_keys_checks_root_envelopes_and_fails_closed_at_depth_65() {
    for k in ["_frame", "_when_env"] {
        let fake = parse_json(&format!(r#"{{"{k}":{{"secret":"value"}}}}"#)).unwrap();
        assert!(has_key_recursive(&fake, "secret", true), "{k}");
    }
    let frame = parse_json(r#"{"_frame":{"DB":{"writes":0}}}"#).unwrap();
    assert!(!has_key_recursive(&frame, "writes", true));
    assert!(has_key_recursive(&frame, "_frame", true));
    assert!(has_key_recursive(&frame, "writes", false));

    let mut deep = JsonValue::Null;
    for _ in 0..64 {
        deep = JsonValue::Array(vec![deep]);
    }
    assert!(!has_key_recursive(&deep, "secret", true));
    let deep = JsonValue::Array(vec![deep]);
    assert!(scan_key(&deep, "secret", true, 0).unwrap_err().contains("max_depth_exceeded"));
    assert!(has_key_recursive(&deep, "secret", true));
}

#[test]
fn canonical_rust_test_id_and_list_terse_homonym_parity() {
    // Top-level test
    let (_, t_top) = parse_list_terse_output("drift_contracts", "top: test\n");
    assert_eq!(t_top, vec![canonical_rust_test_id("drift_contracts", "drift_contracts", "top")]);
    // Submodule sharing crate name: mod drift_contracts { fn homonym() {} }
    let (_, t_hom) = parse_list_terse_output("drift_contracts", "drift_contracts::homonym: test\n");
    assert_eq!(
        t_hom,
        vec![canonical_rust_test_id(
            "drift_contracts",
            "drift_contracts::drift_contracts",
            "homonym"
        )]
    );
    // Nested submodule under homonym module: mod drift_contracts { mod sub { fn nested() {} } }
    let (_, t_nest) =
        parse_list_terse_output("drift_contracts", "drift_contracts::sub::nested: test\n");
    assert_eq!(
        t_nest,
        vec![canonical_rust_test_id(
            "drift_contracts",
            "drift_contracts::drift_contracts::sub",
            "nested"
        )]
    );
}
