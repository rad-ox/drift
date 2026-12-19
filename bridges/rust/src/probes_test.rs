use super::*;

#[test]
fn recursive_forbid_keys_and_bola_pair_validation() {
    let tmp = std::env::temp_dir().join(format!("drift-rs-v2-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).unwrap();
    let d1 = v2_session_events_dir(&tmp.join("ev"), &tmp);
    let d2 = v2_session_events_dir(&tmp.join("ev"), &tmp);
    assert_eq!(d1, d2);
    assert!(d1.contains("/v2/wt-") || d1.contains("\\v2\\wt-"), "{d1}");
    let _ = std::fs::remove_dir_all(&tmp);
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

fn test_ctx(contract: &str, case_id: &str, view_json: &str) -> DriftContext {
    let view = parse_json(view_json).unwrap().as_object().unwrap().clone();
    let opts = crate::RunOptions {
        contract: contract.into(),
        test: format!("{contract}#t"),
        cases: vec![case_id.into()],
        ..Default::default()
    };
    DriftContext::new(&opts, format!("{contract}#t"), view, false)
}

#[test]
fn oscal_deep_unprojected_subtree_and_array_paths_project_cleanly() {
    let view = r#"{
        "drift":"0.3",
        "scope":{"writes":["DB"]},
        "cases":{"oscal-ok":{"writes":[],"then":{
            "oscal_version":{"eq":"1.1.2"},
            "result_title":{"eq":"Attestation Pass"},
            "count":{"peer":{"eq":"limit"}},
            "meta_keys":{"keys":{"allow":["title","oscal-version","version","last-modified"],"forbid":["secret"]}}
        }}},
        "invariants":{"guard":{"keys":{"forbid":["token"]}}},
        "projections":{"then":{
            "oscal_version":"/assessment-results/metadata/oscal-version",
            "result_title":"/assessment-results/results/1/title",
            "count":"/assessment-results/results/1/$count",
            "limit":"/~0~1",
            "meta_keys":"/assessment-results/metadata",
            "guard":"/assessment-results/summary"
        }}
    }"#;
    let pad = "x".repeat(2600);
    let payload = format!(
        r#"{{
            "assessment-results":{{
                "uuid":"a1b2c3d4",
                "metadata":{{"title":"OSCAL Report","oscal-version":"1.1.2","version":"1.0","last-modified":"2026-12-15T00:00:00Z"}},
                "summary":{{"status":"ok","items":2}},
                "results":[
                    {{"title":"ignored-0","blob":"{pad}","deep":{{"l4":{{"l5":{{"l6":{{"l7":{{"l8":{{"l9":{{"l10":"drop"}}}}}}}}}}}}}}}},
                    {{"title":"Attestation Pass","$count":42,"findings":[{{"related-observations":[{{"subjects":[{{"props":[{{"name":"k","value":"v","nested":{{"l11":"drop"}}}}]}}]}}]}}]}}
                ]
            }},
            "~/":42,
            "unprojected_wide":{{"k0":0,"k1":1,"deep":{{"a":{{"b":{{"c":{{"d":{{"e":{{"f":"drop"}}}}}}}}}}}}}},
            "_frame":{{"DB":{{"writes":0}}}}
        }}"#
    );
    assert!(payload.len() > 3000);
    let mut ctx = test_ctx("attestation-oscal-v1", "oscal-ok", view);
    ctx.check_projection("oscal-ok", &payload).expect("oscal payload must project cleanly");
    let obs = ctx.observations.get("oscal-ok").expect("observation must be emitted");
    assert!(obs.to_json_string().len() <= 4096);
    assert_eq!(
        crate::checks::resolve_pointer(obs, "/assessment-results/metadata/oscal-version"),
        Some(&JsonValue::Str("1.1.2".into()))
    );
    assert_eq!(
        crate::checks::resolve_pointer(obs, "/assessment-results/metadata/last-modified"),
        Some(&JsonValue::Str("2026-12-15T00:00:00Z".into()))
    );
    assert_eq!(
        crate::checks::resolve_pointer(obs, "/assessment-results/results/0"),
        Some(&JsonValue::Null)
    );
    assert_eq!(
        crate::checks::resolve_pointer(obs, "/assessment-results/results/1/title"),
        Some(&JsonValue::Str("Attestation Pass".into()))
    );
    assert_eq!(
        crate::checks::resolve_pointer(obs, "/assessment-results/results/1/$$count"),
        Some(&JsonValue::Number(42.0))
    );
    assert_eq!(crate::checks::resolve_pointer(obs, "/~0~1"), Some(&JsonValue::Number(42.0)));
    assert_eq!(
        crate::checks::resolve_pointer(obs, "/assessment-results/summary/items"),
        Some(&JsonValue::Number(2.0))
    );
    for pruned in [
        "/assessment-results/uuid",
        "/assessment-results/results/1/findings",
        "/unprojected_wide",
        "/_frame",
    ] {
        assert!(crate::checks::resolve_pointer(obs, pruned).is_none(), "expected pruned: {pruned}");
    }
    assert_eq!(ctx.obs_frames.get("oscal-ok"), Some(&Vec::new()));
}

#[test]
fn projected_keys_guard_preserves_integrity_and_rejects_violations() {
    let view = r#"{
        "drift":"0.3",
        "cases":{"k":{"then":{
            "allow":{"keys":{"allow":["a","b"]}},
            "forbid":{"keys":{"forbid":["secret"]}}
        }}},
        "projections":{"then":{"allow":"/outer/allow","forbid":"/outer/forbid"}}
    }"#;
    let deep = r#"{"l1":{"l2":{"l3":{"l4":{"l5":{"l6":{"l7":"ignored"}}}}}}}"#;
    let ok = format!(r#"{{"outer":{{"allow":{{"a":1,"b":2}},"forbid":{{"keep":{{"x":1}}}},"deep":{deep}}}}}"#);
    let mut ctx = test_ctx("keys-c", "k", view);
    ctx.check_projection("k", &ok).unwrap();
    let obs = ctx.observations.get("k").expect("keys obs must emit");
    assert_eq!(crate::checks::resolve_pointer(obs, "/outer/allow/a"), Some(&JsonValue::Number(1.0)));
    assert_eq!(crate::checks::resolve_pointer(obs, "/outer/allow/b"), Some(&JsonValue::Number(2.0)));
    assert_eq!(crate::checks::resolve_pointer(obs, "/outer/forbid/keep/x"), Some(&JsonValue::Number(1.0)));
    assert!(crate::checks::resolve_pointer(obs, "/outer/deep").is_none());

    for bad in [
        ok.replace(r#""a":1,"b":2"#, r#""a":1,"b":2,"extra":3"#),
        ok.replace(r#""keep":"#, r#""secret":"#),
    ] {
        assert!(ctx.check_projection("k", &bad).is_err());
        assert!(!ctx.observations.contains_key("k"));
    }

    // Root-level keys.forbid (no projection, pred absent at root) retains full root object.
    let root_view = r#"{"drift":"0.3","cases":{"rk":{"then":{"guard":{"keys":{"forbid":["secret"]}}}}}}"#;
    let mut rctx = test_ctx("keys-root", "rk", root_view);
    rctx.check_projection("rk", r#"{"a":1,"nested":{"b":2}}"#).unwrap();
    let robs = rctx.observations.get("rk").expect("root keys obs must emit");
    assert_eq!(crate::checks::resolve_pointer(robs, "/nested/b"), Some(&JsonValue::Number(2.0)));
}

#[test]
fn required_field_exceeding_limits_omits_without_truncation_and_plan_prunes() {
    // Full keys.allow subtree at depth 10 (<= 16, <= 4096B) emits cleanly (OSCAL 1.1.2 shape).
    let oscal_keys_view = r#"{
        "drift":"0.3",
        "cases":{"ok10":{"then":{"output":{"keys":{"allow":["assessment-results"]}}}}}
    }"#;
    let mut kctx = test_ctx("oscal-k", "ok10", oscal_keys_view);
    let oscal_10 = r#"{"output":{"assessment-results":{"results":[{"findings":[{"obs":[{"sub":[{"props":[{"deep":{"l10":"ok"}}]}]}]}]}]}}}"#;
    kctx.check_projection("ok10", oscal_10).expect("depth-10 keys.allow passes");
    let kobs = kctx.observations.get("ok10").expect("depth-10 subtree <=16 must emit obs");
    assert_eq!(
        crate::checks::resolve_pointer(kobs, "/output/assessment-results/results/0/findings/0/obs/0/sub/0/props/0/deep/l10"),
        Some(&JsonValue::Str("ok".into()))
    );

    let view = r#"{
        "drift":"0.3",
        "cases":{"deep":{"then":{"leaf":{"eq":"ok"}}}},
        "projections":{"then":{"leaf":"/l1/l2/l3/l4/l5/l6/l7/l8/l9/l10/l11/l12/l13/l14/l15/l16/l17"}}
    }"#;
    let mut ctx = test_ctx("lim", "deep", view);
    let deep_payload = r#"{"l1":{"l2":{"l3":{"l4":{"l5":{"l6":{"l7":{"l8":{"l9":{"l10":{"l11":{"l12":{"l13":{"l14":{"l15":{"l16":{"l17":"ok"}}}}}}}}}}}}}}}}}"#;
    ctx.check_projection("deep", deep_payload).expect("assertion passes");
    assert!(!ctx.observations.contains_key("deep"), "required field > depth 16 must not emit partial obs");

    let doc = parse_json(deep_payload).unwrap();
    let mut need = BTreeMap::from([(String::new(), false)]);
    crate::add_obs_path(&mut need, &doc, "/l1/l2/l3/l4/l5/l6/l7/l8/l9/l10/l11/l12/l13/l14/l15/l16/l17", false);
    assert_eq!(crate::sanitize_obs_value(&doc, 0, &need, "", false), Err("depth >16"));

    // Large array (>64 items): unprojected tail does not fail, required index >= 64 fails cleanly.
    let arr_doc = JsonValue::Array((0..70).map(|i| JsonValue::Number(i as f64)).collect());
    let mut need_ok = BTreeMap::from([(String::new(), false)]);
    crate::add_obs_path(&mut need_ok, &arr_doc, "/1", false);
    let clean = crate::sanitize_obs_value(&arr_doc, 0, &need_ok, "", false).unwrap();
    assert_eq!(clean.to_json_string(), "[null,1]");

    let mut need_hi = BTreeMap::from([(String::new(), false)]);
    crate::add_obs_path(&mut need_hi, &arr_doc, "/65", false);
    assert_eq!(crate::sanitize_obs_value(&arr_doc, 0, &need_hi, "", false), Err("array >64"));

    // Compiled drift.bridge-plan/2 populates need for invariants + then + peer_pointers.
    let plan_case = parse_json(r#"{
        "clauses":[
            {"pred":"guard","clause":"invariants.guard","pointer":"/guard","rel":{"forbid_keys":["secret"]}},
            {"pred":"n","clause":"then.n","pointer":"/out/0/n","peer_pointers":{"then.base":"/src/base"},"rel":{"eq_field":"then.base"}}
        ]
    }"#).unwrap().as_object().unwrap().clone();
    let pdoc = parse_json(r#"{"out":[{"n":3,"deep":{"a":{"b":{"c":{"d":{"e":{"f":"drop"}}}}}}}],"src":{"base":3,"extra":9},"guard":{"ok":true}}"#).unwrap();
    let mut pneed = BTreeMap::from([(String::new(), false)]);
    let (ok, preds) = crate::checks::eval_compiled_plan_case_impl("p", "c", &plan_case, &pdoc, None, None, Some(&mut pneed)).unwrap();
    assert!(ok && preds == vec!["n".to_string()]);
    let pclean = crate::sanitize_obs_value(&pdoc, 0, &pneed, "", false).unwrap();
    assert_eq!(crate::checks::resolve_pointer(&pclean, "/out/0/n"), Some(&JsonValue::Number(3.0)));
    assert_eq!(crate::checks::resolve_pointer(&pclean, "/src/base"), Some(&JsonValue::Number(3.0)));
    assert_eq!(crate::checks::resolve_pointer(&pclean, "/guard/ok"), Some(&JsonValue::Bool(true)));
    assert!(crate::checks::resolve_pointer(&pclean, "/out/0/deep").is_none());
    assert!(crate::checks::resolve_pointer(&pclean, "/src/extra").is_none());
}

