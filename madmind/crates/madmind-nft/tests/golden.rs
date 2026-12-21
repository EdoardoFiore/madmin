//! Golden tests: every `tests/golden/<name>.json` IR compiles to exactly
//! `tests/golden/<name>.nft`. `UPDATE_GOLDEN=1 cargo test` rewrites the
//! expected files (review the diff). CI also runs `nft -c -f` on each .nft.

use std::fs;
use std::path::Path;

use madmind_api::firewall::Ruleset;

#[test]
fn golden() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/golden");
    let update = std::env::var_os("UPDATE_GOLDEN").is_some();
    let mut cases = 0;
    let mut entries: Vec<_> = fs::read_dir(&dir).map(|d| d.flatten().map(|e| e.path()).collect()).unwrap_or_default();
    entries.sort();
    for path in entries {
        if path.extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }
        cases += 1;
        let ir = fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        let ruleset: Ruleset = serde_json::from_str(&ir).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        let script = madmind_nft::compile(&ruleset).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        let expected_path = path.with_extension("nft");
        if update {
            fs::write(&expected_path, &script).unwrap_or_else(|e| panic!("{}: {e}", expected_path.display()));
            continue;
        }
        let expected =
            fs::read_to_string(&expected_path).unwrap_or_else(|e| panic!("{}: {e}", expected_path.display()));
        assert_eq!(script, expected, "{} differs from {}", path.display(), expected_path.display());
    }
    assert!(cases > 0, "no golden case in {}", dir.display());
}

#[test]
fn refused_before_compiling() {
    let bad: Ruleset = serde_json::from_str(
        r#"{"chains":[{"name":"input","hook":"input","rules":[{"action":{"type":"jump","chain":"nowhere"}}]}]}"#,
    )
    .unwrap_or_default();
    assert!(madmind_nft::compile(&bad).is_err());
}

/// The boot table is a golden file too, so CI checks it with `nft -c` as well.
#[test]
fn fail_closed_golden() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/golden/fail_closed.nft");
    let script = madmind_nft::fail_closed();
    if std::env::var_os("UPDATE_GOLDEN").is_some() {
        fs::write(&path, &script).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        return;
    }
    let expected = fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    assert_eq!(script, expected);
    assert!(script.contains("policy drop") && script.contains("iifname \"lo\" accept"));
}
