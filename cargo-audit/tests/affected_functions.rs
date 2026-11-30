use once_cell::sync::Lazy;
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
    process::Command,
    str::from_utf8,
};
use tempfile::TempDir;

#[test]
fn affected_functions() {
    let binary_path = Path::new("tests/support/binaries/binary-with-affected-functions");

    // Run `cargo audit bin...` on the binary and read its stdout.
    let output = runner().arg(binary_path).output().unwrap();
    let reports = read_stdout(&output.stdout);

    // Ensure `cargo audit bin...` exits with 1.
    assert_eq!(Some(1), output.status.code());

    // Verify that all of the expected affected functions were reported.
    for (id, function_paths) in EXPECTED_FUNCTION_PATHS {
        let report = reports
            .iter()
            .find(|map| map.get("ID").unwrap() == id)
            .unwrap_or_else(|| panic!("failed to find {id}"));
        let affected = report
            .get("Affected")
            .unwrap_or_else(|| panic!("{id} has no 'Affected' line"));
        assert_eq!(function_paths.join(", "), *affected);
    }

    // Verify that each report with an "Affected" line was expected.
    for report in reports {
        if !report.contains_key("Affected") {
            continue;
        }
        let id = report.get("ID").unwrap();
        assert!(
            EXPECTED_FUNCTION_PATHS.iter().any(|(key, _)| key == id),
            "{id} has unexpected 'Affected' line"
        );
    }
}

fn read_stdout(stdout: &[u8]) -> BTreeSet<BTreeMap<String, String>> {
    let s = from_utf8(stdout).unwrap();

    let mut reports = BTreeSet::new();
    let mut report = BTreeMap::new();
    for line in s.lines() {
        let Some(index) = line.as_bytes().iter().position(|&x| x == b':') else {
            continue;
        };
        let key = &line[..index];
        let value = line[index + 1..].trim_start();
        // Assume "Crate:" starts a new report.
        if key == "Crate" && !report.is_empty() {
            reports.insert(report);
            report = BTreeMap::new();
        }
        report.insert(key.to_owned(), value.to_owned());
    }
    if !report.is_empty() {
        reports.insert(report);
    }
    reports
}

#[rustfmt::skip]
const EXPECTED_FUNCTION_PATHS: &[(&str, &[&str])] = &[
    ("RUSTSEC-2019-0036", &["failure::Fail::__private_get_type_id__"]),
    ("RUSTSEC-2020-0071", &["time::OffsetDateTime::now_local", "time::OffsetDateTime::try_now_local", "time::UtcOffset::current_local_offset", "time::UtcOffset::local_offset_at", "time::UtcOffset::try_current_local_offset", "time::UtcOffset::try_local_offset_at"]),
    ("RUSTSEC-2020-0075", &["branca::Branca::decode", "branca::decode"]),
    ("RUSTSEC-2021-0041", &["parse_duration::parse"]),
    ("RUSTSEC-2022-0004", &["rustc_serialize::json::Json::from_str"]),
    ("RUSTSEC-2022-0067", &["lzf::compress", "lzf::decompress"]),
    ("RUSTSEC-2023-0032", &["ntru::types::PrivateKey::export", "ntru::types::PublicKey::export"]),
    ("RUSTSEC-2023-0054", &["mail_internals::utils::vec_insert_bytes"]),
    ("RUSTSEC-2024-0018", &["crayon::utils::object_pool::ObjectPool<H,T>::free"]),
    ("RUSTSEC-2024-0020", &["whoami::realname", "whoami::realname_os", "whoami::username", "whoami::username_os"]),
    ("RUSTSEC-2024-0360", &["xmp_toolkit::XmpFile::close"]),
    ("RUSTSEC-2024-0401", &["zlib_rs::inflate::inflate"]),
    ("RUSTSEC-2024-0404", &["anstream::adapter::strip_str"]),
    ("RUSTSEC-2024-0442", &["wasmtime_jit_debug::perf_jitdump::JitDumpFile::dump_code_load_record"]),
    ("RUSTSEC-2025-0027", &["mp3_metadata::read_from_slice"]),
    ("RUSTSEC-2025-0113", &["shaman::cryptoutil::read_u32v_be", "shaman::cryptoutil::read_u32v_le", "shaman::cryptoutil::read_u64v_be", "shaman::cryptoutil::read_u64v_le", "shaman::cryptoutil::write_u32v_le", "shaman::cryptoutil::write_u64v_le"]),
    ("RUSTSEC-2025-0131", &["rtvm_interpreter::Interpreter::program_counter"]),
    ("RUSTSEC-2025-0136", &["sequoia_openpgp::crypto::ecdh::aes_key_unwrap"]),
    ("RUSTSEC-2025-0137", &["ruint::algorithms::div::reciprocal_mg10"]),
    ("RUSTSEC-2025-0140", &["gix_date::parse::TimeBuf::as_str"]),
    ("RUSTSEC-2026-0097", &["rand::rng"]),
];

/// Executes `cargo audit bin` via `cargo run`.
fn runner() -> Command {
    let mut runner = Command::new("cargo");
    runner
        .arg("run")
        .arg("--")
        .arg("audit")
        .arg("--color=never")
        .arg("--db")
        .arg(ADVISORY_DB_DIR.path())
        .arg("bin");
    runner
}

static ADVISORY_DB_DIR: Lazy<TempDir> = Lazy::new(|| TempDir::new().unwrap());
