#![forbid(unsafe_code)]

//! Obtains the dependency list from a compiled Rust binary by parsing its panic messages.
//! Recovers both crate names and versions.
//!
//! ## Caveats
//!  * If the crate never panics, it will not show up.
//!    The Rust compiler is very good at removing unreachable panics,
//!    so we can only discover at around a half of all dependencies.
//!  * C code such as `openssl-src` never shows up, because it can't panic.
//!  * Only crates installed from a registry are discovered. Crates from local workspace or git don't show up.
//!
//! # Alternatives
//! [`cargo auditable`](https://crates.io/crates/cargo-auditable) embeds the **complete** dependency information
//! into binaries, which can then be recovered using [`auditable-info`](https://crates.io/crates/auditable-info).
//! It should be used instead of `quitters` whenever possible, unless you're specifically after panics.

use std::collections::BTreeSet;

use once_cell::sync::OnceCell;
use regex::bytes::Regex;
use semver::Version;

// This regex works surprisingly well. We can even split the crate name and version reliably
// because crate names publishable on crates.io cannot contain the `.` character,
// which *must* appear in the version string.
// Versions like "1" are not valid in Cargo, or under the semver spec.
//
// We match both:
// - untrimmed Cargo registry paths: `cargo/registry/src/<index>/<crate>-<version>/`
//   (and their Windows `\` counterparts), where `<index>` is printable non-whitespace ASCII
//   (excluding path separators) so adjacent binary data or prose cannot bridge a match;
// - Cargo `trim-paths` paths (stabilized in Rust 1.101): `/cargo/registry/<hash>/<crate>-<version>/`
//   where `<hash>` is Cargo's hex `short_hash` (matching only hex avoids false positives on
//   other `registry/` subdirs such as `cache/`, `index/`, or backtracking over `src/`).
//
// On Windows, `trim-paths` remaps the prefix to `/cargo/registry/<hash>` (with `/`) while rustc
// joins the remainder using `\` (and sometimes `/` inside the crate), producing mixed separators
// like `/cargo/registry/<hash>\<crate>-<version>\src\lib.rs` or `.../src\lib.rs`. Matching both
// `/` and `\` in a single pass handles mixed separators and also avoids missing Windows-built
// crates when a binary simultaneously contains Unix-style paths (e.g. from `std` or cross-builds).
const REGEX_STRING: &str = r"(?-u)cargo[/\\]registry[/\\](?:src[/\\][^/\\\x00-\x20\x7f-\xff]+|[0-9a-f]+)[/\\](?P<crate>[0-9A-Za-z_][0-9A-Za-z_-]*)-(?P<version>[0-9]+\.[0-9]+\.[0-9]+[0-9A-Za-z+.-]*)[/\\]";

// Compiled regular expressions use interior mutability and may cause contention
// in heavily multi-threaded workloads. This should not be an issue here
// because we only use `.captures_iter()`, which acquires the mutable state
// only once per invocation and for a short amount of time:
// https://github.com/rust-lang/regex/blob/0d0023e412f7ead27b0809f5d2f95690d0f0eaef/PERFORMANCE.md#using-a-regex-from-multiple-threads
// This could be refactored into cloning in case it *does* end up being a bottleneck in practice,
// which would sacrifice ergonomics.
static REGEX: OnceCell<Regex> = OnceCell::new();

/// Obtains the dependency list from a compiled Rust binary by parsing its panic messages.
///
/// ## Caveats
///  * If the crate never panics, it will not show up.
///    The Rust compiler is very good at removing unreachable panics,
///    so we can only discover at around a half of all dependencies.
///  * C code such as `openssl-src` never shows up, because it can't panic.
///  * Only crates installed from a registry are discovered. Crates from local workspace or git don't show up.
///
/// ## Usage
/// ```rust,ignore
/// let file = std::fs::read("target/release/my-program")?;
/// let versions = quitters::versions(&file);
/// for (krate, version) in versions.iter() {
///    println!("{krate} v{version}")
/// }
/// ```
pub fn versions(data: &[u8]) -> BTreeSet<(&str, Version)> {
    // A significant optimization to tackle the I/O problem would be only ever reading things
    // into the CPU cache as opposed to loading the entire file to memory.
    // Basically streaming the data. This requires special handling of the start and end,
    // so either needs a state-machine-based parser like nom or capping the possible match length.
    // The latter is doable but only makes sense if it turns out that the current approach is too slow.

    // This lint warns about a unicode-related panic, but we use a non-unicode-aware mode
    #[allow(clippy::invalid_regex)]
    let re = REGEX.get_or_init(|| Regex::new(REGEX_STRING).unwrap());
    let mut versions = BTreeSet::new();
    for c in re.captures_iter(data) {
        if let Some(parsed) = parse_capture(c) {
            versions.insert(parsed);
        }
    }
    versions
}

/// Extracts crate and version from a single regex match
fn parse_capture(c: regex::bytes::Captures<'_>) -> Option<(&str, Version)> {
    Some((
        std::str::from_utf8(c.name("crate").unwrap().as_bytes()).ok()?,
        Version::parse(std::str::from_utf8(c.name("version").unwrap().as_bytes()).ok()?).ok()?,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn two_crates_one_line() {
        let data = b"\x7FELF/cargo/registry/src/github.com-1ecc6299db9ec823/xz2-0.1.6/src/stream.rsunknown return code: lzma data errorNoCheckProgramMemFormatOptionszstd returned null pointer when creating new context/cargo/registry/src/github.com-1ecc6299db9ec823/zstd-safe-5.0.2+zstd.1.5.2/src/lib.rsbad error message from zstdGiven position outside of the buffer bounds.";
        assert_eq!(versions(data).len(), 2);
    }

    #[test]
    fn complex_versions() {
        for version_suffix in [
            "",
            "+foobar",
            "+Fo0bar",
            "+zstd.1.5.2",
            "-rc",
            "-alpha.1",
            "-alpha.1+zstd.1.5.2",
        ] {
            let string = format!(
                "new context/cargo/registry/src/github.com-1ecc6299db9ec823/zstd-safe-5.0.2{version_suffix}/src/lib.rsbad error message from zstdGiven position outside of the buffer bounds."
            );
            let expected_version = format!("5.0.2{version_suffix}");
            assert!(
                versions(string.as_bytes())
                    .contains(&("zstd-safe", Version::parse(&expected_version).unwrap()))
            );
        }
    }

    #[test]
    fn windows_matching() {
        let data = br"C:\Users\runneradmin\.cargo\registry\src\github.com-1ecc6299db9ec823\rustc-demangle-0.1.21\src\legacy.rs";
        assert!(versions(data).contains(&("rustc-demangle", Version::parse("0.1.21").unwrap())))
    }

    #[test]
    fn trim_paths_unix() {
        let data =
            b"\x7FELF/cargo/registry/25cdd57fae9f0462/aho-corasick-0.7.20/src/ahocorasick.rs\
            /cargo/registry/6f17d22d3f0a95d1/zstd-safe-5.0.2+zstd.1.5.2/src/lib.rs";
        let found = versions(data);
        assert_eq!(
            found,
            BTreeSet::from([
                ("aho-corasick", Version::parse("0.7.20").unwrap()),
                ("zstd-safe", Version::parse("5.0.2+zstd.1.5.2").unwrap()),
            ])
        );
    }

    #[test]
    fn trim_paths_windows_and_mixed_separators() {
        // On Windows, Cargo's `trim-paths` remaps to `/cargo/registry/<hash>` (forward slashes),
        // while rustc joins the remainder with `\` (and sometimes `/` inside the crate).
        let data = concat!(
            r"/cargo/registry/25cdd57fae9f0462\rustc-demangle-0.1.28\src\v0.rs",
            "\0",
            r"/cargo/registry/25cdd57fae9f0462\hashbrown-0.17.1/src\alloc.rs",
            "\0",
            r"\cargo\registry\25cdd57fae9f0462\chrono-0.4.19\src\lib.rs",
        );
        let found = versions(data.as_bytes());
        assert_eq!(
            found,
            BTreeSet::from([
                ("chrono", Version::parse("0.4.19").unwrap()),
                ("hashbrown", Version::parse("0.17.1").unwrap()),
                ("rustc-demangle", Version::parse("0.1.28").unwrap()),
            ])
        );
    }

    #[test]
    fn mixed_unix_and_windows_paths_in_same_binary() {
        // A binary can contain Unix-style trimmed paths (e.g. from prebuilt stdlib or
        // cross-compilation) alongside untrimmed Windows backslash paths from user dependencies.
        let data = concat!(
            r"/cargo/registry/25cdd57fae9f0462/gimli-0.34.0/src/read/line.rs",
            "\0",
            r"C:\Users\runneradmin\.cargo\registry\src\index.crates.io-1949cf8c6b5b557f\chrono-0.4.19\src\naive\datetime.rs",
            "\0",
            r"/cargo/registry/25cdd57fae9f0462\addr2line-0.27.1\src\unit.rs",
        );
        let found = versions(data.as_bytes());
        assert_eq!(
            found,
            BTreeSet::from([
                ("addr2line", Version::parse("0.27.1").unwrap()),
                ("chrono", Version::parse("0.4.19").unwrap()),
                ("gimli", Version::parse("0.34.0").unwrap()),
            ])
        );
    }

    #[test]
    fn untrimmed_sparse_local_and_shallow_registries() {
        let data = concat!(
            "/home/user/.cargo/registry/src/index.crates.io-6f17d22d3f0a95d1/base64-0.13.0/src/lib.rs",
            "/home/user/.cargo/registry/src/-1234567890abcdef/a-0.1.0/src/lib.rs",
            "/home/user/.cargo/registry/src/github.com-1ecc6299db9ec823-shallow/foo-2-1.0.0/src/lib.rs",
            r"C:\Users\John Doe\.cargo\registry\src\index.crates.io-1949cf8c6b5b557f\miniz_oxide-0.9.1\src\lib.rs",
        );
        let found = versions(data.as_bytes());
        assert_eq!(
            found,
            BTreeSet::from([
                ("a", Version::parse("0.1.0").unwrap()),
                ("base64", Version::parse("0.13.0").unwrap()),
                ("foo-2", Version::parse("1.0.0").unwrap()),
                ("miniz_oxide", Version::parse("0.9.1").unwrap()),
            ])
        );
    }

    #[test]
    fn rejects_false_positives() {
        let non_matches: &[&[u8]] = &[
            // Non-src / non-hash registry subdirectories
            b"/home/user/.cargo/registry/cache/foo-1.0.0/bar",
            b"/home/user/.cargo/registry/index/foo-1.0.0/bar",
            b"/home/user/.cargo/registry/cache/index.crates.io-6f17d22d3f0a95d1/foo-1.0.0.crate",
            // Must not backtrack and treat `src` as a trimmed registry hash
            b"/home/user/.cargo/registry/src/my-registry-1.0.0/README.md",
            b"/home/user/.cargo/registry/src/foo-1.0.0/src/lib.rs",
            // Control chars, whitespace, or binary bytes inside index directory
            b"/cargo/registry/src/bad\0dir/foo-1.0.0/src/lib.rs",
            b"/cargo/registry/src/bad dir/foo-1.0.0/src/lib.rs",
            b"/cargo/registry/src/bad\ndir/foo-1.0.0/src/lib.rs",
            b"/cargo/registry/src/bad\xffdir/foo-1.0.0/src/lib.rs",
            // Missing trailing path separator (prevents eating adjacent .rodata bytes)
            b"/cargo/registry/25cdd57fae9f0462/addr2line-0.27.1",
            br"/cargo/registry/25cdd57fae9f0462\hashbrown-0.17.1clang",
            // Invalid crate name or semver version
            b"/cargo/registry/25cdd57fae9f0462/-0.1.0/src/lib.rs",
            b"/cargo/registry/25cdd57fae9f0462/--0.1.0/src/lib.rs",
            b"/cargo/registry/25cdd57fae9f0462/foo-01.0.0/src/lib.rs",
            // Other Cargo trim-paths prefixes (not registry crates)
            b"/cargo/deps/local-crate-0.1.0/src/lib.rs",
            b"/cargo/git/1234567890abcdef/abcdef0/src/lib.rs",
            b"/cargo/build-dir/debug/build/foo-1.0.0/out/bindings.rs",
            b"/rustc/fe72845f7bb6a77b9e671e6a4f32fe714962cec4/library/core/src/result.rs",
        ];

        for input in non_matches {
            assert!(
                versions(input).is_empty(),
                "expected no matches for {:?}, got {:?}",
                String::from_utf8_lossy(input),
                versions(input),
            );
        }
    }
}
