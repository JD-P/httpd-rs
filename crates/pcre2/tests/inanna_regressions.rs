//! Independent reproductions of the PCRE2 findings reported by Inanna
//! (https://bsky.app/profile/hikikomorphism.bsky.social). A supported source
//! must agree with PCRE2 10.46; an unrepresentable source must be rejected.

use httpd_rs_pcre2::bytes as rust;
use httpd_rs_pcre2::ErrorKind;
use pcre2_c_oracle::bytes as oracle;

fn spans_rust(regex: &rust::Regex, subject: &[u8]) -> Option<Vec<Option<(usize, usize)>>> {
    regex.captures(subject).unwrap().map(|captures| {
        (0..captures.len())
            .map(|index| {
                captures
                    .get(index)
                    .map(|matched| (matched.start(), matched.end()))
            })
            .collect()
    })
}

fn spans_oracle(regex: &oracle::Regex, subject: &[u8]) -> Option<Vec<Option<(usize, usize)>>> {
    regex.captures(subject).unwrap().map(|captures| {
        (0..captures.len())
            .map(|index| {
                captures
                    .get(index)
                    .map(|matched| (matched.start(), matched.end()))
            })
            .collect()
    })
}

fn conforms_or_rejects(pattern: &str, subject: &[u8], utf: bool) {
    let mut oracle_builder = oracle::RegexBuilder::new();
    oracle_builder.utf(utf);
    let oracle = oracle_builder.build(pattern).unwrap();
    let mut rust_builder = rust::RegexBuilder::new();
    rust_builder.utf(utf);
    match rust_builder.build(pattern) {
        Ok(regex) => assert_eq!(
            spans_rust(&regex, subject),
            spans_oracle(&oracle, subject),
            "{pattern:?} on {subject:?}"
        ),
        Err(error) => assert_eq!(error.kind(), ErrorKind::Unsupported, "{pattern:?}"),
    }
}

#[test]
fn final_newline_anchor_translation_is_closed_against_the_c_oracle() {
    for (pattern, subject) in [
        (r"^target=\z|\.php$", b"target=shell.php\n".as_slice()),
        (r"(\.php$)\s+", b"shell.php\n"),
        (r"^(index\.html$|index)", b"index.html\n"),
        (r"^([^?]+)$", b"abc\n"),
        (r"(?s).*$", b"abc\n"),
        (r"(a)(b$)?", b"ab\n"),
        (r"(a\Kb$|ab)", b"ab\n"),
        (r"(.*?)$", b"abc\n"),
        (r"(?U)(?s).*$", b"abc\n"),
        (r"a$|a\n", b"a\n"),
        (r"(a$|a)", b"a\n"),
    ] {
        conforms_or_rejects(pattern, subject, false);
    }
}

#[test]
fn utf_caseless_byte_classes_do_not_miss_unicode_folds() {
    conforms_or_rejects(r"(?i)[s]", "ſ".as_bytes(), true);
    conforms_or_rejects(r"(?i)[k]", "K".as_bytes(), true);
}
