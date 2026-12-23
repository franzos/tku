//! Byte-level rewrite with semantic verification.
//!
//! Nothing is ever re-serialized: `serde_json` without `preserve_order`
//! reorders object keys, which would turn a three-byte redaction into a
//! whole-file diff. Instead the raw bytes are spliced and the result is checked
//! against the original *as parsed trees* — comparing raw bytes only would miss
//! both over-redaction and `\uXXXX`-escaped survivors.

use std::collections::HashSet;

use aho_corasick::{AhoCorasick, MatchKind};
use anyhow::{bail, Result};
use serde_json::Value;

use crate::scrub::detect::Detector;
use crate::scrub::redact;

pub struct Secret {
    pub value: String,
    pub detector: &'static Detector,
    pub fp: String,
}

/// Every on-disk spelling of `value`. Inside a `.jsonl` line a PEM body's
/// newlines are the two bytes `\` `n`, so the escaped form is the one that
/// actually appears.
pub fn encoded_forms(value: &str) -> Vec<String> {
    let mut forms = vec![value.to_string()];
    if let Ok(quoted) = serde_json::to_string(value) {
        let escaped = quoted[1..quoted.len() - 1].to_string();
        if escaped != value {
            forms.push(escaped);
        }
    }
    forms
}

/// Leftmost-longest, so a JWT nested inside a Bearer header, or a line inside
/// a whole private key, is replaced once, by the longer pattern.
struct Sweep {
    ac: AhoCorasick,
    replacements: Vec<String>,
}

impl Sweep {
    /// The first of two equal patterns wins.
    fn new(patterns: impl Iterator<Item = (String, String)>) -> Result<Self> {
        let mut seen = HashSet::new();
        let (patterns, replacements): (Vec<String>, Vec<String>) = patterns
            .filter(|(pattern, _)| !pattern.is_empty() && seen.insert(pattern.clone()))
            .unzip();
        let ac = AhoCorasick::builder()
            .match_kind(MatchKind::LeftmostLongest)
            .build(&patterns)?;
        Ok(Self { ac, replacements })
    }

    fn replace(&self, text: &str) -> String {
        self.ac.replace_all(text, &self.replacements)
    }
}

/// Automata over the encoded forms of every secret, built once and reused
/// across the whole corpus.
///
/// Two, because `\n` in JSON text is a line break while in decoded or plain
/// text it is a backslash and an `n`: the same bytes are then two different
/// values, and the undo map has to name the right one.
pub struct Matcher {
    /// JSON text: only the escaped form of a value stands for that value.
    json: Sweep,
    /// Everything else: the value itself, then its escaped form.
    plain: Sweep,
}

impl Matcher {
    pub fn new(secrets: &[Secret]) -> Result<Self> {
        let forms: Vec<(Vec<String>, String)> = secrets
            .iter()
            .map(|s| {
                (
                    encoded_forms(&s.value),
                    redact::mask(s.detector, &s.value, &s.fp),
                )
            })
            .collect();
        let raw = forms.iter().map(|(f, with)| (f[0].clone(), with.clone()));
        let escaped = forms
            .iter()
            .map(|(f, with)| (f[f.len() - 1].clone(), with.clone()));

        Ok(Self {
            json: Sweep::new(escaped.clone())?,
            plain: Sweep::new(raw.chain(escaped))?,
        })
    }

    pub fn is_empty(&self) -> bool {
        self.plain.replacements.is_empty()
    }

    pub fn has_match(&self, text: &str) -> bool {
        self.survivors(text).is_some()
    }

    /// Length of a secret present in `text` in any encoded form. A
    /// leftmost-longest search can hide one match behind another, but it always
    /// reports one when there is any.
    fn survivors(&self, text: &str) -> Option<usize> {
        self.plain.ac.find(text).map(|m| m.len())
    }
}

/// Walk two parsed trees in lockstep. Every difference must be explainable as a
/// redaction of a string leaf; anything else — a changed object key, a changed
/// number, a lost array element — is a corrupted rewrite.
///
/// One blind spot worth knowing about: `serde_json` is built without
/// `preserve_order`, so a duplicate object key collapses to its last occurrence
/// on both sides and the earlier span is invisible here. The byte splice still
/// redacts it correctly; it simply isn't covered by this second check.
fn verify_tree(before: &Value, after: &Value, m: &Matcher) -> Result<()> {
    match (before, after) {
        (Value::String(b), Value::String(a)) => {
            if b == a {
                return Ok(());
            }
            if m.plain.replace(b) != *a {
                bail!("string leaf changed by something other than a redaction");
            }
            Ok(())
        }
        (Value::Array(b), Value::Array(a)) => {
            if b.len() != a.len() {
                bail!("array length changed: {} -> {}", b.len(), a.len());
            }
            for (x, y) in b.iter().zip(a.iter()) {
                verify_tree(x, y, m)?;
            }
            Ok(())
        }
        (Value::Object(b), Value::Object(a)) => {
            if b.len() != a.len() {
                bail!("object size changed: {} -> {}", b.len(), a.len());
            }
            for ((bk, bv), (ak, av)) in b.iter().zip(a.iter()) {
                if bk != ak {
                    bail!("object key was rewritten");
                }
                verify_tree(bv, av, m)?;
            }
            Ok(())
        }
        (b, a) if b == a => Ok(()),
        _ => bail!("value type or content changed outside a string leaf"),
    }
}

/// Assert no secret survives in any *decoded* string leaf. Checking raw bytes
/// would miss `{"k":"AKIA…"}`, which is valid JSON carrying the secret.
fn verify_absence(v: &Value, m: &Matcher) -> Result<()> {
    match v {
        Value::String(s) => {
            if let Some(found) = m.survivors(s) {
                bail!("secret survived the rewrite (len {})", found);
            }
            Ok(())
        }
        Value::Array(a) => a.iter().try_for_each(|x| verify_absence(x, m)),
        Value::Object(o) => o.values().try_for_each(|x| verify_absence(x, m)),
        _ => Ok(()),
    }
}

/// Assert no secret survives in `input`, raw or in any decoded string leaf.
///
/// For a file the scan flagged but the sweep left alone: a value spelled with
/// an escape the matcher has no form for (`\u0063`, `\/`) never matches raw.
pub fn assert_absent(input: &str, m: &Matcher, jsonl: bool) -> Result<()> {
    let check = |text: &str| -> Result<()> {
        match serde_json::from_str::<Value>(text) {
            Ok(v) => verify_absence(&v, m),
            Err(_) => match m.survivors(text) {
                Some(found) => bail!("secret survived (len {})", found),
                None => Ok(()),
            },
        }
    };
    if !jsonl {
        return check(input)
            .map_err(|e| anyhow::anyhow!("{e}, in an encoding the sweep cannot match"));
    }
    for (i, line) in input.lines().enumerate() {
        check(line).map_err(|e| {
            anyhow::anyhow!("line {}: {e}, in an encoding the sweep cannot match", i + 1)
        })?;
    }
    Ok(())
}

/// Rewrite one JSON document or one piece of plain text.
fn rewrite_unit(input: &str, m: &Matcher) -> Result<String> {
    let Ok(before) = serde_json::from_str::<Value>(input) else {
        // Bytes outside the replaced spans are unchanged by construction, so
        // absence is the meaningful assertion.
        let out = m.plain.replace(input);
        if let Some(found) = m.survivors(&out) {
            bail!("secret survived the rewrite (len {found})");
        }
        return Ok(out);
    };
    let out = m.json.replace(input);
    let after = serde_json::from_str::<Value>(&out)
        .map_err(|e| anyhow::anyhow!("no longer parses as JSON: {e}"))?;
    verify_tree(&before, &after, m)?;
    verify_absence(&after, m)?;
    Ok(out)
}

/// Rewrite `input`, returning `None` when nothing matched.
///
/// On `Err` the caller must leave the file untouched.
pub fn rewrite_text(input: &str, m: &Matcher, jsonl: bool) -> Result<Option<String>> {
    if m.is_empty() || !m.has_match(input) {
        return Ok(None);
    }

    let out = if jsonl {
        let mut out = String::with_capacity(input.len());
        for (i, line) in input.split_inclusive('\n').enumerate() {
            let text = line.strip_suffix('\n').unwrap_or(line);
            let new = rewrite_unit(text, m).map_err(|e| anyhow::anyhow!("line {}: {e}", i + 1))?;
            out.push_str(&new);
            out.push_str(&line[text.len()..]);
        }
        if out.lines().count() != input.lines().count() {
            bail!(
                "line count changed: {} -> {}",
                input.lines().count(),
                out.lines().count()
            );
        }
        out
    } else {
        let out = rewrite_unit(input, m)?;
        // An array of strings can hold a secret that no single string does.
        if let Some(found) = m.survivors(&out) {
            bail!("secret survived the rewrite (len {found})");
        }
        out
    };

    Ok((out != input).then_some(out))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scrub::detect::DETECTORS;

    fn det(id: &str) -> &'static Detector {
        DETECTORS.iter().find(|d| d.id == id).unwrap()
    }

    fn matcher(pairs: &[(&str, &str, &str)]) -> Matcher {
        let secrets: Vec<Secret> = pairs
            .iter()
            .map(|(id, v, fp)| Secret {
                value: (*v).to_string(),
                detector: det(id),
                fp: (*fp).to_string(),
            })
            .collect();
        Matcher::new(&secrets).unwrap()
    }

    const KEY: &str = "sk-or-v1-cdb75f9a2e1b4c8d6f0a3e5b7c9d1f2a4b6c8d0e2f4a6b8c";
    const FP: &str = "a3f91c04";

    fn key_matcher() -> Matcher {
        matcher(&[("openrouter-key", KEY, FP)])
    }

    #[test]
    fn returns_none_when_nothing_matches() {
        assert!(rewrite_text("nothing to see", &key_matcher(), true)
            .unwrap()
            .is_none());
    }

    #[test]
    fn replaces_every_occurrence_across_paths() {
        let line = format!(r#"{{"a":"export K={KEY}","b":"Bearer {KEY}","c":"unrelated"}}"#);
        let out = rewrite_text(&line, &key_matcher(), true).unwrap().unwrap();
        assert_eq!(out.matches(&format!("sk-or-v1-[REDACTED:{FP}]")).count(), 2);
        assert!(!out.contains(KEY));
        assert!(out.contains("unrelated"));
    }

    #[test]
    fn preserves_key_order_and_untouched_bytes() {
        let line = format!(r#"{{"z":1,"a":"{KEY}","m":{{"nested":true}}}}"#);
        let out = rewrite_text(&line, &key_matcher(), true).unwrap().unwrap();
        assert!(out.starts_with(r#"{"z":1,"a":"#));
        assert!(out.ends_with(r#""m":{"nested":true}}"#));
    }

    #[test]
    fn output_still_parses_as_json() {
        let line = format!(r#"{{"cmd":"curl -H \"Authorization: Bearer {KEY}\""}}"#);
        let out = rewrite_text(&line, &key_matcher(), true).unwrap().unwrap();
        serde_json::from_str::<Value>(&out).unwrap();
    }

    #[test]
    fn matches_the_json_escaped_form_of_a_pem_block() {
        let pem = "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBg\n-----END PRIVATE KEY-----";
        let line = serde_json::json!({ "file": pem }).to_string();
        assert!(!line.contains(pem));
        let m = matcher(&[("private-key", pem, "1a2b3c4d")]);
        let out = rewrite_text(&line, &m, true).unwrap().unwrap();
        assert!(out.contains("[REDACTED:private-key:1a2b3c4d]"));
        serde_json::from_str::<Value>(&out).unwrap();
    }

    #[test]
    fn a_pem_block_in_plain_text_is_redacted() {
        // Regression: an unconditional line-boundary bail made multi-line
        // secrets in file-history/ and debug/ permanently unredactable.
        let pem = "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBg\n-----END PRIVATE KEY-----";
        let text = format!("key:\n{pem}\ntrailing\n");
        let m = matcher(&[("private-key", pem, "1a2b3c4d")]);
        let out = rewrite_text(&text, &m, false).unwrap().unwrap();
        assert!(!out.contains("MIIEvQIBADANBg"));
        assert!(out.contains("trailing"));
    }

    #[test]
    fn a_unicode_escaped_survivor_is_rejected() {
        // `\u0041` is 'A': valid JSON that carries the secret past any
        // raw-byte absence check. The file must be refused, not written.
        let secret = concat!("AKIAQN", "PYDW3K2LMNOPQR");
        // Built rather than written out, so the literal never appears in source
        // for a secret scanner to trip over.
        let line = format!(r#"{{"a":"{secret}","b":"\u0041KIAQNPYDW3K2LMNOPQR"}}"#);
        let line = line.as_str();
        assert_eq!(
            serde_json::from_str::<Value>(line).unwrap()["b"]
                .as_str()
                .unwrap(),
            secret
        );
        let m = matcher(&[("aws-access-key-id", secret, "deadbeef")]);
        let err = rewrite_text(line, &m, true).unwrap_err().to_string();
        assert!(err.contains("survived"), "unexpected error: {err}");
    }

    #[test]
    fn an_escaped_only_survivor_is_caught_without_a_raw_match() {
        let secret = concat!("AKIAQN", "PYDW3K2LMNOPQR");
        let line = r#"{"b":"\u0041KIAQNPYDW3K2LMNOPQR"}"#;
        let m = matcher(&[("aws-access-key-id", secret, "deadbeef")]);
        assert!(rewrite_text(line, &m, true).unwrap().is_none());
        let err = assert_absent(line, &m, true).unwrap_err().to_string();
        assert!(err.contains("survived"), "unexpected error: {err}");
        assert!(assert_absent(r#"{"b":"clean"}"#, &m, true).is_ok());
    }

    #[test]
    fn an_escaped_and_a_plain_line_break_are_different_values() {
        // In JSON text `\n` is a line break, in the decoded string of nested
        // JSON it is a backslash and an `n`.
        let real = "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBg\n-----END PRIVATE KEY-----";
        let nested = real.replace('\n', "\\n");
        let m = matcher(&[
            ("private-key", real, "aaaaaaaa"),
            ("private-key", &nested, "bbbbbbbb"),
        ]);
        let line = serde_json::json!({ "a": real, "b": nested }).to_string();
        let out = rewrite_text(&line, &m, true).unwrap().unwrap();
        assert_eq!(
            out,
            r#"{"a":"[REDACTED:private-key:aaaaaaaa]","b":"[REDACTED:private-key:bbbbbbbb]"}"#
        );
        let out = rewrite_text(&nested, &m, false).unwrap().unwrap();
        assert_eq!(out, "[REDACTED:private-key:bbbbbbbb]");
    }

    #[test]
    fn a_line_inside_a_whole_key_does_not_split_it() {
        let key = crate::scrub::detect::fake_key("", 1, 3);
        let whole = key.join("\n");
        let m = matcher(&[
            ("private-key", &key[2], "bbbbbbbb"),
            ("private-key", &whole, "aaaaaaaa"),
        ]);
        let text = format!("{whole}\n{}", key[2]);
        let out = rewrite_text(&text, &m, false).unwrap().unwrap();
        assert_eq!(
            out,
            "[REDACTED:private-key:aaaaaaaa]\n[REDACTED:private-key:bbbbbbbb]"
        );
        assert!(m.survivors(&whole).is_some());
        assert!(m.survivors(&key[2]).is_some());
        assert!(m.survivors(&out).is_none());
    }

    #[test]
    fn a_rewritten_object_key_is_rejected() {
        let secret = concat!("AKIAQN", "PYDW3K2LMNOPQR");
        let line = format!(r#"{{"{secret}":1}}"#);
        let m = matcher(&[("aws-access-key-id", secret, "deadbeef")]);
        let err = rewrite_text(&line, &m, true).unwrap_err().to_string();
        assert!(err.contains("key was rewritten"), "unexpected error: {err}");
    }

    #[test]
    fn line_count_is_preserved() {
        let input = format!("{{\"a\":\"{KEY}\"}}\n{{\"b\":1}}\n{{\"c\":\"{KEY}\"}}\n");
        let out = rewrite_text(&input, &key_matcher(), true).unwrap().unwrap();
        assert_eq!(out.lines().count(), 3);
    }

    #[test]
    fn overlapping_matches_are_applied_once() {
        let jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdefghijklmno";
        let line = format!(r#"{{"h":"Authorization: Bearer {jwt}"}}"#);
        let m = matcher(&[("jwt", jwt, "7c02ab19")]);
        let out = rewrite_text(&line, &m, true).unwrap().unwrap();
        assert_eq!(out.matches("[REDACTED:jwt:7c02ab19]").count(), 1);
        serde_json::from_str::<Value>(&out).unwrap();
    }

    #[test]
    fn rewrite_is_idempotent() {
        let line = format!(r#"{{"a":"{KEY}"}}"#);
        let m = key_matcher();
        let once = rewrite_text(&line, &m, true).unwrap().unwrap();
        assert!(rewrite_text(&once, &m, true).unwrap().is_none());
    }

    #[test]
    fn plain_text_targets_are_rewritten() {
        let text = format!("OPENROUTER_API_KEY={KEY}\n");
        let out = rewrite_text(&text, &key_matcher(), false).unwrap().unwrap();
        assert!(out.starts_with(&format!("OPENROUTER_API_KEY=sk-or-v1-[REDACTED:{FP}]")));
    }

    #[test]
    fn a_non_json_line_in_a_jsonl_file_is_still_swept() {
        let input = format!("not json at all {KEY}\n{{\"a\":1}}\n");
        let out = rewrite_text(&input, &key_matcher(), true).unwrap().unwrap();
        assert!(!out.contains(KEY));
        assert_eq!(out.lines().count(), 2);
    }
}
