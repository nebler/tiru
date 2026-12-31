//! The one JSON primitive the hand-written output needs.

/// `s` as a JSON string literal, quotes included
pub(crate) fn string(s: &str) -> String {
    let mut o = String::with_capacity(s.len() + 2);
    o.push('"');
    for c in s.chars() {
        match c {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            '\n' => o.push_str("\\n"),
            '\r' => o.push_str("\\r"),
            '\t' => o.push_str("\\t"),
            c if c < ' ' => o.push_str(&format!("\\u{:04x}", c as u32)),
            c => o.push(c),
        }
    }
    o.push('"');
    o
}

#[cfg(test)]
mod tests {
    use super::string;

    #[test]
    fn escapes_what_json_requires_and_nothing_else() {
        assert_eq!(string("sub_1000"), r#""sub_1000""#);
        assert_eq!(string("a\"b\\c"), r#""a\"b\\c""#);
        assert_eq!(string("\n\r\t\u{1}\u{1f}\u{7f}"), "\"\\n\\r\\t\\u0001\\u001f\u{7f}\"");
        assert_eq!(string("größe 漢字"), "\"größe 漢字\"");
    }
}
