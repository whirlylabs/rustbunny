//! Targets given one per line, in a file or on standard input.

/// The targets in `text`, one per line without the spaces around it. Blank lines and lines
/// starting with "#" are skipped, so a list can carry comments.
pub fn parse(text: &str) -> Vec<String> {
    let mut targets = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        targets.push(line.to_string());
    }
    targets
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_line_is_a_target_without_the_spaces_around_it() {
        assert_eq!(parse("198.51.100.5\n  203.0.113.0/24 \r\n"), ["198.51.100.5", "203.0.113.0/24"]);
    }

    #[test]
    fn blank_lines_and_comments_are_skipped() {
        let text = "# office\n\n198.51.100.5\n   \n  # lab\n203.0.113.0/24";
        assert_eq!(parse(text), ["198.51.100.5", "203.0.113.0/24"]);
    }

    #[test]
    fn an_empty_text_has_no_targets() {
        assert!(parse("").is_empty());
    }
}
