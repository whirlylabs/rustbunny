//! The ports to scan, from a list such as "22,80,8000-8100", or "-" for all.

use std::collections::BTreeSet;

pub fn parse(spec: &str) -> Result<Vec<u16>, String> {
    if spec.trim() == "-" {
        return Ok((1..=u16::MAX).collect());
    }
    let mut ports = BTreeSet::new();
    for part in spec.split(',') {
        let (first, last) = match part.split_once('-') {
            Some((first, last)) => (port(first)?, port(last)?),
            None => (port(part)?, port(part)?),
        };
        if first > last {
            return Err(format!("'{}' is an empty range", part.trim()));
        }
        ports.extend(first..=last);
    }
    Ok(ports.into_iter().collect())
}

fn port(text: &str) -> Result<u16, String> {
    let text = text.trim();
    match text.parse::<u16>() {
        Ok(number) if number > 0 => Ok(number),
        _ => Err(format!("'{text}' is not a port (1-65535)")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lists_and_ranges_give_sorted_ports_without_duplicates() {
        assert_eq!(parse("80, 22,20-23").unwrap(), vec![20, 21, 22, 23, 80]);
    }

    #[test]
    fn a_hyphen_alone_means_all_ports() {
        let all = parse("-").unwrap();
        assert_eq!((all.len(), all[0], all[65534]), (65535, 1, 65535));
    }

    #[test]
    fn invalid_specs_are_refused_with_a_reason() {
        assert_eq!(parse("0").unwrap_err(), "'0' is not a port (1-65535)");
        assert_eq!(parse("70000").unwrap_err(), "'70000' is not a port (1-65535)");
        assert_eq!(parse("http").unwrap_err(), "'http' is not a port (1-65535)");
        assert_eq!(parse("90-80").unwrap_err(), "'90-80' is an empty range");
        assert!(parse("").is_err());
    }
}
