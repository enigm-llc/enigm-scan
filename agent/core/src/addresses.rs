//! Known spyware addresses written in text, however long the text is. Files
//! are read in blocks, so a phone's whole log costs time and not memory.
//!
//! Text writes an address in many ways: a link, a bare host, a host with its
//! port or path (`c2.example:443`), a link inside another one's parameters,
//! or JSON with escaped slashes (`https:\/\/c2.example\/x`, as iOS writes
//! it). Each is reduced to its host, which is compared exactly or as a
//! subdomain, never as part of a longer name. No DNS is resolved.
use crate::rules::{Kind, VerifiedRules};
use std::{collections::HashSet, net::IpAddr};

/// Distinct known addresses kept from one file: well above what is needed to
/// recognise a list of them, while bounding what one file can hold.
pub const FILE_MATCH_LIMIT: usize = 512;
/// Only the start of a longer run of characters is examined: a link's host is
/// there, and encoded data has none.
const MAX_TOKEN: usize = 2048;
/// How reversed names of code and apps start (`com.example.app`). A host
/// never does, and their last words can look like someone's domain.
const CODE_PREFIXES: &[&str] = &[
    "com", "org", "net", "io", "android", "androidx", "java", "javax", "kotlin", "kotlinx",
    "dalvik", "vendor",
];

fn part_of_address(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b".:-_/%?=&".contains(&b)
}

/// Whether a file's first block is text: UTF-8 without null bytes. A
/// character cut by the end of the block is not an error.
pub fn is_text(block: &[u8]) -> bool {
    !block.contains(&0)
        && match std::str::from_utf8(block) {
            Ok(_) => true,
            Err(error) => error.error_len().is_none(),
        }
}

pub struct Found {
    pub hits: Vec<(Kind, String)>,
    /// More different addresses than are kept from one file.
    pub truncated: bool,
}

pub struct Addresses<'a> {
    rules: &'a VerifiedRules,
    /// The run of characters still open at the end of the last block.
    open: Vec<u8>,
    seen: HashSet<(Kind, String)>,
    found: Found,
}

impl<'a> Addresses<'a> {
    pub fn new(rules: &'a VerifiedRules) -> Self {
        Self {
            rules,
            open: Vec::new(),
            seen: HashSet::new(),
            found: Found {
                hits: Vec::new(),
                truncated: false,
            },
        }
    }
    pub fn feed(&mut self, block: &[u8]) {
        let mut runs = block.split(|&b| !part_of_address(b)).peekable();
        while let Some(run) = runs.next() {
            let last = runs.peek().is_none();
            if self.open.is_empty() && !last {
                self.examine(run);
                continue;
            }
            let room = MAX_TOKEN - self.open.len();
            self.open.extend_from_slice(&run[..run.len().min(room)]);
            if !last {
                let open = std::mem::take(&mut self.open);
                self.examine(&open);
            }
        }
    }
    pub fn finish(mut self) -> Found {
        let open = std::mem::take(&mut self.open);
        self.examine(&open);
        self.found
    }
    fn examine(&mut self, run: &[u8]) {
        let run = &run[..run.len().min(MAX_TOKEN)];
        if run.len() < 4 || !run.iter().any(|b| b".:".contains(b)) {
            return;
        }
        // Every byte of a run is ASCII.
        let Ok(run) = std::str::from_utf8(run) else {
            return;
        };
        for piece in run.split(['?', '&', '=']) {
            match piece.split_once("://") {
                Some((_, links)) => {
                    for link in links.split("://") {
                        self.host(link, true);
                    }
                }
                None => self.host(piece.trim_start_matches('/'), false),
            }
            if piece.contains('%') {
                let piece = piece.to_ascii_lowercase().replace("%25", "%");
                for link in piece.split("%2f%2f").skip(1) {
                    self.host(link, true);
                }
            }
        }
    }
    /// The host at the start of `text`, with or without its port.
    fn host(&mut self, text: &str, link: bool) {
        let text = text.split(['/', '%']).next().unwrap_or(text);
        if text.len() < 4 {
            return;
        }
        if text.parse::<IpAddr>().is_ok() {
            return self.address(text);
        }
        for part in text.split(':') {
            let part = part.trim_matches(['.', '-', '_']);
            if part.len() < 4 || !part.contains('.') {
                continue;
            }
            if part.parse::<IpAddr>().is_ok() {
                self.address(part);
            } else if link
                || !part
                    .split('.')
                    .next()
                    .is_some_and(|first| CODE_PREFIXES.contains(&first))
            {
                if !self.rules.domain_matches(part).is_empty() {
                    self.keep(Kind::Domain, part.to_ascii_lowercase());
                }
            }
        }
    }
    fn address(&mut self, text: &str) {
        if let Some(address) = crate::rules::normalize(&Kind::Ip, text) {
            if !self.rules.matches(Kind::Ip, &address).is_empty() {
                self.keep(Kind::Ip, address);
            }
        }
    }
    fn keep(&mut self, kind: Kind, value: String) {
        if self.seen.contains(&(kind.clone(), value.clone())) {
            return;
        }
        if self.found.hits.len() >= FILE_MATCH_LIMIT {
            self.found.truncated = true;
            return;
        }
        self.seen.insert((kind.clone(), value.clone()));
        self.found.hits.push((kind, value));
    }
}

/// The known addresses in one text.
pub fn in_text(rules: &VerifiedRules, text: &str) -> Found {
    let mut addresses = Addresses::new(rules);
    addresses.feed(text.as_bytes());
    addresses.finish()
}

#[cfg(test)]
mod tests {
    use super::*;
    fn rules() -> VerifiedRules {
        let (bytes, key) = crate::rules::tests::fixture(1000);
        VerifiedRules::verify(&bytes, &key, 1000, 1).unwrap()
    }
    #[test]
    fn an_address_is_found_however_it_is_written() {
        let rules = rules();
        for text in [
            "https://indicator.invalid/x",
            "HTTPS://Indicator.Invalid/",
            "wss://indicator.invalid/socket",
            "https://indicator.invalid:8443/x",
            "https://user:secret@indicator.invalid/x",
            "indicator.invalid",
            "indicator.invalid:443",
            "indicator.invalid/login?id=1",
            "(indicator.invalid), see",
            "Host:indicator.invalid",
            "server=indicator.invalid&x=1",
            r#"{"url":"https:\/\/indicator.invalid\/x"}"#,
            "https://good.example/?to=https://indicator.invalid/a",
            "https://good.example/?to=https%3A%2F%2Findicator.invalid%2Fa",
            "to=https%253A%252F%252Findicator.invalid%252Fa",
            "api.indicator.invalid:443",
            "a_b.indicator.invalid",
        ] {
            assert_eq!(in_text(&rules, text).hits.len(), 1, "{text}");
        }
    }
    #[test]
    fn other_names_that_contain_it_are_not_found() {
        let rules = rules();
        for text in [
            "https://notindicator.invalid",
            "https://indicator.invalid.attacker.example",
            "indicator.invalid.example:443",
            "https://good.example/indicator.invalid/x",
            "indicator-invalid",
            // The name of an app or a class, not of a host.
            "com.indicator.invalid",
            "12:34:56.789 1.2.3.4:443 [::1]:80",
        ] {
            assert!(in_text(&rules, text).hits.is_empty(), "{text}");
        }
    }
    #[test]
    fn blocks_may_end_anywhere() {
        let rules = rules();
        let text = b"x https://api.indicator.invalid/x y";
        for cut in 0..=text.len() {
            let mut addresses = Addresses::new(&rules);
            addresses.feed(&text[..cut]);
            addresses.feed(&text[cut..]);
            let hits = addresses.finish().hits;
            assert_eq!(hits.len(), 1, "cut at {cut}");
            assert_eq!(hits[0].1, "api.indicator.invalid", "cut at {cut}");
        }
        let mut addresses = Addresses::new(&rules);
        for byte in text {
            addresses.feed(std::slice::from_ref(byte));
        }
        assert_eq!(addresses.finish().hits.len(), 1);
    }
    #[test]
    fn endless_runs_of_characters_keep_only_their_start() {
        let rules = rules();
        let mut addresses = Addresses::new(&rules);
        addresses.feed(b"https://indicator.invalid/");
        for _ in 0..64 {
            addresses.feed(&[b'A'; 4096]);
            assert!(addresses.open.len() <= MAX_TOKEN);
        }
        assert_eq!(addresses.finish().hits.len(), 1);
    }
    #[test]
    fn text_is_told_from_binary_data() {
        assert!(is_text("móvil".as_bytes()));
        assert!(is_text(&"móvil".as_bytes()[..2]));
        assert!(!is_text(b"bplist00\x00\x01"));
        assert!(!is_text(&[0xff, 0xfe, 0x41]));
    }
}
