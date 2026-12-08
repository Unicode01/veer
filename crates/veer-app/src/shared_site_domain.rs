//! Port of internal/app/shared_site_domain.go: the domain of a site as the
//! shared proxy routes it (Go's `idna.Lookup.ToASCII`, then lowercase, no
//! trailing dot, LDH labels of 1-63 bytes, at most 253 bytes).

use anyhow::{anyhow, Result};
use idna::uts46::{AsciiDenyList, DnsLength, Hyphens, Uts46};

use crate::config::go_trim_space;

const INVALID_DOMAIN: &str = "domain must be a valid DNS hostname";

/// Go `idna.Lookup.ToASCII`: UTS 46 non-transitional mapping with the STD3
/// rules, hyphen and joiner checks and the bidi rule; no DNS length check.
fn lookup_to_ascii(domain: &str) -> Option<String> {
    let domain = go_punycode_trailing_dash_labels(domain);
    Uts46::new().to_ascii(domain.as_bytes(), AsciiDenyList::STD3, Hyphens::Check, DnsLength::Ignore).ok().map(|s| s.into_owned())
}

/// The label separators UTS 46 maps to `.`.
const SEPARATORS: [char; 4] = ['.', '。', '．', '｡'];

/// Whether x/net/idna's punycode `decode` keeps this label's basic code
/// points as they are: an `xn--` label ending in `-` with non-ASCII basic
/// code points.
fn go_trailing_dash_quirk(label: &str) -> bool {
    label.len() > 5 && label.get(..4).is_some_and(|p| p.eq_ignore_ascii_case("xn--")) && label.ends_with('-') && !label[4..label.len() - 1].is_ascii()
}

/// x/net/idna's punycode `decode` returns the basic code points of an
/// `xn--` label that ends in `-` as they are, non-ASCII ones included
/// (`xn--zü-` decodes to `zü`, which then encodes to `xn--z-eha`); the idna
/// crate rejects such labels. Rewrite them to their decoded form first, as
/// Go sees them. (An all-ASCII basic part stays: both reject it.)
fn go_punycode_trailing_dash_labels(domain: &str) -> std::borrow::Cow<'_, str> {
    if !domain.split(SEPARATORS).any(go_trailing_dash_quirk) {
        return std::borrow::Cow::Borrowed(domain);
    }
    let mut out = String::with_capacity(domain.len());
    let mut label_start = 0;
    for (at, c) in domain.char_indices().filter(|(_, c)| SEPARATORS.contains(c)).chain(std::iter::once((domain.len(), '.'))) {
        let label = &domain[label_start..at];
        out.push_str(if go_trailing_dash_quirk(label) { &label[4..label.len() - 1] } else { label });
        if at < domain.len() {
            out.push(c);
            label_start = at + c.len_utf8();
        }
    }
    std::borrow::Cow::Owned(out)
}

/// Go `normalizeSharedSiteDomain`.
pub fn normalize_shared_site_domain(domain: &str) -> Result<String> {
    let Some(ascii) = lookup_to_ascii(go_trim_space(domain)) else { return Err(anyhow!(INVALID_DOMAIN)) };
    let domain = ascii.strip_suffix('.').unwrap_or(&ascii).to_ascii_lowercase();
    if domain.is_empty() || domain.len() > 253 {
        return Err(anyhow!(INVALID_DOMAIN));
    }
    for label in domain.split('.') {
        let bytes = label.as_bytes();
        if bytes.is_empty() || bytes.len() > 63 || bytes[0] == b'-' || bytes[bytes.len() - 1] == b'-' {
            return Err(anyhow!(INVALID_DOMAIN));
        }
        if !bytes.iter().all(|&c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-') {
            return Err(anyhow!(INVALID_DOMAIN));
        }
    }
    Ok(domain)
}

#[cfg(test)]
mod tests {
    use super::*;

    // shared_site_domain_test.go TestSharedSiteDomainNormalization.
    #[test]
    fn shared_site_domain_normalization() {
        for input in ["EXAMPLE.COM", " example.com. "] {
            assert_eq!(normalize_shared_site_domain(input).unwrap(), "example.com", "{input:?}");
        }
        let long = format!("{}.test", "a".repeat(64));
        for input in ["", "a..test", "http://example.com", "example.com:80", "*.example.com", "bad_name.test", "-bad.test", long.as_str()] {
            let err = normalize_shared_site_domain(input).unwrap_err();
            assert_eq!(format!("{err:#}"), "domain must be a valid DNS hostname", "{input:?}");
        }
        assert_eq!(normalize_shared_site_domain("Bücher.example").unwrap(), "xn--bcher-kva.example");
        // Go's punycode decoder keeps non-ASCII basic code points.
        assert_eq!(normalize_shared_site_domain("xn--Zü-.test").unwrap(), "xn--z-eha.test");
    }
}
