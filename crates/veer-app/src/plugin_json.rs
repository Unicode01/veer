//! Port of internal/app/plugin_json.go.

use anyhow::{anyhow, Result};
use veer_gocompat::json::{Decoder, Token};

pub const PLUGIN_JSON_MAX_DEPTH: i64 = 64;

/// Go `rejectPluginDuplicateJSONKeys`: walks the document with the token
/// decoder and rejects duplicate object keys, nesting deeper than
/// PLUGIN_JSON_MAX_DEPTH and trailing values.
pub fn reject_plugin_duplicate_json_keys(data: &[u8]) -> Result<()> {
    let mut decoder = Decoder::new(data);
    consume_value(&mut decoder, 0)?;
    match decoder.token() {
        Err(err) if err.is_eof() => Ok(()),
        Err(err) => Err(anyhow!("{err}")),
        Ok(_) => Err(anyhow!("JSON contains trailing values")),
    }
}

fn consume_value(decoder: &mut Decoder<&[u8]>, depth: i64) -> Result<()> {
    let token = decoder.token().map_err(|e| anyhow!("{e}"))?;
    let Token::Delim(delimiter) = token else {
        return Ok(());
    };
    if depth >= PLUGIN_JSON_MAX_DEPTH {
        return Err(anyhow!("JSON nesting exceeds {PLUGIN_JSON_MAX_DEPTH} levels"));
    }
    match delimiter {
        '{' => {
            let mut seen = std::collections::HashSet::new();
            while decoder.more() {
                let key = decoder.token().map_err(|e| anyhow!("{e}"))?;
                let Token::String(key) = key else {
                    return Err(anyhow!("JSON object key is not a string"));
                };
                if !seen.insert(key.clone()) {
                    return Err(anyhow!("JSON object contains duplicate key {}", veer_gocompat::fmt::quote(&key)));
                }
                consume_value(decoder, depth + 1)?;
            }
            match decoder.token() {
                Err(err) => return Err(anyhow!("{err}")),
                Ok(Token::Delim('}')) => {}
                Ok(_) => return Err(anyhow!("JSON object is not terminated")),
            }
        }
        '[' => {
            while decoder.more() {
                consume_value(decoder, depth + 1)?;
            }
            match decoder.token() {
                Err(err) => return Err(anyhow!("{err}")),
                Ok(Token::Delim(']')) => {}
                Ok(_) => return Err(anyhow!("JSON array is not terminated")),
            }
        }
        other => return Err(anyhow!("invalid JSON delimiter {}", veer_gocompat::fmt::quote_rune(other as u32))),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn duplicate_keys_and_trailing_values_are_rejected() {
        assert!(reject_plugin_duplicate_json_keys(br#"{"a":1,"b":[{"c":2}]}"#).is_ok());
        assert_eq!(
            reject_plugin_duplicate_json_keys(br#"{"a":1,"a":2}"#).unwrap_err().to_string(),
            r#"JSON object contains duplicate key "a""#
        );
        assert_eq!(reject_plugin_duplicate_json_keys(br#"{} {}"#).unwrap_err().to_string(), "JSON contains trailing values");
        let deep = "[".repeat(65) + &"]".repeat(65);
        assert_eq!(reject_plugin_duplicate_json_keys(deep.as_bytes()).unwrap_err().to_string(), "JSON nesting exceeds 64 levels");
    }
}
