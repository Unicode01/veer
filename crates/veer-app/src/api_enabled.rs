//! Port of internal/app/api_enabled.go.

use anyhow::{anyhow, Result};

use crate::gohttp::Request;

/// Go `requestedResourceEnabled`: for `.../enabled` paths, the single
/// `enabled=true|false` query value; `None` for other paths.
pub fn requested_resource_enabled(r: &Request) -> Result<Option<bool>> {
    if !r.url.path.ends_with("/enabled") {
        return Ok(None);
    }
    let query = r.query();
    let values = query.values("enabled");
    if values.len() != 1 || (values[0] != "true" && values[0] != "false") {
        return Err(anyhow!("enabled must be true or false"));
    }
    Ok(Some(values[0] == "true"))
}

#[cfg(test)]
mod tests {
    //! The query rules of api_enabled_test.go's
    //! TestExplicitResourceEnabledRejectsAmbiguousInput; both tests of that
    //! file run handleToggleRule/handleToggleSite and are in api/core_tests.rs.

    use super::*;

    #[test]
    fn requested_resource_enabled_takes_one_explicit_value() {
        for query in ["", "&enabled=", "&enabled=1", "&enabled=true&enabled=false"] {
            let r = Request::new("POST", &format!("/api/rules/enabled?id=1{query}"), Vec::new());
            assert_eq!(requested_resource_enabled(&r).unwrap_err().to_string(), "enabled must be true or false", "query={query:?}");
        }
        let r = Request::new("POST", "/api/rules/enabled?id=1&enabled=false", Vec::new());
        assert_eq!(requested_resource_enabled(&r).unwrap(), Some(false));
        let r = Request::new("POST", "/api/rules/toggle?id=1&enabled=1", Vec::new());
        assert_eq!(requested_resource_enabled(&r).unwrap(), None);
    }
}
