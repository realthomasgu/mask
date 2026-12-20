//! Builds the routing table from the environment Mask starts in.

use mask_proxy::Routes;

/// Reads a variable and treats an empty value as unset.
fn env(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .filter(|value| !value.trim().is_empty())
}

/// True if `url` points at this proxy's own port on this machine. A shell
/// profile that exports `ANTHROPIC_BASE_URL=http://127.0.0.1:6275/anthropic`
/// for `mask serve` must not make the proxy call itself.
fn points_at(url: &str, own_port: Option<u16>) -> bool {
    let Some(port) = own_port else {
        return false;
    };
    ["127.0.0.1", "localhost"].iter().any(|host| {
        let origin = format!("http://{host}:{port}");
        url.trim()
            .strip_prefix(&origin)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
    })
}

/// The default routes, chained to any base URL the environment already holds
/// (PLAN.md section 7). `own_port` is the fixed port of `mask serve`.
pub fn routes_from_env(own_port: Option<u16>) -> Result<Routes, String> {
    let mut routes = Routes::defaults();

    if let Some(base) = env("ANTHROPIC_BASE_URL").filter(|base| !points_at(base, own_port)) {
        routes
            .chain_anthropic(&base)
            .map_err(|error| format!("ANTHROPIC_BASE_URL: {error}"))?;
    }

    let openai = ["OPENAI_BASE_URL", "OPENAI_API_BASE"]
        .into_iter()
        .find_map(|name| env(name).map(|base| (name, base)))
        .filter(|(_, base)| !points_at(base, own_port));
    if let Some((name, base)) = openai {
        routes
            .chain_openai(&base)
            .map_err(|error| format!("{name}: {error}"))?;
    }

    Ok(routes)
}

#[cfg(test)]
mod tests {
    use super::points_at;

    #[test]
    fn own_address_is_recognized() {
        assert!(points_at("http://127.0.0.1:6275/anthropic", Some(6275)));
        assert!(points_at("http://localhost:6275", Some(6275)));
        assert!(!points_at("http://127.0.0.1:62750/anthropic", Some(6275)));
        assert!(!points_at("http://127.0.0.1:4000/anthropic", Some(6275)));
        assert!(!points_at("https://api.anthropic.com", Some(6275)));
        assert!(!points_at("http://127.0.0.1:6275/anthropic", None));
    }
}
