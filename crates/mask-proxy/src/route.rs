//! Prefix router. The path prefix picks the upstream and the dialect.
//!
//! The router builds each upstream URL from a configured base, so Mask talks
//! to configured hosts and no others. `resolve` rejects a path that the URL
//! parser would rewrite (dot segments, backslashes), because the dialect rules
//! in later phases key on the path the upstream sees.

use std::fmt;

use reqwest::Url;

/// The wire format spoken on a route.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Dialect {
    Anthropic,
    OpenAi,
}

/// One routing rule: requests under `prefix` go to `upstream`.
#[derive(Debug, Clone)]
pub struct Route {
    prefix: String,
    /// Bytes removed from the front of the path before the join. Zero for a
    /// bare route like `/v1/messages`, the prefix length for a mount like
    /// `/anthropic`.
    strip: usize,
    upstream: Url,
    /// `upstream` as a string with no trailing slash.
    base: String,
    dialect: Dialect,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RouteError {
    BadPrefix(String),
    BadUpstream { upstream: String, reason: String },
}

impl fmt::Display for RouteError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BadPrefix(prefix) => write!(
                f,
                "route prefix {prefix:?} must start with '/' and must not end with '/'"
            ),
            Self::BadUpstream { upstream, reason } => {
                write!(f, "upstream {upstream:?} is not usable: {reason}")
            }
        }
    }
}

impl std::error::Error for RouteError {}

impl Route {
    /// A mount: `/anthropic/v1/messages` goes to `<upstream>/v1/messages`.
    pub fn mount(prefix: &str, upstream: &str, dialect: Dialect) -> Result<Self, RouteError> {
        Self::new(prefix, prefix, upstream, dialect)
    }

    /// A bare route: `/v1/messages` goes to `<upstream>/v1/messages`.
    pub fn bare(prefix: &str, upstream: &str, dialect: Dialect) -> Result<Self, RouteError> {
        Self::new(prefix, "", upstream, dialect)
    }

    /// A route that removes `strip` from the front of the path. `strip` must
    /// be empty or a leading run of whole segments of `prefix`.
    pub fn new(
        prefix: &str,
        strip: &str,
        upstream: &str,
        dialect: Dialect,
    ) -> Result<Self, RouteError> {
        let well_formed = prefix.starts_with('/') && !prefix.ends_with('/') && prefix.len() > 1;
        let strip_ok = strip.is_empty() || strip == prefix || is_under(prefix, strip);
        if !well_formed || !strip_ok {
            return Err(RouteError::BadPrefix(prefix.to_owned()));
        }
        let url = parse_upstream(upstream)?;
        let base = url.as_str().trim_end_matches('/').to_owned();
        Ok(Self {
            prefix: prefix.to_owned(),
            strip: strip.len(),
            upstream: url,
            base,
            dialect,
        })
    }

    pub fn prefix(&self) -> &str {
        &self.prefix
    }

    pub fn upstream(&self) -> &Url {
        &self.upstream
    }

    pub fn dialect(&self) -> Dialect {
        self.dialect
    }

    fn matches(&self, path: &str) -> bool {
        path == self.prefix || is_under(path, &self.prefix)
    }
}

/// True if `path` sits below `prefix` at a segment boundary.
fn is_under(path: &str, prefix: &str) -> bool {
    path.strip_prefix(prefix)
        .is_some_and(|rest| rest.starts_with('/'))
}

fn parse_upstream(upstream: &str) -> Result<Url, RouteError> {
    let bad = |reason: &str| RouteError::BadUpstream {
        upstream: upstream.to_owned(),
        reason: reason.to_owned(),
    };
    let url = Url::parse(upstream.trim()).map_err(|e| bad(&e.to_string()))?;
    if !matches!(url.scheme(), "http" | "https") {
        return Err(bad("the scheme must be http or https"));
    }
    if url.host_str().is_none_or(str::is_empty) {
        return Err(bad("the URL has no host"));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(bad(
            "Mask holds no credentials, so the URL must not carry any",
        ));
    }
    if url.query().is_some() || url.fragment().is_some() {
        return Err(bad("the URL must not carry a query or a fragment"));
    }
    Ok(url)
}

/// Where a request goes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    pub url: Url,
    pub dialect: Dialect,
    /// The prefix of the route that matched.
    pub route: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResolveError {
    /// No route covers the path.
    NoRoute,
    /// The path holds dot segments or characters the URL parser would rewrite.
    BadPath,
}

/// The routing table. The longest matching prefix wins.
#[derive(Debug, Clone)]
pub struct Routes {
    routes: Vec<Route>,
}

const ANTHROPIC: &str = "https://api.anthropic.com";
const OPENAI: &str = "https://api.openai.com";
const OPENROUTER: &str = "https://openrouter.ai/api";
const GEMINI: &str = "https://generativelanguage.googleapis.com";

impl Routes {
    pub fn new(routes: Vec<Route>) -> Self {
        let mut table = Self { routes: Vec::new() };
        for route in routes {
            table.insert(route);
        }
        table
    }

    /// The table in PLAN.md section 7. `/codex` joins in Phase 4 and
    /// `/u/<name>` joins with the config file.
    pub fn defaults() -> Self {
        let built = [
            Route::mount("/anthropic", ANTHROPIC, Dialect::Anthropic),
            Route::bare("/v1/messages", ANTHROPIC, Dialect::Anthropic),
            Route::mount("/openai", OPENAI, Dialect::OpenAi),
            Route::bare("/v1/chat/completions", OPENAI, Dialect::OpenAi),
            Route::bare("/v1/responses", OPENAI, Dialect::OpenAi),
            Route::mount("/openrouter", OPENROUTER, Dialect::OpenAi),
            Route::mount("/gemini", GEMINI, Dialect::OpenAi),
        ];
        // Each entry is a constant, checked by `defaults_table_is_valid`.
        Self::new(built.into_iter().flatten().collect())
    }

    /// Adds a route, replacing one with the same prefix.
    pub fn insert(&mut self, route: Route) {
        self.routes.retain(|r| r.prefix != route.prefix);
        self.routes.push(route);
        self.routes
            .sort_by_key(|r| std::cmp::Reverse(r.prefix.len()));
    }

    /// Sends the Anthropic routes to `base`. `mask run` calls this if
    /// `ANTHROPIC_BASE_URL` held a value before Mask started.
    pub fn chain_anthropic(&mut self, base: &str) -> Result<(), RouteError> {
        self.insert(Route::mount("/anthropic", base, Dialect::Anthropic)?);
        self.insert(Route::bare("/v1/messages", base, Dialect::Anthropic)?);
        Ok(())
    }

    /// Sends the OpenAI routes to `base`. An OpenAI base URL ends with the
    /// version segment (`https://api.openai.com/v1`), so `/openai/v1/x` and
    /// `/v1/x` both go to `<base>/x`.
    pub fn chain_openai(&mut self, base: &str) -> Result<(), RouteError> {
        self.insert(Route::mount("/openai/v1", base, Dialect::OpenAi)?);
        for prefix in ["/v1/chat/completions", "/v1/responses"] {
            self.insert(Route::new(prefix, "/v1", base, Dialect::OpenAi)?);
        }
        Ok(())
    }

    pub fn iter(&self) -> impl Iterator<Item = &Route> {
        self.routes.iter()
    }

    /// Maps a request path (with its query) to an upstream URL.
    pub fn resolve(&self, path_and_query: &str) -> Result<Target, ResolveError> {
        let (path, query) = match path_and_query.split_once('?') {
            Some((path, query)) => (path, Some(query)),
            None => (path_and_query, None),
        };
        let route = self
            .routes
            .iter()
            .find(|r| r.matches(path))
            .ok_or(ResolveError::NoRoute)?;
        let rest = &path[route.strip..];
        if has_dot_segment(rest) {
            return Err(ResolveError::BadPath);
        }

        let mut joined = format!("{}{rest}", route.base);
        if let Some(query) = query {
            joined.push('?');
            joined.push_str(query);
        }
        let url = Url::parse(&joined).map_err(|_| ResolveError::BadPath)?;

        // The parser must leave the origin, the path, and the query as built.
        let base_path = route.upstream.path().trim_end_matches('/');
        let expected = format!("{base_path}{rest}");
        let expected = if expected.is_empty() { "/" } else { &expected };
        let unchanged = url.origin() == route.upstream.origin()
            && url.path() == expected
            && url.query() == query
            && url.fragment().is_none();
        if !unchanged {
            return Err(ResolveError::BadPath);
        }

        Ok(Target {
            url,
            dialect: route.dialect,
            route: route.prefix.clone(),
        })
    }
}

/// True if a segment is `.` or `..`, plain or percent-encoded.
fn has_dot_segment(path: &str) -> bool {
    path.split('/').any(|segment| {
        let decoded = segment.replace("%2e", ".").replace("%2E", ".");
        decoded == "." || decoded == ".."
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn url(routes: &Routes, path: &str) -> String {
        routes.resolve(path).expect("route").url.to_string()
    }

    #[test]
    fn defaults_table_is_valid() {
        let prefixes: Vec<_> = Routes::defaults()
            .iter()
            .map(|r| r.prefix().to_owned())
            .collect();
        assert_eq!(prefixes.len(), 7);
        for prefix in [
            "/anthropic",
            "/v1/messages",
            "/openai",
            "/v1/chat/completions",
            "/v1/responses",
            "/openrouter",
            "/gemini",
        ] {
            assert!(prefixes.iter().any(|p| p == prefix), "missing {prefix}");
        }
    }

    #[test]
    fn mounts_strip_their_prefix() {
        let routes = Routes::defaults();
        assert_eq!(
            url(&routes, "/anthropic/v1/messages?beta=true"),
            "https://api.anthropic.com/v1/messages?beta=true"
        );
        assert_eq!(
            url(&routes, "/anthropic/api/hello"),
            "https://api.anthropic.com/api/hello"
        );
        assert_eq!(
            url(&routes, "/openai/v1/chat/completions"),
            "https://api.openai.com/v1/chat/completions"
        );
        assert_eq!(
            url(&routes, "/openrouter/v1/chat/completions"),
            "https://openrouter.ai/api/v1/chat/completions"
        );
        assert_eq!(
            url(&routes, "/gemini/v1beta/openai/chat/completions"),
            "https://generativelanguage.googleapis.com/v1beta/openai/chat/completions"
        );
    }

    #[test]
    fn bare_paths_keep_their_path() {
        let routes = Routes::defaults();
        assert_eq!(
            url(&routes, "/v1/messages?beta=true"),
            "https://api.anthropic.com/v1/messages?beta=true"
        );
        assert_eq!(
            url(&routes, "/v1/messages/count_tokens"),
            "https://api.anthropic.com/v1/messages/count_tokens"
        );
        assert_eq!(
            url(&routes, "/v1/responses/resp_1"),
            "https://api.openai.com/v1/responses/resp_1"
        );
    }

    #[test]
    fn dialect_follows_the_route() {
        let routes = Routes::defaults();
        let anthropic = routes.resolve("/anthropic/v1/messages").expect("route");
        assert_eq!(anthropic.dialect, Dialect::Anthropic);
        assert_eq!(anthropic.route, "/anthropic");
        let openai = routes.resolve("/v1/chat/completions").expect("route");
        assert_eq!(openai.dialect, Dialect::OpenAi);
    }

    #[test]
    fn unknown_paths_have_no_route() {
        let routes = Routes::defaults();
        for path in [
            "/",
            "/v1/models",
            "/anthropicx/v1/messages",
            "/v1/messagesx",
            "/admin",
        ] {
            assert_eq!(routes.resolve(path), Err(ResolveError::NoRoute), "{path}");
        }
    }

    #[test]
    fn paths_the_parser_would_rewrite_are_rejected() {
        let routes = Routes::defaults();
        for path in [
            "/anthropic/v1/../v1/messages",
            "/anthropic/./v1/messages",
            "/anthropic/v1/%2e%2e/messages",
            "/anthropic/v1/%2E%2e/messages",
            "/anthropic/v1/x\\..\\messages",
            "/anthropic/v1/messages/..",
        ] {
            assert_eq!(routes.resolve(path), Err(ResolveError::BadPath), "{path}");
        }
    }

    #[test]
    fn the_path_cannot_change_the_host() {
        let routes = Routes::defaults();
        for path in [
            "/anthropic//evil.example/v1/messages",
            "/anthropic/@evil.example/v1/messages",
            "/anthropic/v1/messages?next=https://evil.example/",
        ] {
            if let Ok(target) = routes.resolve(path) {
                assert_eq!(target.url.host_str(), Some("api.anthropic.com"), "{path}");
            }
        }
    }

    #[test]
    fn chain_anthropic_keeps_the_base_path() {
        let mut routes = Routes::defaults();
        routes
            .chain_anthropic("http://127.0.0.1:4000/gateway/")
            .expect("chain");
        assert_eq!(
            url(&routes, "/anthropic/v1/messages?beta=true"),
            "http://127.0.0.1:4000/gateway/v1/messages?beta=true"
        );
        assert_eq!(
            url(&routes, "/v1/messages"),
            "http://127.0.0.1:4000/gateway/v1/messages"
        );
        // A path cannot climb out of the base path.
        assert_eq!(
            routes.resolve("/anthropic/../admin"),
            Err(ResolveError::BadPath)
        );
    }

    #[test]
    fn chain_openai_maps_the_version_segment_onto_the_base() {
        let mut routes = Routes::defaults();
        routes
            .chain_openai("https://gateway.example/openai/v1")
            .expect("chain");
        assert_eq!(
            url(&routes, "/openai/v1/chat/completions"),
            "https://gateway.example/openai/v1/chat/completions"
        );
        assert_eq!(
            url(&routes, "/v1/responses"),
            "https://gateway.example/openai/v1/responses"
        );
        // Paths outside `/openai/v1` still reach the default host.
        assert_eq!(url(&routes, "/openai/v2/x"), "https://api.openai.com/v2/x");
    }

    #[test]
    fn upstreams_with_credentials_or_odd_schemes_are_rejected() {
        for upstream in [
            "ftp://example.com",
            "https://user:pass@example.com",
            "https://example.com/?x=1",
            "not a url",
            "",
        ] {
            assert!(
                Route::mount("/x", upstream, Dialect::OpenAi).is_err(),
                "{upstream}"
            );
        }
    }

    #[test]
    fn prefixes_must_be_absolute_with_no_trailing_slash() {
        for prefix in ["", "/", "x", "/x/"] {
            assert!(
                Route::mount(prefix, ANTHROPIC, Dialect::Anthropic).is_err(),
                "{prefix:?}"
            );
        }
    }
}
