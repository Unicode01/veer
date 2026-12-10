//! Go 1.22+ `http.ServeMux` (Go 1.26.11 routing) for the patterns the
//! daemon registers: literal paths, with a trailing `/` for a subtree, no
//! hosts, methods or wildcards.
//!
//! As in Go: the escaped request path is cleaned first and an unclean one
//! is redirected (307) to its clean form; a path that matches a subtree
//! only with a slash appended (`/debug/pprof`) is redirected (307) to it;
//! path segments are unescaped before they are compared; an exact pattern
//! beats the subtree that holds it; with no match the answer is Go's 404.

use super::request::Request;
use super::response::ResponseWriter;
use super::url::{self, Url};
use super::{not_found, redirect, BoxHandler, Handler};

struct Route {
    segments: Vec<String>,
    subtree: bool,
    handler: BoxHandler,
}

/// Go `http.ServeMux`.
#[derive(Default)]
pub struct ServeMux {
    routes: Vec<Route>,
}

/// Go `cleanPath`.
pub fn clean_path(p: &str) -> String {
    if p.is_empty() {
        return "/".into();
    }
    let p = if p.starts_with('/') { p.to_string() } else { format!("/{p}") };
    let mut np = url::path_clean(&p);
    if p.ends_with('/') && np != "/" {
        if p.len() == np.len() + 1 && p.starts_with(&np) {
            np = p;
        } else {
            np.push('/');
        }
    }
    np
}

/// Go `pathUnescape` of the routing tree: the original on a bad escape.
fn segment_unescape(s: &str) -> String {
    url::path_unescape(s).unwrap_or_else(|_| s.to_string())
}

/// The path's segments (unescaped) and whether it ends with a slash, as
/// Go's `firstSegment` walks it.
fn path_segments(path: &str) -> (Vec<String>, bool) {
    if path == "/" {
        return (Vec::new(), true);
    }
    let trimmed = path.strip_prefix('/').unwrap_or(path);
    let trailing = trimmed.ends_with('/');
    let body = trimmed.strip_suffix('/').unwrap_or(trimmed);
    (body.split('/').map(segment_unescape).collect(), trailing)
}

enum Found<'a> {
    Route(&'a Route),
    Redirect(String),
    NotFound,
}

impl ServeMux {
    pub fn new() -> ServeMux {
        ServeMux::default()
    }

    /// Go `mux.Handle(pattern, handler)`; panics on a duplicate like Go.
    pub fn handle(&mut self, pattern: &str, handler: BoxHandler) {
        assert!(pattern.starts_with('/'), "pattern {pattern:?} must start with /");
        let subtree = pattern.ends_with('/');
        let body = pattern.trim_start_matches('/').trim_end_matches('/');
        let segments: Vec<String> = if body.is_empty() { Vec::new() } else { body.split('/').map(str::to_string).collect() };
        if self.routes.iter().any(|r| r.segments == segments && r.subtree == subtree) {
            panic!("pattern {pattern:?} conflicts with an existing pattern");
        }
        self.routes.push(Route { segments, subtree, handler });
    }

    /// The registered patterns, in registration order (not in Go).
    pub fn patterns(&self) -> Vec<String> {
        self.routes
            .iter()
            .map(|r| {
                let mut pattern = format!("/{}", r.segments.join("/"));
                if r.subtree && !r.segments.is_empty() {
                    pattern.push('/');
                }
                pattern
            })
            .collect()
    }

    /// Go `mux.HandleFunc`.
    pub fn handle_func<F>(&mut self, pattern: &str, f: F)
    where
        F: Fn(&mut ResponseWriter, &mut Request) + Send + Sync + 'static,
    {
        self.handle(pattern, std::sync::Arc::new(f));
    }

    /// The route for a cleaned path and whether its match is exact.
    fn matching(&self, path: &str) -> Option<(&Route, bool)> {
        let (segs, trailing) = path_segments(path);
        if !trailing {
            if let Some(r) = self.routes.iter().find(|r| !r.subtree && r.segments == segs) {
                return Some((r, true));
            }
        }
        let best = self
            .routes
            .iter()
            .filter(|r| r.subtree && segs.len() >= r.segments.len() && segs[..r.segments.len()] == r.segments[..])
            .filter(|r| segs.len() > r.segments.len() || trailing)
            .max_by_key(|r| r.segments.len())?;
        // Go exactMatch: a subtree pattern matches exactly a path that ends
        // in a slash with one segment per slash.
        let exact = path.ends_with('/') && best.segments.len() + 1 == path.matches('/').count();
        Some((best, exact))
    }

    fn find(&self, r: &Request) -> Found<'_> {
        let escaped = r.url.escaped_path();
        if r.method == "CONNECT" {
            return match self.matching(&escaped) {
                Some((route, _)) => Found::Route(route),
                None => Found::NotFound,
            };
        }
        let path = clean_path(&escaped);
        let found = self.matching(&path);
        if !found.map(|(_, exact)| exact).unwrap_or(false) && !path.ends_with('/') && !path.is_empty() {
            let with_slash = format!("{path}/");
            if let Some((_, true)) = self.matching(&with_slash) {
                let u = Url { path: format!("{}/", clean_path(&r.url.path)), raw_query: r.url.raw_query.clone(), ..Default::default() };
                return Found::Redirect(u.string());
            }
        }
        if path != escaped {
            let u = Url { path, raw_query: r.url.raw_query.clone(), ..Default::default() };
            return Found::Redirect(u.string());
        }
        match found {
            Some((route, _)) => Found::Route(route),
            None => Found::NotFound,
        }
    }
}

impl Handler for ServeMux {
    fn serve_http(&self, w: &mut ResponseWriter, r: &mut Request) {
        if r.request_uri == "*" {
            if r.proto_at_least(1, 1) {
                w.header().set("Connection", "close");
            }
            w.write_header(400);
            return;
        }
        match self.find(r) {
            Found::Route(route) => route.handler.serve_http(w, r),
            Found::Redirect(target) => redirect(w, r, &target, 307),
            Found::NotFound => not_found(w, r),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tag(name: &'static str) -> BoxHandler {
        std::sync::Arc::new(move |w: &mut ResponseWriter, _r: &mut Request| w.write_str(name))
    }

    fn serve(mux: &ServeMux, target: &str) -> (u16, String, String) {
        let mut r = Request::new("GET", target, Vec::new());
        let mut w = ResponseWriter::new();
        mux.serve_http(&mut w, &mut r);
        (w.code(), w.result_header().get("Location").to_string(), w.body_string())
    }

    #[test]
    fn routes_like_go_1_22() {
        let mut mux = ServeMux::new();
        mux.handle("/", tag("root"));
        mux.handle("/api/rules", tag("rules"));
        mux.handle("/api/plugins", tag("plugins"));
        mux.handle("/api/plugins/", tag("plugin-tree"));
        mux.handle("/api/plugins/reload", tag("reload"));
        mux.handle("/debug/pprof/", tag("pprof"));
        assert_eq!(serve(&mux, "/api/rules").2, "rules");
        assert_eq!(serve(&mux, "/api/%72ules").2, "rules");
        assert_eq!(serve(&mux, "/api/rules/").2, "root");
        assert_eq!(serve(&mux, "/api/plugins").2, "plugins");
        assert_eq!(serve(&mux, "/api/plugins/").2, "plugin-tree");
        assert_eq!(serve(&mux, "/api/plugins/reload").2, "reload");
        assert_eq!(serve(&mux, "/api/plugins/reload/").2, "plugin-tree");
        assert_eq!(serve(&mux, "/api/plugins/x/state").2, "plugin-tree");
        let (code, location, _) = serve(&mux, "/debug/pprof?x=1");
        assert_eq!((code, location.as_str()), (307, "/debug/pprof/?x=1"));
        let (code, location, _) = serve(&mux, "/api//rules");
        assert_eq!((code, location.as_str()), (307, "/api/rules"));
        let (code, location, _) = serve(&mux, "/a/../api/./rules?q");
        assert_eq!((code, location.as_str()), (307, "/api/rules?q"));
        let mut bare = ServeMux::new();
        bare.handle("/x", tag("x"));
        assert_eq!(serve(&bare, "/y").0, 404);
        assert_eq!(serve(&bare, "/y").2, "404 page not found\n");
    }
}
