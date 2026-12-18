package httpproxy

import (
	"net/netip"
	"regexp"
	"strconv"
	"strings"

	"nvelox/config"
	"nvelox/core/logging"
)

type compiledRoute struct {
	host            string
	pathPrefix      string
	pathRegex       *regexp.Regexp
	backend         string
	headers         config.HeadersConfig
	compiledHeaders *compiledHeaders
	rewrite         config.RewriteConfig
	redirect        config.RedirectConfig
	static          config.StaticConfig
	tryFiles        config.TryFilesConfig
	expires         string
	fastcgi         config.FastCGIConfig
	splitPathInfoRe *regexp.Regexp
}

// RouteResult contains the result of a route match.
type RouteResult struct {
	Backend         string
	Headers         *config.HeadersConfig
	compiledHeaders *compiledHeaders
	Rewrite         config.RewriteConfig
	Redirect        config.RedirectConfig
	Static          config.StaticConfig
	TryFiles        config.TryFilesConfig
	Expires         string
	FastCGI         config.FastCGIConfig
	splitPathInfoRe *regexp.Regexp
	RegexMatches    []string // capture groups from regex match
}

// Router matches HTTP requests to backends using ordered first-match-wins semantics.
type Router struct {
	routes         []compiledRoute
	defaultBackend string
}

// NewRouter creates a router from config routes and a default backend.
//
// A route whose path_regex is longer than config.MaxPathRegexLen or does not
// compile is left out (logged): it must never become a route that matches
// every path. Config validation refuses such configs, so this only guards
// routes built without it.
func NewRouter(routes []config.RouteConfig, defaultBackend string) *Router {
	compiled := make([]compiledRoute, 0, len(routes))
	for i, r := range routes {
		cr := compiledRoute{
			host:            strings.ToLower(r.Match.Host),
			pathPrefix:      r.Match.PathPrefix,
			backend:         r.Backend,
			headers:         r.Headers,
			compiledHeaders: compileHeaders(r.Headers),
			rewrite:         r.Rewrite,
			redirect:        r.Redirect,
			static:          r.Static,
			tryFiles:        r.TryFiles,
			expires:         r.Expires,
			fastcgi:         r.FastCGI,
		}
		if r.Match.PathRegex != "" {
			if len(r.Match.PathRegex) > config.MaxPathRegexLen {
				logging.Error("[HTTP] route %d: path_regex longer than %d bytes — route skipped", i, config.MaxPathRegexLen)
				continue
			}
			re, err := regexp.Compile(r.Match.PathRegex)
			if err != nil {
				logging.Error("[HTTP] route %d: invalid path_regex: %v — route skipped", i, err)
				continue
			}
			cr.pathRegex = re
		}
		if r.FastCGI.SplitPathInfo != "" {
			if re, err := regexp.Compile(r.FastCGI.SplitPathInfo); err == nil {
				cr.splitPathInfoRe = re
			}
		}
		compiled = append(compiled, cr)
	}
	return &Router{
		routes:         compiled,
		defaultBackend: defaultBackend,
	}
}

// Match returns the backend name and optional route-level headers for the given host and path.
// Returns empty string if no route matches and no default backend is set.
func (r *Router) Match(host, path string) (string, *config.HeadersConfig) {
	result := r.MatchFull(host, path)
	if result == nil {
		return r.defaultBackend, nil
	}
	return result.Backend, result.Headers
}

// parseValidHostHeader validates an HTTP Host / :authority header value and
// returns the host component (without port or IPv6 brackets).
//
// Empty Host is accepted here (valid in HTTP/1.0; HTTP/1.1 framing rejects
// missing Host upstream). Non-empty values must not contain spaces, control
// characters, or URI delimiters ('/', '\', '?', '#', '@'). Bracketed hosts
// must wrap a valid IPv6 literal (netip.ParseAddr + Is6()) with nothing after
// ']' except an optional valid ":port".
func parseValidHostHeader(raw string) (string, bool) {
	if raw == "" {
		return "", true
	}
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if c <= 0x20 || c == 0x7f {
			return "", false
		}
		switch c {
		case '/', '\\', '?', '#', '@':
			return "", false
		}
	}
	if raw[0] == '[' {
		end := strings.IndexByte(raw, ']')
		if end <= 1 {
			return "", false
		}
		inside := raw[1:end]
		if strings.IndexByte(inside, '[') != -1 {
			return "", false
		}
		addr, err := netip.ParseAddr(inside)
		if err != nil || !addr.Is6() || addr.Zone() != "" {
			return "", false
		}
		rest := raw[end+1:]
		if rest == "" {
			return inside, true
		}
		if rest[0] != ':' || !isValidHostPort(rest[1:]) {
			return "", false
		}
		return inside, true
	}
	if strings.ContainsAny(raw, "[]") {
		return "", false
	}
	if idx := strings.IndexByte(raw, ':'); idx != -1 {
		if idx == 0 || strings.IndexByte(raw[idx+1:], ':') != -1 {
			return "", false
		}
		if !isValidHostPort(raw[idx+1:]) {
			return "", false
		}
		return raw[:idx], true
	}
	return raw, true
}

func isValidHostPort(port string) bool {
	if len(port) == 0 || len(port) > 5 {
		return false
	}
	var n int
	for i := 0; i < len(port); i++ {
		c := port[i]
		if c < '0' || c > '9' {
			return false
		}
		n = n*10 + int(c-'0')
	}
	return n <= 65535
}

// stripHostPort strips an optional :port suffix from a valid Host header value
// without corrupting portless bracketed IPv6 literals like "[::1]" or
// truncating malformed bracketed hosts like "[admin.internal]evil.com".
func stripHostPort(host string) string {
	parsed, ok := parseValidHostHeader(host)
	if !ok {
		return host
	}
	if strings.Contains(parsed, ":") {
		return "[" + parsed + "]"
	}
	return parsed
}

// MatchFull returns the full route result including rewrite/redirect info.
func (r *Router) MatchFull(host, path string) *RouteResult {
	parsed, ok := parseValidHostHeader(strings.ToLower(host))
	if !ok {
		return nil
	}
	hostBracketed := parsed
	if strings.Contains(parsed, ":") {
		hostBracketed = "[" + parsed + "]"
	}

	for i := range r.routes {
		route := &r.routes[i]
		hostMatch := route.host == "" || route.host == hostBracketed || route.host == parsed

		if !hostMatch {
			continue
		}

		var regexMatches []string

		if route.pathRegex != nil {
			matches := route.pathRegex.FindStringSubmatch(path)
			if matches == nil {
				continue
			}
			regexMatches = matches
		} else if route.pathPrefix != "" {
			if !strings.HasPrefix(path, route.pathPrefix) {
				continue
			}
		}

		return &RouteResult{
			Backend:         route.backend,
			Headers:         &route.headers,
			compiledHeaders: route.compiledHeaders,
			Rewrite:         route.rewrite,
			Redirect:        route.redirect,
			Static:          route.static,
			TryFiles:        route.tryFiles,
			Expires:         route.expires,
			FastCGI:         route.fastcgi,
			splitPathInfoRe: route.splitPathInfoRe,
			RegexMatches:    regexMatches,
		}
	}
	return nil
}

// ApplyRewrite applies regex capture substitution to a rewrite path.
//
// Uses strings.NewReplacer for a single left-to-right pass, so a capture
// value containing literal "$N" can't feed back into a subsequent iteration
// (which the old "for each i, ReplaceAll" approach did — with a URL like
// /foo$2bar/baz against regex ^/(.*)/(.*)$ + rewrite /api/$1/$2, the old
// code produced /api/foobazbar/baz instead of /api/foo$2bar/baz).
//
// Placeholders are registered longest-first ($10 before $1) so double-digit
// captures match before the single-digit prefix swallows them.
func ApplyRewrite(rewritePath string, matches []string) string {
	if len(matches) <= 1 {
		return rewritePath
	}
	// Build pairs: longest placeholder first so "$10" wins over "$1" at the
	// same position. NewReplacer picks the FIRST registered match, not the
	// longest, so registration order matters.
	pairs := make([]string, 0, (len(matches)-1)*2)
	for i := len(matches) - 1; i >= 1; i-- {
		pairs = append(pairs, "$"+strconv.Itoa(i), matches[i])
	}
	return strings.NewReplacer(pairs...).Replace(rewritePath)
}
