package main

import (
	"crypto/subtle"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
)

const csrfHeaderName = "X-Tsubasa-CSRF"

var validNodeIDRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

func isValidNodeID(id string) bool {
	if !validNodeIDRe.MatchString(id) {
		return false
	}
	return !strings.Contains(id, "..")
}

func buildAllowedHosts(listenAddr string) (map[string]bool, string) {
	allowed := map[string]bool{
		"127.0.0.1": true,
		"localhost": true,
		"::1":       true,
	}
	host, port, err := net.SplitHostPort(listenAddr)
	if err == nil {
		h := strings.ToLower(strings.Trim(host, "[]"))
		if h != "" && h != "0.0.0.0" && h != "::" {
			allowed[h] = true
		}
	}
	return allowed, port
}

func (s *server) isAllowedHostHeader(rawHost string) bool {
	rawHost = strings.TrimSpace(rawHost)
	if rawHost == "" {
		return false
	}
	host := rawHost
	if h, _, err := net.SplitHostPort(rawHost); err == nil {
		host = h
	} else if strings.HasPrefix(rawHost, "[") && strings.HasSuffix(rawHost, "]") {
		host = strings.Trim(rawHost, "[]")
	}
	host = strings.ToLower(strings.Trim(host, "[]"))
	return s.allowedHosts[host]
}

func (s *server) isAllowedOrigin(origin string, reqHost string) bool {
	u, err := url.Parse(origin)
	if err != nil {
		return false
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return false
	}
	if !s.isAllowedHostHeader(u.Host) {
		return false
	}
	return strings.EqualFold(u.Host, reqHost)
}

func setSecurityHeaders(w http.ResponseWriter, isAPI bool) {
	h := w.Header()
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "no-referrer")
	if isAPI {
		h.Set("Cache-Control", "no-store")
	}
}

func (s *server) withSecurity(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		isAPI := strings.HasPrefix(r.URL.Path, "/api/")
		setSecurityHeaders(w, isAPI)

		if !s.isAllowedHostHeader(r.Host) {
			http.Error(w, "forbidden host", http.StatusForbidden)
			return
		}

		// Protect all state-changing requests against cross-site browser attacks
		// and unauthorized loopback calls.
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			if sfs := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site"))); sfs != "" {
				if sfs != "same-origin" && sfs != "none" {
					http.Error(w, "cross-site request blocked", http.StatusForbidden)
					return
				}
			}
			if origin := strings.TrimSpace(r.Header.Get("Origin")); origin != "" {
				if !s.isAllowedOrigin(origin, r.Host) {
					http.Error(w, "origin not allowed", http.StatusForbidden)
					return
				}
			}
			got := strings.TrimSpace(r.Header.Get(csrfHeaderName))
			if len(got) == 0 || subtle.ConstantTimeCompare([]byte(got), []byte(s.csrfToken)) != 1 {
				http.Error(w, "invalid or missing CSRF token", http.StatusForbidden)
				return
			}
		}

		next.ServeHTTP(w, r)
	})
}
