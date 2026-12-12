package config

import (
	"path"
	"strings"
)

// defaultOriginProtect is first-party trees that must stay on the origin.
// A sinklet must never intercept these, even if a YAML pack names them.
// Matching is prefix-based: /payments also covers /payments/checkout.
// /payments-old is not covered.
var defaultOriginProtect = []string{
	"/payments", "/payment", "/pay",
	"/checkout", "/cart", "/billing", "/freight",
	"/account", "/accounts",
	"/login", "/logout", "/signin", "/sign-in", "/signup", "/sign-up", "/register",
	"/admin", "/console", "/dashboard", "/ops",
	"/api", "/static", "/assets",
}

// sealedExposure is never forwarded to origin, even if the backend serves it.
var sealedExposure = []string{
	"/.git",
	"/.env",
	"/.aws",
	"/.kube",
	"/.ssh",
}

// AlwaysIntercept reports paths that must never be exposed from origin
// (.git, .env, .aws, and the same names as a final path segment).
func AlwaysIntercept(p string) bool {
	p = normalizePath(p)
	for _, prefix := range sealedExposure {
		if isPathUnder(prefix, p) {
			return true
		}
	}
	base := path.Base(p)
	switch base {
	case ".git", ".env", ".env.local", ".aws", ".kube", ".ssh":
		return true
	}
	if strings.HasPrefix(base, ".env.") {
		return true
	}
	return false
}

func isPathUnder(prefix, path string) bool {
	prefix = strings.TrimSuffix(normalizePath(prefix), "/")
	path = normalizePath(path)
	if prefix == "" || prefix == "/" {
		return false
	}
	return path == prefix || strings.HasPrefix(path, prefix+"/")
}

func (s *Site) IsDeniedOriginRoute(path string) bool {
	p := normalizePath(path)
	if s != nil {
		if _, ok := s.Deny[p]; ok {
			return true
		}
		for deny := range s.Deny {
			if isPathUnder(deny, p) {
				return true
			}
		}
	}
	for _, prefix := range defaultOriginProtect {
		if isPathUnder(prefix, p) {
			return true
		}
	}
	return false
}
