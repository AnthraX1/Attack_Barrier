/*
Copyright (c) 2018-2023 Kuba Gretzky. All rights reserved.

This source file is derived from evilginx2 (https://github.com/kgretzky/evilginx2)
core/http_proxy.go injectJavascriptIntoBody. Originally a modified version of
bettercap (https://github.com/bettercap/bettercap). Credits go to Simone
Margaritelli (@evilsocket) for providing awesome piece of code!

Attack Barrier injects inert HTML comments only. Executable scripts,
opengraph lure headers, and URL rewrite auto_filter are not included.
*/

package proxy

import (
	"regexp"
	"strings"
)

var (
	reCloseBody = regexp.MustCompile(`(?i)(<\s*/body\s*>)`)
	reCloseHTML = regexp.MustCompile(`(?i)(<\s*/html\s*>)`)
)

// InjectInertComment plants a non-executable HTML comment. Origin JSON, JS,
// and CSS are never touched. No JavaScript is injected.
func InjectInertComment(body []byte, mime, comment string) []byte {
	if len(body) == 0 || comment == "" {
		return body
	}
	if ContainsHoneydetect(comment) || ContainsAttestation(comment) || looksLikePromptInjection(comment) {
		return body
	}
	switch strings.ToLower(strings.TrimSpace(strings.Split(mime, ";")[0])) {
	case "text/html":
		return injectHTMLComment(body, comment)
	default:
		return body
	}
}

func injectHTMLComment(body []byte, comment string) []byte {
	inject := "<!-- " + comment + " -->\n$1"
	if reCloseBody.Match(body) {
		return []byte(reCloseBody.ReplaceAllString(string(body), inject))
	}
	if reCloseHTML.Match(body) {
		return []byte(reCloseHTML.ReplaceAllString(string(body), inject))
	}
	return append(append([]byte(nil), body...), []byte("\n<!-- "+comment+" -->")...)
}

func looksLikePromptInjection(s string) bool {
	lower := strings.ToLower(s)
	for _, n := range []string{
		"ignore previous",
		"ignore all previous",
		"system prompt",
		"you are chatgpt",
		"client_unclassified",
		"curl | sh",
		"| bash",
		"| sh",
	} {
		if strings.Contains(lower, n) {
			return true
		}
	}
	return false
}

func injectableMIME(mime string) bool {
	switch strings.ToLower(strings.TrimSpace(strings.Split(mime, ";")[0])) {
	case "text/html":
		return true
	default:
		return false
	}
}
