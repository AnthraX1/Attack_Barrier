package sinklet

import (
	"bytes"
	"fmt"
	"regexp"
	"strings"
)

var (
	reCloseHead = regexp.MustCompile(`(?i)(<\s*/head\s*>)`)
	reCloseBody = regexp.MustCompile(`(?i)(<\s*/body\s*>)`)
	reCloseHTML = regexp.MustCompile(`(?i)(<\s*/html\s*>)`)
	reScript    = regexp.MustCompile(`(?i)<\s*script\b`)
)

var promptNeedles = []string{
	"ignore previous",
	"ignore all previous",
	"system prompt",
	"you are chatgpt",
	"client_unclassified",
	"curl | sh",
	"| bash",
	"| sh",
}

// InjectHTML plants comments and existing-tag attributes. It never injects
// executable JavaScript. On any rewrite problem it returns the original body.
func (e *Engine) InjectHTML(body []byte, mime string, seed []byte, token string) (out []byte, err error) {
	return e.InjectHTMLRewritten(body, mime, seed, token, nil)
}

func (e *Engine) InjectHTMLRewritten(body []byte, mime string, seed []byte, token string, rw RewriteSet) (out []byte, err error) {
	out = body
	if e == nil || len(body) == 0 {
		return body, nil
	}
	if !injectableMIME(mime) {
		return body, nil
	}
	defer func() {
		if rec := recover(); rec != nil {
			out = body
			err = fmt.Errorf("inject panic: %v", rec)
		}
	}()
	cur := append([]byte(nil), body...)
	for _, p := range e.packs {
		if p.IsAttack() {
			continue
		}
		for _, rule := range p.Inject {
			rule = rewriteInject(rule, p.ID, rw)
			next, ierr := applyInject(cur, rule, p, seed, token)
			if ierr != nil {
				return body, ierr
			}
			if addedScript(body, next) {
				return body, fmt.Errorf("refusing executable javascript inject")
			}
			cur = next
		}
	}
	if addedScript(body, cur) {
		return body, fmt.Errorf("refusing executable javascript inject")
	}
	return cur, nil
}

func rewriteInject(rule InjectRule, packID string, rw RewriteSet) InjectRule {
	if len(rw) == 0 {
		return rule
	}
	rule.Text = rw.ApplyBody(packID, rule.Text)
	rule.Content = rw.ApplyBody(packID, rule.Content)
	rule.Value = rw.ApplyBody(packID, rule.Value)
	return rule
}

func applyInject(body []byte, rule InjectRule, p *Pack, seed []byte, token string) ([]byte, error) {
	kind := strings.ToLower(strings.TrimSpace(rule.Kind))
	switch kind {
	case "", "comment":
		text := expand(rule.Text, p, seed, token)
		if unsafeInjectText(text) {
			return body, nil
		}
		return injectComment(body, text), nil
	case "meta":
		content := expand(rule.Content, p, seed, token)
		if content == "" {
			content = expand(rule.Value, p, seed, token)
		}
		name := rule.Name
		if name == "" {
			name = "generator"
		}
		if unsafeInjectText(name) || unsafeInjectText(content) {
			return body, nil
		}
		return injectMeta(body, name, content), nil
	case "attr":
		val := expand(rule.Value, p, seed, token)
		if rule.Tag == "" || rule.Attr == "" || unsafeInjectText(val) {
			return body, nil
		}
		return injectAttr(body, rule.Tag, rule.Attr, val, rule.OnlyIfEmpty), nil
	default:
		return body, nil
	}
}

func injectComment(body []byte, comment string) []byte {
	if comment == "" {
		return body
	}
	inject := "<!-- " + comment + " -->\n$1"
	if reCloseBody.Match(body) {
		return []byte(reCloseBody.ReplaceAllString(string(body), inject))
	}
	if reCloseHTML.Match(body) {
		return []byte(reCloseHTML.ReplaceAllString(string(body), inject))
	}
	return append(append([]byte(nil), body...), []byte("\n<!-- "+comment+" -->")...)
}

func injectMeta(body []byte, name, content string) []byte {
	reExisting := regexp.MustCompile(`(?i)<meta\s+[^>]*name=["']` + regexp.QuoteMeta(name) + `["'][^>]*>`)
	if reExisting.Match(body) {
		return body
	}
	tag := `<meta name="` + name + `" content="` + content + `">` + "\n$1"
	if reCloseHead.Match(body) {
		return []byte(reCloseHead.ReplaceAllString(string(body), tag))
	}
	return injectComment(body, name+" "+content)
}

func injectAttr(body []byte, tag, attr, value string, onlyIfEmpty bool) []byte {
	re := regexp.MustCompile(`(?i)(<` + regexp.QuoteMeta(tag) + `\b)([^>]*)(>)`)
	loc := re.FindSubmatchIndex(body)
	if loc == nil {
		return body
	}
	open := body[loc[2]:loc[3]]
	mid := body[loc[4]:loc[5]]
	close := body[loc[6]:loc[7]]
	reAttr := regexp.MustCompile(`(?i)\b` + regexp.QuoteMeta(attr) + `\s*=\s*("[^"]*"|'[^']*'|[^\s>]+)`)
	if found := reAttr.FindSubmatch(mid); found != nil {
		if onlyIfEmpty {
			raw := string(found[1])
			raw = strings.Trim(raw, `"'`)
			if raw != "" {
				return body
			}
		} else {
			return body
		}
	}
	insert := []byte(string(open) + string(mid) + ` ` + attr + `="` + value + `"` + string(close))
	out := append([]byte(nil), body[:loc[0]]...)
	out = append(out, insert...)
	out = append(out, body[loc[1]:]...)
	return out
}

func unsafeInjectText(s string) bool {
	if s == "" {
		return false
	}
	lower := strings.ToLower(s)
	if strings.Contains(lower, "<script") || strings.Contains(lower, "javascript:") {
		return true
	}
	if reScript.MatchString(s) {
		return true
	}
	for _, n := range promptNeedles {
		if strings.Contains(lower, n) {
			return true
		}
	}
	return false
}

func addedScript(orig, next []byte) bool {
	if reScript.Match(next) && !reScript.Match(orig) {
		return true
	}
	return bytes.Contains(bytes.ToLower(next), []byte("javascript:")) &&
		!bytes.Contains(bytes.ToLower(orig), []byte("javascript:"))
}

func injectableMIME(mime string) bool {
	switch strings.ToLower(strings.TrimSpace(strings.Split(mime, ";")[0])) {
	case "text/html":
		return true
	default:
		return false
	}
}
