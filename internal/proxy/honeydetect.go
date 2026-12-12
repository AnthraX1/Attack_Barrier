package proxy

import (
	"github.com/AnthraX1/Attack_Barrier/internal/signatures"
)

var defaultDeny = signatures.Builtin()

func ContainsHoneydetect(s string) bool {
	return defaultDeny.Contains(s)
}

func ContainsAttestation(s string) bool {
	return defaultDeny.Attests(s)
}

func SanitizePlanted(body []byte) []byte {
	return sanitizeWith(defaultDeny, body)
}

func sanitizeWith(list *signatures.List, body []byte) []byte {
	if list == nil {
		list = defaultDeny
	}
	if !list.Blocked(string(body)) {
		return body
	}
	return []byte("Not Found\n")
}
