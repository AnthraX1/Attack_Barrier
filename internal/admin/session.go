package admin

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"fmt"
	"strconv"
	"strings"
	"time"
)

const sessionTTL = 24 * time.Hour

func newSessionKey() []byte {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return b
}

func issueToken(secret []byte, user string) string {
	exp := time.Now().Add(sessionTTL).Unix()
	payload := fmt.Sprintf("%s|%d", user, exp)
	mac := hmacSHA256(secret, payload)
	return base64.RawURLEncoding.EncodeToString([]byte(payload)) + "." + base64.RawURLEncoding.EncodeToString(mac)
}

func parseToken(secret []byte, token string) (string, bool) {
	if len(secret) == 0 || token == "" {
		return "", false
	}
	left, right, ok := strings.Cut(token, ".")
	if !ok || left == "" || right == "" {
		return "", false
	}
	payload, err := base64.RawURLEncoding.DecodeString(left)
	if err != nil {
		return "", false
	}
	want, err := base64.RawURLEncoding.DecodeString(right)
	if err != nil {
		return "", false
	}
	got := hmacSHA256(secret, string(payload))
	if subtle.ConstantTimeCompare(got, want) != 1 {
		return "", false
	}
	user, expStr, ok := strings.Cut(string(payload), "|")
	if !ok || user == "" {
		return "", false
	}
	exp, err := strconv.ParseInt(expStr, 10, 64)
	if err != nil || time.Now().Unix() > exp {
		return "", false
	}
	return user, true
}

func hmacSHA256(secret []byte, payload string) []byte {
	mac := hmac.New(sha256.New, secret)
	_, _ = mac.Write([]byte(payload))
	return mac.Sum(nil)
}
