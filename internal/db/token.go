package db

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
)

func (s *Store) ClientToken(clientID string) string {
	return hex.EncodeToString(s.hmac(clientID, "token"))
}

func (s *Store) VerifyToken(clientID, token string) bool {
	want := s.ClientToken(clientID)
	return hmac.Equal([]byte(want), []byte(token))
}

func (s *Store) hmac(parts ...string) []byte {
	mac := hmac.New(sha256.New, s.hmacKey)
	for i, p := range parts {
		if i > 0 {
			_, _ = mac.Write([]byte{0})
		}
		_, _ = mac.Write([]byte(p))
	}
	return mac.Sum(nil)
}
