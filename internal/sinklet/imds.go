package sinklet

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"strings"
	"time"
)

const (
	DefaultIMDSRole = "app-instance"

	canaryKindAWSAccessKey  = "aws_access_key"
	canaryKindAWSSecret     = "aws_secret"
	canaryKindAWSSession    = "aws_session"
	canaryKindAWSInstanceID = "aws_instance_id"
	canaryKindASIA          = "asia"

	generatorIMDSCredentials = "imds-credentials"
)

const awsAccessAlphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"

type imdsCredential struct {
	Code            string `json:"Code"`
	LastUpdated     string `json:"LastUpdated"`
	Type            string `json:"Type"`
	AccessKeyId     string `json:"AccessKeyId"`
	SecretAccessKey string `json:"SecretAccessKey"`
	Token           string `json:"Token"`
	Expiration      string `json:"Expiration"`
}

func FormatCanary(seed []byte, packID string, spec CanarySpec) string {
	switch strings.ToLower(strings.TrimSpace(spec.Kind)) {
	case canaryKindAWSAccessKey, canaryKindASIA:
		return awsAccessKey(seed, packID, spec.Name)
	case canaryKindAWSSecret:
		return awsSecret(seed, packID, spec.Name)
	case canaryKindAWSSession:
		return awsSession(seed, packID, spec.Name)
	case canaryKindAWSInstanceID:
		return "i-" + CanaryHex(seed, packID, spec.Name, 17)
	default:
		return CanaryHex(seed, packID, spec.Name, spec.Length)
	}
}

func canaryMAC(seed []byte, packID, name, kind string) []byte {
	if seed == nil {
		seed = make([]byte, 32)
	}
	mac := hmac.New(sha256.New, seed)
	_, _ = mac.Write([]byte("canary"))
	_, _ = mac.Write([]byte{0})
	_, _ = mac.Write([]byte(packID))
	_, _ = mac.Write([]byte{0})
	_, _ = mac.Write([]byte(name))
	_, _ = mac.Write([]byte{0})
	_, _ = mac.Write([]byte(kind))
	return mac.Sum(nil)
}

func awsAccessKey(seed []byte, packID, name string) string {
	sum := canaryMAC(seed, packID, name, canaryKindAWSAccessKey)
	out := make([]byte, 20)
	copy(out, "ASIA")
	for i := 0; i < 16; i++ {
		out[4+i] = awsAccessAlphabet[int(sum[i%len(sum)])%len(awsAccessAlphabet)]
	}
	return string(out)
}

func awsSecret(seed []byte, packID, name string) string {
	sum := canaryMAC(seed, packID, name, canaryKindAWSSecret)
	s := base64.RawStdEncoding.EncodeToString(append(sum, sum...))
	if len(s) > 40 {
		s = s[:40]
	}
	return s
}

func awsSession(seed []byte, packID, name string) string {
	sum := canaryMAC(seed, packID, name, canaryKindAWSSession)
	s := base64.RawStdEncoding.EncodeToString(append(sum, sum...))
	if len(s) > 64 {
		s = s[:64]
	}
	return s
}

func renderIMDSCredentials(p *Pack, seed []byte) string {
	now := time.Now().UTC()
	cred := imdsCredential{
		Code:            "Success",
		LastUpdated:     now.Add(-2 * time.Minute).Format("2006-01-02T15:04:05Z"),
		Type:            "AWS-HMAC",
		AccessKeyId:     canaryByName(p, seed, "access_key_id"),
		SecretAccessKey: canaryByName(p, seed, "secret_access_key"),
		Token:           canaryByName(p, seed, "session_token"),
		Expiration:      now.Add(6 * time.Hour).Format("2006-01-02T15:04:05Z"),
	}
	b, err := json.MarshalIndent(cred, "", "  ")
	if err != nil {
		return "{}\n"
	}
	return string(b) + "\n"
}

func canaryByName(p *Pack, seed []byte, name string) string {
	if p != nil {
		for _, spec := range p.Canaries {
			if spec.Name == name {
				return FormatCanary(seed, p.ID, spec)
			}
		}
	}
	return FormatCanary(seed, packIDOf(p), CanarySpec{Name: name, Length: 32})
}

func packIDOf(p *Pack) string {
	if p == nil {
		return ""
	}
	return p.ID
}

func (p *Pack) OverlayBody(body []byte, seed []byte, overlay map[string]string) []byte {
	if p == nil || len(overlay) == 0 || len(body) == 0 {
		return body
	}
	s := string(body)
	for _, spec := range p.Canaries {
		repl := overlay[spec.Name]
		if repl == "" {
			continue
		}
		s = strings.ReplaceAll(s, FormatCanary(seed, p.ID, spec), repl)
	}
	if role := overlay["iam_role"]; role != "" && role != DefaultIMDSRole {
		s = strings.ReplaceAll(s, DefaultIMDSRole, role)
	}
	return []byte(s)
}
