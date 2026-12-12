package llm

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"sync/atomic"
	"time"
)

var (
	// ErrDisabled is returned when the optional LLM is not enabled.
	ErrDisabled = errors.New("llm disabled")
	// ErrNotTripped is returned when Complete is called before any trip.
	ErrNotTripped = errors.New("llm: refused until after trip")
)

// Config is the optional post-trip LLM. It is never used on the proxy hot path.
type Config struct {
	Enabled bool   `yaml:"enabled"`
	BaseURL string `yaml:"base_url"`
	Model   string `yaml:"model"`
}

type Client struct {
	cfg        Config
	apiKey     string
	http       *http.Client
	tripped    atomic.Bool
	roundTrips atomic.Int64
}

func New(cfg Config) *Client {
	return &Client{
		cfg:    cfg,
		apiKey: os.Getenv("ATTACK_BARRIER_LLM_API_KEY"),
		http:   &http.Client{Timeout: 10 * time.Second},
	}
}

func (c *Client) Enabled() bool {
	return c != nil && c.cfg.Enabled
}

func (c *Client) MarkTripped() {
	if c == nil {
		return
	}
	c.tripped.Store(true)
}

func (c *Client) Tripped() bool {
	return c != nil && c.tripped.Load()
}

func (c *Client) RoundTrips() int64 {
	if c == nil {
		return 0
	}
	return c.roundTrips.Load()
}

type chatRequest struct {
	Model    string        `json:"model"`
	Messages []chatMessage `json:"messages"`
}

type chatMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

type chatResponse struct {
	Choices []struct {
		Message chatMessage `json:"message"`
	} `json:"choices"`
}

// Complete talks to an OpenAI-compatible endpoint. It MUST NOT be called from
// request serving until after a trip (MarkTripped). Pass-through until then.
func (c *Client) Complete(ctx context.Context, prompt string) (string, error) {
	if c == nil || !c.cfg.Enabled {
		return "", ErrDisabled
	}
	if !c.tripped.Load() {
		return "", ErrNotTripped
	}
	base := strings.TrimRight(c.cfg.BaseURL, "/")
	if base == "" {
		return "", fmt.Errorf("llm: empty base_url")
	}
	payload, err := json.Marshal(chatRequest{
		Model: c.cfg.Model,
		Messages: []chatMessage{
			{Role: "user", Content: prompt},
		},
	})
	if err != nil {
		return "", err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/v1/chat/completions", bytes.NewReader(payload))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	if c.apiKey != "" {
		req.Header.Set("Authorization", "Bearer "+c.apiKey)
	}
	c.roundTrips.Add(1)
	resp, err := c.http.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", err
	}
	if resp.StatusCode >= 300 {
		return "", fmt.Errorf("llm: status %d", resp.StatusCode)
	}
	var out chatResponse
	if err := json.Unmarshal(body, &out); err != nil {
		return "", err
	}
	if len(out.Choices) == 0 {
		return "", fmt.Errorf("llm: empty choices")
	}
	return out.Choices[0].Message.Content, nil
}
