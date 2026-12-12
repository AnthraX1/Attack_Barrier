package config

import (
	"fmt"
	"net"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/AnthraX1/Attack_Barrier/internal/db"
	"github.com/AnthraX1/Attack_Barrier/internal/llm"
	"github.com/AnthraX1/Attack_Barrier/internal/mode"
	"github.com/AnthraX1/Attack_Barrier/internal/util"
	"gopkg.in/yaml.v3"
)

type Config struct {
	Listen struct {
		Public string `yaml:"public"`
		Admin  string `yaml:"admin"`
	} `yaml:"listen"`
	DataDir                string        `yaml:"data_dir"`
	SitesFile              string        `yaml:"sites_file"`
	SinkletsDir            string        `yaml:"sinklets_dir"`
	Identity               Identity      `yaml:"identity"`
	Trip                   Trip          `yaml:"trip"`
	Mode                   Mode          `yaml:"mode"`
	AttackModeAcknowledged bool          `yaml:"attack_mode_acknowledged"`
	LLM                    llm.Config    `yaml:"llm"`
	Database               Database      `yaml:"database"`
	CookieTTL              time.Duration `yaml:"-"`
}

type Database struct {
	Driver string `yaml:"driver"` // sqlite (default) | postgres
	URL    string `yaml:"url"`    // postgres DSN; ATTACK_BARRIER_DATABASE_URL overrides
}

type Identity struct {
	CookieName string `yaml:"cookie_name"`
	CookieTTL  string `yaml:"cookie_ttl"`
}

type Trip struct {
	Threshold int `yaml:"threshold"`
}

type Mode struct {
	Policy         string   `yaml:"policy"`          // observe | enforce
	Default        string   `yaml:"default"`         // starting per-group mode
	AfterTrip      string   `yaml:"after_trip"`      // mode after trip when enforcing
	IsolateOrigin  string   `yaml:"isolate_origin"`  // attack/isolate alternate origin URL
	SignaturesFile string   `yaml:"signatures_file"` // banner deny-list
	IsolateURL     *url.URL `yaml:"-"`
}

func Load(path string) (*Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	cfg := &Config{}
	if err := yaml.Unmarshal(b, cfg); err != nil {
		return nil, err
	}
	if err := cfg.defaults(); err != nil {
		return nil, err
	}
	_ = util.EnsureFileMode(path)
	return cfg, nil
}

func (c *Config) defaults() error {
	if c.Listen.Public == "" {
		c.Listen.Public = ":8080"
	}
	if c.Listen.Admin == "" {
		c.Listen.Admin = "127.0.0.1:8081"
	}
	admin, err := EnforceLoopback(c.Listen.Admin)
	if err != nil {
		return err
	}
	c.Listen.Admin = admin
	if c.DataDir == "" {
		c.DataDir = "./data"
	}
	if c.SitesFile == "" {
		c.SitesFile = "sites.yaml"
	}
	if c.SinkletsDir == "" {
		c.SinkletsDir = "sinklets"
	}
	if c.Identity.CookieName == "" {
		c.Identity.CookieName = "sid"
	}
	if c.Identity.CookieTTL == "" {
		c.Identity.CookieTTL = "87600h"
	}
	ttl, err := time.ParseDuration(c.Identity.CookieTTL)
	if err != nil {
		return fmt.Errorf("identity.cookie_ttl: %w", err)
	}
	c.CookieTTL = ttl
	if c.Trip.Threshold <= 0 {
		c.Trip.Threshold = 2
	}
	c.Mode.Policy = mode.ParsePolicy(c.Mode.Policy)
	c.Mode.Default = mode.Parse(c.Mode.Default)
	c.Mode.AfterTrip = mode.Parse(c.Mode.AfterTrip)
	if c.Mode.SignaturesFile == "" {
		c.Mode.SignaturesFile = "signatures/deny.yaml"
	}
	if c.Mode.IsolateOrigin != "" {
		u, err := url.Parse(c.Mode.IsolateOrigin)
		if err != nil {
			return fmt.Errorf("mode.isolate_origin: %w", err)
		}
		if u.Scheme != "http" && u.Scheme != "https" {
			return fmt.Errorf("mode.isolate_origin scheme must be http or https")
		}
		if u.Host == "" {
			return fmt.Errorf("mode.isolate_origin host is required")
		}
		c.Mode.IsolateURL = u
	}
	if v := os.Getenv("ATTACK_BARRIER_DATABASE_URL"); v != "" {
		c.Database.URL = v
		if strings.TrimSpace(c.Database.Driver) == "" {
			c.Database.Driver = db.DriverPostgres
		}
	}
	driver, err := db.NormalizeDriver(c.Database.Driver, c.Database.URL)
	if err != nil {
		return fmt.Errorf("database.driver: %w", err)
	}
	c.Database.Driver = driver
	if c.Database.Driver == db.DriverPostgres && strings.TrimSpace(c.Database.URL) == "" {
		return fmt.Errorf("database.url is required for postgres (or set ATTACK_BARRIER_DATABASE_URL)")
	}
	return nil
}

func (c *Config) DatabaseOptions() db.Options {
	if c == nil {
		return db.Options{Driver: db.DriverSQLite}
	}
	return db.Options{DataDir: c.DataDir, Driver: c.Database.Driver, URL: c.Database.URL}
}

func (c *Config) ModeController() *mode.Controller {
	if c == nil {
		return mode.New("")
	}
	return mode.NewController(c.Mode.Default, c.Mode.Policy, c.Mode.AfterTrip, c.AttackModeAcknowledged, c.Mode.IsolateURL)
}

func EnforceLoopback(addr string) (string, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return "", fmt.Errorf("admin listen address %q: %w", addr, err)
	}
	if host == "" {
		host = "127.0.0.1"
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return "", fmt.Errorf("admin listener must bind loopback, got %q", host)
	}
	return net.JoinHostPort(host, port), nil
}
