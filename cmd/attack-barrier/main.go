package main

import (
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"github.com/AnthraX1/Attack_Barrier/internal/admin"
	"github.com/AnthraX1/Attack_Barrier/internal/config"
	"github.com/AnthraX1/Attack_Barrier/internal/db"
	"github.com/AnthraX1/Attack_Barrier/internal/llm"
	"github.com/AnthraX1/Attack_Barrier/internal/proxy"
	"github.com/AnthraX1/Attack_Barrier/internal/signatures"
	"github.com/AnthraX1/Attack_Barrier/internal/sinklet"
	"github.com/AnthraX1/Attack_Barrier/internal/tripwire"
	"github.com/AnthraX1/Attack_Barrier/internal/util"
)

func main() {
	cfgPath := flag.String("config", "config.yaml", "path to config.yaml")
	migratePG := flag.Bool("migrate-to-postgres", false, "copy SQLite data_dir into Postgres (database.url or ATTACK_BARRIER_DATABASE_URL) and exit")
	flag.Parse()
	slog.SetDefault(slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo})))

	cfg, err := config.Load(*cfgPath)
	if err != nil {
		slog.Error("load config", "err", err)
		os.Exit(1)
	}
	if err := util.EnsureDir(cfg.DataDir); err != nil {
		slog.Error("data dir", "err", err)
		os.Exit(1)
	}

	if *migratePG {
		url := cfg.Database.URL
		if url == "" {
			slog.Error("migrate-to-postgres requires database.url or ATTACK_BARRIER_DATABASE_URL")
			os.Exit(1)
		}
		result, err := db.MigrateSQLiteToPostgres(cfg.DataDir, url)
		if err != nil {
			slog.Error("migrate sqlite to postgres", "err", err)
			os.Exit(1)
		}
		fmt.Fprintf(os.Stdout, "migrated sqlite -> postgres\n%s\nkeep %s/hmac.key; set database.driver: postgres\n",
			result.String(), cfg.DataDir)
		return
	}

	store, err := db.OpenWith(cfg.DatabaseOptions())
	if err != nil {
		slog.Error("open db", "err", err)
		os.Exit(1)
	}
	defer store.Close()

	cred, err := admin.EnsureCred(cfg.DataDir)
	if err != nil {
		slog.Error("admin credential", "err", err)
		os.Exit(1)
	}
	if cred.PasswordOnce != "" {
		fmt.Fprintf(os.Stdout, "attack-barrier first-start admin credentials (shown once)\n  username: %s\n  password: %s\nA password hash is stored in %s (mode 0600).\n",
			cred.Username, cred.PasswordOnce, filepath.Join(cfg.DataDir, "admin-cred"))
	}

	yamlSites, err := config.LoadSites(cfg.SitesFile)
	if err != nil {
		slog.Error("load sites", "err", err)
		os.Exit(1)
	}

	llmClient := llm.New(cfg.LLM)
	engine, err := sinklet.Load(cfg.SinkletsDir)
	if err != nil {
		slog.Error("load sinklets", "err", err)
		os.Exit(1)
	}
	catalog, err := seedLive(store, yamlSites, cfg, engine)
	if err != nil {
		slog.Error("seed site config", "err", err)
		os.Exit(1)
	}
	detector := tripwire.New(cfg.Trip.Threshold)
	ctrl := cfg.ModeController()
	sigs, err := signatures.Load(cfg.Mode.SignaturesFile)
	if err != nil {
		slog.Warn("signatures file missing, using builtin deny-list", "err", err)
		sigs = signatures.Builtin()
	}

	pxy, err := proxy.New(cfg.Listen.Public, proxy.Options{
		Catalog:    catalog,
		DB:         store,
		CookieName: cfg.Identity.CookieName,
		CookieTTL:  cfg.CookieTTL,
		Engine:     engine,
		Tripwire:   detector,
		LLM:        llmClient,
		Mode:       ctrl,
		Signatures: sigs,
	})
	if err != nil {
		slog.Error("proxy", "err", err)
		os.Exit(1)
	}

	adminSrv, err := admin.New(cfg.Listen.Admin, admin.Options{
		Cred:         cred,
		DB:           store,
		Mode:         ctrl,
		Catalog:      catalog,
		Engine:       engine,
		Signatures:   sigs,
		LLM:          cfg.LLM,
		PublicListen: cfg.Listen.Public,
		AdminListen:  cfg.Listen.Admin,
		TripThresh:   cfg.Trip.Threshold,
		CookieName:   cfg.Identity.CookieName,
	})
	if err != nil {
		slog.Error("admin server", "err", err)
		os.Exit(1)
	}
	go func() {
		slog.Info("admin listening", "addr", adminSrv.Addr)
		if err := adminSrv.ListenAndServe(); err != nil {
			slog.Error("admin", "err", err)
			os.Exit(1)
		}
	}()

	go func() {
		if err := pxy.ListenAndServe(); err != nil {
			slog.Error("proxy serve", "err", err)
			os.Exit(1)
		}
	}()

	slog.Info("attack-barrier started",
		"public", cfg.Listen.Public,
		"admin", cfg.Listen.Admin,
		"db", store.Driver(),
		"auto_filter", pxy.AutoFilterEnabled(),
		"llm", cfg.LLM.Enabled,
		"packs", len(engine.Packs()),
	)

	ch := make(chan os.Signal, 1)
	signal.Notify(ch, syscall.SIGINT, syscall.SIGTERM)
	<-ch
	slog.Info("shutting down")
}
