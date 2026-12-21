// Command zerobunkerd is the ZeroBunker backend: API server, background jobs and admin CLI.
//
//	zerobunkerd serve                                   API + background jobs
//	zerobunkerd migrate                                 apply database migrations
//	zerobunkerd admin create --email E --password P --name N
//	zerobunkerd mcp-token create --email E --name N [--expires 90d]   admin MCP token (printed once)
//	zerobunkerd mcp-token list | mcp-token revoke ID
//	zerobunkerd dev seed                                DEV ONLY: demo providers + customer
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/ZeroBunker/backend/internal/app"
	"github.com/ZeroBunker/backend/internal/config"
	"github.com/ZeroBunker/backend/internal/db"
	"github.com/ZeroBunker/backend/internal/secrets"
)

func usage() {
	fmt.Fprintln(os.Stderr, `usage:
  zerobunkerd serve [--no-jobs]
  zerobunkerd migrate
  zerobunkerd admin create --email EMAIL --password PASSWORD --name NAME
  zerobunkerd mcp-token create --email ADMIN_EMAIL --name LABEL [--expires 90d]
                              token for the operator MCP endpoint POST /admin/mcp (printed once)
  zerobunkerd mcp-token list
  zerobunkerd mcp-token revoke TOKEN_ID
  zerobunkerd dev seed        (APP_ENV=dev only) demo providers "Krakiun Vault" + "Nordlicht Tape" and a demo customer
Configuration is read from environment variables (see deploy/.env.example).`)
	os.Exit(2)
}

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	cfg, err := config.Load()
	if err != nil {
		fmt.Fprintln(os.Stderr, "config:", err)
		os.Exit(1)
	}
	log := newLogger(cfg.LogLevel)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	switch os.Args[1] {
	case "serve":
		fs := flag.NewFlagSet("serve", flag.ExitOnError)
		noJobs := fs.Bool("no-jobs", false, "do not run background jobs in this process")
		_ = fs.Parse(os.Args[2:])
		err = serve(ctx, cfg, log, !*noJobs)
	case "migrate":
		err = migrate(ctx, cfg)
		if err == nil {
			fmt.Println("migrations applied")
		}
	case "admin":
		if len(os.Args) < 3 || os.Args[2] != "create" {
			usage()
		}
		fs := flag.NewFlagSet("admin create", flag.ExitOnError)
		email := fs.String("email", "", "admin email")
		password := fs.String("password", "", "admin password (min 8 chars)")
		name := fs.String("name", "", "display name")
		_ = fs.Parse(os.Args[3:])
		if *email == "" || *password == "" || *name == "" {
			usage()
		}
		err = adminCreate(ctx, cfg, *email, *password, *name)
	case "mcp-token":
		err = mcpToken(ctx, cfg, os.Args[2:])
	case "dev":
		if len(os.Args) < 3 || os.Args[2] != "seed" {
			usage()
		}
		err = devSeed(ctx, cfg)
	default:
		usage()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func newLogger(level string) *slog.Logger {
	var l slog.Level
	switch strings.ToLower(level) {
	case "debug":
		l = slog.LevelDebug
	case "warn":
		l = slog.LevelWarn
	case "error":
		l = slog.LevelError
	default:
		l = slog.LevelInfo
	}
	return slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: l}))
}

func migrate(ctx context.Context, cfg *config.Config) error {
	pool, err := db.Connect(ctx, cfg.DatabaseURL)
	if err != nil {
		return err
	}
	defer pool.Close()
	return db.Migrate(ctx, pool)
}

func adminCreate(ctx context.Context, cfg *config.Config, email, password, name string) error {
	pool, err := db.Connect(ctx, cfg.DatabaseURL)
	if err != nil {
		return err
	}
	defer pool.Close()
	if err := db.Migrate(ctx, pool); err != nil {
		return err
	}
	id, err := app.CreateAdmin(ctx, pool, email, password, name)
	if err != nil {
		return err
	}
	fmt.Println("admin created:", id)
	return nil
}

// mcpToken implements `zerobunkerd mcp-token create|list|revoke`.
func mcpToken(ctx context.Context, cfg *config.Config, args []string) error {
	if len(args) < 1 {
		usage()
	}
	pool, err := db.Connect(ctx, cfg.DatabaseURL)
	if err != nil {
		return err
	}
	defer pool.Close()
	if err := db.Migrate(ctx, pool); err != nil {
		return err
	}
	switch args[0] {
	case "create":
		fs := flag.NewFlagSet("mcp-token create", flag.ExitOnError)
		email := fs.String("email", "", "email of the platform admin who owns the token")
		name := fs.String("name", "", "label, e.g. \"claude-code laptop\"")
		expires := fs.String("expires", "", "lifetime, e.g. 90d or 720h (default: no expiry)")
		_ = fs.Parse(args[1:])
		if *email == "" || *name == "" {
			usage()
		}
		ttl, err := app.ParseMCPTokenTTL(*expires)
		if err != nil {
			return err
		}
		id, tok, err := app.CreateMCPToken(ctx, pool, *email, *name, ttl)
		if err != nil {
			return err
		}
		fmt.Printf("MCP token created: id %s\n", id)
		fmt.Println("Token (shown only once; store it in your MCP client config, never in a repository):")
		fmt.Println(tok)
		return nil
	case "list":
		toks, err := app.ListMCPTokens(ctx, pool)
		if err != nil {
			return err
		}
		if len(toks) == 0 {
			fmt.Println("no MCP tokens")
			return nil
		}
		ts := func(t *time.Time) string {
			if t == nil {
				return "-"
			}
			return t.UTC().Format(time.RFC3339)
		}
		fmt.Printf("%-36s  %-8s  %-20s  %-20s  %-20s  %-20s  %s\n", "ID", "STATUS", "CREATED", "LAST USED", "EXPIRES", "OWNER", "NAME")
		now := time.Now()
		for _, t := range toks {
			status := "active"
			if t.RevokedAt != nil {
				status = "revoked"
			} else if t.ExpiresAt != nil && !now.Before(*t.ExpiresAt) {
				status = "expired"
			}
			fmt.Printf("%-36s  %-8s  %-20s  %-20s  %-20s  %-20s  %s\n", t.ID, status, ts(&t.CreatedAt), ts(t.LastUsedAt), ts(t.ExpiresAt), t.UserEmail, t.Name)
		}
		return nil
	case "revoke":
		if len(args) != 2 {
			usage()
		}
		if err := app.RevokeMCPToken(ctx, pool, args[1]); err != nil {
			return err
		}
		fmt.Println("MCP token revoked:", args[1])
		return nil
	}
	usage()
	return nil
}

func serve(ctx context.Context, cfg *config.Config, log *slog.Logger, jobs bool) error {
	pool, err := db.Connect(ctx, cfg.DatabaseURL)
	if err != nil {
		return err
	}
	defer pool.Close()
	if err := db.Migrate(ctx, pool); err != nil {
		return fmt.Errorf("migrate: %w", err)
	}
	deps, err := app.BuildDeps(cfg, pool, log)
	if err != nil {
		return err
	}
	srv := app.New(deps)
	httpSrv := &http.Server{
		Addr:              cfg.HTTPAddr,
		Handler:           srv.Router(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       60 * time.Second,
		WriteTimeout:      10 * time.Minute, // restore completion may re-hash objects server-side
		IdleTimeout:       120 * time.Second,
	}
	if jobs {
		go srv.RunJobs(ctx)
	}
	errCh := make(chan error, 1)
	go func() {
		log.Info("zerobunkerd listening", "addr", cfg.HTTPAddr, "env", cfg.Env, "card_gateway", cfg.CardGateway,
			"bitcoin", cfg.BitcoinEnabled(), "btc_network", cfg.BTCNetwork, "mailer", cfg.MailerKind)
		errCh <- httpSrv.ListenAndServe()
	}()
	select {
	case err := <-errCh:
		if !errors.Is(err, http.ErrServerClosed) {
			return err
		}
	case <-ctx.Done():
	}
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	return httpSrv.Shutdown(shutdownCtx)
}

func i64(v int64) *int64 { return &v }

func envOr(k, d string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return d
}

// devSeed creates the DEV-ONLY demo data: two approved providers on the compose MinIO (two
// buckets), mock card + mock Bitcoin, and a verified demo customer. All credentials are public
// dev values. Idempotent.
func devSeed(ctx context.Context, cfg *config.Config) error {
	if cfg.Env != "dev" {
		return errors.New("dev seed refuses to run outside APP_ENV=dev")
	}
	pool, err := db.Connect(ctx, cfg.DatabaseURL)
	if err != nil {
		return err
	}
	defer pool.Close()
	if err := db.Migrate(ctx, pool); err != nil {
		return err
	}
	endpoint := envOr("DEV_S3_ENDPOINT", "http://localhost:9000")
	ak := secrets.Secret(envOr("DEV_S3_ACCESS_KEY", "minioadmin")) // DEV ONLY (compose MinIO)
	sk := secrets.Secret(envOr("DEV_S3_SECRET_KEY", "minioadmin")) // DEV ONLY (compose MinIO)
	demos := []app.DemoProvider{{
		OwnerEmail: "provider1@krakiun.local", OwnerPassword: "provider-dev-pass", OwnerName: "Krakiun Vault (demo)",
		PublicName: "Krakiun Vault", Country: "RO", Languages: []string{"ro", "en"}, ContactEmail: "provider1@krakiun.local",
		Description: "DEV DEMO provider: LTO-9 tapes in Bucharest.",
		StagingRate: 50, ArchiveRate: 2500, RestoreD7: i64(1000), DownloadDays: 7,
		Endpoint: endpoint, Region: "us-east-1", Bucket: "zerobunker-staging", AccessKey: ak, SecretKey: sk,
		StripeKey: "rk_test_mock_dev_only_krakiun_0001",
		// BIP49 test vector account key (testnet, public): DEV ONLY.
		BitcoinKind: "xpub", Bitcoin: "upub5EFU65HtV5TeiSHmZZm7FUffBGy8UKeqp7vw43jYbvZPpoVsgU93oac7Wk3u6moKegAEWtGNF8DehrnHtv21XXEMYRUocHqguyjknFHYfgY",
	}, {
		OwnerEmail: "provider2@krakiun.local", OwnerPassword: "provider-dev-pass", OwnerName: "Nordlicht Tape (demo)",
		PublicName: "Nordlicht Tape", Country: "DE", Languages: []string{"de", "en"}, ContactEmail: "provider2@krakiun.local",
		Description: "DEV DEMO provider: LTO-8 tapes in Frankfurt.",
		StagingRate: 40, ArchiveRate: 3000, RestoreH24: i64(4000), RestoreD30: i64(800), DownloadDays: 14,
		Endpoint: endpoint, Region: "us-east-1", Bucket: "zerobunker-staging-2", AccessKey: ak, SecretKey: sk,
		StripeKey: "rk_test_mock_dev_only_nordlicht_0002",
		// BIP173 example testnet address (public): single-address mode, DEV ONLY.
		BitcoinKind: "address", Bitcoin: "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx",
	}}
	for _, d := range demos {
		id, err := app.SeedDemoProvider(ctx, cfg, pool, d)
		if err != nil {
			return fmt.Errorf("%s: %w", d.PublicName, err)
		}
		fmt.Printf("demo provider %q (%s) approved: %s  login %s / %s  [DEV ONLY]\n", d.PublicName, d.Country, id, d.OwnerEmail, d.OwnerPassword)
	}
	if err := app.SeedCustomer(ctx, pool, "customer@krakiun.local", "customer-dev-pass", "Demo Customer"); err != nil {
		return err
	}
	fmt.Println("demo customer: customer@krakiun.local / customer-dev-pass  [DEV ONLY]")
	return nil
}
