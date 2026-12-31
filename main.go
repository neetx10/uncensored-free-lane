// freelane is a small OpenAI-compatible router for free model tiers.
package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/term"
)

const usageText = `usage:
  freelane                        run the router
  freelane genkey                 print a new master key
  freelane user NAME [ROLE]       create a user or reset a password (role: admin, operator, viewer)
                                  the password is asked for, or read from standard input
  freelane healthcheck            exit 0 if a running router is healthy`

func env(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func main() {
	args := os.Args[1:]
	var err error
	switch {
	case len(args) == 0:
		err = serve()
	case args[0] == "genkey" && len(args) == 1:
		fmt.Println(randomHex(32))
	case args[0] == "user" && (len(args) == 2 || len(args) == 3):
		role := Admin
		if len(args) == 3 {
			role = Role(args[2])
		}
		err = userCommand(args[1], role)
	case args[0] == "healthcheck" && len(args) == 1:
		err = healthcheck()
	default:
		err = errors.New(usageText)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func userCommand(name string, role Role) error {
	store, err := NewStore(env("DATA_DIR", "data"))
	if err != nil {
		return err
	}
	password, err := readPassword(name)
	if err != nil {
		return err
	}
	hash, err := HashPassword(password)
	if err != nil {
		return err
	}
	unified := ""
	err = store.Update(func(st *State) error {
		if err := SaveUser(st, name, role, hash); err != nil {
			return err
		}
		unified = EnsureUnifiedKey(st)
		return nil
	})
	if err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "\nSaved %s as %s.\n", name, role)
	if unified != "" {
		fmt.Fprintf(os.Stderr, "\nYour unified API key (shown once; replace it in the dashboard if lost):\n")
		fmt.Println(unified)
	}
	return nil
}

// readPassword hides typing on a terminal and also accepts piped input.
func readPassword(name string) (string, error) {
	fd := int(os.Stdin.Fd())
	if term.IsTerminal(fd) {
		fmt.Fprintf(os.Stderr, "Password for %s (at least %d characters): ", name, minPasswordLen)
		b, err := term.ReadPassword(fd)
		return string(b), err
	}
	line, err := bufio.NewReader(os.Stdin).ReadString('\n')
	if err != nil && err != io.EOF {
		return "", err
	}
	return strings.TrimRight(line, "\r\n"), nil
}

func healthcheck() error {
	_, port, err := net.SplitHostPort(env("LISTEN_ADDR", "127.0.0.1:8787"))
	if err != nil {
		return err
	}
	client := &http.Client{Timeout: 3 * time.Second}
	resp, err := client.Get("http://127.0.0.1:" + port + "/health")
	if err != nil {
		return err
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("unhealthy: %s", resp.Status)
	}
	return nil
}

func loadConfig() (Config, error) {
	cfg := DefaultConfig()
	var errs []error
	duration := func(name string, to *time.Duration) {
		if v := os.Getenv(name); v != "" {
			d, err := time.ParseDuration(v)
			if err != nil || d <= 0 {
				errs = append(errs, fmt.Errorf("%s must be a duration such as 30s", name))
			}
			*to = d
		}
	}
	number := func(name string, to *int) {
		if v := os.Getenv(name); v != "" {
			n, err := strconv.Atoi(v)
			if err != nil || n < 1 {
				errs = append(errs, fmt.Errorf("%s must be a number above 0", name))
			}
			*to = n
		}
	}
	boolean := func(name string, to *bool) {
		if v := os.Getenv(name); v != "" {
			b, err := strconv.ParseBool(v)
			if err != nil {
				errs = append(errs, fmt.Errorf("%s must be true or false", name))
			}
			*to = b
		}
	}
	duration("QUEUE_TIMEOUT", &cfg.QueueTimeout)
	duration("FIRST_REPLY_TIMEOUT", &cfg.FirstReply)
	duration("NONSTREAM_TIMEOUT", &cfg.NonStreamLimit)
	duration("REQUEST_BUDGET", &cfg.Budget)
	number("QUEUE_MAX", &cfg.QueueMax)
	number("HOURLY_LIMIT", &cfg.HourlyLimit)
	boolean("SHARED_LIMIT", &cfg.SharedLimit)
	boolean("TRUST_PROXY", &cfg.TrustProxy)
	number("INFERWAY_DAILY_TOKENS", &cfg.InferwayDailyTokens)
	number("INFRON_DAILY_REQUESTS", &cfg.InfronDailyReqs)
	number("KITANI_DAILY_REQUESTS", &cfg.KitaniDailyReqs)
	number("MEGANOVA_DAILY_REQUESTS", &cfg.MegaNovaDailyReqs)
	number("ELECTRONHUB_DAILY_REQUESTS", &cfg.ElectronHubDailyReqs)
	address := func(name string, to *string) { *to = strings.TrimRight(env(name, *to), "/") }
	address("UNCENSOREDLABS_BASE_URL", &cfg.UncensoredLabsURL)
	address("INFERWAY_BASE_URL", &cfg.InferwayURL)
	address("INFRON_BASE_URL", &cfg.InfronURL)
	address("KITANI_BASE_URL", &cfg.KitaniURL)
	address("MEGANOVA_BASE_URL", &cfg.MegaNovaURL)
	address("ELECTRONHUB_BASE_URL", &cfg.ElectronHubURL)
	return cfg, errors.Join(errs...)
}

func masterKey() (string, error) {
	if path := os.Getenv("FREELANE_MASTER_KEY_FILE"); path != "" {
		b, err := os.ReadFile(path)
		return string(b), err
	}
	if v := os.Getenv("FREELANE_MASTER_KEY"); v != "" {
		return v, nil
	}
	return "", errors.New("set FREELANE_MASTER_KEY (create one with: freelane genkey)")
}

// checkStoredKeys stops the start, not the first request, if the master key is
// wrong. A saved proxy URL that no longer parses affects only its own key, so it
// is reported and the dashboard stays available to fix it.
func checkStoredKeys(vault *Vault, keys []ProviderKey) error {
	for _, k := range keys {
		if _, err := vault.Open(k.ID, k.Cipher); err != nil {
			return err
		}
		if len(k.ProxyCipher) == 0 {
			continue
		}
		raw, err := vault.Open(k.ID+":proxy", k.ProxyCipher)
		if err != nil {
			return err
		}
		if _, err := parseProxyURL(raw); err != nil {
			slog.Warn("saved proxy URL is not usable; set it again under Provider keys", "provider", k.Provider, "key", k.Label, "err", err)
		}
	}
	return nil
}

// releaseMemory hands memory left over from large requests back to the system.
func releaseMemory() {
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	if m.HeapIdle-m.HeapReleased > 16<<20 {
		debug.FreeOSMemory()
	}
}

// NewRouter assembles a router whose data lives in dir.
func NewRouter(cfg Config, dir string, vault *Vault) (*Router, error) {
	store, err := NewStore(dir)
	if err != nil {
		return nil, err
	}
	return &Router{
		cfg: cfg, store: store, vault: vault,
		catalog:  NewCatalog(cfg),
		quota:    LoadQuota(dir),
		limiter:  NewLimiter(rateWindow, cfg.QueueMax),
		health:   LoadHealth(dir),
		guard:    NewGuard(),
		usage:    LoadUsage(dir),
		requests: NewLog(dir, "requests", 2<<20, 20<<20, 7*24*time.Hour),
		audit:    NewLog(dir, "audit", 256<<10, 1<<20, 365*24*time.Hour),
		sessions: NewSessions(),
	}, nil
}

func serve() error {
	cfg, err := loadConfig()
	if err != nil {
		return err
	}
	secret, err := masterKey()
	if err != nil {
		return err
	}
	vault, err := NewVault(secret)
	if err != nil {
		return err
	}
	rt, err := NewRouter(cfg, env("DATA_DIR", "data"), vault)
	if err != nil {
		return err
	}
	st, err := rt.store.View()
	if err != nil {
		return err
	}
	if err := checkStoredKeys(vault, st.ProviderKeys); err != nil {
		return err
	}
	if len(st.Users) == 0 {
		slog.Warn("first-time setup: open the dashboard and enter this one-time code", "code", rt.OpenSetup())
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	refresh := func() time.Duration {
		if err := rt.Refresh(ctx); err != nil {
			slog.Warn("model list refresh failed; keeping the last one", "err", err)
			return 30 * time.Second
		}
		return 5 * time.Minute
	}
	next := refresh()
	go rt.watchBalances(ctx)
	free, _ := rt.catalog.Free()
	slog.Info("free models loaded", "count", len(free))

	flushed := make(chan struct{})
	go func() {
		defer close(flushed)
		models := time.NewTimer(next)
		save := time.NewTicker(30 * time.Second)
		defer save.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-models.C:
				models.Reset(refresh())
			case <-save.C:
				rt.usage.Flush()
				rt.health.Flush()
				rt.quota.Flush()
				releaseMemory()
			}
		}
	}()

	srv := &http.Server{
		Addr: env("LISTEN_ADDR", "127.0.0.1:8787"), Handler: rt.Handler(),
		ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 90 * time.Second, MaxHeaderBytes: 16 << 10,
	}
	shut := make(chan struct{})
	go func() {
		defer close(shut)
		<-ctx.Done()
		c, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		defer cancel()
		srv.Shutdown(c)
	}()
	slog.Info("listening", "address", srv.Addr)
	if err := srv.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	<-shut
	<-flushed
	rt.usage.Flush()
	rt.health.Flush()
	rt.quota.Flush()
	return nil
}
