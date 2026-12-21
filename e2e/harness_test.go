//go:build integration

// End-to-end tests against the docker-compose stack (postgres, minio, mailpit). zerobunkerd runs
// in-process with the mock card gateway, the mock Bitcoin chain + rate and the SMTP mailer pointed
// at mailpit; providers use real buckets on the compose MinIO, uploads go through real presigned
// URLs.
//
//	(from server/) make dev-up && make test-e2e
package e2e

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ZeroBunker/backend/internal/app"
	"github.com/ZeroBunker/backend/internal/btc"
	"github.com/ZeroBunker/backend/internal/config"
	"github.com/ZeroBunker/backend/internal/db"
	"github.com/ZeroBunker/backend/internal/storage"
)

var mailpitURL = envOr("MAILPIT_URL", "http://localhost:8025")

const (
	minioEndpoint = "http://localhost:9000"
	bucket1       = "zerobunker-staging"
	bucket2       = "zerobunker-staging-2"
	// BIP49 test vector account key (testnet). Tests derive a random child per provider so that
	// addresses never repeat across providers or runs.
	testUpub = "upub5EFU65HtV5TeiSHmZZm7FUffBGy8UKeqp7vw43jYbvZPpoVsgU93oac7Wk3u6moKegAEWtGNF8DehrnHtv21XXEMYRUocHqguyjknFHYfgY"
)

func envOr(k, d string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return d
}

type env struct {
	t    *testing.T
	base string
	pool *pgxpool.Pool
	srv  *app.Server
	deps app.Deps

	adminsMu sync.Mutex
	admins   map[string]bool // platform admins created by this test (payment notifications go to them only)
}

// trackAdmin makes an admin created by this test a recipient of payment notifications. The e2e
// database keeps the admins of every earlier run; mailing all of them would flood mailpit.
func (e *env) trackAdmin(id string) {
	e.adminsMu.Lock()
	defer e.adminsMu.Unlock()
	e.admins[id] = true
}

func setup(t *testing.T, tweak ...func(*app.Deps)) *env {
	t.Helper()
	var handler http.Handler
	var mu sync.RWMutex
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.RLock()
		h := handler
		mu.RUnlock()
		h.ServeHTTP(w, r)
	}))
	t.Cleanup(ts.Close)
	for k, v := range map[string]string{
		"APP_ENV": "dev", "CARD_GATEWAY": "mock", "ESPLORA_URL": "mock", "BTC_RATE_URL": "mock", "BTC_NETWORK": "testnet",
		"MAILER": "smtp", "SMTP_HOST": envOr("SMTP_HOST", "localhost"), "SMTP_PORT": envOr("SMTP_PORT", "1025"),
		"PUBLIC_BASE_URL": ts.URL, "PAYMENT_POLL_INTERVAL": "1ms",
	} {
		t.Setenv(k, v)
	}
	cfg, err := config.Load()
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	pool, err := db.Connect(ctx, cfg.DatabaseURL)
	if err != nil {
		t.Fatalf("connect postgres (is the compose stack up?): %v", err)
	}
	t.Cleanup(pool.Close)
	if err := db.Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
	for _, b := range []string{bucket1, bucket2} {
		st := storage.NewS3(storage.S3Config{Endpoint: minioEndpoint, Region: "us-east-1", Bucket: b, AccessKey: "minioadmin", SecretKey: "minioadmin", PathStyle: true})
		if err := st.EnsureBucket(ctx); err != nil {
			t.Fatalf("bucket %s: %v", b, err)
		}
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	if os.Getenv("E2E_LOG") != "" {
		log = slog.New(slog.NewTextHandler(os.Stderr, nil))
	}
	deps, err := app.BuildDeps(cfg, pool, log)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range tweak {
		f(&deps)
	}
	srv := app.New(deps)
	e := &env{t: t, base: ts.URL, pool: pool, srv: srv, deps: deps, admins: map[string]bool{}}
	srv.SetAdminNotifyFilter(func(id string) bool {
		e.adminsMu.Lock()
		defer e.adminsMu.Unlock()
		return e.admins[id]
	})
	mu.Lock()
	handler = srv.Router()
	mu.Unlock()
	return e
}

// ---- tiny HTTP client --------------------------------------------------------------------

type resp struct {
	status int
	body   []byte
}

func (r resp) json(t *testing.T, v any) {
	t.Helper()
	if err := json.Unmarshal(r.body, v); err != nil {
		t.Fatalf("decode %s: %v", r.body, err)
	}
}

func (r resp) errCode() string {
	var e struct {
		Error struct{ Code string } `json:"error"`
	}
	_ = json.Unmarshal(r.body, &e)
	return e.Error.Code
}

func (e *env) do(method, path, token string, body any) resp {
	e.t.Helper()
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	u := path
	if !strings.HasPrefix(path, "http") {
		u = e.base + path
	}
	req, _ := http.NewRequest(method, u, rd)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	return resp{status: res.StatusCode, body: b}
}

func (e *env) must(status int, r resp, what string) resp {
	e.t.Helper()
	if r.status != status {
		e.t.Fatalf("%s: want HTTP %d, got %d: %s", what, status, r.status, r.body)
	}
	return r
}

// mustErr asserts an error status and code.
func (e *env) mustErr(status int, code string, r resp, what string) {
	e.t.Helper()
	if r.status != status || r.errCode() != code {
		e.t.Fatalf("%s: want HTTP %d %s, got %d: %s", what, status, code, r.status, r.body)
	}
}

func (e *env) postForm(u string, v url.Values) {
	e.t.Helper()
	res, err := http.PostForm(u, v)
	if err != nil {
		e.t.Fatal(err)
	}
	b, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != 200 {
		e.t.Fatalf("POST %s: %d %s", u, res.StatusCode, b)
	}
}

func runJobs(t *testing.T, e *env) {
	t.Helper()
	if err := e.srv.RunJobsOnce(context.Background()); err != nil {
		t.Fatalf("background jobs: %v", err)
	}
}

// ---- helpers -----------------------------------------------------------------------------

func randomEmail(prefix string) string {
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	return fmt.Sprintf("%s-%s@e2e.zerobunker.test", prefix, hex.EncodeToString(b))
}

func randomRecipient() string {
	const cs = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
	b := make([]byte, 58)
	_, _ = rand.Read(b)
	for i := range b {
		b[i] = cs[int(b[i])%len(cs)]
	}
	return "age1" + string(b)
}

// randomXpub is a fresh testnet account key (a random non-hardened child of the BIP49 vector key).
func randomXpub(t *testing.T) string {
	k, err := btc.ParseExtendedKey(testUpub, btc.Testnet)
	if err != nil {
		t.Fatal(err)
	}
	var b [4]byte
	_, _ = rand.Read(b[:])
	c, err := k.Child(binary.BigEndian.Uint32(b[:]) & 0x7fffffff)
	if err != nil {
		t.Fatal(err)
	}
	return c.String()
}

// randomAddress is a valid testnet address nobody else uses.
func randomAddress(t *testing.T) string {
	k, _ := btc.ParseExtendedKey(randomXpub(t), btc.Testnet)
	a, err := k.ReceiveAddress(0)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

var codeRe = regexp.MustCompile(`\b(\d{6})\b`)

type mailMsg struct {
	ID, Subject, Text string
}

// findMail polls mailpit for the newest message to addr whose subject contains subj.
func findMail(t *testing.T, addr, subj string) (mailMsg, bool) {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		res, err := http.Get(mailpitURL + "/api/v1/search?query=" + url.QueryEscape(`to:"`+addr+`"`))
		if err == nil {
			var list struct {
				Messages []struct{ ID, Subject string }
			}
			_ = json.NewDecoder(res.Body).Decode(&list)
			res.Body.Close()
			for _, m := range list.Messages {
				if !strings.Contains(m.Subject, subj) {
					continue
				}
				mr, err := http.Get(mailpitURL + "/api/v1/message/" + m.ID)
				if err != nil {
					continue
				}
				var msg struct{ Text string }
				_ = json.NewDecoder(mr.Body).Decode(&msg)
				mr.Body.Close()
				return mailMsg{ID: m.ID, Subject: m.Subject, Text: msg.Text}, true
			}
		}
		time.Sleep(300 * time.Millisecond)
	}
	return mailMsg{}, false
}

func mailCode(t *testing.T, addr, subj string) string {
	t.Helper()
	m, ok := findMail(t, addr, subj)
	if !ok {
		t.Fatalf("no email with %q for %s in mailpit", subj, addr)
	}
	c := codeRe.FindStringSubmatch(m.Text)
	if c == nil {
		t.Fatalf("no code in mail %q", m.Subject)
	}
	return c[1]
}

type user struct {
	ID, Email, Role string
	EmailVerified   bool `json:"email_verified"`
	Provider        *struct{ ID, Status string }
}

type tokens struct {
	User         user   `json:"user"`
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
	ExpiresIn    int    `json:"expires_in"`
}

// register creates and verifies an account. extra fields (account_type, provider) are merged in.
func (e *env) register(prefix string, extra map[string]any) (tokens, string) {
	e.t.Helper()
	email := randomEmail(prefix)
	body := map[string]any{"email": email, "password": "correct horse 1", "name": "E2E " + prefix, "locale": "en"}
	for k, v := range extra {
		body[k] = v
	}
	var tk tokens
	e.must(201, e.do("POST", "/v1/auth/register", "", body), "register").json(e.t, &tk)
	code := mailCode(e.t, email, "verification")
	e.must(204, e.do("POST", "/v1/auth/verify-email", tk.AccessToken, map[string]string{"token": code}), "verify email")
	return tk, email
}

func (e *env) admin() string {
	e.t.Helper()
	email := randomEmail("admin")
	id, err := app.CreateAdmin(context.Background(), e.pool, email, "admin password 1", "E2E Admin")
	if err != nil {
		e.t.Fatal(err)
	}
	e.trackAdmin(id)
	var tk tokens
	e.must(200, e.do("POST", "/v1/auth/login", "", map[string]string{"email": email, "password": "admin password 1"}), "admin login").json(e.t, &tk)
	return tk.AccessToken
}

type providerSpec struct {
	name, country, bucket string
	staging, archive      int64
	restore               map[string]int64
	downloadDays          int
	bitcoin               map[string]string // {"xpub":...} or {"address":...}; nil = card only
	card                  bool
}

type provider struct {
	ID, Token, Email string
}

// makeProvider registers a provider account and takes it through onboarding to approved.
func (e *env) makeProvider(adminTok string, sp providerSpec) provider {
	e.t.Helper()
	tk, email := e.register("prov", map[string]any{"provider": map[string]any{"public_name": sp.name, "country": sp.country}})
	tok := tk.AccessToken
	if tk.User.Provider == nil {
		e.t.Fatalf("register as provider returned no provider: %+v", tk.User)
	}
	e.must(200, e.do("PUT", "/v1/provider", tok, map[string]any{"languages": []string{"en"}, "contact_email": email,
		"pricing": map[string]any{"staging_rate_cents_per_tb_day": sp.staging, "archive_rate_cents_per_tb": sp.archive,
			"restore_rates_cents_per_tb": sp.restore, "restore_download_days": sp.downloadDays}}), "provider profile")
	e.must(200, e.do("PUT", "/v1/provider/storage", tok, map[string]any{"endpoint": minioEndpoint, "region": "us-east-1", "bucket": sp.bucket,
		"access_key": "minioadmin", "secret_key": "minioadmin", "force_path_style": true}), "provider storage")
	if sp.card {
		e.must(200, e.do("PUT", "/v1/provider/payments/stripe", tok, map[string]any{"restricted_key": "rk_test_e2e_" + hex.EncodeToString(randBytes(8))}), "stripe")
	}
	if sp.bitcoin != nil {
		e.must(200, e.do("PUT", "/v1/provider/payments/bitcoin", tok, sp.bitcoin), "bitcoin")
	}
	e.must(200, e.do("POST", "/v1/provider/submit", tok, nil), "submit")
	e.must(200, e.do("POST", "/admin/v1/providers/"+tk.User.Provider.ID+"/approve", adminTok, nil), "approve")
	return provider{ID: tk.User.Provider.ID, Token: tok, Email: email}
}

type payment struct {
	ID, Purpose, Status string
	ProviderID          string  `json:"provider_id"`
	VaultCopyID         *string `json:"vault_copy_id"`
	Method              *string
	CheckoutURL         string `json:"checkout_url"`
	AmountCents         int64  `json:"amount_cents"`
	Bitcoin             *struct {
		Address       string
		AmountSats    int64 `json:"amount_sats"`
		Rate          int64
		Confirmations int
		ReceivedSats  int64     `json:"received_sats"`
		ExpiresAt     time.Time `json:"expires_at"`
	}
	MethodsAvailable []string `json:"methods_available"`
	ReviewReason     *string  `json:"review_reason"`
}

func (e *env) getPayment(tok, id string) payment {
	e.t.Helper()
	var p payment
	e.must(200, e.do("GET", "/v1/payments/"+id, tok, nil), "get payment").json(e.t, &p)
	return p
}

// payCard chooses card and clicks "Pay" on the mock checkout page (twice: idempotent).
func (e *env) payCard(tok, paymentID string) payment {
	e.t.Helper()
	var p payment
	e.must(200, e.do("POST", "/v1/payments/"+paymentID+"/method", tok, map[string]string{"method": "card"}), "choose card").json(e.t, &p)
	if !strings.Contains(p.CheckoutURL, "/v1/dev/pay/"+p.ID) {
		e.t.Fatalf("unexpected checkout url %q", p.CheckoutURL)
	}
	for i := 0; i < 2; i++ {
		e.postForm(p.CheckoutURL, url.Values{"action": {"pay"}})
	}
	p = e.getPayment(tok, paymentID)
	if p.Status != "paid" {
		e.t.Fatalf("card payment not paid: %+v", p)
	}
	return p
}

// btcAction drives the mock chain dev page for a payment.
func (e *env) btcAction(paymentID string, v url.Values) {
	e.t.Helper()
	e.postForm(e.base+"/v1/dev/bitcoin/"+paymentID, v)
}

type vaultCopy struct {
	ID       string
	Status   string
	Provider struct {
		ID         string
		PublicName string `json:"public_name"`
		Country    string
	}
	Price struct {
		StagingCents int64 `json:"staging_cents"`
		ArchiveCents int64 `json:"archive_cents"`
		TotalCents   int64 `json:"total_cents"`
	}
	PaymentID     *string `json:"payment_id"`
	PaymentStatus *string `json:"payment_status"`
	Tapes         []struct{ Label string }
}

type vault struct {
	ID, Name, Status        string
	QuotaBytes              int64       `json:"quota_bytes"`
	UsedBytes               int64       `json:"used_bytes"`
	ArchiveBytes            *int64      `json:"archive_bytes"`
	ArchiveCodeHint         *string     `json:"archive_code_hint"`
	StagingExpiresAt        *time.Time  `json:"staging_expires_at"`
	Copies                  []vaultCopy `json:"copies"`
	ActiveRestoreID         *string     `json:"active_restore_id"`
	ArchiveCodeAcknowledged bool        `json:"archive_code_acknowledged"`
}

func (e *env) getVault(tok, id string) vault {
	e.t.Helper()
	var v vault
	e.must(200, e.do("GET", "/v1/vaults/"+id, tok, nil), "get vault").json(e.t, &v)
	return v
}

func (e *env) createVault(tok string, quotaGB, days int, providers ...string) (vault, []payment) {
	e.t.Helper()
	var out struct {
		Vault    vault
		Payments []payment
	}
	e.must(201, e.do("POST", "/v1/vaults", tok, map[string]any{"name": "E2E vault " + hex.EncodeToString(randBytes(3)), "quota_gb": quotaGB,
		"period_days": days, "key_mode": "age", "recipient": randomRecipient(), "provider_ids": providers}), "create vault").json(e.t, &out)
	return out.Vault, out.Payments
}

type partURL struct {
	PartNumber int    `json:"part_number"`
	URL        string `json:"url"`
}

func putParts(t *testing.T, urls []partURL, data []byte, partSize int64) []map[string]any {
	t.Helper()
	var parts []map[string]any
	for _, u := range urls {
		start := int64(u.PartNumber-1) * partSize
		end := start + partSize
		if end > int64(len(data)) {
			end = int64(len(data))
		}
		req, _ := http.NewRequest("PUT", u.URL, bytes.NewReader(data[start:end]))
		req.ContentLength = end - start
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(res.Body)
		res.Body.Close()
		if res.StatusCode != 200 {
			t.Fatalf("PUT part %d: %d %s", u.PartNumber, res.StatusCode, b)
		}
		parts = append(parts, map[string]any{"part_number": u.PartNumber, "etag": res.Header.Get("ETag")})
	}
	return parts
}

func sum(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

func randBytes(n int) []byte {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return b
}

type object struct {
	ID, Kind, Status string
	Size             int64
	Sha256           string
	Copies           []struct {
		CopyID string `json:"copy_id"`
		Status string
	}
}

// uploadObject creates an object and uploads the same ciphertext to every copy, then completes
// all copies in one call.
func (e *env) uploadObject(tok, vaultID, kind string, data []byte) string {
	e.t.Helper()
	var created struct {
		ObjectID  string `json:"object_id"`
		PartSize  int64  `json:"part_size"`
		PartCount int    `json:"part_count"`
		Copies    []struct {
			CopyID string `json:"copy_id"`
		}
	}
	e.must(201, e.do("POST", "/v1/vaults/"+vaultID+"/objects", tok, map[string]any{"kind": kind, "size": len(data)}), "create object").json(e.t, &created)
	nums := []int{}
	for i := 1; i <= created.PartCount; i++ {
		nums = append(nums, i)
	}
	var pu struct {
		Copies []struct {
			CopyID string    `json:"copy_id"`
			URLs   []partURL `json:"urls"`
		}
	}
	e.must(200, e.do("POST", "/v1/vaults/"+vaultID+"/objects/"+created.ObjectID+"/parts", tok, map[string]any{"part_numbers": nums}), "presign parts").json(e.t, &pu)
	if len(pu.Copies) != len(created.Copies) {
		e.t.Fatalf("part urls for %d copies, object has %d", len(pu.Copies), len(created.Copies))
	}
	copies := []map[string]any{}
	for _, c := range pu.Copies {
		copies = append(copies, map[string]any{"copy_id": c.CopyID, "parts": putParts(e.t, c.URLs, data, created.PartSize)})
	}
	var obj object
	e.must(200, e.do("POST", "/v1/vaults/"+vaultID+"/objects/"+created.ObjectID+"/complete", tok, map[string]any{"sha256": sum(data), "copies": copies}), "complete object").json(e.t, &obj)
	if obj.Status != "complete" || obj.Size != int64(len(data)) || obj.Sha256 != sum(data) {
		e.t.Fatalf("bad completed object %+v", obj)
	}
	return created.ObjectID
}

func download(t *testing.T, u string) []byte {
	t.Helper()
	res, err := http.Get(u)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	if res.StatusCode != 200 {
		t.Fatalf("GET presigned: %d %s", res.StatusCode, b)
	}
	return b
}

func ceilDiv(a, b int64) int64 { return (a + b - 1) / b }
