// Package app holds the HTTP API, payment confirmation logic and background jobs of zerobunkerd.
package app

import (
	"context"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
	"github.com/go-chi/cors"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ZeroBunker/backend/internal/auth"
	"github.com/ZeroBunker/backend/internal/config"
	"github.com/ZeroBunker/backend/internal/mailer"
	"github.com/ZeroBunker/backend/internal/netguard"
	"github.com/ZeroBunker/backend/internal/payments"
	"github.com/ZeroBunker/backend/internal/ratelimit"
	"github.com/ZeroBunker/backend/internal/secrets"
	"github.com/ZeroBunker/backend/internal/storage"
)

type Server struct {
	cfg   *config.Config
	db    *pgxpool.Pool
	box   *secrets.Box
	card  payments.CardGateway
	rate  payments.RateSource // nil: bitcoin disabled
	chain payments.Chain      // nil: bitcoin disabled
	mail  mailer.Mailer
	log   *slog.Logger
	jwt   auth.Issuer
	now   func() time.Time
	guard netguard.Policy

	stores        storeCache
	storeOverride func(providerID string) storage.Storage // tests only
	// jobCallTimeout bounds each provider storage call made by the background jobs.
	jobCallTimeout time.Duration

	loginLimiter    *ratelimit.Limiter // per IP+email
	loginIPLimiter  *ratelimit.Limiter // per IP, any email
	registerLimiter *ratelimit.Limiter // per IP
	emailLimiter    *ratelimit.Limiter // per user/email: resend + forgot
	codeAttempts    *ratelimit.Limiter // archive-code lookups per user
	codeAttemptsIP  *ratelimit.Limiter // archive-code lookups per IP
	checkLimiter    *ratelimit.Limiter // provider credential checks per provider

	// Operator MCP endpoint (mcp.go).
	mcpFailIP       *ratelimit.Limiter // failed MCP authentications per IP
	mcpFailToken    *ratelimit.Limiter // failed MCP authentications per known token
	mcpTokenLimiter *ratelimit.Limiter // MCP requests per token
	mcpRouterOnce   sync.Once
	mcpRouter       http.Handler

	adminNotifyFilter func(userID string) bool // tests only (SetAdminNotifyFilter)
}

type Deps struct {
	Config *config.Config
	DB     *pgxpool.Pool
	Box    *secrets.Box
	Card   payments.CardGateway
	Rate   payments.RateSource
	Chain  payments.Chain
	Mail   mailer.Mailer
	Log    *slog.Logger
}

func New(d Deps) *Server {
	s := &Server{
		cfg: d.Config, db: d.DB, box: d.Box, card: d.Card, rate: d.Rate, chain: d.Chain, mail: d.Mail, log: d.Log,
		jwt:             auth.Issuer{Secret: d.Config.JWTSecret, TTL: d.Config.AccessTokenTTL},
		now:             func() time.Time { return time.Now().UTC() },
		guard:           netguard.Policy{AllowPrivate: d.Config.AllowPrivateEndpoints},
		jobCallTimeout:  jobStorageCallTimeout,
		loginLimiter:    ratelimit.New(10, 15*time.Minute),
		loginIPLimiter:  ratelimit.New(100, 15*time.Minute),
		registerLimiter: ratelimit.New(10, time.Hour),
		emailLimiter:    ratelimit.New(5, 15*time.Minute),
		codeAttempts:    ratelimit.New(10, 15*time.Minute),
		codeAttemptsIP:  ratelimit.New(30, 15*time.Minute),
		checkLimiter:    ratelimit.New(20, 15*time.Minute),
		mcpFailIP:       ratelimit.New(30, 15*time.Minute),
		mcpFailToken:    ratelimit.New(10, 15*time.Minute),
		mcpTokenLimiter: ratelimit.New(300, time.Minute),
	}
	if s.chain != nil && s.chain.Name() == "mock" {
		if mc, ok := s.chain.(*mockChain); ok && mc.db == nil {
			mc.db = d.DB
		}
	}
	return s
}

// SetStorageOverride replaces every provider's storage client (tests).
func (s *Server) SetStorageOverride(f func(providerID string) storage.Storage) { s.storeOverride = f }

// SetJobCallTimeout changes the deadline of each provider storage call made by the jobs (tests).
func (s *Server) SetJobCallTimeout(d time.Duration) { s.jobCallTimeout = d }

// SetClock replaces the clock (tests).
func (s *Server) SetClock(now func() time.Time) { s.now = now }

func (s *Server) Router() http.Handler {
	r := chi.NewRouter()
	r.Use(middleware.RequestID)
	r.Use(s.recoverer)
	r.Use(s.requestLogger)
	corsMW := cors.Handler(cors.Options{
		AllowedOrigins:   s.cfg.CORSAllowedOrigins,
		AllowedMethods:   []string{"GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"},
		AllowedHeaders:   []string{"Authorization", "Content-Type", "Accept"},
		AllowCredentials: false,
		MaxAge:           600,
	})
	r.Use(func(next http.Handler) http.Handler {
		withCORS := corsMW(next)
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == mcpPath { // no CORS at all for the operator MCP endpoint
				next.ServeHTTP(w, r)
				return
			}
			withCORS.ServeHTTP(w, r)
		})
	})
	r.Use(func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("X-Content-Type-Options", "nosniff")
			w.Header().Set("Referrer-Policy", "no-referrer")
			next.ServeHTTP(w, r)
		})
	})

	r.Get("/healthz", s.h(s.healthz))

	r.Route("/v1", func(r chi.Router) {
		// Public, no auth, CORS-readable (the marketing site reads them).
		r.Get("/platform", s.h(s.getPlatform))
		r.Get("/providers", s.h(s.listPublicProviders))
		r.Get("/providers/{id}", s.h(s.getPublicProvider))
		r.Get("/payments/return", s.paymentReturnPage)
		if s.card != nil && s.card.Name() == "mock" {
			r.Get("/dev/pay/{id}", s.h(s.mockPayPage))
			r.Post("/dev/pay/{id}", s.h(s.mockPaySubmit))
		}
		if s.chain != nil && s.chain.Name() == "mock" {
			r.Get("/dev/bitcoin/{id}", s.h(s.mockBTCPage))
			r.Post("/dev/bitcoin/{id}", s.h(s.mockBTCSubmit))
		}

		r.Route("/auth", func(r chi.Router) {
			r.Post("/register", s.h(s.register))
			r.Post("/login", s.h(s.login))
			r.Post("/refresh", s.h(s.refresh))
			r.Post("/logout", s.h(s.logout))
			r.Post("/password/forgot", s.h(s.forgotPassword))
			r.Post("/password/reset", s.h(s.resetPassword))
			r.Group(func(r chi.Router) {
				r.Use(s.authn)
				r.Post("/verify-email", s.h(s.verifyEmail))
				r.Post("/resend-verification", s.h(s.resendVerification))
			})
		})

		r.Group(func(r chi.Router) {
			r.Use(s.authn)
			r.Get("/me", s.h(s.getMe))
			r.Patch("/me", s.h(s.patchMe))
			r.Post("/me/password", s.h(s.changePassword))
			r.Get("/me/deletion-preview", s.h(s.getDeletionPreview))
			r.Post("/me/delete", s.h(s.deleteMe))

			r.Post("/vaults", s.h(s.createVault))
			r.Get("/vaults", s.h(s.listVaults))
			r.Route("/vaults/{id}", func(r chi.Router) {
				r.Get("/", s.h(s.getVault))
				r.Patch("/", s.h(s.patchVault))
				r.Delete("/", s.h(s.deleteVault))
				r.Post("/extend", s.h(s.extendVault))
				r.Delete("/copies/{copy_id}", s.h(s.dropCopy))
				r.Post("/objects", s.h(s.createObject))
				r.Get("/objects", s.h(s.listObjects))
				r.Post("/objects/{oid}/parts", s.h(s.objectParts))
				r.Post("/objects/{oid}/complete", s.h(s.completeObject))
				r.Delete("/objects/{oid}", s.h(s.deleteObject))
				r.Get("/manifest", s.h(s.getManifest))
				r.Post("/seal", s.h(s.sealVault))
				r.Post("/archive-code/reveal", s.h(s.revealCode))
				r.Post("/archive-code/ack", s.h(s.ackCode))
				r.Post("/transfers", s.h(s.createTransfer))
			})

			r.Get("/payments", s.h(s.listPayments))
			r.Get("/payments/{id}", s.h(s.getPayment))
			r.Post("/payments/{id}/method", s.h(s.choosePaymentMethod))

			r.Post("/restores/lookup", s.h(s.restoreLookup))
			r.Post("/restores", s.h(s.createRestore))
			r.Get("/restores", s.h(s.listRestores))
			r.Get("/restores/{id}", s.h(s.getRestore))
			r.Get("/restores/{id}/objects", s.h(s.restoreObjects))

			r.Get("/transfers", s.h(s.listTransfers))
			r.Post("/transfers/{id}/accept", s.h(s.acceptTransfer))
			r.Post("/transfers/{id}/decline", s.h(s.declineTransfer))
			r.Delete("/transfers/{id}", s.h(s.cancelTransfer))

			// Provider operations: every handler is scoped to the caller's own provider.
			r.Route("/provider", func(r chi.Router) {
				r.Post("/", s.h(s.createOwnProvider))
				r.Group(func(r chi.Router) {
					r.Use(s.requireProvider)
					r.Get("/", s.h(s.getOwnProvider))
					r.Put("/", s.h(s.putOwnProvider))
					r.Put("/storage", s.h(s.putProviderStorage))
					r.Post("/storage/check", s.h(s.checkProviderStorage))
					r.Put("/payments/stripe", s.h(s.putProviderStripe))
					r.Delete("/payments/stripe", s.h(s.deleteProviderStripe))
					r.Put("/payments/bitcoin", s.h(s.putProviderBitcoin))
					r.Delete("/payments/bitcoin", s.h(s.deleteProviderBitcoin))
					r.Post("/submit", s.h(s.submitProvider))
					r.Post("/verification", s.h(s.verifyProvider))
					r.Get("/stats", s.h(s.providerStats))
					r.Get("/copies", s.h(s.providerCopies))

					r.Get("/payments", s.h(s.providerListPayments))
					r.Get("/payments/{id}", s.h(s.providerGetPayment))
					r.Post("/payments/{id}/accept", s.h(s.providerAcceptPayment))
					r.Post("/payments/{id}/reject", s.h(s.providerRejectPayment))

					r.Get("/tapes", s.h(s.provListTapes))
					r.Post("/tapes", s.h(s.provCreateTape))
					r.Get("/tapes/{id}", s.h(s.provGetTape))
					r.Patch("/tapes/{id}", s.h(s.provPatchTape))

					r.Get("/archive-jobs", s.h(s.provListArchiveJobs))
					r.Get("/archive-jobs/{id}", s.h(s.provGetArchiveJob))
					r.Post("/archive-jobs/{id}/claim", s.h(s.provClaimArchiveJob))
					r.Get("/archive-jobs/{id}/objects", s.h(s.provArchiveJobObjects))
					r.Post("/archive-jobs/{id}/complete", s.h(s.provCompleteArchiveJob))
					r.Post("/archive-jobs/{id}/fail", s.h(s.provFailArchiveJob))

					r.Get("/restore-jobs", s.h(s.provListRestoreJobs))
					r.Get("/restore-jobs/{id}", s.h(s.provGetRestoreJob))
					r.Post("/restore-jobs/{id}/claim", s.h(s.provClaimRestoreJob))
					r.Post("/restore-jobs/{id}/objects/{oid}/upload", s.h(s.provRestoreUploadInit))
					r.Post("/restore-jobs/{id}/objects/{oid}/parts", s.h(s.provRestoreParts))
					r.Post("/restore-jobs/{id}/objects/{oid}/complete", s.h(s.provRestoreComplete))
					r.Post("/restore-jobs/{id}/ready", s.h(s.provRestoreReady))
					r.Post("/restore-jobs/{id}/fail", s.h(s.provRestoreFail))
				})
			})
		})
	})

	r.Route("/admin/v1", func(r chi.Router) {
		r.Use(s.authn)
		r.Use(s.requireAdmin)
		s.adminRoutes(r)
	})

	// Operator MCP endpoint (Streamable HTTP, stateless): admin MCP tokens only, see mcp.go.
	// GET (SSE stream) is not offered: 405.
	r.Post(mcpPath, s.mcpEndpoint)

	r.NotFound(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": map[string]string{"code": "not_found", "message": "route not found"}})
	})
	r.MethodNotAllowed(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": map[string]string{"code": "method_not_allowed", "message": "method not allowed"}})
	})
	return r
}

// adminRoutes registers the platform admin API. It is mounted at /admin/v1 behind JWT authn and
// requireAdmin, and reused (behind MCP token auth and requireAdmin) by the MCP tools.
func (s *Server) adminRoutes(r chi.Router) {
	r.Get("/stats", s.h(s.adminStats))
	r.Get("/users", s.h(s.adminListUsers))
	r.Get("/users/{id}", s.h(s.adminGetUser))
	r.Patch("/users/{id}", s.h(s.adminPatchUser))
	r.Get("/vaults", s.h(s.adminListVaults))
	r.Get("/vaults/{id}", s.h(s.adminGetVault))
	r.Get("/payments", s.h(s.adminListPayments))
	r.Put("/platform", s.h(s.adminPutPlatform))

	r.Get("/providers", s.h(s.adminListProviders))
	r.Post("/providers", s.h(s.adminCreateProvider))
	r.Get("/providers/{id}", s.h(s.adminGetProvider))
	r.Patch("/providers/{id}", s.h(s.adminUpdateProvider))
	r.Delete("/providers/{id}", s.h(s.adminDeleteProvider))
	r.Post("/providers/{id}/approve", s.h(s.adminApproveProvider))
	r.Post("/providers/{id}/reject", s.h(s.adminRejectProvider))
	r.Post("/providers/{id}/suspend", s.h(s.adminSuspendProvider))
	r.Post("/providers/{id}/reinstate", s.h(s.adminReinstateProvider))
	r.Post("/providers/{id}/incidents/{iid}/annotate", s.h(s.adminAnnotateIncident))

	r.Get("/audit-log", s.h(s.adminAuditLog))
}

func (s *Server) healthz(w http.ResponseWriter, r *http.Request) error {
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()
	if err := s.db.Ping(ctx); err != nil {
		return apiErr(http.StatusServiceUnavailable, "db_unavailable", "database unavailable")
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	return nil
}

// requestLogger logs method, route pattern (never the raw query, which could hold secrets),
// status and duration. Request/response bodies are never logged.
func (s *Server) requestLogger(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		ww := middleware.NewWrapResponseWriter(w, r.ProtoMajor)
		next.ServeHTTP(ww, r)
		s.log.Info("http", "method", r.Method, "route", routePattern(r), "status", ww.Status(),
			"dur_ms", time.Since(start).Milliseconds(), "req_id", middleware.GetReqID(r.Context()))
	})
}

func (s *Server) recoverer(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if rec := recover(); rec != nil {
				if rec == http.ErrAbortHandler {
					panic(rec)
				}
				s.log.Error("panic", "route", routePattern(r))
				writeJSON(w, http.StatusInternalServerError, map[string]any{"error": map[string]string{"code": "internal", "message": "internal server error"}})
			}
		}()
		next.ServeHTTP(w, r)
	})
}

func (s *Server) clientIP(r *http.Request) string {
	if s.cfg.TrustProxyHeaders {
		if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
			return strings.TrimSpace(strings.Split(xff, ",")[0])
		}
		if xr := r.Header.Get("X-Real-IP"); xr != "" {
			return strings.TrimSpace(xr)
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// ---- authn -------------------------------------------------------------------------------

type ctxKey int

const (
	userKey ctxKey = iota + 1
	providerKey
	mcpTokenKey // id of the admin MCP token that authenticated the request (MCP endpoint only)
)

func (s *Server) authn(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := r.Header.Get("Authorization")
		tok, ok := strings.CutPrefix(h, "Bearer ")
		if !ok || tok == "" {
			s.writeError(w, r, apiErr(http.StatusUnauthorized, "unauthorized", "missing bearer token"))
			return
		}
		claims, err := s.jwt.Parse(tok)
		if err != nil {
			s.writeError(w, r, apiErr(http.StatusUnauthorized, "invalid_token", "invalid or expired access token"))
			return
		}
		u, err := getUser(r.Context(), s.db, "u.id = $1", claims.Subject)
		if err != nil || u.deleted() { // a deleted account's still-valid access token is dead too
			s.writeError(w, r, apiErr(http.StatusUnauthorized, "invalid_token", "invalid or expired access token"))
			return
		}
		if u.disabled {
			s.writeError(w, r, errForbidden("account_disabled", "account is disabled"))
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), userKey, u)))
	})
}

func (s *Server) requireAdmin(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if currentUser(r).Role != "admin" { // role is read from the DB, not trusted from the token
			s.writeError(w, r, errForbidden("forbidden", "admin role required"))
			return
		}
		next.ServeHTTP(w, r)
	})
}

// requireProvider resolves the caller's own provider (from the DB, by owner) and stores its id in
// the context. Every /v1/provider handler filters by that id and nothing else: no handler takes a
// provider id from the request.
func (s *Server) requireProvider(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u := currentUser(r)
		if u.Provider == nil {
			s.writeError(w, r, errNotFound("provider")) // not a provider account
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), providerKey, u.Provider.ID)))
	})
}

func currentUser(r *http.Request) *User {
	u, _ := r.Context().Value(userKey).(*User)
	return u
}

// currentProviderID is the caller's own provider id (set by requireProvider).
func currentProviderID(r *http.Request) string {
	id, _ := r.Context().Value(providerKey).(string)
	return id
}
