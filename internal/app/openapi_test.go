package app

import (
	"net/http"
	"os"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"

	"github.com/ZeroBunker/backend/internal/config"
	"github.com/ZeroBunker/backend/internal/payments"
)

// TestRoutesMatchOpenAPI keeps api/openapi.yaml in sync with the router.
func TestRoutesMatchOpenAPI(t *testing.T) {
	s := New(Deps{Config: &config.Config{JWTSecret: []byte("x")}, Card: payments.MockCard{}, Chain: &mockChain{}, Rate: payments.MockRate{CentsPerBTC: 1}})
	router := s.Router().(chi.Routes)
	routes := map[string]bool{}
	norm := regexp.MustCompile(`\{[a-z_]+\}`)
	err := chi.Walk(router, func(method, route string, _ http.Handler, _ ...func(http.Handler) http.Handler) error {
		route = strings.TrimSuffix(strings.ReplaceAll(route, "/*", ""), "/")
		routes[method+" "+norm.ReplaceAllString(route, "{}")] = true
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile("../../api/openapi.yaml")
	if err != nil {
		t.Fatal(err)
	}
	spec := map[string]bool{}
	path := ""
	pathRe := regexp.MustCompile(`^  (/[^:]*):\s*$`)
	methodRe := regexp.MustCompile(`^    (get|post|put|patch|delete):`)
	inPaths := false
	for _, line := range strings.Split(string(raw), "\n") {
		if strings.HasPrefix(line, "paths:") {
			inPaths = true
			continue
		}
		if inPaths && len(line) > 0 && line[0] != ' ' && line[0] != '#' {
			break
		}
		if m := pathRe.FindStringSubmatch(line); m != nil {
			path = norm.ReplaceAllString(m[1], "{}")
		} else if m := methodRe.FindStringSubmatch(line); m != nil && path != "" {
			spec[strings.ToUpper(m[1])+" "+path] = true
		}
	}
	if len(routes) < 60 || len(spec) < 60 {
		t.Fatalf("suspiciously few routes: router %d, spec %d", len(routes), len(spec))
	}
	t.Logf("%d routes match the spec", len(routes))
	var missing, extra []string
	for r := range routes {
		if !spec[r] {
			missing = append(missing, r)
		}
	}
	for r := range spec {
		if !routes[r] {
			extra = append(extra, r)
		}
	}
	sort.Strings(missing)
	sort.Strings(extra)
	if len(missing) > 0 || len(extra) > 0 {
		t.Fatalf("router/openapi mismatch\nnot in openapi: %v\nnot in router: %v", missing, extra)
	}
}
