package app

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// APIError is rendered as {"error":{"code","message"}} with Status.
type APIError struct {
	Status  int
	Code    string
	Message string
}

func (e *APIError) Error() string { return e.Code + ": " + e.Message }

func apiErr(status int, code, msg string) *APIError {
	return &APIError{Status: status, Code: code, Message: msg}
}

func errBadRequest(code, msg string) *APIError { return apiErr(http.StatusBadRequest, code, msg) }
func errValidation(msg string) *APIError {
	return apiErr(http.StatusUnprocessableEntity, "validation_failed", msg)
}
func errNotFound(what string) *APIError {
	return apiErr(http.StatusNotFound, "not_found", what+" not found")
}
func errConflict(code, msg string) *APIError  { return apiErr(http.StatusConflict, code, msg) }
func errForbidden(code, msg string) *APIError { return apiErr(http.StatusForbidden, code, msg) }

type handlerFunc func(w http.ResponseWriter, r *http.Request) error

func (s *Server) h(fn handlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if err := fn(w, r); err != nil {
			s.writeError(w, r, err)
		}
	}
}

func (s *Server) writeError(w http.ResponseWriter, r *http.Request, err error) {
	var ae *APIError
	if !errors.As(err, &ae) {
		if errors.Is(err, pgx.ErrNoRows) {
			ae = errNotFound("resource")
		} else {
			s.log.Error("internal error", "method", r.Method, "route", routePattern(r), "err", err)
			ae = apiErr(http.StatusInternalServerError, "internal", "internal server error")
		}
	}
	writeJSON(w, ae.Status, map[string]any{"error": map[string]string{"code": ae.Code, "message": ae.Message}})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func noContent(w http.ResponseWriter) error {
	w.WriteHeader(http.StatusNoContent)
	return nil
}

const maxJSONBody = 1 << 20

// decode reads a JSON body into v. Empty bodies decode to the zero value.
func decode(r *http.Request, v any) error {
	body, err := io.ReadAll(io.LimitReader(r.Body, maxJSONBody+1))
	if err != nil {
		return errBadRequest("invalid_body", "could not read body")
	}
	if len(body) > maxJSONBody {
		return apiErr(http.StatusRequestEntityTooLarge, "body_too_large", "request body too large")
	}
	if len(strings.TrimSpace(string(body))) == 0 {
		return nil
	}
	if err := json.Unmarshal(body, v); err != nil {
		return errBadRequest("invalid_json", "invalid JSON body: "+err.Error())
	}
	return nil
}

func pathUUID(r *http.Request, name string) (uuid.UUID, error) {
	id, err := uuid.Parse(chi.URLParam(r, name))
	if err != nil {
		return uuid.Nil, errNotFound(name)
	}
	return id, nil
}

func routePattern(r *http.Request) string {
	if rc := chi.RouteContext(r.Context()); rc != nil {
		if p := rc.RoutePattern(); p != "" {
			return p
		}
	}
	return r.URL.Path
}

func isUniqueViolation(err error, constraint string) bool {
	var pe *pgconn.PgError
	if errors.As(err, &pe) && pe.Code == "23505" {
		return constraint == "" || pe.ConstraintName == constraint
	}
	return false
}

// ---- pagination --------------------------------------------------------------------------

type page struct {
	limit int
	after *cursor
}

type cursor struct {
	T  time.Time `json:"t"`
	ID string    `json:"id"`
}

func parsePage(r *http.Request) (page, error) {
	p := page{limit: 50}
	if l := r.URL.Query().Get("limit"); l != "" {
		n, err := strconv.Atoi(l)
		if err != nil || n < 1 {
			return p, errBadRequest("invalid_limit", "limit must be a positive integer")
		}
		if n > 200 {
			n = 200
		}
		p.limit = n
	}
	if c := r.URL.Query().Get("cursor"); c != "" {
		raw, err := base64.RawURLEncoding.DecodeString(c)
		var cur cursor
		if err != nil || json.Unmarshal(raw, &cur) != nil {
			return p, errBadRequest("invalid_cursor", "invalid cursor")
		}
		if _, err := uuid.Parse(cur.ID); err != nil {
			return p, errBadRequest("invalid_cursor", "invalid cursor")
		}
		p.after = &cur
	}
	return p, nil
}

// where returns an SQL fragment "(col_t, col_id) < ($n, $n+1)" (desc) and appends args.
func (p page) where(tcol, idcol string, desc bool, args *[]any) string {
	if p.after == nil {
		return "TRUE"
	}
	op := ">"
	if desc {
		op = "<"
	}
	*args = append(*args, p.after.T, p.after.ID)
	return fmt.Sprintf("(%s, %s) %s ($%d, $%d::uuid)", tcol, idcol, op, len(*args)-1, len(*args))
}

func (p page) orderLimit(tcol, idcol string, desc bool) string {
	dir := "ASC"
	if desc {
		dir = "DESC"
	}
	return fmt.Sprintf(" ORDER BY %s %s, %s %s LIMIT %d", tcol, dir, idcol, dir, p.limit+1)
}

type listResp struct {
	Items      any     `json:"items"`
	NextCursor *string `json:"next_cursor"`
}

// paginate trims items to the page size and builds next_cursor from the last item.
func paginate[T any](items []T, p page, key func(T) (time.Time, string)) listResp {
	if items == nil {
		items = []T{}
	}
	var next *string
	if len(items) > p.limit {
		items = items[:p.limit]
		t, id := key(items[len(items)-1])
		raw, _ := json.Marshal(cursor{T: t, ID: id})
		s := base64.RawURLEncoding.EncodeToString(raw)
		next = &s
	}
	return listResp{Items: items, NextCursor: next}
}
