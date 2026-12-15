package app

import (
	"net/http"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/ZeroBunker/backend/internal/state"
)

func (s *Server) providerPaymentView(p *Payment) ProviderPayment {
	return ProviderPayment{Payment: p, ReviewedAt: p.reviewedAt, ReviewNote: p.reviewNote}
}

// GET /provider/payments?status=&method=&purpose=  (the caller's provider only)
func (s *Server) providerListPayments(w http.ResponseWriter, r *http.Request) error {
	p, err := parsePage(r)
	if err != nil {
		return err
	}
	args := []any{currentProviderID(r)}
	conds := []string{"p.provider_id = $1"}
	for _, f := range []string{"status", "method", "purpose"} {
		if v := r.URL.Query().Get(f); v != "" {
			args = append(args, v)
			conds = append(conds, "p."+f+" = $"+itoa(len(args)))
		}
	}
	rows, err := s.db.Query(r.Context(), paymentSelect+`WHERE `+strings.Join(conds, " AND ")+` AND `+p.where("p.created_at", "p.id", true, &args)+
		p.orderLimit("p.created_at", "p.id", true), args...)
	if err != nil {
		return err
	}
	items, err := s.scanPayments(r.Context(), s.db, rows)
	if err != nil {
		return err
	}
	out := make([]ProviderPayment, len(items))
	for i, x := range items {
		out[i] = s.providerPaymentView(x)
	}
	writeJSON(w, http.StatusOK, paginate(out, p, func(x ProviderPayment) (time.Time, string) { return x.CreatedAt, x.ID }))
	return nil
}

func (s *Server) providerPayment(r *http.Request, q querier) (*Payment, error) {
	id, err := pathUUID(r, "id")
	if err != nil {
		return nil, errNotFound("payment")
	}
	return s.getPaymentRow(r.Context(), q, `p.id = $1 AND p.provider_id = $2`, id, currentProviderID(r))
}

func (s *Server) providerGetPayment(w http.ResponseWriter, r *http.Request) error {
	p, err := s.providerPayment(r, s.db)
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, s.providerPaymentView(p))
	return nil
}

func noteInput(r *http.Request, required bool) (*string, error) {
	var in struct {
		Note string `json:"note"`
	}
	if err := decode(r, &in); err != nil {
		return nil, err
	}
	in.Note = strings.TrimSpace(in.Note)
	if len(in.Note) > 2000 || (required && in.Note == "") {
		if required {
			return nil, errValidation("note is required (1-2000 characters)")
		}
		return nil, errValidation("note must be at most 2000 characters")
	}
	if in.Note == "" {
		return nil, nil
	}
	return &in.Note, nil
}

// POST /provider/payments/{id}/accept {note?}: a needs_review Bitcoin payment is accepted as paid
// (its effect applies if it still can). Idempotent through markPaidTx.
func (s *Server) providerAcceptPayment(w http.ResponseWriter, r *http.Request) error {
	note, err := noteInput(r, false)
	if err != nil {
		return err
	}
	var after afterCommit
	err = s.inTx(r.Context(), func(tx pgx.Tx) error {
		p, err := s.providerPayment(r, tx)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(r.Context(), `SELECT 1 FROM payments WHERE id = $1 FOR UPDATE`, p.ID); err != nil {
			return err
		}
		var st string
		if err := tx.QueryRow(r.Context(), `SELECT status FROM payments WHERE id = $1`, p.ID).Scan(&st); err != nil {
			return err
		}
		if st != state.PaymentNeedsReview {
			return errConflict("invalid_state", "only payments in needs_review can be accepted (payment is "+st+")")
		}
		if after, err = s.markPaidTx(r.Context(), tx, p.ID, 0, ""); err != nil {
			return err
		}
		if _, err := tx.Exec(r.Context(), `UPDATE payments SET reviewed_at = now(), reviewed_by = $2, review_note = $3 WHERE id = $1`,
			p.ID, currentUser(r).ID, note); err != nil {
			return err
		}
		if _, err := tx.Exec(r.Context(), `UPDATE bitcoin_quotes SET status = 'reviewed' WHERE payment_id = $1 AND status IN ('seen','open','expired','superseded')`, p.ID); err != nil {
			return err
		}
		return s.auditP(r.Context(), tx, r, p.ProviderID, "payment.accept", "payment", p.ID, map[string]any{"amount_cents": p.AmountCents})
	})
	if err != nil {
		return err
	}
	after.run()
	return s.providerGetPayment(w, r)
}

// POST /provider/payments/{id}/reject {note?}: needs_review -> failed (the provider refunds
// whatever arrived, outside the platform).
func (s *Server) providerRejectPayment(w http.ResponseWriter, r *http.Request) error {
	note, err := noteInput(r, false)
	if err != nil {
		return err
	}
	err = s.inTx(r.Context(), func(tx pgx.Tx) error {
		p, err := s.providerPayment(r, tx)
		if err != nil {
			return err
		}
		ok, err := s.markUnpaidTx(r.Context(), tx, p.ID, state.PaymentFailed, state.PaymentNeedsReview)
		if err != nil {
			return err
		}
		if !ok {
			return errConflict("invalid_state", "only payments in needs_review can be rejected")
		}
		if _, err := tx.Exec(r.Context(), `UPDATE payments SET reviewed_at = now(), reviewed_by = $2, review_note = $3 WHERE id = $1`,
			p.ID, currentUser(r).ID, note); err != nil {
			return err
		}
		if _, err := tx.Exec(r.Context(), `UPDATE bitcoin_quotes SET status = 'reviewed' WHERE payment_id = $1 AND status IN ('seen','open','expired','superseded')`, p.ID); err != nil {
			return err
		}
		return s.auditP(r.Context(), tx, r, p.ProviderID, "payment.reject", "payment", p.ID, map[string]any{"amount_cents": p.AmountCents})
	})
	if err != nil {
		return err
	}
	return s.providerGetPayment(w, r)
}
