// Package payments abstracts the two payment methods of v2. The platform never holds money: card
// payments are Stripe Checkout Sessions created with the PROVIDER's own restricted key, Bitcoin
// payments go to the provider's own wallet. Confirmation (marking a payment paid and applying its
// effects) lives in the app package.
package payments

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/stripe/stripe-go/v87"

	"github.com/ZeroBunker/backend/internal/secrets"
)

type Checkout struct {
	PaymentID   string
	Purpose     string // "vault", "staging_extend", "restore"
	VaultID     string // internal vault UUID, for reconciliation
	CopyID      string // internal vault copy UUID
	AmountCents int64
	Currency    string // "EUR"
	Description string // generic, never customer-chosen text such as the vault name
	ExpiresAt   time.Time
}

// SessionState is what retrieving a checkout tells us.
type SessionState struct {
	Paid        bool  // payment_status = paid
	Expired     bool  // the session expired or was closed without payment
	AmountTotal int64 // cents
	Currency    string
	PaymentRef  string // client_reference_id, must equal our payment id
}

// CardGateway creates and inspects card checkouts with a provider's key.
type CardGateway interface {
	Name() string
	// CheckKey calls a harmless read endpoint to prove the key works.
	CheckKey(ctx context.Context, key secrets.Secret) error
	CreateCheckout(ctx context.Context, key secrets.Secret, c Checkout) (ref, url string, err error)
	Retrieve(ctx context.Context, key secrets.Secret, ref string) (SessionState, error)
	Expire(ctx context.Context, key secrets.Secret, ref string) error
}

// ValidStripeKeyFormat: providers paste a RESTRICTED key (rk_live_… or rk_test_…).
func ValidStripeKeyFormat(k secrets.Secret) bool {
	v := k.Reveal()
	return (strings.HasPrefix(v, "rk_live_") || strings.HasPrefix(v, "rk_test_")) && len(v) >= 20 && len(v) <= 255 &&
		!strings.ContainsAny(v, " \t\r\n")
}

// MockCard is the dev gateway: the checkout URL is the API's own /v1/dev/pay/{id} page, where
// "Pay" confirms the payment directly. Keys containing "invalid" fail the check (tests).
type MockCard struct{ BaseURL string }

func (MockCard) Name() string { return "mock" }
func (MockCard) CheckKey(_ context.Context, key secrets.Secret) error {
	if strings.Contains(key.Reveal(), "invalid") {
		return errors.New("Invalid API Key provided (mock)")
	}
	return nil
}
func (m MockCard) CreateCheckout(_ context.Context, _ secrets.Secret, c Checkout) (string, string, error) {
	return "mock_" + c.PaymentID, strings.TrimRight(m.BaseURL, "/") + "/v1/dev/pay/" + c.PaymentID, nil
}
func (MockCard) Retrieve(context.Context, secrets.Secret, string) (SessionState, error) {
	return SessionState{}, nil // never paid by retrieval: the dev page confirms directly
}
func (MockCard) Expire(context.Context, secrets.Secret, string) error { return nil }

// Stripe uses Checkout Sessions with ad-hoc price_data, authenticated with the provider's key.
type Stripe struct {
	SuccessURL string
	CancelURL  string
	// Backend overrides the API backend (tests); nil = Stripe's API.
	Backends *stripe.Backends
}

func (s *Stripe) Name() string { return "stripe" }

func (s *Stripe) client(key secrets.Secret) *stripe.Client {
	if s.Backends != nil {
		return stripe.NewClient(key.Reveal(), stripe.WithBackends(s.Backends))
	}
	return stripe.NewClient(key.Reveal())
}

// CheckKey lists at most one checkout session: needs only the "Checkout Sessions: read" permission
// the provider's restricted key must have anyway.
func (s *Stripe) CheckKey(ctx context.Context, key secrets.Secret) error {
	params := &stripe.CheckoutSessionListParams{}
	params.Limit = stripe.Int64(1)
	l := s.client(key).V1CheckoutSessions.List(ctx, params)
	_ = l.Data()
	return cleanStripeErr(l.Err())
}

func (s *Stripe) CreateCheckout(ctx context.Context, key secrets.Secret, c Checkout) (string, string, error) {
	if c.AmountCents < 50 {
		return "", "", errors.New("amount below Stripe minimum")
	}
	exp := c.ExpiresAt
	if min := time.Now().Add(31 * time.Minute); exp.Before(min) { // Stripe requires >= 30 min
		exp = min
	}
	params := &stripe.CheckoutSessionCreateParams{
		Mode:              stripe.String(string(stripe.CheckoutSessionModePayment)),
		ClientReferenceID: stripe.String(c.PaymentID),
		SuccessURL:        stripe.String(s.SuccessURL),
		CancelURL:         stripe.String(s.CancelURL),
		ExpiresAt:         stripe.Int64(exp.Unix()),
		Metadata:          checkoutMetadata(c),
		PaymentIntentData: &stripe.CheckoutSessionCreatePaymentIntentDataParams{
			Description: stripe.String(c.Description),
			Metadata:    checkoutMetadata(c),
		},
		LineItems: []*stripe.CheckoutSessionCreateLineItemParams{{
			Quantity: stripe.Int64(1),
			PriceData: &stripe.CheckoutSessionCreateLineItemPriceDataParams{
				Currency:   stripe.String(strings.ToLower(c.Currency)),
				UnitAmount: stripe.Int64(c.AmountCents),
				ProductData: &stripe.CheckoutSessionCreateLineItemPriceDataProductDataParams{
					Name: stripe.String(c.Description),
				},
			},
		}},
	}
	params.SetIdempotencyKey("checkout-" + c.PaymentID + "-" + exp.Format("20060102150405"))
	sess, err := s.client(key).V1CheckoutSessions.Create(ctx, params)
	if err != nil {
		return "", "", cleanStripeErr(err)
	}
	return sess.ID, sess.URL, nil
}

func (s *Stripe) Retrieve(ctx context.Context, key secrets.Secret, ref string) (SessionState, error) {
	sess, err := s.client(key).V1CheckoutSessions.Retrieve(ctx, ref, nil)
	if err != nil {
		return SessionState{}, cleanStripeErr(err)
	}
	return SessionState{
		Paid:        sess.PaymentStatus == stripe.CheckoutSessionPaymentStatusPaid,
		Expired:     sess.Status == stripe.CheckoutSessionStatusExpired,
		AmountTotal: sess.AmountTotal,
		Currency:    string(sess.Currency),
		PaymentRef:  sess.ClientReferenceID,
	}, nil
}

func (s *Stripe) Expire(ctx context.Context, key secrets.Secret, ref string) error {
	_, err := s.client(key).V1CheckoutSessions.Expire(ctx, ref, &stripe.CheckoutSessionExpireParams{})
	return cleanStripeErr(err)
}

// cleanStripeErr keeps Stripe's message (it never contains the full key; for an invalid key it
// shows at most a masked fragment) and drops request details.
func cleanStripeErr(err error) error {
	if err == nil {
		return nil
	}
	var se *stripe.Error
	if errors.As(err, &se) {
		msg := se.Msg
		if msg == "" {
			msg = string(se.Code)
		}
		return errors.New("stripe: " + msg)
	}
	return errors.New("stripe: request failed")
}

// checkoutMetadata holds only internal identifiers (UUIDs) and the purpose.
func checkoutMetadata(c Checkout) map[string]string {
	m := map[string]string{"payment_id": c.PaymentID}
	if c.Purpose != "" {
		m["purpose"] = c.Purpose
	}
	if c.VaultID != "" {
		m["vault_id"] = c.VaultID
	}
	if c.CopyID != "" {
		m["vault_copy_id"] = c.CopyID
	}
	return m
}
