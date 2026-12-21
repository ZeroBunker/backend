package mailer

import (
	"bytes"
	"context"
	"log/slog"
	"net/textproto"
	"strings"
	"testing"
	"time"
)

func TestLogMailerOmitsRecipientAndSubject(t *testing.T) {
	var buf bytes.Buffer
	l := Log{Logger: slog.New(slog.NewTextHandler(&buf, nil))}
	m := VaultExpired("someone@example.com", "en", "Secret Vault Name")
	if err := l.Send(context.Background(), m); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	if strings.Contains(out, "someone@example.com") || strings.Contains(out, "Secret Vault Name") || !strings.Contains(out, "kind=vault_expired") {
		t.Fatalf("log line: %s", out)
	}
}

func TestRedactSMTPDropsReplyText(t *testing.T) {
	err := redactSMTP("rcpt", &textproto.Error{Code: 550, Msg: "<someone@example.com>: Recipient address rejected"})
	if err == nil || strings.Contains(err.Error(), "someone@example.com") || !strings.Contains(err.Error(), "550") {
		t.Fatalf("redacted: %v", err)
	}
	if redactSMTP("quit", nil) != nil {
		t.Fatal("nil error should stay nil")
	}
}

func TestPaymentTemplates(t *testing.T) {
	due := time.Date(2026, 12, 22, 10, 30, 0, 0, time.UTC)
	p := PaymentInfo{PaymentID: "pay-1", Purpose: "vault", Method: "card", AmountCents: 4000, Currency: "EUR",
		ProviderID: "prov-1", ProviderName: "Krakiun Tape", VaultID: "vault-1", EffectApplied: true}

	for _, loc := range []string{"ro", "en"} {
		a := PaymentAdmin("ops@example.com", loc, p, "customer@example.com", true)
		if a.Kind != "payment_admin" || a.To != "ops@example.com" || !strings.Contains(a.Subject, "40.00 EUR") {
			t.Fatalf("%s admin: %+v", loc, a)
		}
		for _, want := range []string{"40.00 EUR", "pay-1", "vault-1", "Krakiun Tape", "prov-1", "customer@example.com", "card"} {
			if !strings.Contains(a.Body, want) {
				t.Errorf("%s admin body lacks %q:\n%s", loc, want, a.Body)
			}
		}
		pr := PaymentProvider("owner@example.com", loc, p)
		if pr.Kind != "payment_provider" || pr.To != "owner@example.com" || !strings.Contains(pr.Subject, "40.00 EUR") {
			t.Fatalf("%s provider: %+v", loc, pr)
		}
		for _, want := range []string{"40.00 EUR", "pay-1", "Krakiun Tape", "card"} {
			if !strings.Contains(pr.Body, want) {
				t.Errorf("%s provider body lacks %q:\n%s", loc, want, pr.Body)
			}
		}
		if strings.Contains(pr.Body, "customer@example.com") || strings.Contains(pr.Subject, "customer@example.com") {
			t.Errorf("%s provider mail leaks the customer", loc)
		}
	}
	ro := PaymentAdmin("a@example.com", "ro", p, "c@example.com", true)
	en := PaymentAdmin("a@example.com", "en", p, "c@example.com", false)
	if !strings.Contains(ro.Subject, "Plată nouă") || !strings.Contains(ro.Body, "Client nou (prima plată): da") {
		t.Errorf("ro admin: %s\n%s", ro.Subject, ro.Body)
	}
	if !strings.Contains(en.Subject, "New payment") || !strings.Contains(en.Body, "New customer (first payment): no") {
		t.Errorf("en admin: %s\n%s", en.Subject, en.Body)
	}
	if s := PaymentProvider("o@example.com", "ro", p).Subject; !strings.Contains(s, "Ai primit o plată") {
		t.Errorf("ro provider subject %q", s)
	}
	if s := PaymentProvider("o@example.com", "fr", p).Subject; !strings.Contains(s, "Ai primit o plată") {
		t.Errorf("unknown locale falls back to ro: %q", s)
	}

	// Restore: the job id and due time; manual accept after review; refund note when not applied.
	r := p
	r.Purpose, r.Method, r.VaultID, r.RestoreID, r.RestoreSpeed, r.RestoreDueAt = "restore", "bitcoin", "", "rest-1", "h24", &due
	r.AcceptedAfterReview, r.ReviewReason = true, "underpaid"
	body := PaymentProvider("o@example.com", "en", r).Body
	for _, want := range []string{"restore job (ID rest-1)", "2026-12-22 10:30 UTC", "Bitcoin", "Accepted manually", "less than the quote", "24 hours"} {
		if !strings.Contains(body, want) {
			t.Errorf("restore provider body lacks %q:\n%s", want, body)
		}
	}
	x := p
	x.EffectApplied = false
	if b := PaymentProvider("o@example.com", "en", x).Body; !strings.Contains(b, "refund") {
		t.Errorf("not applied: %s", b)
	}
	if b := PaymentAdmin("a@example.com", "ro", x, "c@example.com", false).Body; !strings.Contains(b, "rambursez") {
		t.Errorf("not applied (admin ro): %s", b)
	}
	if b := PaymentProvider("o@example.com", "en", func() PaymentInfo { e := p; e.Purpose = "staging_extend"; return e }()).Body; !strings.Contains(b, "nothing to do") {
		t.Errorf("extension: %s", b)
	}
	if FormatAmount(50, "EUR") != "0.50 EUR" || FormatAmount(123456, "EUR") != "1234.56 EUR" {
		t.Error("FormatAmount")
	}
}

func TestProviderAccountCreatedTemplate(t *testing.T) {
	ro := ProviderAccountCreated("o@example.com", "ro", "Banda Nouă", "123456", 7)
	if ro.Subject != "Contul tău de furnizor ZeroBunker a fost creat" || !strings.Contains(ro.Body, "123456") ||
		!strings.Contains(ro.Body, "Am uitat parola") || !strings.Contains(ro.Body, "Banda Nouă") || !strings.Contains(ro.Body, "7 zile") {
		t.Fatalf("ro: %+v", ro)
	}
	en := ProviderAccountCreated("o@example.com", "en", "", "654321", 7)
	if !strings.Contains(en.Subject, "provider account was created") || !strings.Contains(en.Body, "654321") || !strings.Contains(en.Body, "Forgot password") {
		t.Fatalf("en: %+v", en)
	}
	existing := ProviderAccountCreated("o@example.com", "ro", "Banda", "", 7)
	if strings.Contains(existing.Body, "Am uitat parola") || !strings.Contains(existing.Body, "Banda") || !strings.Contains(existing.Subject, "adăugat contului") {
		t.Fatalf("existing account: %+v", existing)
	}
}
