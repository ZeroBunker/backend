package mailer

import (
	"bytes"
	"context"
	"log/slog"
	"net/textproto"
	"strings"
	"testing"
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
