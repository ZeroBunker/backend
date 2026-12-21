// Package mailer sends transactional email via SMTP or Amazon SES, or logs it (dev).
package mailer

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"mime"
	"net"
	"net/mail"
	"net/smtp"
	"net/textproto"
	"strconv"
	"strings"
	"time"
)

type Message struct {
	Kind    string // template name ("verify_email", "restore_ready", ...): safe to log
	To      string
	Subject string
	Body    string // plain text
}

type Mailer interface {
	Send(ctx context.Context, m Message) error
}

// Log mailer: records that a mail was sent, by kind only. Recipient, subject (which can hold the
// vault name) and body (one-time codes) are only printed when LogBodies is set (dev convenience,
// opt-in, never in prod).
type Log struct {
	Logger    *slog.Logger
	LogBodies bool
}

func (l Log) Send(_ context.Context, m Message) error {
	if l.LogBodies {
		l.Logger.Info("mail (log mailer)", "to", m.To, "subject", m.Subject, "body", m.Body)
	} else {
		l.Logger.Info("mail (log mailer)", "kind", m.Kind)
	}
	return nil
}

type SMTP struct {
	Host, Username, Password, From string
	Port                           int
	StartTLS                       bool
}

func (s SMTP) Send(ctx context.Context, m Message) error {
	from, err := mail.ParseAddress(s.From)
	if err != nil {
		return fmt.Errorf("MAIL_FROM: %w", err)
	}
	if strings.ContainsAny(m.To, "\r\n") || strings.ContainsAny(m.Subject, "\r\n") {
		return fmt.Errorf("invalid header value")
	}
	addr := net.JoinHostPort(s.Host, strconv.Itoa(s.Port))
	d := net.Dialer{Timeout: 10 * time.Second}
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return err
	}
	c, err := smtp.NewClient(conn, s.Host)
	if err != nil {
		conn.Close()
		return err
	}
	defer c.Close()
	if s.StartTLS {
		if err := c.StartTLS(&tls.Config{ServerName: s.Host, MinVersion: tls.VersionTLS12}); err != nil {
			return err
		}
	}
	if s.Username != "" {
		if err := c.Auth(smtp.PlainAuth("", s.Username, s.Password, s.Host)); err != nil {
			return err
		}
	}
	if err := c.Mail(from.Address); err != nil {
		return err
	}
	if err := c.Rcpt(m.To); err != nil {
		return redactSMTP("rcpt", err)
	}
	w, err := c.Data()
	if err != nil {
		return redactSMTP("data", err)
	}
	msg := "From: " + from.String() + "\r\n" +
		"To: " + m.To + "\r\n" +
		"Subject: " + mimeHeader(m.Subject) + "\r\n" +
		"Date: " + time.Now().UTC().Format(time.RFC1123Z) + "\r\n" +
		"MIME-Version: 1.0\r\n" +
		"Content-Type: text/plain; charset=UTF-8\r\n" +
		"Content-Transfer-Encoding: 8bit\r\n\r\n" +
		strings.ReplaceAll(m.Body, "\n", "\r\n")
	if _, err := w.Write([]byte(msg)); err != nil {
		return redactSMTP("data", err)
	}
	if err := w.Close(); err != nil {
		return redactSMTP("data", err)
	}
	return redactSMTP("quit", c.Quit())
}

// redactSMTP drops the server's reply text, which often echoes the recipient address
// ("550 <user@example.com>: Recipient address rejected"), keeping only the status code.
// The error ends up in logs, which must not contain email addresses.
func redactSMTP(step string, err error) error {
	if err == nil {
		return nil
	}
	var te *textproto.Error
	if errors.As(err, &te) {
		return fmt.Errorf("smtp %s rejected: code %d", step, te.Code)
	}
	return fmt.Errorf("smtp %s: %w", step, err)
}

func mimeHeader(s string) string {
	for _, r := range s {
		if r > 127 {
			return mimeQ(s)
		}
	}
	return s
}

func mimeQ(s string) string {
	return mime.BEncoding.Encode("UTF-8", s)
}
