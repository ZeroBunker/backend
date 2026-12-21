package mailer

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/mail"
	"regexp"
	"strings"
	"time"
)

// SESConfig configures the Amazon SES (API v2) mailer.
type SESConfig struct {
	Region           string // e.g. eu-central-1
	AccessKeyID      string
	SecretAccessKey  string
	SessionToken     string // optional (temporary credentials)
	From             string // "Name <addr>" or "addr"; the domain must be a verified SES identity
	ConfigurationSet string // optional SES configuration set name
}

// SES sends mail through the SES v2 SendEmail API (POST /v2/email/outbound-emails), signed with
// SigV4. Only the error type, HTTP status and a redacted error message are ever returned; never
// credentials, recipients or bodies.
type SES struct {
	cfg      SESConfig
	from     string // RFC 5322 formatted (display name MIME-encoded if needed)
	endpoint string // https://email.{region}.amazonaws.com; overridden in tests
	client   *http.Client
	now      func() time.Time
	backoff  time.Duration
}

const (
	sesTimeout    = 15 * time.Second
	sesMaxRetries = 2 // on 5xx / throttling only: at most 3 attempts
)

var regionRe = regexp.MustCompile(`^[a-z]{2}(-[a-z]+)+-\d{1,2}$`)

// ValidRegion reports whether s looks like an AWS region name (eu-central-1, us-gov-west-1, ...).
func ValidRegion(s string) bool { return regionRe.MatchString(s) }

func NewSES(c SESConfig) (*SES, error) {
	if !ValidRegion(c.Region) {
		return nil, fmt.Errorf("invalid AWS region %q", c.Region)
	}
	if c.AccessKeyID == "" || c.SecretAccessKey == "" {
		return nil, errors.New("SES needs an access key id and a secret access key")
	}
	from, err := mail.ParseAddress(c.From)
	if err != nil {
		return nil, fmt.Errorf("MAIL_FROM: %w", err)
	}
	return &SES{
		cfg:      c,
		from:     from.String(),
		endpoint: "https://email." + c.Region + ".amazonaws.com",
		client:   &http.Client{Timeout: sesTimeout},
		now:      time.Now,
		backoff:  500 * time.Millisecond,
	}, nil
}

type sesContent struct {
	Data    string `json:"Data"`
	Charset string `json:"Charset"`
}

type sesSendEmail struct {
	FromEmailAddress string `json:"FromEmailAddress"`
	Destination      struct {
		ToAddresses []string `json:"ToAddresses"`
	} `json:"Destination"`
	Content struct {
		Simple struct {
			Subject sesContent `json:"Subject"`
			Body    struct {
				Text *sesContent `json:"Text,omitempty"` // templates are plain text only (no Html part)
			} `json:"Body"`
		} `json:"Simple"`
	} `json:"Content"`
	ConfigurationSetName string `json:"ConfigurationSetName,omitempty"`
}

// SESError is a non-2xx answer from SES.
type SESError struct {
	Status  int
	Type    string // e.g. MessageRejected, TooManyRequestsException
	Message string // redacted: email addresses replaced
}

func (e *SESError) Error() string {
	t := e.Type
	if t == "" {
		t = "unknown"
	}
	if e.Message == "" {
		return fmt.Sprintf("ses %s (http %d)", t, e.Status)
	}
	return fmt.Sprintf("ses %s (http %d): %s", t, e.Status, e.Message)
}

func (e *SESError) retryable() bool {
	return e.Status >= 500 || e.Status == http.StatusTooManyRequests ||
		e.Type == "TooManyRequestsException" || e.Type == "ThrottlingException"
}

func (s *SES) Send(ctx context.Context, m Message) error {
	if strings.ContainsAny(m.To, "\r\n") || strings.ContainsAny(m.Subject, "\r\n") {
		return fmt.Errorf("invalid header value")
	}
	if _, err := mail.ParseAddress(m.To); err != nil {
		return errors.New("ses: invalid recipient address")
	}
	var in sesSendEmail
	in.FromEmailAddress = s.from
	in.Destination.ToAddresses = []string{m.To}
	in.Content.Simple.Subject = sesContent{Data: m.Subject, Charset: "UTF-8"}
	in.Content.Simple.Body.Text = &sesContent{Data: m.Body, Charset: "UTF-8"}
	in.ConfigurationSetName = s.cfg.ConfigurationSet
	payload, err := json.Marshal(in)
	if err != nil {
		return err
	}
	for attempt := 0; ; attempt++ {
		err = s.post(ctx, payload)
		var se *SESError
		if err == nil || attempt >= sesMaxRetries || !errors.As(err, &se) || !se.retryable() {
			return err
		}
		select {
		case <-ctx.Done():
			return err
		case <-time.After(s.backoff << attempt):
		}
	}
}

func (s *SES) post(ctx context.Context, payload []byte) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.endpoint+"/v2/email/outbound-emails", bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	signV4(req, payload, awsCredentials{AccessKeyID: s.cfg.AccessKeyID, SecretAccessKey: s.cfg.SecretAccessKey,
		SessionToken: s.cfg.SessionToken}, s.cfg.Region, "ses", s.now())
	res, err := s.client.Do(req)
	if err != nil {
		return fmt.Errorf("ses request: %w", err) // the URL in it is the public SES endpoint
	}
	defer res.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(res.Body, 64<<10))
	if res.StatusCode/100 == 2 {
		return nil
	}
	return parseSESError(res.StatusCode, res.Header, body)
}

var emailRe = regexp.MustCompile(`[^\s<>,;:"'()\[\]]+@[^\s<>,;:"'()\[\]]+`)

func parseSESError(status int, h http.Header, body []byte) *SESError {
	var b struct {
		Type     string `json:"__type"`
		Code     string `json:"code"`
		Message  string `json:"message"`
		MessageU string `json:"Message"`
	}
	_ = json.Unmarshal(body, &b)
	typ := h.Get("X-Amzn-Errortype")
	if typ == "" {
		typ = b.Type
	}
	if typ == "" {
		typ = b.Code
	}
	// "MessageRejected:http://internal.amazon.com/coral/..." or "com.amazonaws...#MessageRejected"
	typ, _, _ = strings.Cut(typ, ":")
	if i := strings.LastIndexByte(typ, '#'); i >= 0 {
		typ = typ[i+1:]
	}
	msg := b.Message
	if msg == "" {
		msg = b.MessageU
	}
	// SES messages can quote the sender and recipients ("identities failed the check: a@b, c@d").
	msg = emailRe.ReplaceAllString(msg, "<address>")
	if r := []rune(msg); len(r) > 300 {
		msg = string(r[:300]) + "..."
	}
	msg = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, msg)
	return &SESError{Status: status, Type: sanitizeToken(typ), Message: msg}
}

// sanitizeToken keeps an error type to a short identifier.
func sanitizeToken(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r == '_' || r == '.' || r == '-' || ('a' <= r && r <= 'z') || ('A' <= r && r <= 'Z') || ('0' <= r && r <= '9') {
			b.WriteRune(r)
		}
		if b.Len() >= 64 {
			break
		}
	}
	return b.String()
}
