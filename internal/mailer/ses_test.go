package mailer

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func testSES(t *testing.T, h http.HandlerFunc, cfg SESConfig) *SES {
	t.Helper()
	ts := httptest.NewServer(h)
	t.Cleanup(ts.Close)
	if cfg.Region == "" {
		cfg.Region = "eu-central-1"
	}
	if cfg.AccessKeyID == "" {
		cfg.AccessKeyID, cfg.SecretAccessKey = "AKIDEXAMPLE", "secret-placeholder"
	}
	if cfg.From == "" {
		cfg.From = "ZeroBunker <no-reply@zerobunker.example>"
	}
	s, err := NewSES(cfg)
	if err != nil {
		t.Fatal(err)
	}
	s.endpoint = ts.URL
	s.now = func() time.Time { return time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC) }
	s.backoff = time.Millisecond
	return s
}

var authRe = regexp.MustCompile(`^AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20261221/eu-central-1/ses/aws4_request, SignedHeaders=([a-z0-9;-]+), Signature=[0-9a-f]{64}$`)

func TestSESSendRequest(t *testing.T) {
	var got struct {
		path, auth, date, token, ctype string
		body                           map[string]any
	}
	s := testSES(t, func(w http.ResponseWriter, r *http.Request) {
		got.path, got.auth, got.date = r.Method+" "+r.URL.Path, r.Header.Get("Authorization"), r.Header.Get("X-Amz-Date")
		got.token, got.ctype = r.Header.Get("X-Amz-Security-Token"), r.Header.Get("Content-Type")
		b, _ := io.ReadAll(r.Body)
		if err := json.Unmarshal(b, &got.body); err != nil {
			t.Errorf("body: %v", err)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"MessageId":"0100-abc"}`))
	}, SESConfig{SessionToken: "token-placeholder", ConfigurationSet: "zb-transactional"})

	if err := s.Send(context.Background(), PasswordReset("user@example.com", "ro", "123456")); err != nil {
		t.Fatal(err)
	}
	if got.path != "POST /v2/email/outbound-emails" {
		t.Fatalf("path %q", got.path)
	}
	m := authRe.FindStringSubmatch(got.auth)
	if m == nil || m[1] != "content-type;host;x-amz-date;x-amz-security-token" {
		t.Fatalf("authorization %q", got.auth)
	}
	if got.date != "20261221T100000Z" || got.token != "token-placeholder" || got.ctype != "application/json" {
		t.Fatalf("headers: date=%q token=%q ctype=%q", got.date, got.token, got.ctype)
	}
	if f := got.body["FromEmailAddress"]; f != `"ZeroBunker" <no-reply@zerobunker.example>` {
		t.Fatalf("FromEmailAddress %q", f)
	}
	delete(got.body, "FromEmailAddress")
	b, _ := json.Marshal(got.body)
	want := `{"ConfigurationSetName":"zb-transactional",` +
		`"Content":{"Simple":{"Body":{"Text":{"Charset":"UTF-8","Data":"Codul pentru resetarea parolei este: 123456\n\nExpiră într-o oră. Dacă nu ai cerut resetarea, ignoră acest mesaj.\n"}},` +
		`"Subject":{"Charset":"UTF-8","Data":"ZeroBunker: resetarea parolei"}}},` +
		`"Destination":{"ToAddresses":["user@example.com"]}}`
	if string(b) != want {
		t.Fatalf("body\n got %s\nwant %s", b, want)
	}
}

func TestSESNoSessionTokenNoConfigSet(t *testing.T) {
	var auth string
	var raw []byte
	s := testSES(t, func(w http.ResponseWriter, r *http.Request) {
		auth = r.Header.Get("Authorization")
		raw, _ = io.ReadAll(r.Body)
	}, SESConfig{})
	if err := s.Send(context.Background(), VerifyEmail("user@example.com", "en", "654321")); err != nil {
		t.Fatal(err)
	}
	if m := authRe.FindStringSubmatch(auth); m == nil || m[1] != "content-type;host;x-amz-date" {
		t.Fatalf("authorization %q", auth)
	}
	if strings.Contains(string(raw), "ConfigurationSetName") {
		t.Fatalf("unexpected configuration set: %s", raw)
	}
}

func TestSESError400(t *testing.T) {
	var calls atomic.Int32
	s := testSES(t, func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Amzn-ErrorType", "MessageRejected:http://internal.amazon.com/coral/com.amazonaws.sesv2/")
		w.WriteHeader(400)
		_, _ = w.Write([]byte(`{"message":"Email address is not verified. The following identities failed the check in region EU-CENTRAL-1: no-reply@zerobunker.example, user@example.com"}`))
	}, SESConfig{})
	err := s.Send(context.Background(), PasswordReset("user@example.com", "en", "123456"))
	var se *SESError
	if err == nil || !asSESError(err, &se) {
		t.Fatalf("err %v", err)
	}
	if se.Status != 400 || se.Type != "MessageRejected" || !strings.Contains(se.Message, "not verified") {
		t.Fatalf("%+v", se)
	}
	for _, leak := range []string{"user@example.com", "no-reply@", "123456", "secret-placeholder", "AKIDEXAMPLE"} {
		if strings.Contains(err.Error(), leak) {
			t.Fatalf("error leaks %q: %v", leak, err)
		}
	}
	if calls.Load() != 1 {
		t.Fatalf("4xx retried: %d calls", calls.Load())
	}
}

func TestSESErrorTypeFromBody(t *testing.T) {
	se := parseSESError(400, http.Header{}, []byte(`{"__type":"com.amazonaws.sesv2#BadRequestException","Message":"bad\nthing"}`))
	if se.Type != "BadRequestException" || se.Message != "bad thing" {
		t.Fatalf("%+v", se)
	}
}

func TestSESRetriesThrottlingBounded(t *testing.T) {
	var calls atomic.Int32
	s := testSES(t, func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.Header().Set("X-Amzn-ErrorType", "TooManyRequestsException")
		w.WriteHeader(429)
		_, _ = w.Write([]byte(`{"message":"Maximum sending rate exceeded."}`))
	}, SESConfig{})
	if err := s.Send(context.Background(), VerifyEmail("user@example.com", "en", "1")); err == nil || !strings.Contains(err.Error(), "TooManyRequestsException") {
		t.Fatalf("err %v", err)
	}
	if calls.Load() != 1+sesMaxRetries {
		t.Fatalf("calls %d", calls.Load())
	}

	calls.Store(0)
	s2 := testSES(t, func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			w.WriteHeader(503)
			return
		}
		_, _ = w.Write([]byte(`{"MessageId":"x"}`))
	}, SESConfig{})
	if err := s2.Send(context.Background(), VerifyEmail("user@example.com", "en", "1")); err != nil || calls.Load() != 2 {
		t.Fatalf("err %v calls %d", err, calls.Load())
	}
}

func TestNewSESValidation(t *testing.T) {
	ok := SESConfig{Region: "eu-central-1", AccessKeyID: "a", SecretAccessKey: "b", From: "no-reply@zerobunker.example"}
	if _, err := NewSES(ok); err != nil {
		t.Fatal(err)
	}
	for name, mut := range map[string]func(*SESConfig){
		"region":   func(c *SESConfig) { c.Region = "Frankfurt" },
		"key":      func(c *SESConfig) { c.AccessKeyID = "" },
		"secret":   func(c *SESConfig) { c.SecretAccessKey = "" },
		"from":     func(c *SESConfig) { c.From = "not an address" },
		"no-from":  func(c *SESConfig) { c.From = "" },
		"region-2": func(c *SESConfig) { c.Region = "eu-central" },
	} {
		c := ok
		mut(&c)
		if _, err := NewSES(c); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	for _, r := range []string{"us-east-1", "eu-central-1", "us-gov-west-1", "ap-southeast-2", "eu-south-2"} {
		if !ValidRegion(r) {
			t.Errorf("%s rejected", r)
		}
	}
}

func asSESError(err error, se **SESError) bool {
	e, ok := err.(*SESError)
	if ok {
		*se = e
	}
	return ok
}
