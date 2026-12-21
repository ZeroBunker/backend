package config

import (
	"strings"
	"testing"
)

func TestMailerConfig(t *testing.T) {
	base := map[string]string{"APP_ENV": "dev", "MAILER": "ses", "MAIL_FROM": "", "SMTP_FROM": "",
		"AWS_REGION": "eu-central-1", "AWS_ACCESS_KEY_ID": "AKIDPLACEHOLDER", "AWS_SECRET_ACCESS_KEY": "secret-placeholder",
		"AWS_SESSION_TOKEN": "", "SES_CONFIGURATION_SET": ""}
	load := func(over map[string]string) (*Config, error) {
		for k, v := range base {
			t.Setenv(k, v)
		}
		for k, v := range over {
			t.Setenv(k, v)
		}
		return Load()
	}

	c, err := load(map[string]string{"MAIL_FROM": "ZeroBunker <no-reply@zerobunker.eu>", "SES_CONFIGURATION_SET": "zb-tx"})
	if err != nil {
		t.Fatal(err)
	}
	if c.MailerKind != "ses" || c.MailFrom != "ZeroBunker <no-reply@zerobunker.eu>" || c.AWSRegion != "eu-central-1" || c.SESConfigurationSet != "zb-tx" {
		t.Fatalf("%+v", c)
	}
	// SMTP_FROM still works when MAIL_FROM is unset; MAIL_FROM wins when both are set.
	if c, err = load(map[string]string{"SMTP_FROM": "legacy@zerobunker.eu"}); err != nil || c.MailFrom != "legacy@zerobunker.eu" {
		t.Fatalf("legacy SMTP_FROM: %v %q", err, c.MailFrom)
	}
	if c, err = load(map[string]string{"SMTP_FROM": "legacy@zerobunker.eu", "MAIL_FROM": "new@zerobunker.eu"}); err != nil || c.MailFrom != "new@zerobunker.eu" {
		t.Fatalf("MAIL_FROM precedence: %v", err)
	}

	for name, tc := range map[string]struct {
		over map[string]string
		want string
	}{
		"no region":   {map[string]string{"AWS_REGION": ""}, "AWS_REGION"},
		"bad region":  {map[string]string{"AWS_REGION": "Frankfurt"}, "AWS_REGION"},
		"no key":      {map[string]string{"AWS_ACCESS_KEY_ID": ""}, "AWS_ACCESS_KEY_ID"},
		"no secret":   {map[string]string{"AWS_SECRET_ACCESS_KEY": ""}, "AWS_SECRET_ACCESS_KEY"},
		"bad from":    {map[string]string{"MAIL_FROM": "ZeroBunker no-reply"}, "MAIL_FROM"},
		"bad smtp":    {map[string]string{"MAILER": "smtp", "SMTP_FROM": "not an address"}, "MAIL_FROM"},
		"bad mailer":  {map[string]string{"MAILER": "sendgrid"}, "smtp, log or ses"},
		"bad cfg set": {map[string]string{"SES_CONFIGURATION_SET": "a b"}, "SES_CONFIGURATION_SET"},
	} {
		if _, err := load(tc.over); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: err %v, want mention of %s", name, err, tc.want)
		}
	}
	// The log mailer needs no AWS settings and does not validate the sender.
	if _, err := load(map[string]string{"MAILER": "log", "AWS_REGION": "", "AWS_ACCESS_KEY_ID": "", "MAIL_FROM": "whatever"}); err != nil {
		t.Fatal(err)
	}
}

func TestPaymentNotifyConfig(t *testing.T) {
	t.Setenv("APP_ENV", "dev")
	t.Setenv("MAILER", "log")
	t.Setenv("NOTIFY_PAYMENTS", "")
	t.Setenv("ADMIN_NOTIFY_EMAILS", "")
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if !c.NotifyPayments || len(c.AdminNotifyEmails) != 0 {
		t.Fatalf("defaults: %v %v", c.NotifyPayments, c.AdminNotifyEmails)
	}
	t.Setenv("NOTIFY_PAYMENTS", "false")
	t.Setenv("ADMIN_NOTIFY_EMAILS", " Ops@Example.com, finance@example.com ,ops@example.com,")
	if c, err = Load(); err != nil {
		t.Fatal(err)
	}
	if c.NotifyPayments || strings.Join(c.AdminNotifyEmails, ",") != "ops@example.com,finance@example.com" {
		t.Fatalf("parsed: %v %v", c.NotifyPayments, c.AdminNotifyEmails)
	}
	for _, bad := range []string{"not-an-address", "Ops <ops@example.com>", "a@example.com;b@example.com"} {
		t.Setenv("ADMIN_NOTIFY_EMAILS", bad)
		if _, err := Load(); err == nil || !strings.Contains(err.Error(), "ADMIN_NOTIFY_EMAILS") {
			t.Errorf("%q: err %v", bad, err)
		}
	}
}
