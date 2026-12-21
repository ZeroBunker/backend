package mailer

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	sdkv4 "github.com/aws/aws-sdk-go-v2/aws/signer/v4"
)

// Example credentials and date of the AWS SigV4 test suite.
var (
	suiteCreds = awsCredentials{AccessKeyID: "AKIDEXAMPLE", SecretAccessKey: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY"}
	suiteTime  = time.Date(2015, 8, 30, 12, 36, 0, 0, time.UTC)
)

// TestSigV4Suite reproduces the get-vanilla and post-vanilla vectors of the AWS SigV4 test suite.
func TestSigV4Suite(t *testing.T) {
	for _, tc := range []struct{ name, method, sig string }{
		{"get-vanilla", "GET", "5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31"},
		{"post-vanilla", "POST", "5da7c1a2acd57cee7505fc6676e4e544621c30862966e37dddb68e92efbe5d6b"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req, _ := http.NewRequest(tc.method, "https://example.amazonaws.com/", nil)
			signV4(req, nil, suiteCreds, "us-east-1", "service", suiteTime)
			want := "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request, " +
				"SignedHeaders=host;x-amz-date, Signature=" + tc.sig
			if got := req.Header.Get("Authorization"); got != want {
				t.Fatalf("Authorization\n got %s\nwant %s", got, want)
			}
			if got := req.Header.Get("X-Amz-Date"); got != "20150830T123600Z" {
				t.Fatalf("X-Amz-Date %q", got)
			}
		})
	}
}

// TestSigV4MatchesSDK cross-checks a request with a query string, content type, session token
// and odd header spacing against the AWS SDK's signer (test-only use of an existing dependency).
func TestSigV4MatchesSDK(t *testing.T) {
	mk := func() *http.Request {
		req, _ := http.NewRequest("GET", "https://email.eu-central-1.amazonaws.com/v2/email/account?b=2&a=x%20y&a=1", nil)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Amz-Meta-Thing", "  two   spaces ")
		return req
	}
	cr := suiteCreds
	cr.SessionToken = "session-token-placeholder"

	ours := mk()
	signV4(ours, nil, cr, "eu-central-1", "ses", suiteTime)

	theirs := mk()
	err := sdkv4.NewSigner().SignHTTP(context.Background(),
		aws.Credentials{AccessKeyID: cr.AccessKeyID, SecretAccessKey: cr.SecretAccessKey, SessionToken: cr.SessionToken},
		theirs, emptyPayloadSHA, "ses", "eu-central-1", suiteTime)
	if err != nil {
		t.Fatal(err)
	}
	if a, b := ours.Header.Get("Authorization"), theirs.Header.Get("Authorization"); a != b {
		t.Fatalf("Authorization differs\n ours %s\n sdk  %s", a, b)
	}
	if ours.Header.Get("X-Amz-Security-Token") != "session-token-placeholder" {
		t.Fatal("session token header missing")
	}
}
