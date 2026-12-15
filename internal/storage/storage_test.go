package storage

import (
	"context"
	"net/url"
	"strings"
	"testing"
	"time"
)

// Presigned URLs must point at the public endpoint, path-style, while the server keeps
// talking to the internal one.
func TestPresignUsesPublicEndpoint(t *testing.T) {
	s := NewS3(S3Config{Endpoint: "http://minio:9000", PublicEndpoint: "https://s3.vault.example", Region: "us-east-1",
		Bucket: "staging", AccessKey: "ak", SecretKey: "sk", PathStyle: true})
	ctx := context.Background()
	for _, raw := range func() []string {
		g, err := s.PresignGet(ctx, ObjectKey("v1", "o1"), time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		p, err := s.PresignUploadPart(ctx, ObjectKey("v1", "o1"), "upload-1", 3, time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		return []string{g, p}
	}() {
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		if u.Scheme != "https" || u.Host != "s3.vault.example" || !strings.HasPrefix(u.Path, "/staging/vaults/v1/objects/o1") {
			t.Fatalf("presigned URL not on public endpoint / path style: %s", raw)
		}
		if u.Query().Get("X-Amz-Expires") != "3600" {
			t.Fatalf("expiry missing: %s", raw)
		}
	}
}
