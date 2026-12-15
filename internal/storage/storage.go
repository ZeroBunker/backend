// Package storage abstracts an S3-compatible staging bucket. In v2 every storage provider brings
// its own bucket: the server builds one client per provider from its (decrypted) credentials.
package storage

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
)

var ErrNotFound = errors.New("object not found")

type Part struct {
	PartNumber int32  `json:"part_number"`
	ETag       string `json:"etag"`
}

type Storage interface {
	CreateMultipart(ctx context.Context, key string) (uploadID string, err error)
	PresignUploadPart(ctx context.Context, key, uploadID string, partNumber int32, ttl time.Duration) (string, error)
	CompleteMultipart(ctx context.Context, key, uploadID string, parts []Part) error
	AbortMultipart(ctx context.Context, key, uploadID string) error
	Head(ctx context.Context, key string) (size int64, err error)
	Get(ctx context.Context, key string) (io.ReadCloser, error)
	PresignGet(ctx context.Context, key string, ttl time.Duration) (string, error)
	Delete(ctx context.Context, key string) error
	DeletePrefix(ctx context.Context, prefix string) error
	Ping(ctx context.Context) error
	Put(ctx context.Context, key string, body []byte) error
	UploadPart(ctx context.Context, key, uploadID string, partNumber int32, body []byte) (etag string, err error)
}

type S3Config struct {
	Endpoint       string
	PublicEndpoint string
	Region         string
	Bucket         string
	AccessKey      string
	SecretKey      string
	PathStyle      bool
	// HTTPClient is used for every call (nil = SDK default). Provider endpoints get a netguard
	// client: SSRF checks at dial time, no redirects, bounded timeouts.
	HTTPClient *http.Client
}

type S3 struct {
	client  *s3.Client // talks to the internal endpoint
	presign *s3.PresignClient
	bucket  string
}

func NewS3(cfg S3Config) *S3 {
	creds := credentials.NewStaticCredentialsProvider(cfg.AccessKey, cfg.SecretKey, "")
	mk := func(endpoint string) *s3.Client {
		o := s3.Options{
			Region:       cfg.Region,
			Credentials:  creds,
			BaseEndpoint: aws.String(endpoint),
			UsePathStyle: cfg.PathStyle,
			// MinIO and most S3-compatibles do not need the new default CRC checksums;
			// keeping them "when required" keeps presigned part URLs simple for clients.
			RequestChecksumCalculation: aws.RequestChecksumCalculationWhenRequired,
			ResponseChecksumValidation: aws.ResponseChecksumValidationWhenRequired,
		}
		if cfg.HTTPClient != nil {
			o.HTTPClient = cfg.HTTPClient
		}
		return s3.New(o)
	}
	pub := cfg.PublicEndpoint
	if pub == "" {
		pub = cfg.Endpoint
	}
	return &S3{client: mk(cfg.Endpoint), presign: s3.NewPresignClient(mk(pub)), bucket: cfg.Bucket}
}

func (s *S3) CreateMultipart(ctx context.Context, key string) (string, error) {
	out, err := s.client.CreateMultipartUpload(ctx, &s3.CreateMultipartUploadInput{
		Bucket: &s.bucket, Key: &key, ContentType: aws.String("application/octet-stream"),
	})
	if err != nil {
		return "", err
	}
	return aws.ToString(out.UploadId), nil
}

func (s *S3) PresignUploadPart(ctx context.Context, key, uploadID string, partNumber int32, ttl time.Duration) (string, error) {
	req, err := s.presign.PresignUploadPart(ctx, &s3.UploadPartInput{
		Bucket: &s.bucket, Key: &key, UploadId: &uploadID, PartNumber: aws.Int32(partNumber),
	}, s3.WithPresignExpires(ttl))
	if err != nil {
		return "", err
	}
	return req.URL, nil
}

func (s *S3) CompleteMultipart(ctx context.Context, key, uploadID string, parts []Part) error {
	sorted := append([]Part(nil), parts...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].PartNumber < sorted[j].PartNumber })
	cp := make([]types.CompletedPart, len(sorted))
	for i, p := range sorted {
		cp[i] = types.CompletedPart{PartNumber: aws.Int32(p.PartNumber), ETag: aws.String(p.ETag)}
	}
	_, err := s.client.CompleteMultipartUpload(ctx, &s3.CompleteMultipartUploadInput{
		Bucket: &s.bucket, Key: &key, UploadId: &uploadID,
		MultipartUpload: &types.CompletedMultipartUpload{Parts: cp},
	})
	return err
}

func (s *S3) AbortMultipart(ctx context.Context, key, uploadID string) error {
	_, err := s.client.AbortMultipartUpload(ctx, &s3.AbortMultipartUploadInput{Bucket: &s.bucket, Key: &key, UploadId: &uploadID})
	var nf *types.NoSuchUpload
	if errors.As(err, &nf) {
		return nil
	}
	return err
}

func (s *S3) Head(ctx context.Context, key string) (int64, error) {
	out, err := s.client.HeadObject(ctx, &s3.HeadObjectInput{Bucket: &s.bucket, Key: &key})
	if err != nil {
		var nf *types.NotFound
		var nk *types.NoSuchKey
		if errors.As(err, &nf) || errors.As(err, &nk) {
			return 0, ErrNotFound
		}
		return 0, err
	}
	return aws.ToInt64(out.ContentLength), nil
}

func (s *S3) Get(ctx context.Context, key string) (io.ReadCloser, error) {
	out, err := s.client.GetObject(ctx, &s3.GetObjectInput{Bucket: &s.bucket, Key: &key})
	if err != nil {
		var nk *types.NoSuchKey
		if errors.As(err, &nk) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	return out.Body, nil
}

func (s *S3) PresignGet(ctx context.Context, key string, ttl time.Duration) (string, error) {
	req, err := s.presign.PresignGetObject(ctx, &s3.GetObjectInput{Bucket: &s.bucket, Key: &key}, s3.WithPresignExpires(ttl))
	if err != nil {
		return "", err
	}
	return req.URL, nil
}

func (s *S3) Delete(ctx context.Context, key string) error {
	_, err := s.client.DeleteObject(ctx, &s3.DeleteObjectInput{Bucket: &s.bucket, Key: &key})
	return err
}

func (s *S3) DeletePrefix(ctx context.Context, prefix string) error {
	p := s3.NewListObjectsV2Paginator(s.client, &s3.ListObjectsV2Input{Bucket: &s.bucket, Prefix: &prefix})
	for p.HasMorePages() {
		page, err := p.NextPage(ctx)
		if err != nil {
			return err
		}
		if len(page.Contents) == 0 {
			continue
		}
		ids := make([]types.ObjectIdentifier, 0, len(page.Contents))
		for _, o := range page.Contents {
			ids = append(ids, types.ObjectIdentifier{Key: o.Key})
		}
		if _, err := s.client.DeleteObjects(ctx, &s3.DeleteObjectsInput{Bucket: &s.bucket, Delete: &types.Delete{Objects: ids, Quiet: aws.Bool(true)}}); err != nil {
			return err
		}
	}
	// Abort dangling multipart uploads under the prefix as well.
	mp := s3.NewListMultipartUploadsPaginator(s.client, &s3.ListMultipartUploadsInput{Bucket: &s.bucket, Prefix: &prefix})
	for mp.HasMorePages() {
		page, err := mp.NextPage(ctx)
		if err != nil {
			return nil // listing uploads is optional on some S3-compatibles
		}
		for _, u := range page.Uploads {
			_ = s.AbortMultipart(ctx, aws.ToString(u.Key), aws.ToString(u.UploadId))
		}
	}
	return nil
}

func (s *S3) Ping(ctx context.Context) error {
	_, err := s.client.HeadBucket(ctx, &s3.HeadBucketInput{Bucket: &s.bucket})
	return err
}

func (s *S3) Put(ctx context.Context, key string, body []byte) error {
	_, err := s.client.PutObject(ctx, &s3.PutObjectInput{Bucket: &s.bucket, Key: &key, Body: bytes.NewReader(body),
		ContentLength: aws.Int64(int64(len(body)))})
	return err
}

func (s *S3) UploadPart(ctx context.Context, key, uploadID string, partNumber int32, body []byte) (string, error) {
	out, err := s.client.UploadPart(ctx, &s3.UploadPartInput{Bucket: &s.bucket, Key: &key, UploadId: &uploadID,
		PartNumber: aws.Int32(partNumber), Body: bytes.NewReader(body), ContentLength: aws.Int64(int64(len(body)))})
	if err != nil {
		return "", err
	}
	return aws.ToString(out.ETag), nil
}

// EnsureBucket creates the bucket if it does not exist (dev seeding only).
func (s *S3) EnsureBucket(ctx context.Context) error {
	if err := s.Ping(ctx); err == nil {
		return nil
	}
	_, err := s.client.CreateBucket(ctx, &s3.CreateBucketInput{Bucket: &s.bucket})
	return err
}

// Check is the provider storage check: put/get/delete of a small probe object and a multipart
// round trip (create, upload one part, complete, head, delete). The returned error is safe to show
// to the provider (it never contains credentials: the SDK does not echo them).
func Check(ctx context.Context, st Storage) error {
	nonce := make([]byte, 8)
	_, _ = rand.Read(nonce)
	key := "zerobunker-probe/" + hex.EncodeToString(nonce)
	body := []byte("zerobunker storage check " + key)
	if err := st.Put(ctx, key, body); err != nil {
		return checkErr("put", err)
	}
	rc, err := st.Get(ctx, key)
	if err != nil {
		return checkErr("get", err)
	}
	got, err := io.ReadAll(io.LimitReader(rc, 1<<20))
	rc.Close()
	if err != nil {
		return checkErr("get", err)
	}
	if !bytes.Equal(got, body) {
		return errors.New("get: the probe object came back different")
	}
	if err := st.Delete(ctx, key); err != nil {
		return checkErr("delete", err)
	}
	mkey := key + "-multipart"
	up, err := st.CreateMultipart(ctx, mkey)
	if err != nil {
		return checkErr("multipart create", err)
	}
	etag, err := st.UploadPart(ctx, mkey, up, 1, body)
	if err != nil {
		_ = st.AbortMultipart(ctx, mkey, up)
		return checkErr("multipart upload", err)
	}
	if err := st.CompleteMultipart(ctx, mkey, up, []Part{{PartNumber: 1, ETag: etag}}); err != nil {
		_ = st.AbortMultipart(ctx, mkey, up)
		return checkErr("multipart complete", err)
	}
	if n, err := st.Head(ctx, mkey); err != nil || n != int64(len(body)) {
		return checkErr("multipart head", err)
	}
	if err := st.Delete(ctx, mkey); err != nil {
		return checkErr("multipart delete", err)
	}
	return nil
}

// checkErr shortens SDK errors to something a provider can act on.
func checkErr(step string, err error) error {
	if err == nil {
		return fmt.Errorf("%s failed", step)
	}
	msg := err.Error()
	if i := strings.Index(msg, "api error "); i >= 0 {
		msg = msg[i+len("api error "):]
	} else if i := strings.LastIndex(msg, ": "); i >= 0 && len(msg)-i < 200 {
		msg = msg[i+2:]
	}
	if len(msg) > 300 {
		msg = msg[:300]
	}
	return fmt.Errorf("%s failed: %s", step, msg)
}

// Keys.
func ObjectKey(vaultID, objectID string) string { return "vaults/" + vaultID + "/objects/" + objectID }
func VaultPrefix(vaultID string) string         { return "vaults/" + vaultID + "/" }
func RestoreKey(restoreID, objectID string) string {
	return "restores/" + restoreID + "/" + objectID
}
func RestorePrefix(restoreID string) string { return "restores/" + restoreID + "/" }
