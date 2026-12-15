// Package secrets holds provider credentials (storage keys, Stripe keys, Bitcoin xpubs) in memory
// and encrypts them at rest with AES-256-GCM under a server master key.
//
// Secret is a dedicated string type whose String, GoString, Format, MarshalJSON, MarshalText and
// LogValue all redact, so a secret that ends up in a log line, an error message, an audit detail or
// a JSON response prints as "[REDACTED]". The plaintext is only reachable through Reveal(), which
// is called at the few places that hand it to an SDK.
package secrets

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
)

const redacted = "[REDACTED]"

// Secret is a sensitive string. Use Reveal() to get the plaintext.
type Secret string

func (Secret) String() string               { return redacted }
func (Secret) GoString() string             { return redacted }
func (Secret) Format(f fmt.State, _ rune)   { _, _ = f.Write([]byte(redacted)) }
func (Secret) MarshalJSON() ([]byte, error) { return []byte(`"` + redacted + `"`), nil }
func (Secret) MarshalText() ([]byte, error) { return []byte(redacted), nil }
func (Secret) LogValue() slog.Value         { return slog.StringValue(redacted) }

// Reveal returns the plaintext. Call it only where the value is handed to an SDK or cipher.
func (s Secret) Reveal() string { return string(s) }

// Empty reports whether the secret is blank.
func (s Secret) Empty() bool { return strings.TrimSpace(string(s)) == "" }

// Hint4 is the public hint: "…" + last 4 characters.
func (s Secret) Hint4() string { return Hint(s, 4) }

// UnmarshalJSON lets request structs decode secrets directly (trimmed).
func (s *Secret) UnmarshalJSON(b []byte) error {
	var v string
	if err := json.Unmarshal(b, &v); err != nil {
		return errors.New("secret must be a string")
	}
	*s = Secret(strings.TrimSpace(v))
	return nil
}

// Hint returns "…" + the last n characters (n characters only if the secret is long enough that
// they reveal little: at least 2n characters; otherwise "…").
func Hint(s Secret, n int) string {
	r := []rune(string(s))
	if len(r) < 2*n {
		return "…"
	}
	return "…" + string(r[len(r)-n:])
}

// Box encrypts and decrypts secrets. Ciphertexts carry the id of the key that sealed them, so the
// master key can be rotated: seal with the current key, open with any configured key.
type Box struct {
	current string
	keys    map[string]cipher.AEAD
}

var (
	ErrUnknownKey = errors.New("secrets: ciphertext sealed with an unknown key id")
	ErrCorrupt    = errors.New("secrets: ciphertext is corrupt or was tampered with")
)

// NewBox builds a Box. currentID/currentHex is the sealing key (64 hex chars); old maps extra key
// ids to hex keys that can still open older ciphertexts.
func NewBox(currentID, currentHex string, old map[string]string) (*Box, error) {
	b := &Box{current: currentID, keys: map[string]cipher.AEAD{}}
	add := func(id, hx string) error {
		if id == "" || len(id) > 32 || strings.ContainsAny(id, ":, ") {
			return fmt.Errorf("secrets: invalid key id %q", id)
		}
		k, err := hex.DecodeString(hx)
		if err != nil || len(k) != 32 {
			return fmt.Errorf("secrets: key %q must be 64 hex chars (32 bytes)", id)
		}
		blk, err := aes.NewCipher(k)
		if err != nil {
			return err
		}
		g, err := cipher.NewGCM(blk)
		if err != nil {
			return err
		}
		b.keys[id] = g
		return nil
	}
	if err := add(currentID, currentHex); err != nil {
		return nil, err
	}
	for id, hx := range old {
		if id == currentID {
			continue
		}
		if err := add(id, hx); err != nil {
			return nil, err
		}
	}
	return b, nil
}

// CurrentKeyID is the id new ciphertexts are sealed with.
func (b *Box) CurrentKeyID() string { return b.current }

// Seal encrypts s. aad binds the ciphertext to its owner and purpose (e.g. "provider/<id>/stripe")
// so a ciphertext cannot be moved to another row. Layout: len(kid) | kid | nonce | ciphertext+tag.
func (b *Box) Seal(s Secret, aad string) ([]byte, error) {
	g := b.keys[b.current]
	nonce := make([]byte, g.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	out := make([]byte, 0, 1+len(b.current)+len(nonce)+len(s)+g.Overhead())
	out = append(out, byte(len(b.current)))
	out = append(out, b.current...)
	out = append(out, nonce...)
	return g.Seal(out, nonce, []byte(s), []byte(aad)), nil
}

// Open decrypts a ciphertext produced by Seal with the same aad.
func (b *Box) Open(blob []byte, aad string) (Secret, error) {
	kid, rest, err := splitKeyID(blob)
	if err != nil {
		return "", err
	}
	g, ok := b.keys[kid]
	if !ok {
		return "", ErrUnknownKey
	}
	if len(rest) < g.NonceSize()+g.Overhead() {
		return "", ErrCorrupt
	}
	pt, err := g.Open(nil, rest[:g.NonceSize()], rest[g.NonceSize():], []byte(aad))
	if err != nil {
		return "", ErrCorrupt
	}
	return Secret(pt), nil
}

// KeyID returns the id of the key a ciphertext was sealed with.
func KeyID(blob []byte) (string, error) {
	kid, _, err := splitKeyID(blob)
	return kid, err
}

func splitKeyID(blob []byte) (string, []byte, error) {
	if len(blob) < 1 || len(blob) < 1+int(blob[0]) {
		return "", nil, ErrCorrupt
	}
	n := int(blob[0])
	return string(blob[1 : 1+n]), blob[1+n:], nil
}

// ParseOldKeys parses "id1:hex,id2:hex".
func ParseOldKeys(s string) (map[string]string, error) {
	out := map[string]string{}
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		id, hx, ok := strings.Cut(part, ":")
		if !ok {
			return nil, errors.New("SECRETS_OLD_KEYS must be id:hex pairs separated by commas")
		}
		out[strings.TrimSpace(id)] = strings.TrimSpace(hx)
	}
	return out, nil
}
