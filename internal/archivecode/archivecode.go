// Package archivecode generates, normalizes, hashes and seals archive codes.
//
// Format: ZB-XXXX-XXXX-XXXX-XXXX — 16 Crockford base32 symbols = 80 random bits.
// The server stores SHA-256(canonical code) and the hint "ZB-XXXX" (first group).
// Until the owner acknowledges, the plaintext is kept AES-256-GCM encrypted with a server key.
package archivecode

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"strings"
)

const alphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ" // Crockford base32

// Prefix of every canonical code ("ZB-XXXX-..."). Both letters are Crockford symbols, so Normalize
// strips it only when exactly 18 symbols were entered.
const Prefix = "ZB"

var ErrInvalid = errors.New("invalid archive code")

// Generate returns a new random code in canonical form.
func Generate() (string, error) {
	var b [10]byte // 80 bits
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return format(encode(b)), nil
}

func encode(b [10]byte) [16]byte {
	var out [16]byte
	// 80 bits -> 16 groups of 5 bits, big-endian.
	var acc uint64
	bits := 0
	j := 0
	for _, x := range b {
		acc = acc<<8 | uint64(x)
		bits += 8
		for bits >= 5 {
			bits -= 5
			out[j] = alphabet[(acc>>uint(bits))&31]
			j++
		}
	}
	return out
}

func format(s [16]byte) string {
	var sb strings.Builder
	sb.WriteString(Prefix)
	for i := 0; i < 16; i += 4 {
		sb.WriteByte('-')
		sb.Write(s[i : i+4])
	}
	return sb.String()
}

// Normalize accepts user input (any case, spaces/dashes optional, Crockford aliases
// O→0, I/L→1) and returns the canonical "ZB-XXXX-XXXX-XXXX-XXXX" form.
func Normalize(in string) (string, error) {
	s := strings.ToUpper(in)
	var sym []byte
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '-' || c == ' ' || c == '\t':
			continue
		case c == 'O':
			c = '0'
		case c == 'I' || c == 'L':
			c = '1'
		}
		sym = append(sym, c)
	}
	if len(sym) == 18 && string(sym[:2]) == Prefix {
		sym = sym[2:]
	}
	if len(sym) != 16 {
		return "", ErrInvalid
	}
	var out [16]byte
	for i, c := range sym {
		if strings.IndexByte(alphabet, c) < 0 {
			return "", ErrInvalid
		}
		out[i] = c
	}
	return format(out), nil
}

// Hash returns SHA-256 of the canonical code.
func Hash(canonical string) []byte {
	h := sha256.Sum256([]byte(canonical))
	return h[:]
}

// Hint returns "ZB-XXXX".
func Hint(canonical string) string {
	if len(canonical) < 7 {
		return ""
	}
	return canonical[:7]
}

// Matches normalizes input and compares its hash to stored in constant time.
// A malformed input still performs a comparison so timing does not reveal format errors.
func Matches(input string, stored []byte) bool {
	c, err := Normalize(input)
	if err != nil {
		c = "invalid"
	}
	h := Hash(c)
	ok := subtle.ConstantTimeCompare(h, stored) == 1
	return ok && err == nil
}

// Seal encrypts the plaintext code with key (32 bytes); aad binds it to the vault id.
func Seal(key []byte, code string, aad []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return gcm.Seal(nonce, nonce, []byte(code), aad), nil
}

// Open decrypts a value produced by Seal.
func Open(key, blob, aad []byte) (string, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	if len(blob) < gcm.NonceSize() {
		return "", errors.New("ciphertext too short")
	}
	pt, err := gcm.Open(nil, blob[:gcm.NonceSize()], blob[gcm.NonceSize():], aad)
	if err != nil {
		return "", err
	}
	return string(pt), nil
}
