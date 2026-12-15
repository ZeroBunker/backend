package btc

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"math/big"
	"strings"

	"golang.org/x/crypto/ripemd160" //nolint:staticcheck // RIPEMD-160 is mandated by Bitcoin's HASH160.
)

// ---- hashing ----

func doubleSHA256(b []byte) []byte {
	h1 := sha256.Sum256(b)
	h2 := sha256.Sum256(h1[:])
	return h2[:]
}

// hash160 is RIPEMD160(SHA256(b)).
func hash160(b []byte) []byte {
	s := sha256.Sum256(b)
	r := ripemd160.New()
	r.Write(s[:])
	return r.Sum(nil)
}

// ---- base58 / base58check ----

const base58Alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

var base58Index = func() [256]int {
	var idx [256]int
	for i := range idx {
		idx[i] = -1
	}
	for i := 0; i < len(base58Alphabet); i++ {
		idx[base58Alphabet[i]] = i
	}
	return idx
}()

var big58 = big.NewInt(58)

func base58Encode(b []byte) string {
	zeros := 0
	for zeros < len(b) && b[zeros] == 0 {
		zeros++
	}
	n := new(big.Int).SetBytes(b)
	var out []byte
	r := new(big.Int)
	for n.Sign() > 0 {
		n.DivMod(n, big58, r)
		out = append(out, base58Alphabet[r.Int64()])
	}
	for i := 0; i < zeros; i++ {
		out = append(out, '1')
	}
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return string(out)
}

func base58Decode(s string) ([]byte, error) {
	if s == "" {
		return nil, errors.New("empty base58 string")
	}
	zeros := 0
	for zeros < len(s) && s[zeros] == '1' {
		zeros++
	}
	n := new(big.Int)
	for i := 0; i < len(s); i++ {
		v := base58Index[s[i]]
		if v < 0 {
			return nil, errors.New("invalid base58 character")
		}
		n.Mul(n, big58)
		n.Add(n, big.NewInt(int64(v)))
	}
	body := n.Bytes()
	out := make([]byte, zeros+len(body))
	copy(out[zeros:], body)
	return out, nil
}

var errChecksum = errors.New("checksum mismatch")

func base58CheckEncode(payload []byte) string {
	buf := make([]byte, 0, len(payload)+4)
	buf = append(buf, payload...)
	buf = append(buf, doubleSHA256(payload)[:4]...)
	return base58Encode(buf)
}

func base58CheckDecode(s string) ([]byte, error) {
	raw, err := base58Decode(s)
	if err != nil {
		return nil, err
	}
	if len(raw) < 5 {
		return nil, errors.New("base58check payload too short")
	}
	payload, sum := raw[:len(raw)-4], raw[len(raw)-4:]
	if !bytes.Equal(doubleSHA256(payload)[:4], sum) {
		return nil, errChecksum
	}
	return payload, nil
}

// ---- bech32 / bech32m (BIP173 / BIP350) ----

const bech32Charset = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"

type bech32Variant int

const (
	bech32Plain bech32Variant = iota + 1
	bech32M
)

const (
	bech32Const  = 1
	bech32mConst = 0x2bc830a3
)

func bech32Polymod(values []byte) uint32 {
	gen := [5]uint32{0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3}
	chk := uint32(1)
	for _, v := range values {
		top := chk >> 25
		chk = (chk&0x1ffffff)<<5 ^ uint32(v)
		for i := 0; i < 5; i++ {
			if (top>>uint(i))&1 == 1 {
				chk ^= gen[i]
			}
		}
	}
	return chk
}

func bech32HRPExpand(hrp string) []byte {
	out := make([]byte, 0, len(hrp)*2+1)
	for i := 0; i < len(hrp); i++ {
		out = append(out, hrp[i]>>5)
	}
	out = append(out, 0)
	for i := 0; i < len(hrp); i++ {
		out = append(out, hrp[i]&31)
	}
	return out
}

func bech32CreateChecksum(hrp string, data []byte, v bech32Variant) []byte {
	values := append(bech32HRPExpand(hrp), data...)
	values = append(values, 0, 0, 0, 0, 0, 0)
	c := uint32(bech32Const)
	if v == bech32M {
		c = bech32mConst
	}
	mod := bech32Polymod(values) ^ c
	out := make([]byte, 6)
	for i := 0; i < 6; i++ {
		out[i] = byte((mod >> uint(5*(5-i))) & 31)
	}
	return out
}

func bech32Encode(hrp string, data []byte, v bech32Variant) string {
	combined := append(append([]byte{}, data...), bech32CreateChecksum(hrp, data, v)...)
	var sb strings.Builder
	sb.WriteString(hrp)
	sb.WriteByte('1')
	for _, d := range combined {
		sb.WriteByte(bech32Charset[d])
	}
	return sb.String()
}

// bech32Decode decodes a bech32 or bech32m string, returning the lowercase
// HRP, the 5-bit data (without checksum) and the detected variant.
func bech32Decode(s string) (string, []byte, bech32Variant, error) {
	if len(s) > 90 {
		return "", nil, 0, errors.New("bech32 string too long")
	}
	hasLower, hasUpper := false, false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < 33 || c > 126 {
			return "", nil, 0, errors.New("bech32 character out of range")
		}
		if c >= 'a' && c <= 'z' {
			hasLower = true
		}
		if c >= 'A' && c <= 'Z' {
			hasUpper = true
		}
	}
	if hasLower && hasUpper {
		return "", nil, 0, errors.New("mixed-case bech32 string")
	}
	s = strings.ToLower(s)
	pos := strings.LastIndexByte(s, '1')
	if pos < 1 || pos+7 > len(s) {
		return "", nil, 0, errors.New("bech32 separator misplaced")
	}
	hrp := s[:pos]
	data := make([]byte, 0, len(s)-pos-1)
	for i := pos + 1; i < len(s); i++ {
		d := strings.IndexByte(bech32Charset, s[i])
		if d < 0 {
			return "", nil, 0, errors.New("invalid bech32 data character")
		}
		data = append(data, byte(d))
	}
	var v bech32Variant
	switch bech32Polymod(append(bech32HRPExpand(hrp), data...)) {
	case bech32Const:
		v = bech32Plain
	case bech32mConst:
		v = bech32M
	default:
		return "", nil, 0, errChecksum
	}
	return hrp, data[:len(data)-6], v, nil
}

// convertBits regroups bits (BIP173 reference algorithm).
func convertBits(data []byte, from, to uint, pad bool) ([]byte, error) {
	acc, bits := uint32(0), uint(0)
	maxv := uint32(1)<<to - 1
	var out []byte
	for _, v := range data {
		if uint32(v)>>from != 0 {
			return nil, errors.New("invalid data value")
		}
		acc = acc<<from | uint32(v)
		bits += from
		for bits >= to {
			bits -= to
			out = append(out, byte(acc>>bits&maxv))
		}
	}
	if pad {
		if bits > 0 {
			out = append(out, byte(acc<<(to-bits)&maxv))
		}
	} else if bits >= from || acc<<(to-bits)&maxv != 0 {
		return nil, errors.New("invalid padding")
	}
	return out, nil
}

// segwitDecode decodes a segwit address with the expected (lowercase) HRP,
// enforcing BIP173/BIP350 rules. It returns the witness version and program.
func segwitDecode(hrp, addr string) (int, []byte, error) {
	gotHRP, data, variant, err := bech32Decode(addr)
	if err != nil {
		return 0, nil, err
	}
	if gotHRP != hrp {
		return 0, nil, errors.New("unexpected human-readable part")
	}
	if len(data) < 1 {
		return 0, nil, errors.New("empty data section")
	}
	ver := int(data[0])
	if ver > 16 {
		return 0, nil, errors.New("invalid witness version")
	}
	prog, err := convertBits(data[1:], 5, 8, false)
	if err != nil {
		return 0, nil, err
	}
	if len(prog) < 2 || len(prog) > 40 {
		return 0, nil, errors.New("invalid witness program length")
	}
	if ver == 0 && len(prog) != 20 && len(prog) != 32 {
		return 0, nil, errors.New("invalid witness v0 program length")
	}
	if (ver == 0 && variant != bech32Plain) || (ver != 0 && variant != bech32M) {
		return 0, nil, errors.New("wrong checksum variant for witness version")
	}
	return ver, prog, nil
}

func segwitEncode(hrp string, ver int, prog []byte) (string, error) {
	conv, err := convertBits(prog, 8, 5, true)
	if err != nil {
		return "", err
	}
	v := bech32Plain
	if ver != 0 {
		v = bech32M
	}
	return bech32Encode(hrp, append([]byte{byte(ver)}, conv...), v), nil
}
