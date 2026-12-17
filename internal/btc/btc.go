// Package btc derives Bitcoin receive addresses from account-level extended
// public keys (BIP32/44/49/84) and validates Bitcoin addresses
// (base58 P2PKH/P2SH, bech32 v0 and bech32m v1+ segwit).
//
// Only public data is handled: private extended keys are refused.
package btc

import (
	"crypto/hmac"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"
	"strings"
)

// Network selects the Bitcoin network whose prefixes are used.
type Network string

const (
	Mainnet Network = "mainnet"
	Testnet Network = "testnet" // testnet3/testnet4/signet share prefixes: tpub/upub/vpub, m/n/2 addresses, tb1
)

// ParseNetwork parses "mainnet" or "testnet".
func ParseNetwork(s string) (Network, error) {
	switch Network(s) {
	case Mainnet, Testnet:
		return Network(s), nil
	}
	return "", fmt.Errorf("btc: unknown network %q (want %q or %q)", s, Mainnet, Testnet)
}

// ScriptType of addresses derived from an extended key.
type ScriptType string

const (
	P2PKH      ScriptType = "p2pkh"       // xpub / tpub
	P2SHP2WPKH ScriptType = "p2sh-p2wpkh" // ypub / upub (BIP49)
	P2WPKH     ScriptType = "p2wpkh"      // zpub / vpub (BIP84)
)

var (
	ErrWrongNetwork   = errors.New("btc: valid for the other bitcoin network")
	ErrInvalidKey     = errors.New("btc: invalid extended public key")
	ErrInvalidAddress = errors.New("btc: invalid bitcoin address")
)

type versionInfo struct {
	net     Network
	script  ScriptType
	private bool
	prefix  string
}

var versions = map[uint32]versionInfo{
	0x0488b21e: {Mainnet, P2PKH, false, "xpub"},
	0x049d7cb2: {Mainnet, P2SHP2WPKH, false, "ypub"},
	0x04b24746: {Mainnet, P2WPKH, false, "zpub"},
	0x043587cf: {Testnet, P2PKH, false, "tpub"},
	0x044a5262: {Testnet, P2SHP2WPKH, false, "upub"},
	0x045f1cf6: {Testnet, P2WPKH, false, "vpub"},

	0x0488ade4: {Mainnet, P2PKH, true, "xprv"},
	0x049d7878: {Mainnet, P2SHP2WPKH, true, "yprv"},
	0x04b2430c: {Mainnet, P2WPKH, true, "zprv"},
	0x04358394: {Testnet, P2PKH, true, "tprv"},
	0x044a4e28: {Testnet, P2SHP2WPKH, true, "uprv"},
	0x045f18bc: {Testnet, P2WPKH, true, "vprv"},
}

// SLIP-132 multisig versions (Ypub/Zpub/Upub/Vpub and private forms); recognised only to
// give a clear error.
var multisigVersions = map[uint32]bool{
	0x0295b43f: true, 0x02aa7ed3: true, 0x024289ef: true, 0x02575483: true,
	0x0295b005: true, 0x02aa7a99: true, 0x024285b5: true, 0x02575048: true,
}

const hardenedOffset = 0x80000000

// ExtendedKey is a BIP32 extended public key.
type ExtendedKey struct {
	version   uint32
	net       Network
	script    ScriptType
	depth     byte
	parentFP  [4]byte
	childNum  uint32
	chainCode [32]byte
	pubKey    [33]byte
	pt        point
}

func invalidKey(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalidKey, fmt.Sprintf(format, a...))
}

// ParseExtendedKey parses an account-level extended PUBLIC key (xpub/ypub/zpub for mainnet,
// tpub/upub/vpub for testnet). Private keys are refused.
func ParseExtendedKey(s string, net Network) (*ExtendedKey, error) {
	if net != Mainnet && net != Testnet {
		return nil, fmt.Errorf("btc: unknown network %q", net)
	}
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, invalidKey("empty key")
	}
	raw, err := base58Decode(s)
	if err != nil {
		return nil, invalidKey("%v", err)
	}
	if len(raw) != 82 {
		return nil, invalidKey("decoded length %d, want 82", len(raw))
	}
	payload, err := base58CheckDecode(s)
	if err != nil {
		return nil, invalidKey("%v", err)
	}
	ver := binary.BigEndian.Uint32(payload[0:4])
	if multisigVersions[ver] {
		return nil, invalidKey("multisig (SLIP-132 Ypub/Zpub/Upub/Vpub) keys are not supported")
	}
	vi, ok := versions[ver]
	if !ok {
		return nil, invalidKey("unknown version bytes %08x", ver)
	}
	keyData := payload[45:78]
	if vi.private || keyData[0] == 0x00 {
		return nil, invalidKey("private keys are not accepted; provide the extended public key (xpub/ypub/zpub)")
	}
	k := &ExtendedKey{
		version:  ver,
		net:      vi.net,
		script:   vi.script,
		depth:    payload[4],
		childNum: binary.BigEndian.Uint32(payload[9:13]),
	}
	copy(k.parentFP[:], payload[5:9])
	copy(k.chainCode[:], payload[13:45])
	copy(k.pubKey[:], keyData)
	if k.depth == 0 && (k.parentFP != [4]byte{} || k.childNum != 0) {
		return nil, invalidKey("zero depth with non-zero parent fingerprint or child number")
	}
	pt, err := decompress(keyData)
	if err != nil {
		return nil, invalidKey("%v", err)
	}
	k.pt = pt
	if vi.net != net {
		return nil, fmt.Errorf("%w: %s key is for %s, expected %s", ErrWrongNetwork, vi.prefix, vi.net, net)
	}
	return k, nil
}

// ScriptType returns the script type implied by the key's version bytes.
func (k *ExtendedKey) ScriptType() ScriptType { return k.script }

// Network returns the key's network.
func (k *ExtendedKey) Network() Network { return k.net }

// Child derives the non-hardened public child i (i < 2^31).
func (k *ExtendedKey) Child(i uint32) (*ExtendedKey, error) {
	if i >= hardenedOffset {
		return nil, invalidKey("cannot derive hardened child %d from a public key", i)
	}
	if k.depth == 255 {
		return nil, invalidKey("maximum depth reached")
	}
	var data [37]byte
	copy(data[:33], k.pubKey[:])
	binary.BigEndian.PutUint32(data[33:], i)
	mac := hmac.New(sha512.New, k.chainCode[:])
	mac.Write(data[:])
	I := mac.Sum(nil)
	il := new(big.Int).SetBytes(I[:32])
	if il.Cmp(curveN) >= 0 {
		return nil, invalidKey("derived tweak out of range for child %d", i)
	}
	childPt := add(scalarBaseMult(il), k.pt)
	if childPt.inf {
		return nil, invalidKey("derived point at infinity for child %d", i)
	}
	c := &ExtendedKey{
		version:  k.version,
		net:      k.net,
		script:   k.script,
		depth:    k.depth + 1,
		childNum: i,
		pt:       childPt,
	}
	copy(c.parentFP[:], hash160(k.pubKey[:])[:4])
	copy(c.chainCode[:], I[32:])
	copy(c.pubKey[:], childPt.compress())
	return c, nil
}

// String serialises the key back (base58check, same version bytes).
func (k *ExtendedKey) String() string {
	buf := make([]byte, 0, 78)
	buf = binary.BigEndian.AppendUint32(buf, k.version)
	buf = append(buf, k.depth)
	buf = append(buf, k.parentFP[:]...)
	buf = binary.BigEndian.AppendUint32(buf, k.childNum)
	buf = append(buf, k.chainCode[:]...)
	buf = append(buf, k.pubKey[:]...)
	return base58CheckEncode(buf)
}

// Identity is the key material (chain code and public key) without the version bytes and the
// depth/parent metadata: the same account key given as xpub, ypub or zpub (or with other
// metadata) has the same identity, and derives the same child public keys.
func (k *ExtendedKey) Identity() []byte {
	return append(append(make([]byte, 0, 65), k.chainCode[:]...), k.pubKey[:]...)
}

// ReceiveAddress derives the address at <key>/0/index (receive chain 0) in the key's script type.
func (k *ExtendedKey) ReceiveAddress(index uint32) (string, error) {
	chain, err := k.Child(0)
	if err != nil {
		return "", err
	}
	leaf, err := chain.Child(index)
	if err != nil {
		return "", err
	}
	return leaf.address()
}

// address encodes this key's own public key in its script type.
func (k *ExtendedKey) address() (string, error) {
	h := hash160(k.pubKey[:])
	switch k.script {
	case P2PKH:
		return base58CheckEncode(append([]byte{p2pkhVersion(k.net)}, h...)), nil
	case P2SHP2WPKH:
		redeem := append([]byte{0x00, 0x14}, h...)
		return base58CheckEncode(append([]byte{p2shVersion(k.net)}, hash160(redeem)...)), nil
	case P2WPKH:
		return segwitEncode(bech32HRP(k.net), 0, h)
	}
	return "", fmt.Errorf("btc: unsupported script type %q", k.script)
}

func p2pkhVersion(n Network) byte {
	if n == Mainnet {
		return 0x00
	}
	return 0x6f
}

func p2shVersion(n Network) byte {
	if n == Mainnet {
		return 0x05
	}
	return 0xc4
}

func bech32HRP(n Network) string {
	if n == Mainnet {
		return "bc"
	}
	return "tb"
}

func otherNetwork(n Network) Network {
	if n == Mainnet {
		return Testnet
	}
	return Mainnet
}

// CanonicalAddress is the form an address is compared and stored in: bech32/bech32m addresses
// are case-insensitive (all-uppercase is valid) and are lower-cased; base58 addresses are
// case-sensitive and are returned unchanged.
func CanonicalAddress(addr string) string {
	if pos := strings.LastIndexByte(addr, '1'); pos > 0 {
		if hrp := strings.ToLower(addr[:pos]); hrp == "bc" || hrp == "tb" {
			return strings.ToLower(addr)
		}
	}
	return addr
}

// ValidateAddress accepts P2PKH, P2SH (base58) and bech32 v0 P2WPKH/P2WSH and bech32m v1+ (P2TR)
// addresses for net; returns ErrWrongNetwork for a valid address of the other network,
// ErrInvalidAddress otherwise. Mixed-case bech32 is invalid; all-uppercase bech32 is fine.
func ValidateAddress(addr string, net Network) error {
	if net != Mainnet && net != Testnet {
		return fmt.Errorf("btc: unknown network %q", net)
	}
	if addr == "" || len(addr) > 90 {
		return ErrInvalidAddress
	}
	if pos := strings.LastIndexByte(addr, '1'); pos > 0 {
		hrp := strings.ToLower(addr[:pos])
		if hrp == "bc" || hrp == "tb" {
			if _, _, err := segwitDecode(hrp, addr); err != nil {
				return fmt.Errorf("%w: %v", ErrInvalidAddress, err)
			}
			if hrp != bech32HRP(net) {
				return ErrWrongNetwork
			}
			return nil
		}
	}
	payload, err := base58CheckDecode(addr)
	if err != nil || len(payload) != 21 {
		return ErrInvalidAddress
	}
	switch payload[0] {
	case p2pkhVersion(net), p2shVersion(net):
		return nil
	case p2pkhVersion(otherNetwork(net)), p2shVersion(otherNetwork(net)):
		return ErrWrongNetwork
	}
	return ErrInvalidAddress
}

// pubKeyHash returns HASH160 of the key's compressed public key (used by tests).
func (k *ExtendedKey) pubKeyHash() []byte { return hash160(k.pubKey[:]) }
