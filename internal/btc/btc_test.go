package btc

import (
	"bytes"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
)

// Test vector sources (all fetched from the canonical repositories):
//   BIP32:  https://github.com/bitcoin/bips/blob/master/bip-0032.mediawiki (test vectors 1, 2, 5)
//   BIP49:  https://github.com/bitcoin/bips/blob/master/bip-0049.mediawiki (test vector)
//   BIP84:  https://github.com/bitcoin/bips/blob/master/bip-0084.mediawiki (test vectors)
//   BIP173: https://github.com/bitcoin/bips/blob/master/bip-0173.mediawiki (test vectors)
//   BIP350: https://github.com/bitcoin/bips/blob/master/bip-0350.mediawiki (test vectors)
//   BIP381: https://github.com/bitcoin/bips/blob/master/bip-0381.mediawiki (pkh() xpub vector)
//   BIP382: https://github.com/bitcoin/bips/blob/master/bip-0382.mediawiki (wpkh() xpub vector)
//   Bitcoin Core src/test/data/key_io_valid.json (base58 address <-> scriptPubKey)

func mustParse(t *testing.T, s string, net Network) *ExtendedKey {
	t.Helper()
	k, err := ParseExtendedKey(s, net)
	if err != nil {
		t.Fatalf("ParseExtendedKey(%s): %v", s, err)
	}
	return k
}

func mustChild(t *testing.T, k *ExtendedKey, path ...uint32) *ExtendedKey {
	t.Helper()
	for _, i := range path {
		c, err := k.Child(i)
		if err != nil {
			t.Fatalf("Child(%d): %v", i, err)
		}
		k = c
	}
	return k
}

func TestBIP32PublicDerivation(t *testing.T) {
	cases := []struct {
		name   string
		parent string
		index  uint32
		child  string
	}{
		// Vector 1: m/0H/1/2H -> /2
		{"v1 m/0H/1/2H/2",
			"xpub6D4BDPcP2GT577Vvch3R8wDkScZWzQzMMUm3PWbmWvVJrZwQY4VUNgqFJPMM3No2dFDFGTsxxpG5uJh7n7epu4trkrX7x7DogT5Uv6fcLW5", 2,
			"xpub6FHa3pjLCk84BayeJxFW2SP4XRrFd1JYnxeLeU8EqN3vDfZmbqBqaGJAyiLjTAwm6ZLRQUMv1ZACTj37sR62cfN7fe5JnJ7dh8zL4fiyLHV"},
		// Vector 1: m/0H/1/2H/2 -> /1000000000
		{"v1 m/0H/1/2H/2/1000000000",
			"xpub6FHa3pjLCk84BayeJxFW2SP4XRrFd1JYnxeLeU8EqN3vDfZmbqBqaGJAyiLjTAwm6ZLRQUMv1ZACTj37sR62cfN7fe5JnJ7dh8zL4fiyLHV", 1000000000,
			"xpub6H1LXWLaKsWFhvm6RVpEL9P4KfRZSW7abD2ttkWP3SSQvnyA8FSVqNTEcYFgJS2UaFcxupHiYkro49S8yGasTvXEYBVPamhGW6cFJodrTHy"},
		// Vector 1: m/0H -> /1
		{"v1 m/0H/1",
			"xpub68Gmy5EdvgibQVfPdqkBBCHxA5htiqg55crXYuXoQRKfDBFA1WEjWgP6LHhwBZeNK1VTsfTFUHCdrfp1bgwQ9xv5ski8PX9rL2dZXvgGDnw", 1,
			"xpub6ASuArnXKPbfEwhqN6e3mwBcDTgzisQN1wXN9BJcM47sSikHjJf3UFHKkNAWbWMiGj7Wf5uMash7SyYq527Hqck2AxYysAA7xmALppuCkwQ"},
		// Vector 2: m -> /0
		{"v2 m/0",
			"xpub661MyMwAqRbcFW31YEwpkMuc5THy2PSt5bDMsktWQcFF8syAmRUapSCGu8ED9W6oDMSgv6Zz8idoc4a6mr8BDzTJY47LJhkJ8UB7WEGuduB", 0,
			"xpub69H7F5d8KSRgmmdJg2KhpAK8SR3DjMwAdkxj3ZuxV27CprR9LgpeyGmXUbC6wb7ERfvrnKZjXoUmmDznezpbZb7ap6r1D3tgFxHmwMkQTPH"},
		// Vector 2: m/0/2147483647H -> /1
		{"v2 m/0/2147483647H/1",
			"xpub6ASAVgeehLbnwdqV6UKMHVzgqAG8Gr6riv3Fxxpj8ksbH9ebxaEyBLZ85ySDhKiLDBrQSARLq1uNRts8RuJiHjaDMBU4Zn9h8LZNnBC5y4a", 1,
			"xpub6DF8uhdarytz3FWdA8TvFSvvAh8dP3283MY7p2V4SeE2wyWmG5mg5EwVvmdMVCQcoNJxGoWaU9DCWh89LojfZ537wTfunKau47EL2dhHKon"},
		// Vector 2: m/0/2147483647H/1/2147483646H -> /2
		{"v2 m/0/2147483647H/1/2147483646H/2",
			"xpub6ERApfZwUNrhLCkDtcHTcxd75RbzS1ed54G1LkBUHQVHQKqhMkhgbmJbZRkrgZw4koxb5JaHWkY4ALHY2grBGRjaDMzQLcgJvLJuZZvRcEL", 2,
			"xpub6FnCn6nSzZAw5Tw7cgR9bi15UV96gLZhjDstkXXxvCLsUXBGXPdSnLFbdpq8p9HmGsApME5hQTZ3emM2rnY5agb9rXpVGyy3bdW6EEgAtqt"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			k := mustParse(t, tc.parent, Mainnet)
			if got := k.String(); got != tc.parent {
				t.Fatalf("round trip: got %s", got)
			}
			if k.ScriptType() != P2PKH || k.Network() != Mainnet {
				t.Fatalf("got %s/%s", k.ScriptType(), k.Network())
			}
			c := mustChild(t, k, tc.index)
			if got := c.String(); got != tc.child {
				t.Fatalf("child mismatch:\n got  %s\n want %s", got, tc.child)
			}
		})
	}
}

func TestHardenedChildRefused(t *testing.T) {
	k := mustParse(t, "xpub661MyMwAqRbcFW31YEwpkMuc5THy2PSt5bDMsktWQcFF8syAmRUapSCGu8ED9W6oDMSgv6Zz8idoc4a6mr8BDzTJY47LJhkJ8UB7WEGuduB", Mainnet)
	if _, err := k.Child(0x80000000); err == nil {
		t.Fatal("hardened derivation from public key must fail")
	}
	if _, err := k.ReceiveAddress(0x80000000); err == nil {
		t.Fatal("hardened address index must fail")
	}
}

func TestBIP32Vector5Invalid(t *testing.T) {
	for _, s := range []string{
		"xpub661MyMwAqRbcEYS8w7XLSVeEsBXy79zSzH1J8vCdxAZningWLdN3zgtU6LBpB85b3D2yc8sfvZU521AAwdZafEz7mnzBBsz4wKY5fTtTQBm",
		"xprv9s21ZrQH143K24Mfq5zL5MhWK9hUhhGbd45hLXo2Pq2oqzMMo63oStZzFGTQQD3dC4H2D5GBj7vWvSQaaBv5cxi9gafk7NF3pnBju6dwKvH",
		"xpub661MyMwAqRbcEYS8w7XLSVeEsBXy79zSzH1J8vCdxAZningWLdN3zgtU6Txnt3siSujt9RCVYsx4qHZGc62TG4McvMGcAUjeuwZdduYEvFn",
		"xprv9s21ZrQH143K24Mfq5zL5MhWK9hUhhGbd45hLXo2Pq2oqzMMo63oStZzFGpWnsj83BHtEy5Zt8CcDr1UiRXuWCmTQLxEK9vbz5gPstX92JQ",
		"xpub661MyMwAqRbcEYS8w7XLSVeEsBXy79zSzH1J8vCdxAZningWLdN3zgtU6N8ZMMXctdiCjxTNq964yKkwrkBJJwpzZS4HS2fxvyYUA4q2Xe4",
		"xprv9s21ZrQH143K24Mfq5zL5MhWK9hUhhGbd45hLXo2Pq2oqzMMo63oStZzFAzHGBP2UuGCqWLTAPLcMtD9y5gkZ6Eq3Rjuahrv17fEQ3Qen6J",
		"xprv9s2SPatNQ9Vc6GTbVMFPFo7jsaZySyzk7L8n2uqKXJen3KUmvQNTuLh3fhZMBoG3G4ZW1N2kZuHEPY53qmbZzCHshoQnNf4GvELZfqTUrcv",
		"xpub661no6RGEX3uJkY4bNnPcw4URcQTrSibUZ4NqJEw5eBkv7ovTwgiT91XX27VbEXGENhYRCf7hyEbWrR3FewATdCEebj6znwMfQkhRYHRLpJ",
		"xprv9s21ZrQH4r4TsiLvyLXqM9P7k1K3EYhA1kkD6xuquB5i39AU8KF42acDyL3qsDbU9NmZn6MsGSUYZEsuoePmjzsB3eFKSUEh3Gu1N3cqVUN",
		"xpub661MyMwAuDcm6CRQ5N4qiHKrJ39Xe1R1NyfouMKTTWcguwVcfrZJaNvhpebzGerh7gucBvzEQWRugZDuDXjNDRmXzSZe4c7mnTK97pTvGS8",
		"DMwo58pR1QLEFihHiXPVykYB6fJmsTeHvyTp7hRThAtCX8CvYzgPcn8XnmdfHGMQzT7ayAmfo4z3gY5KfbrZWZ6St24UVf2Qgo6oujFktLHdHY4",
		"DMwo58pR1QLEFihHiXPVykYB6fJmsTeHvyTp7hRThAtCX8CvYzgPcn8XnmdfHPmHJiEDXkTiJTVV9rHEBUem2mwVbbNfvT2MTcAqj3nesx8uBf9",
		"xprv9s21ZrQH143K24Mfq5zL5MhWK9hUhhGbd45hLXo2Pq2oqzMMo63oStZzF93Y5wvzdUayhgkkFoicQZcP3y52uPPxFnfoLZB21Teqt1VvEHx",
		"xprv9s21ZrQH143K24Mfq5zL5MhWK9hUhhGbd45hLXo2Pq2oqzMMo63oStZzFAzHGBP2UuGCqWLTAPLcMtD5SDKr24z3aiUvKr9bJpdrcLg1y3G",
		"xpub661MyMwAqRbcEYS8w7XLSVeEsBXy79zSzH1J8vCdxAZningWLdN3zgtU6Q5JXayek4PRsn35jii4veMimro1xefsM58PgBMrvdYre8QyULY",
		"xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHL",
	} {
		k, err := ParseExtendedKey(s, Mainnet)
		if err == nil {
			t.Errorf("accepted invalid key %s -> %s", s, k)
			continue
		}
		if !errors.Is(err, ErrInvalidKey) {
			t.Errorf("%s: error %v is not ErrInvalidKey", s, err)
		}
	}
}

const bip84AccountZpub = "zpub6rFR7y4Q2AijBEqTUquhVz398htDFrtymD9xYYfG1m4wAcvPhXNfE3EfH1r1ADqtfSdVCToUG868RvUUkgDKf31mGDtKsAYz2oz2AGutZYs"

func TestBIP84(t *testing.T) {
	k := mustParse(t, bip84AccountZpub, Mainnet)
	if k.ScriptType() != P2WPKH {
		t.Fatalf("script type %s", k.ScriptType())
	}
	for i, want := range []string{
		"bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu", // m/84'/0'/0'/0/0
		"bc1qnjg0jd8228aq7egyzacy8cys3knf9xvrerkf9g", // m/84'/0'/0'/0/1
	} {
		got, err := k.ReceiveAddress(uint32(i))
		if err != nil {
			t.Fatal(err)
		}
		if got != want {
			t.Errorf("receive %d: got %s want %s", i, got, want)
		}
		if err := ValidateAddress(got, Mainnet); err != nil {
			t.Errorf("ValidateAddress(%s): %v", got, err)
		}
	}
	// Published public keys.
	if got := hex.EncodeToString(mustChild(t, k, 0, 0).pubKey[:]); got != "0330d54fd0dd420a6e5f8d3624f5f3482cae350f79d5f0753bf5beef9c2d91af3c" {
		t.Errorf("pubkey 0/0: %s", got)
	}
	// First change address m/84'/0'/0'/1/0.
	change, err := mustChild(t, k, 1, 0).address()
	if err != nil {
		t.Fatal(err)
	}
	if change != "bc1q8c6fshw2dlwun7ekn9qwf37cu2rn755upcp6el" {
		t.Errorf("change: got %s", change)
	}
}

func TestBIP49(t *testing.T) {
	// account0Xpub for m/49'/1'/0' (testnet), published with upub version bytes.
	k := mustParse(t, "upub5EFU65HtV5TeiSHmZZm7FUffBGy8UKeqp7vw43jYbvZPpoVsgU93oac7Wk3u6moKegAEWtGNF8DehrnHtv21XXEMYRUocHqguyjknFHYfgY", Testnet)
	if k.ScriptType() != P2SHP2WPKH || k.Network() != Testnet {
		t.Fatalf("got %s/%s", k.ScriptType(), k.Network())
	}
	got, err := k.ReceiveAddress(0)
	if err != nil {
		t.Fatal(err)
	}
	if got != "2Mww8dCYPUpKHofjgcXcBCEGmniw9CoaiD2" {
		t.Fatalf("got %s", got)
	}
	if err := ValidateAddress(got, Testnet); err != nil {
		t.Fatal(err)
	}
	if err := ValidateAddress(got, Mainnet); !errors.Is(err, ErrWrongNetwork) {
		t.Fatalf("want ErrWrongNetwork, got %v", err)
	}
}

func TestP2PKHFromXpub(t *testing.T) {
	// BIP381: pkh([bd16bee5/2147483647h]xpub69H7.../0) -> 76a914ebdc90806a9c4356c1c88e42216611e1cb4c1c1788ac
	k := mustParse(t, "xpub69H7F5dQzmVd3vPuLKtcXJziMEQByuDidnX3YdwgtNsecY5HRGtAAQC5mXTt4dsv9RzyjgDjAQs9VGVV6ydYCHnprc9vvaA5YtqWyL6hyds", Mainnet)
	leaf := mustChild(t, k, 0)
	const wantHash = "ebdc90806a9c4356c1c88e42216611e1cb4c1c17"
	if got := hex.EncodeToString(leaf.pubKeyHash()); got != wantHash {
		t.Fatalf("hash160: got %s want %s", got, wantHash)
	}
	addr, err := leaf.address()
	if err != nil {
		t.Fatal(err)
	}
	payload, err := base58CheckDecode(addr)
	if err != nil || len(payload) != 21 || payload[0] != 0x00 || hex.EncodeToString(payload[1:]) != wantHash {
		t.Fatalf("address %s does not encode version 0 + %s (%v)", addr, wantHash, err)
	}
	if !strings.HasPrefix(addr, "1") {
		t.Fatalf("mainnet P2PKH must start with 1: %s", addr)
	}
	if err := ValidateAddress(addr, Mainnet); err != nil {
		t.Fatal(err)
	}
}

func TestP2WPKHDerivationBIP382(t *testing.T) {
	// BIP382: wpkh([ffffffff/13']xpub69H7F5d8.../1/2/*) -> programs for /1/2/0, /1/2/1, /1/2/2.
	k := mustParse(t, "xpub69H7F5d8KSRgmmdJg2KhpAK8SR3DjMwAdkxj3ZuxV27CprR9LgpeyGmXUbC6wb7ERfvrnKZjXoUmmDznezpbZb7ap6r1D3tgFxHmwMkQTPH", Mainnet)
	branch := mustChild(t, k, 1, 2)
	for i, want := range []string{
		"326b2249e3a25d5dc60935f044ee835d090ba859",
		"af0bd98abc2f2cae66e36896a39ffe2d32984fb7",
		"1fa798efd1cbf95cebf912c031b8a4a6e9fb9f27",
	} {
		if got := hex.EncodeToString(mustChild(t, branch, uint32(i)).pubKeyHash()); got != want {
			t.Errorf("/1/2/%d: got %s want %s", i, got, want)
		}
	}
}

// reencode replaces the version bytes of a serialized extended key.
func reencode(t *testing.T, s string, version []byte) string {
	t.Helper()
	p, err := base58CheckDecode(s)
	if err != nil {
		t.Fatal(err)
	}
	p = append([]byte{}, p...)
	copy(p[:4], version)
	return base58CheckEncode(p)
}

func TestExtendedKeyErrors(t *testing.T) {
	// zpub with Testnet.
	if _, err := ParseExtendedKey(bip84AccountZpub, Testnet); !errors.Is(err, ErrWrongNetwork) {
		t.Errorf("zpub on testnet: %v", err)
	}
	// vpub with Mainnet (BIP84 account key re-encoded with vpub version 0x045f1cf6).
	vpub := reencode(t, bip84AccountZpub, []byte{0x04, 0x5f, 0x1c, 0xf6})
	if !strings.HasPrefix(vpub, "vpub") {
		t.Fatalf("re-encoded key %s", vpub)
	}
	if _, err := ParseExtendedKey(vpub, Mainnet); !errors.Is(err, ErrWrongNetwork) {
		t.Errorf("vpub on mainnet: %v", err)
	}
	kv := mustParse(t, vpub, Testnet)
	if kv.ScriptType() != P2WPKH {
		t.Errorf("vpub script type %s", kv.ScriptType())
	}
	if a, err := kv.ReceiveAddress(0); err != nil || !strings.HasPrefix(a, "tb1q") {
		t.Errorf("vpub address %s %v", a, err)
	}
	// tpub with Mainnet.
	tpub := reencode(t, "xpub661MyMwAqRbcFW31YEwpkMuc5THy2PSt5bDMsktWQcFF8syAmRUapSCGu8ED9W6oDMSgv6Zz8idoc4a6mr8BDzTJY47LJhkJ8UB7WEGuduB", []byte{0x04, 0x35, 0x87, 0xcf})
	if _, err := ParseExtendedKey(tpub, Mainnet); !errors.Is(err, ErrWrongNetwork) {
		t.Errorf("tpub on mainnet: %v", err)
	}
	// Private keys refused: BIP32 vector 1 master xprv, BIP84 zprv, BIP49 uprv.
	for _, prv := range []string{
		"xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi",
		"zprvAdG4iTXWBoARxkkzNpNh8r6Qag3irQB8PzEMkAFeTRXxHpbF9z4QgEvBRmfvqWvGp42t42nvgGpNgYSJA9iefm1yYNZKEm7z6qUWCroSQnE",
		"uprv91G7gZkzehuMVxDJTYE6tLivdF8e4rvzSu1LFfKw3b2Qx1Aj8vpoFnHdfUZ3hmi9jsvPifmZ24RTN2KhwB8BfMLTVqaBReibyaFFcTP1s9n",
	} {
		for _, net := range []Network{Mainnet, Testnet} {
			_, err := ParseExtendedKey(prv, net)
			if err == nil || !strings.Contains(err.Error(), "private keys are not accepted") {
				t.Errorf("private key %s on %s: %v", prv[:4], net, err)
			}
		}
	}
	// Bad checksum (last character altered).
	bad := bip84AccountZpub[:len(bip84AccountZpub)-1] + "t"
	if _, err := ParseExtendedKey(bad, Mainnet); !errors.Is(err, ErrInvalidKey) {
		t.Errorf("bad checksum: %v", err)
	}
	// Garbage / truncated.
	for _, s := range []string{"", "zpub", bip84AccountZpub[:100], "not a key 0OIl"} {
		if _, err := ParseExtendedKey(s, Mainnet); !errors.Is(err, ErrInvalidKey) {
			t.Errorf("%q: %v", s, err)
		}
	}
}

func TestParseNetwork(t *testing.T) {
	for _, s := range []string{"mainnet", "testnet"} {
		if n, err := ParseNetwork(s); err != nil || string(n) != s {
			t.Errorf("%s: %v %v", s, n, err)
		}
	}
	for _, s := range []string{"", "regtest", "Mainnet", "signet"} {
		if _, err := ParseNetwork(s); err == nil {
			t.Errorf("%q accepted", s)
		}
	}
}

func TestValidateAddressSegwitValid(t *testing.T) {
	// BIP350 valid segwit addresses (supersedes BIP173's list for v1+).
	for _, a := range []string{
		"BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4",
		"tb1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3q0sl5k7",
		"bc1pw508d6qejxtdg4y5r3zarvary0c5xw7kw508d6qejxtdg4y5r3zarvary0c5xw7kt5nd6y",
		"BC1SW50QGDZ25J",
		"bc1zw508d6qejxtdg4y5r3zarvaryvaxxpcs",
		"tb1qqqqqp399et2xygdj5xreqhjjvcmzhxw4aywxecjdzew6hylgvsesrxh6hy",
		"tb1pqqqqp399et2xygdj5xreqhjjvcmzhxw4aywxecjdzew6hylgvsesf3hn0c",
		"bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0",
		// BIP173 example addresses.
		"bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
		"tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx",
		"bc1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3qccfmv3",
	} {
		net := Mainnet
		if strings.HasPrefix(strings.ToLower(a), "tb1") {
			net = Testnet
		}
		if err := ValidateAddress(a, net); err != nil {
			t.Errorf("%s on %s: %v", a, net, err)
		}
		if err := ValidateAddress(a, otherNetwork(net)); !errors.Is(err, ErrWrongNetwork) {
			t.Errorf("%s on %s: want ErrWrongNetwork, got %v", a, otherNetwork(net), err)
		}
	}
}

func TestValidateAddressSegwitScriptPubKey(t *testing.T) {
	// BIP350 valid addresses with their scriptPubKeys: check decoded program and re-encoding.
	for a, spk := range map[string]string{
		"BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4":                                 "0014751e76e8199196d454941c45d1b3a323f1433bd6",
		"bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0":             "512079be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
		"tb1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3q0sl5k7":             "00201863143c14c5166804bd19203356da136c985678cd4d27a1b8c6329604903262",
		"bc1zw508d6qejxtdg4y5r3zarvaryvaxxpcs":                                       "5210751e76e8199196d454941c45d1b3a323",
		"tb1pqqqqp399et2xygdj5xreqhjjvcmzhxw4aywxecjdzew6hylgvsesf3hn0c":             "5120000000c4a5cad46221b2a187905e5266362b99d5e91c6ce24d165dab93e86433",
		"bc1pw508d6qejxtdg4y5r3zarvary0c5xw7kw508d6qejxtdg4y5r3zarvary0c5xw7kt5nd6y": "5128751e76e8199196d454941c45d1b3a323f1433bd6751e76e8199196d454941c45d1b3a323f1433bd6",
	} {
		hrp := strings.ToLower(a[:2])
		ver, prog, err := segwitDecode(hrp, a)
		if err != nil {
			t.Errorf("%s: %v", a, err)
			continue
		}
		op := byte(0)
		if ver > 0 {
			op = byte(0x50 + ver)
		}
		got := hex.EncodeToString(append([]byte{op, byte(len(prog))}, prog...))
		if got != spk {
			t.Errorf("%s: scriptPubKey %s want %s", a, got, spk)
		}
		enc, err := segwitEncode(hrp, ver, prog)
		if err != nil || enc != strings.ToLower(a) {
			t.Errorf("%s: re-encoded %s %v", a, enc, err)
		}
	}
}

func TestValidateAddressSegwitInvalid(t *testing.T) {
	for _, a := range []string{
		// BIP350 invalid addresses.
		"tc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vq5zuyut",
		"bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqh2y7hd", // bech32 used for v1
		"tb1z0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqglt7rf", // bech32 used for v2
		"BC1S0XLXVLHEMJA6C4DQV22UAPCTQUPFHLXM9H8Z3K2E72Q4K9HCZ7VQ54WELL", // bech32 used for v16
		"bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kemeawh",                     // bech32m used for v0
		"tb1q0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vq24jc47", // bech32m used for v0
		"bc1p38j9r5y49hruaue7wxjce0updqjuyyx0kh56v8s25huc6995vvpql3jow4",
		"BC130XLXVLHEMJA6C4DQV22UAPCTQUPFHLXM9H8Z3K2E72Q4K9HCZ7VQ7ZWS8R",
		"bc1pw5dgrnzv",
		"bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7v8n0nx0muaewav253zgeav",
		"BC1QR508D6QEJXTDG4Y5R3ZARVARYV98GJ9P",
		"tb1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vq47Zagq", // mixed case
		"bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7v07qwwzcrf",
		"tb1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vpggkg4j",
		"bc1gmk9yu",
		// BIP173 invalid addresses.
		"tc1qw508d6qejxtdg4y5r3zarvary0c5xw7kg3g4ty",
		"bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t5", // wrong checksum
		"BC13W508D6QEJXTDG4Y5R3ZARVARY0C5XW7KN40WF2",
		"bc1rw5uspcuh",
		"bc10w508d6qejxtdg4y5r3zarvary0c5xw7kw508d6qejxtdg4y5r3zarvary0c5xw7kw5rljs90",
		"tb1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3q0sL5k7", // mixed case
		"bc1zw508d6qejxtdg4y5r3zarvaryvqyzf3du",
		"tb1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3pjxtptv",
		// BIP173-era v1+ addresses encoded with bech32 (invalid since BIP350).
		"bc1pw508d6qejxtdg4y5r3zarvary0c5xw7kw508d6qejxtdg4y5r3zarvary0c5xw7k7grplx",
		"BC1SW50QA3JX3S",
	} {
		for _, net := range []Network{Mainnet, Testnet} {
			if err := ValidateAddress(a, net); !errors.Is(err, ErrInvalidAddress) {
				t.Errorf("%s on %s: want ErrInvalidAddress, got %v", a, net, err)
			}
		}
	}
}

func TestBech32Generic(t *testing.T) {
	// BIP173 / BIP350 valid generic strings.
	for _, s := range []string{
		"A12UEL5L", "a12uel5l",
		"an83characterlonghumanreadablepartthatcontainsthenumber1andtheexcludedcharactersbio1tt5tgs",
		"abcdef1qpzry9x8gf2tvdw0s3jn54khce6mua7lmqqqxw",
		"11qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqc8247j",
		"split1checkupstagehandshakeupstreamerranterredcaperred2y9e3w",
		"?1ezyfcl",
		"A1LQFN3A", "a1lqfn3a",
		"an83characterlonghumanreadablepartthatcontainsthetheexcludedcharactersbioandnumber11sg7hg6",
		"abcdef1l7aum6echk45nj3s0wdvt2fg8x9yrzpqzd3ryx",
		"11llllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllludsr8",
		"split1checkupstagehandshakeupstreamerranterredcaperredlc445v",
		"?1v759aa",
	} {
		if _, _, _, err := bech32Decode(s); err != nil {
			t.Errorf("%s: %v", s, err)
		}
	}
	for _, s := range []string{
		"\x201nwldj5", "\x7f1axkwrx", "\x801eym55h",
		"an84characterslonghumanreadablepartthatcontainsthenumber1andtheexcludedcharactersbio1569pvx",
		"pzry9x0s0muk", "1pzry9x0s0muk", "x1b4n0q5v", "li1dgmt3", "de1lg7wt\xff",
		"A1G7SGD8", "10a06t8", "1qzzfhee",
		"\x201xj0phk", "\x7f1g6xzxy", "\x801vctc34",
		"an84characterslonghumanreadablepartthatcontainsthetheexcludedcharactersbioandnumber11d6pts4",
		"qyrz8wqd2c9m", "1qyrz8wqd2c9m", "y1b0jsk6g", "lt1igcx5c0", "in1muywd",
		"mm1crxm3i", "au1s5cgom", "M1VUXWEZ", "16plkw9", "1p2gdwpf",
	} {
		if _, _, _, err := bech32Decode(s); err == nil {
			t.Errorf("%q accepted", s)
		}
	}
}

func TestValidateAddressBase58(t *testing.T) {
	// Bitcoin Core key_io_valid.json: address -> scriptPubKey.
	vectors := []struct {
		addr string
		net  Network
		spk  string
	}{
		{"1FsSia9rv4NeEwvJ2GvXrX7LyxYspbN2mo", Mainnet, "76a914a31c06bd463e3923bc1aadbde48b16976c08071788ac"},
		{"36j4NfKv6Akva9amjWrLG6MuSQym1GuEmm", Mainnet, "a914373b819a068f32b7a6b38b6b38729647cfde01c287"},
		{"mzK2FFDEhxqHcmrJw1ysqFkVyhUULo45hZ", Testnet, "76a914ce28b26c57472737f5c3561a1761185bd8589a4388ac"},
		{"2NC2hEhe28ULKAJkW5MjZ3jtTMJdvXmByvK", Testnet, "a914ce0bba75891ff9ec60148d4bd4a09ee2dc5c933187"},
		{"n4YNbYuFdPwFrxSP8sjHFbAhUbLMUiY9jE", Testnet, "76a914fc8f9851f3c1e4719cd0b8e4816dd4e88c72e52888ac"},
		{"2N1r7aC69VHeE7yQJPDLi9T1PYq4wnwvjuT", Testnet, "a9145e5a35ab44b3efaea5129ba22b88ba3e2976614587"},
		{"2Mww8dCYPUpKHofjgcXcBCEGmniw9CoaiD2", Testnet, ""}, // BIP49
	}
	for _, v := range vectors {
		if err := ValidateAddress(v.addr, v.net); err != nil {
			t.Errorf("%s on %s: %v", v.addr, v.net, err)
		}
		if err := ValidateAddress(v.addr, otherNetwork(v.net)); !errors.Is(err, ErrWrongNetwork) {
			t.Errorf("%s on %s: want ErrWrongNetwork, got %v", v.addr, otherNetwork(v.net), err)
		}
		if v.spk == "" {
			continue
		}
		// Re-encode from the scriptPubKey to check the base58check encoder.
		spk, _ := hex.DecodeString(v.spk)
		var payload []byte
		if spk[0] == 0x76 { // P2PKH
			payload = append([]byte{p2pkhVersion(v.net)}, spk[3:23]...)
		} else { // P2SH
			payload = append([]byte{p2shVersion(v.net)}, spk[2:22]...)
		}
		if got := base58CheckEncode(payload); got != v.addr {
			t.Errorf("encode: got %s want %s", got, v.addr)
		}
	}
	for _, a := range []string{
		"",
		"1FsSia9rv4NeEwvJ2GvXrX7LyxYspbN2mn",       // checksum altered
		"1FsSia9rv4NeEwvJ2GvXrX7LyxYspbN2m0",       // invalid base58 char
		"1FsSia9rv4NeEwvJ2GvXrX7LyxYspbN2",         // truncated
		"xpub661MyMwAqRbcFW31YEwpkMuc5THy2PSt5bDM", // garbage
		bip84AccountZpub,                           // an extended key is not an address
		"bcrt1qdavt4j2sd7dlhqsavtnfxvzppw6k7qy97tmnu9",
		" 1FsSia9rv4NeEwvJ2GvXrX7LyxYspbN2mo",
	} {
		for _, net := range []Network{Mainnet, Testnet} {
			if err := ValidateAddress(a, net); !errors.Is(err, ErrInvalidAddress) {
				t.Errorf("%q on %s: want ErrInvalidAddress, got %v", a, net, err)
			}
		}
	}
}

func TestDecompressRejectsOffCurve(t *testing.T) {
	// x = 7 has no y on secp256k1 (BIP32 vector 5 "invalid pubkey 02..07").
	b, _ := hex.DecodeString("020000000000000000000000000000000000000000000000000000000000000007")
	if _, err := decompress(b); err == nil {
		t.Fatal("accepted off-curve point")
	}
	// Generator round trip.
	g := generator()
	pt, err := decompress(g.compress())
	if err != nil || pt.x.Cmp(g.x) != 0 || pt.y.Cmp(g.y) != 0 {
		t.Fatalf("generator round trip failed: %v", err)
	}
}

func TestIdentityIgnoresVersion(t *testing.T) {
	z := mustParse(t, bip84AccountZpub, Mainnet)
	x := *z
	x.version = 0x0488b21e // the same account key serialised as an xpub
	xs := x.String()
	if xs == bip84AccountZpub {
		t.Fatal("re-encoded key should differ in its string form")
	}
	k := mustParse(t, xs, Mainnet)
	if !bytes.Equal(k.Identity(), z.Identity()) {
		t.Fatal("same key material with other version bytes must have the same identity")
	}
	c, err := z.Child(0)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(c.Identity(), z.Identity()) {
		t.Fatal("a different key must have a different identity")
	}
}

func TestCanonicalAddress(t *testing.T) {
	for _, c := range []struct{ in, want string }{
		{"bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu", "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu"},
		{"BC1QCR8TE4KR609GCAWUTMRZA0J4XV80JY8Z306FYU", "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu"},
		{"TB1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KXPJZSX", "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx"},
		// base58 is case-sensitive: never changed
		{"1FsSia9rv4NeEwvJ2GvXrX7LyxYspbN2mo", "1FsSia9rv4NeEwvJ2GvXrX7LyxYspbN2mo"},
		{"2NC2hEhe28ULKAJkW5MjZ3jtTMJdvXmByvK", "2NC2hEhe28ULKAJkW5MjZ3jtTMJdvXmByvK"},
		{"mzK2FFDEhxqHcmrJw1ysqFkVyhUULo45hZ", "mzK2FFDEhxqHcmrJw1ysqFkVyhUULo45hZ"},
	} {
		if got := CanonicalAddress(c.in); got != c.want {
			t.Errorf("CanonicalAddress(%s) = %s, want %s", c.in, got, c.want)
		}
		if got := CanonicalAddress(c.want); got != c.want {
			t.Errorf("CanonicalAddress is not idempotent on %s", c.want)
		}
	}
}
