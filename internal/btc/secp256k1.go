package btc

import (
	"errors"
	"math/big"
)

// Minimal secp256k1 arithmetic over math/big, in affine coordinates.
// Only public data is processed (point decompression, point addition and
// scalar multiplication of the generator during non-hardened BIP32
// derivation), so constant-time behaviour is not required.

var (
	curveP  = mustHex("fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f")
	curveN  = mustHex("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141")
	curveGx = mustHex("79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798")
	curveGy = mustHex("483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8")
	curveB  = big.NewInt(7)

	// sqrtExp = (p+1)/4; valid because p = 3 (mod 4).
	sqrtExp = new(big.Int).Rsh(new(big.Int).Add(curveP, big.NewInt(1)), 2)
)

func mustHex(s string) *big.Int {
	v, ok := new(big.Int).SetString(s, 16)
	if !ok {
		panic("btc: bad curve constant")
	}
	return v
}

// point is an affine secp256k1 point; inf marks the point at infinity.
type point struct {
	x, y *big.Int
	inf  bool
}

var errNotOnCurve = errors.New("point is not on the secp256k1 curve")

func generator() point {
	return point{x: new(big.Int).Set(curveGx), y: new(big.Int).Set(curveGy)}
}

func mod(v *big.Int) *big.Int { return v.Mod(v, curveP) }

// curveRHS returns x^3 + 7 mod p.
func curveRHS(x *big.Int) *big.Int {
	r := new(big.Int).Mul(x, x)
	r.Mul(r, x)
	r.Add(r, curveB)
	return mod(r)
}

func (pt point) onCurve() bool {
	if pt.inf {
		return false
	}
	if pt.x.Sign() < 0 || pt.x.Cmp(curveP) >= 0 || pt.y.Sign() < 0 || pt.y.Cmp(curveP) >= 0 {
		return false
	}
	y2 := mod(new(big.Int).Mul(pt.y, pt.y))
	return y2.Cmp(curveRHS(pt.x)) == 0
}

// decompress parses a 33-byte SEC1 compressed public key.
func decompress(b []byte) (point, error) {
	if len(b) != 33 || (b[0] != 0x02 && b[0] != 0x03) {
		return point{}, errors.New("public key must be 33 bytes with a 0x02/0x03 prefix")
	}
	x := new(big.Int).SetBytes(b[1:])
	if x.Cmp(curveP) >= 0 {
		return point{}, errNotOnCurve
	}
	rhs := curveRHS(x)
	y := new(big.Int).Exp(rhs, sqrtExp, curveP)
	if mod(new(big.Int).Mul(y, y)).Cmp(rhs) != 0 {
		return point{}, errNotOnCurve
	}
	if y.Bit(0) != uint(b[0]&1) {
		y.Sub(curveP, y)
	}
	pt := point{x: x, y: y}
	if !pt.onCurve() {
		return point{}, errNotOnCurve
	}
	return pt, nil
}

// compress serialises a point in 33-byte SEC1 compressed form.
func (pt point) compress() []byte {
	out := make([]byte, 33)
	out[0] = 0x02 | byte(pt.y.Bit(0))
	pt.x.FillBytes(out[1:])
	return out
}

func add(a, b point) point {
	if a.inf {
		return b
	}
	if b.inf {
		return a
	}
	if a.x.Cmp(b.x) == 0 {
		if a.y.Cmp(b.y) != 0 || a.y.Sign() == 0 {
			return point{inf: true} // P + (-P)
		}
		return double(a)
	}
	// lambda = (y2 - y1) / (x2 - x1)
	num := mod(new(big.Int).Sub(b.y, a.y))
	den := mod(new(big.Int).Sub(b.x, a.x))
	den.ModInverse(den, curveP)
	lambda := mod(num.Mul(num, den))
	return finish(a, b.x, lambda)
}

func double(a point) point {
	if a.inf || a.y.Sign() == 0 {
		return point{inf: true}
	}
	// lambda = 3x^2 / 2y
	num := new(big.Int).Mul(a.x, a.x)
	num.Mul(num, big.NewInt(3))
	den := new(big.Int).Lsh(a.y, 1)
	den.ModInverse(mod(den), curveP)
	lambda := mod(num.Mul(num, den))
	return finish(a, a.x, lambda)
}

// finish computes x3 = lambda^2 - x1 - x2, y3 = lambda(x1 - x3) - y1.
func finish(a point, x2, lambda *big.Int) point {
	x3 := new(big.Int).Mul(lambda, lambda)
	x3.Sub(x3, a.x)
	x3.Sub(x3, x2)
	mod(x3)
	y3 := new(big.Int).Sub(a.x, x3)
	y3.Mul(y3, lambda)
	y3.Sub(y3, a.y)
	mod(y3)
	return point{x: x3, y: y3}
}

// scalarBaseMult returns k*G using double-and-add.
func scalarBaseMult(k *big.Int) point {
	res := point{inf: true}
	g := generator()
	for i := k.BitLen() - 1; i >= 0; i-- {
		res = double(res)
		if k.Bit(i) == 1 {
			res = add(res, g)
		}
	}
	return res
}
