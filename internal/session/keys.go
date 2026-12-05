package session

import (
	"crypto/ed25519"
	"crypto/sha512"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"

	"golang.org/x/crypto/curve25519"
)

// Keypair is a Session account's derived keys.
type Keypair struct {
	Seed16    []byte
	Ed25519PK []byte
	Ed25519SK []byte
	X25519PK  []byte
	X25519SK  []byte
	SessionID string // hex, 05-prefixed
}

// FromMnemonic derives the keypair from a 13-word recovery phrase.
func FromMnemonic(phrase string) (*Keypair, error) {
	seed, err := DecodeMnemonic(phrase)
	if err != nil {
		return nil, err
	}
	return FromSeed(seed)
}

// FromSeed derives the keypair from the 16-byte mnemonic seed.
func FromSeed(seed16 []byte) (*Keypair, error) {
	if len(seed16) != 16 {
		return nil, fmt.Errorf("seed must be 16 bytes, got %d", len(seed16))
	}
	// Session zero-pads its 128-bit seed to libsodium's 32-byte seed size.
	seed32 := make([]byte, 32)
	copy(seed32, seed16)

	edPriv := ed25519.NewKeyFromSeed(seed32)
	edPub := edPriv.Public().(ed25519.PublicKey)

	// libsodium's crypto_sign_ed25519_sk_to_curve25519: SHA-512 over the seed,
	// first half clamped.
	h := sha512.Sum512(seed32)
	xsk := make([]byte, 32)
	copy(xsk, h[:32])
	xsk[0] &= 248
	xsk[31] &= 127
	xsk[31] |= 64

	xpk, err := curve25519.X25519(xsk, curve25519.Basepoint)
	if err != nil {
		return nil, err
	}

	return &Keypair{
		Seed16:    append([]byte(nil), seed16...),
		Ed25519PK: append([]byte(nil), edPub...),
		Ed25519SK: append([]byte(nil), edPriv...),
		X25519PK:  xpk,
		X25519SK:  xsk,
		SessionID: "05" + hex.EncodeToString(xpk),
	}, nil
}

// SessionIDToX25519 strips the 05 prefix off a hex Session ID.
func SessionIDToX25519(sessionID string) ([]byte, error) {
	raw, err := hex.DecodeString(sessionID)
	if err != nil {
		return nil, fmt.Errorf("session ID is not valid hex: %w", err)
	}
	if len(raw) != 33 || raw[0] != 0x05 {
		return nil, errors.New("not a standard (05-prefixed) Session ID")
	}
	return raw[1:], nil
}

// Ed25519PKToSessionID maps a sender's Ed25519 public key to their Session ID.
func Ed25519PKToSessionID(edPK []byte) (string, error) {
	xpk, err := ed25519PKToX25519PK(edPK)
	if err != nil {
		return "", err
	}
	return "05" + hex.EncodeToString(xpk), nil
}

var (
	edP   = new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 255), big.NewInt(19))
	edOne = big.NewInt(1)
)

// ed25519PKToX25519PK converts an Edwards public key (compressed y coordinate)
// to its Montgomery u coordinate: u = (1+y)/(1-y) mod p.
func ed25519PKToX25519PK(edPK []byte) ([]byte, error) {
	if len(edPK) != 32 {
		return nil, fmt.Errorf("ed25519 public key must be 32 bytes, got %d", len(edPK))
	}
	yb := make([]byte, 32)
	for i := range edPK {
		yb[i] = edPK[31-i] // little-endian -> big.Int
	}
	yb[0] &= 0x7f // clear the sign bit (top bit of the last little-endian byte)
	y := new(big.Int).SetBytes(yb)
	if y.Cmp(edP) >= 0 {
		return nil, errors.New("invalid ed25519 public key")
	}

	num := new(big.Int).Add(edOne, y)
	num.Mod(num, edP)
	den := new(big.Int).Sub(edOne, y)
	den.Mod(den, edP)
	if den.Sign() == 0 {
		return nil, errors.New("invalid ed25519 public key")
	}
	inv := new(big.Int).ModInverse(den, edP)
	if inv == nil {
		return nil, errors.New("invalid ed25519 public key")
	}
	u := new(big.Int).Mul(num, inv)
	u.Mod(u, edP)

	out := u.FillBytes(make([]byte, 32))
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return out, nil
}
