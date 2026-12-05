package session

import (
	"testing"

	"golang.org/x/crypto/blake2b"
	"golang.org/x/crypto/nacl/box"
)

// TestSessionNonceFormat locks in the nonce the official Session clients use for
// 1:1 sealed boxes: BLAKE2b with a 24-byte digest over ephemeralPK || recipientPK.
// It opens the box with that formula independently of OpenSealed, so a regression
// back to libsodium's zero nonce (crypto_box_seal) fails here even if SignAndSeal
// and OpenSealed were both changed together.
func TestSessionNonceFormat(t *testing.T) {
	senderSeed := make([]byte, 16)
	for i := range senderSeed {
		senderSeed[i] = byte(i + 1)
	}
	sender, err := FromSeed(senderSeed)
	if err != nil {
		t.Fatalf("sender: %v", err)
	}
	recipientSeed := make([]byte, 16)
	for i := range recipientSeed {
		recipientSeed[i] = byte(0xa0 + i)
	}
	recipient, err := FromSeed(recipientSeed)
	if err != nil {
		t.Fatalf("recipient: %v", err)
	}

	ts := NowMS()
	sealed, err := SealContent(sender, recipient.X25519PK, BuildContent("nonce check", ts, nil, 0, nil, false), ts)
	if err != nil {
		t.Fatalf("seal: %v", err)
	}

	// Unwrap WebSocketMessage -> request -> envelope -> content(field 8).
	top, err := ParseMessage(sealed)
	if err != nil {
		t.Fatalf("parse wrapper: %v", err)
	}
	req := FirstBytes(top, 2)
	reqF, err := ParseMessage(req)
	if err != nil {
		t.Fatalf("parse request: %v", err)
	}
	env := FirstBytes(reqF, 3)
	envF, err := ParseMessage(env)
	if err != nil {
		t.Fatalf("parse envelope: %v", err)
	}
	boxBytes := FirstBytes(envF, 8)
	if boxBytes == nil || len(boxBytes) < 32+box.Overhead {
		t.Fatalf("missing content box")
	}

	var ephPK, mySK [32]byte
	copy(ephPK[:], boxBytes[:32])
	copy(mySK[:], recipient.X25519SK)

	// The official nonce: BLAKE2b-24(ephPK || recipientPK).
	h, err := blake2b.New(24, nil)
	if err != nil {
		t.Fatalf("blake2b: %v", err)
	}
	h.Write(ephPK[:])
	h.Write(recipient.X25519PK)
	var nonce [24]byte
	copy(nonce[:], h.Sum(nil))

	plain, ok := box.Open(nil, boxBytes[32:], &nonce, &ephPK, &mySK)
	if !ok {
		t.Fatal("box does not open with the official BLAKE2b-24 nonce; SignAndSeal regressed to a wrong nonce")
	}
	if len(plain) == 0 {
		t.Fatal("opened empty plaintext")
	}

	// Sanity: the zero nonce must NOT open it (that would mean we are back to
	// plain crypto_box_seal, which official clients cannot decrypt).
	var zero [24]byte
	if _, ok := box.Open(nil, boxBytes[32:], &zero, &ephPK, &mySK); ok {
		t.Fatal("box opened with the zero nonce; SignAndSeal regressed to plain crypto_box_seal")
	}
}
