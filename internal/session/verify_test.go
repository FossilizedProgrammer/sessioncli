package session

import (
	"bytes"
	"testing"
)

func TestMnemonicRoundTrip(t *testing.T) {
	seed := []byte("0123456789abcdef")
	phrase, err := EncodeMnemonic(seed)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := DecodeMnemonic(phrase)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(seed, decoded) {
		t.Fatalf("round trip mismatch: %x vs %x (%q)", seed, decoded, phrase)
	}
}

func TestEd25519PKToSessionID(t *testing.T) {
	kp, err := FromSeed([]byte("0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	id, err := Ed25519PKToSessionID(kp.Ed25519PK)
	if err != nil {
		t.Fatal(err)
	}
	if id != kp.SessionID {
		t.Fatalf("ed25519->x25519 mismatch: %s vs %s", id, kp.SessionID)
	}
}

func TestPadUnpad(t *testing.T) {
	for _, n := range []int{0, 1, 159, 160, 161, 320} {
		data := bytes.Repeat([]byte{7}, n)
		padded := Pad(data)
		if len(padded)%padBlockSize != 0 || len(padded) <= n {
			t.Fatalf("bad padded length %d for %d", len(padded), n)
		}
		got, err := Unpad(padded)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, data) {
			t.Fatalf("unpad mismatch for %d bytes", n)
		}
	}
}

func TestAttachmentRoundTrip(t *testing.T) {
	plaintext := []byte("hello attachment")
	blob, key, digest, err := EncryptAttachment(plaintext)
	if err != nil {
		t.Fatal(err)
	}
	got, err := DecryptAttachment(blob, key, digest)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, plaintext) {
		t.Fatalf("attachment round trip mismatch")
	}
	if _, err := DecryptAttachment(blob, key, append([]byte{}, 32)); err == nil {
		t.Fatal("expected a digest mismatch")
	}
}

func TestEnvelopeRoundTrip(t *testing.T) {
	sender, err := FromSeed([]byte("0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	recipient, err := FromSeed([]byte("fedcba9876543210"))
	if err != nil {
		t.Fatal(err)
	}
	recipientPK, err := SessionIDToX25519(recipient.SessionID)
	if err != nil {
		t.Fatal(err)
	}
	timestamp := NowMS()
	content := BuildContent("hi there", timestamp, nil, 0, nil, false)
	sealed, err := SealContent(sender, recipientPK, content, timestamp)
	if err != nil {
		t.Fatal(err)
	}
	msg, err := DecryptEnvelope(sealed, recipient.X25519PK, recipient.X25519SK)
	if err != nil {
		t.Fatal(err)
	}
	if msg.Body != "hi there" || msg.Type != "message" {
		t.Fatalf("unexpected message: %+v", msg)
	}
	if msg.SenderSessionID != sender.SessionID {
		t.Fatalf("sender mismatch: %s vs %s", msg.SenderSessionID, sender.SessionID)
	}
	if msg.Timestamp != timestamp {
		t.Fatalf("timestamp mismatch: %d vs %d", msg.Timestamp, timestamp)
	}
	if _, err := DecryptEnvelope(sealed, sender.X25519PK, sender.X25519SK); err == nil {
		t.Fatal("expected decryption as the wrong recipient to fail")
	}
}
