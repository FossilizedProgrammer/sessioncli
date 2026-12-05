package session

import (
	"crypto/ed25519"
	crand "crypto/rand"
	"errors"
	"time"

	"golang.org/x/crypto/blake2b"
	"golang.org/x/crypto/curve25519"
	"golang.org/x/crypto/nacl/box"
)

// Envelope / Content / DataMessage / TypingMessage / ReceiptMessage constants,
// matching libsession-util's SessionProtos.proto.
const (
	EnvelopeTypeSessionMessage = 6

	padBlockSize = 160

	contentDataMessage    = 1
	contentReceiptMessage = 5
	contentTypingMessage  = 6

	ExpirationTypeDeleteAfterRead = 1
	ExpirationTypeDeleteAfterSend = 2

	DataMessageFlagExpirationTimerUpdate = 2

	TypingActionStarted = 0
	TypingActionStopped = 1

	ReceiptTypeDelivery = 0
	ReceiptTypeRead     = 1
)

var zeroNonce [24]byte

// NowMS is the current Unix time in milliseconds.
func NowMS() int64 {
	return time.Now().UnixNano() / int64(time.Millisecond)
}

func buildDataMessage(body string, timestampMS int64, attachmentPointers [][]byte, flags int) []byte {
	var out []byte
	if body != "" {
		out = append(out, StringField(1, body)...)
	}
	for _, pointer := range attachmentPointers {
		out = append(out, MessageField(2, pointer)...)
	}
	if flags != 0 {
		out = append(out, VarintField(4, uint64(flags))...)
	}
	out = append(out, VarintField(7, uint64(timestampMS))...)
	return out
}

// BuildContent builds a Content{dataMessage} with optional disappearing timer.
// expireSeconds nil means no timer; a pointer to 0 announces "disappearing off".
func BuildContent(body string, timestampMS int64, attachmentPointers [][]byte, flags int, expireSeconds *int, expireAfterRead bool) []byte {
	out := MessageField(contentDataMessage, buildDataMessage(body, timestampMS, attachmentPointers, flags))
	if expireSeconds != nil {
		if *expireSeconds != 0 {
			expirationType := uint64(ExpirationTypeDeleteAfterSend)
			if expireAfterRead {
				expirationType = ExpirationTypeDeleteAfterRead
			}
			out = append(out, VarintField(12, expirationType)...)
		}
		out = append(out, VarintField(13, uint64(*expireSeconds))...)
	}
	return out
}

// BuildTypingContent builds the "… is typing" indicator. action is written even
// when it is STARTED (0), because it is a proto2 required field.
func BuildTypingContent(started bool, timestampMS int64) []byte {
	action := uint64(TypingActionStarted)
	if !started {
		action = TypingActionStopped
	}
	typing := append(VarintField(1, uint64(timestampMS)), VarintField(2, action)...)
	return MessageField(contentTypingMessage, typing)
}

// BuildReceiptContent marks the messages at timestamps as read.
func BuildReceiptContent(timestamps []int64, receiptType int) []byte {
	receipt := VarintField(1, uint64(receiptType))
	for _, ts := range timestamps {
		receipt = append(receipt, VarintField(2, uint64(ts))...)
	}
	return MessageField(contentReceiptMessage, receipt)
}

func buildEnvelope(contentCiphertext []byte, timestampMS int64) []byte {
	out := VarintField(1, EnvelopeTypeSessionMessage)
	out = append(out, VarintField(5, uint64(timestampMS))...)
	out = append(out, BytesField(8, contentCiphertext)...)
	return out
}

// Pad pads to the next 160-byte boundary: a 0x80 delimiter, then zero-fill.
func Pad(data []byte) []byte {
	paddedLen := (len(data)/padBlockSize + 1) * padBlockSize
	out := make([]byte, paddedLen)
	copy(out, data)
	out[len(data)] = 0x80
	return out
}

// Unpad strips the zero-fill and the trailing 0x80 delimiter.
func Unpad(data []byte) ([]byte, error) {
	i := len(data)
	for i > 0 && data[i-1] == 0 {
		i--
	}
	if i == 0 {
		return nil, errors.New("invalid padding")
	}
	return data[:i-1], nil
}

// SignAndSeal signs the padded content plus both public keys, appends the
// sender's Ed25519 pubkey and the signature, then anonymously seals it.
// sessionNonce is the nonce the official Session clients use for 1:1 sealed
// boxes: BLAKE2b with a 24-byte digest over ephemeralPK || recipientPK.
// (libsession's encrypt_for_recipient_deterministic / hash::blake2b(nonce, eph, recipient).)
// It replaces libsodium's zero nonce from plain crypto_box_seal.
func sessionNonce(ephemeralPK, recipientPK []byte) ([24]byte, error) {
	var nonce [24]byte
	if len(ephemeralPK) != 32 || len(recipientPK) != 32 {
		return nonce, errors.New("sessionNonce needs two 32-byte keys")
	}
	h, err := blake2b.New(24, nil)
	if err != nil {
		return nonce, err
	}
	h.Write(ephemeralPK)
	h.Write(recipientPK)
	copy(nonce[:], h.Sum(nil))
	return nonce, nil
}

func SignAndSeal(plaintext []byte, sender *Keypair, recipientX25519PK []byte) ([]byte, error) {
	if len(recipientX25519PK) != 32 {
		return nil, errors.New("recipient X25519 pubkey must be 32 bytes")
	}
	recipient, err := to32(recipientX25519PK)
	if err != nil {
		return nil, err
	}

	verificationData := make([]byte, 0, len(plaintext)+64)
	verificationData = append(verificationData, plaintext...)
	verificationData = append(verificationData, sender.Ed25519PK...)
	verificationData = append(verificationData, recipient[:]...)

	signature := ed25519.Sign(ed25519.PrivateKey(sender.Ed25519SK), verificationData)

	plaintextWithMetadata := make([]byte, 0, len(plaintext)+96)
	plaintextWithMetadata = append(plaintextWithMetadata, plaintext...)
	plaintextWithMetadata = append(plaintextWithMetadata, sender.Ed25519PK...)
	plaintextWithMetadata = append(plaintextWithMetadata, signature...)

	// crypto_box_seal: an ephemeral keypair, a zero nonce, and the ephemeral
	// public key prepended so the recipient can open it anonymously.
	ephemeralSK := make([]byte, 32)
	if _, err := crand.Read(ephemeralSK); err != nil {
		return nil, err
	}
	var ephemeralSKArray [32]byte
	copy(ephemeralSKArray[:], ephemeralSK)
	ephemeralPK, err := curve25519.X25519(ephemeralSK, curve25519.Basepoint)
	if err != nil {
		return nil, err
	}

	nonce, err := sessionNonce(ephemeralPK[:], recipient[:])
	if err != nil {
		return nil, err
	}
	sealed := box.Seal(nil, plaintextWithMetadata, &nonce, recipient, &ephemeralSKArray)
	out := make([]byte, 0, len(sealed)+32)
	out = append(out, ephemeralPK...)
	return append(out, sealed...), nil
}

// OpenSealed box opens a crypto_box_seal ciphertext authored to my keys.
func OpenSealed(sealed, myX25519PK, myX25519SK []byte) ([]byte, error) {
	if len(sealed) < 32+box.Overhead {
		return nil, errors.New("sealed box is too short")
	}
	ephemeralPK, err := to32(sealed[:32])
	if err != nil {
		return nil, err
	}
	myPK, err := to32(myX25519PK)
	if err != nil {
		return nil, err
	}
	mySK, err := to32(myX25519SK)
	if err != nil {
		return nil, err
	}
	// Try the current Session nonce (BLAKE2b-24 over ephemeralPK || ourPK) first,
	// then fall back to libsodium's zero nonce so messages from older senders still open.
	nonce, err := sessionNonce(ephemeralPK[:], myPK[:])
	if err != nil {
		return nil, err
	}
	opened, ok := box.Open(nil, sealed[32:], &nonce, ephemeralPK, mySK)
	if !ok {
		opened, ok = box.Open(nil, sealed[32:], &zeroNonce, ephemeralPK, mySK)
	}
	if !ok {
		return nil, errors.New("envelope is not addressed to this account")
	}
	return opened, nil
}

func wrapWebSocketMessage(envelopeBytes []byte) []byte {
	request := StringField(1, "")
	request = append(request, StringField(2, "")...)
	request = append(request, BytesField(3, envelopeBytes)...)
	out := VarintField(1, 1) // WebSocketMessage.Type.REQUEST
	out = append(out, MessageField(2, request)...)
	return out
}

// SealContent pads, signs, seals and wraps already-built Content bytes.
func SealContent(sender *Keypair, recipientX25519PK []byte, contentBytes []byte, timestampMS int64) ([]byte, error) {
	ciphertext, err := SignAndSeal(Pad(contentBytes), sender, recipientX25519PK)
	if err != nil {
		return nil, err
	}
	return wrapWebSocketMessage(buildEnvelope(ciphertext, timestampMS)), nil
}

// BuildEncryptedEnvelope builds and seals a text/attachment message.
func BuildEncryptedEnvelope(sender *Keypair, recipientX25519PK []byte, body string, timestampMS int64, attachmentPointers [][]byte, flags int, expireSeconds *int, expireAfterRead bool) ([]byte, error) {
	content := BuildContent(body, timestampMS, attachmentPointers, flags, expireSeconds, expireAfterRead)
	return SealContent(sender, recipientX25519PK, content, timestampMS)
}

func to32(b []byte) (*[32]byte, error) {
	if len(b) != 32 {
		return nil, errors.New("expected a 32-byte key")
	}
	var out [32]byte
	copy(out[:], b)
	return &out, nil
}
