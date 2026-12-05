package session

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
)

// SnodeSignature signs "{method}{timestamp}" (or "{method}{namespace}{timestamp}"
// for non-default namespaces) to prove account ownership.
func SnodeSignature(method string, ed25519SK []byte, namespace int, timestampMS int64) []byte {
	toSign := fmt.Sprintf("%s%d", method, timestampMS)
	if namespace != 0 {
		toSign = fmt.Sprintf("%s%d%d", method, namespace, timestampMS)
	}
	return ed25519.Sign(ed25519.PrivateKey(ed25519SK), []byte(toSign))
}

// RetrieveRaw fetches raw stored messages for a Session ID from its swarm.
func RetrieveRaw(pool, swarm []SnodeInfo, sessionIDHex string, ed25519SK []byte, lastHash string, namespace int) ([]map[string]any, error) {
	timestampMS := NowMS()
	signature := SnodeSignature("retrieve", ed25519SK, namespace, timestampMS)

	params := map[string]any{
		"pubkey":         sessionIDHex,
		"namespace":      namespace,
		"timestamp":      timestampMS,
		"signature":      base64.StdEncoding.EncodeToString(signature),
		"pubkey_ed25519": hex.EncodeToString(ed25519SK[32:]),
	}
	if lastHash != "" {
		params["last_hash"] = lastHash
	}

	result, err := OnionRPC(pool, map[string]any{"method": "retrieve", "params": params}, swarm)
	if err != nil {
		return nil, err
	}
	messages, _ := result["messages"].([]any)
	out := make([]map[string]any, 0, len(messages))
	for _, item := range messages {
		if m, ok := item.(map[string]any); ok {
			out = append(out, m)
		}
	}
	return out, nil
}

// DecryptEnvelope parses and decrypts one stored Envelope. It fails closed:
// anything not addressed to us, malformed, or failing its signature is an error.
func DecryptEnvelope(envelopeBytes, myX25519PK, myX25519SK []byte) (*Message, error) {
	wsFields, err := ParseMessage(envelopeBytes)
	if err != nil {
		return nil, err
	}
	requestBytes := FirstBytes(wsFields, 2)
	if requestBytes == nil {
		return nil, errors.New("stored envelope has no WebSocketRequestMessage")
	}
	requestFields, err := ParseMessage(requestBytes)
	if err != nil {
		return nil, err
	}
	envBytes := FirstBytes(requestFields, 3)
	if envBytes == nil {
		return nil, errors.New("stored request has no Envelope")
	}
	envFields, err := ParseMessage(envBytes)
	if err != nil {
		return nil, err
	}
	sealed := FirstBytes(envFields, 8)
	if sealed == nil {
		return nil, errors.New("envelope has no content")
	}

	decrypted, err := OpenSealed(sealed, myX25519PK, myX25519SK)
	if err != nil {
		return nil, err
	}
	if len(decrypted) < 96 {
		return nil, errors.New("decrypted envelope is too short")
	}
	padded := decrypted[:len(decrypted)-96]
	senderPK := decrypted[len(decrypted)-96 : len(decrypted)-64]
	signature := decrypted[len(decrypted)-64:]

	verificationData := make([]byte, 0, len(padded)+64)
	verificationData = append(verificationData, padded...)
	verificationData = append(verificationData, senderPK...)
	verificationData = append(verificationData, myX25519PK...)
	if !ed25519.Verify(ed25519.PublicKey(senderPK), verificationData, signature) {
		return nil, errors.New("envelope signature is invalid")
	}

	contentBytes, err := Unpad(padded)
	if err != nil {
		return nil, err
	}
	content, err := ParseMessage(contentBytes)
	if err != nil {
		return nil, err
	}

	senderID, err := Ed25519PKToSessionID(senderPK)
	if err != nil {
		return nil, err
	}

	msg := &Message{
		SenderSessionID: senderID,
		Type:            "unknown",
		Attachments:     []Attachment{},
		ReadTimestamps:  []int64{},
	}
	if ts, ok := FirstVarint(envFields, 5); ok {
		msg.Timestamp = int64(ts)
	}
	if expire, ok := FirstVarint(content, 13); ok {
		v := int64(expire)
		msg.ExpireSeconds = &v
	}
	if expireType, ok := FirstVarint(content, 12); ok {
		msg.ExpireAfterRead = expireType == ExpirationTypeDeleteAfterRead
	}

	switch {
	case contentTypingMessageSet(content):
		typingBytes := FirstBytes(content, contentTypingMessage)
		typing, err := ParseMessage(typingBytes)
		if err != nil {
			return nil, err
		}
		msg.Type = "typing"
		action := uint64(TypingActionStarted)
		if v, ok := FirstVarint(typing, 2); ok {
			action = v
		}
		started := action == TypingActionStarted
		msg.Typing = &started
	case contentReceiptMessageSet(content):
		receiptBytes := FirstBytes(content, contentReceiptMessage)
		receipt, err := ParseMessage(receiptBytes)
		if err != nil {
			return nil, err
		}
		msg.Type = "read_receipt"
		for _, v := range VarintList(receipt, 2) {
			msg.ReadTimestamps = append(msg.ReadTimestamps, int64(v))
		}
	case contentDataMessageSet(content):
		dmBytes := FirstBytes(content, contentDataMessage)
		dm, err := ParseMessage(dmBytes)
		if err != nil {
			return nil, err
		}
		msg.Type = "message"
		if flags, ok := FirstVarint(dm, 4); ok && flags&DataMessageFlagExpirationTimerUpdate != 0 {
			msg.Type = "timer_update"
		}
		if body := FirstBytes(dm, 1); body != nil {
			msg.Body = string(body)
		}
		for _, pointer := range BytesList(dm, 2) {
			att, err := ParsePointer(pointer)
			if err != nil {
				continue
			}
			msg.Attachments = append(msg.Attachments, att)
		}
	}
	return msg, nil
}

func contentTypingMessageSet(content map[int][]Field) bool {
	return FirstBytes(content, contentTypingMessage) != nil
}

func contentReceiptMessageSet(content map[int][]Field) bool {
	return FirstBytes(content, contentReceiptMessage) != nil
}

func contentDataMessageSet(content map[int][]Field) bool {
	return FirstBytes(content, contentDataMessage) != nil
}

// Message is one decrypted incoming message.
type Message struct {
	SenderSessionID string       `json:"sender_session_id"`
	Type            string       `json:"type"`
	Body            string       `json:"body"`
	Hash            string       `json:"hash"`
	Timestamp       int64        `json:"timestamp"`
	Attachments     []Attachment `json:"attachments"`
	ExpireSeconds   *int64       `json:"expire_seconds"`
	ExpireAfterRead bool         `json:"expire_after_read"`
	Typing          *bool        `json:"typing"`
	ReadTimestamps  []int64      `json:"read_timestamps"`
}
