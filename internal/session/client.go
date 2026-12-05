package session

import (
	"encoding/base64"
	"fmt"
	"time"
)

// Client is a Session account bound to one keypair. It is not safe for
// concurrent use: its pool/swarm caches are plain fields.
type Client struct {
	Keypair *Keypair

	pool          []SnodeInfo
	poolFetchedAt time.Time
	swarms        map[string][]SnodeInfo
}

// NewClient builds a client for a derived keypair.
func NewClient(kp *Keypair) *Client {
	return &Client{Keypair: kp, swarms: map[string][]SnodeInfo{}}
}

// SessionID is this account's own Session ID.
func (c *Client) SessionID() string {
	return c.Keypair.SessionID
}

func (c *Client) getPool() ([]SnodeInfo, error) {
	if c.pool == nil || time.Since(c.poolFetchedAt) > poolTTLS {
		pool, err := GetSnodePool()
		if err != nil {
			return nil, err
		}
		c.pool = pool
		c.poolFetchedAt = time.Now()
	}
	return c.pool, nil
}

func (c *Client) getSwarm(sessionID string) ([]SnodeInfo, []SnodeInfo, error) {
	pool, err := c.getPool()
	if err != nil {
		return nil, nil, err
	}
	if swarm, ok := c.swarms[sessionID]; ok && len(swarm) > 0 {
		return pool, swarm, nil
	}
	swarm, err := GetSwarm(pool, sessionID)
	if err != nil {
		return nil, nil, err
	}
	if len(swarm) == 0 {
		return nil, nil, fmt.Errorf("empty swarm for %s", sessionID)
	}
	c.swarms[sessionID] = swarm
	return pool, swarm, nil
}

func (c *Client) sendContent(sessionID string, contentBytes []byte, timestampMS int64, ttlMS int) (map[string]any, error) {
	recipientPK, err := SessionIDToX25519(sessionID)
	if err != nil {
		return nil, err
	}
	envelopeBytes, err := SealContent(c.Keypair, recipientPK, contentBytes, timestampMS)
	if err != nil {
		return nil, err
	}
	pool, swarm, err := c.getSwarm(sessionID)
	if err != nil {
		return nil, err
	}
	result, err := StoreMessage(pool, swarm, sessionID, envelopeBytes, ttlMS, DefaultNamespace)
	if err != nil {
		// The swarm may have moved; re-resolve it on the next call.
		delete(c.swarms, sessionID)
		return nil, err
	}
	return result, nil
}

// Send encrypts text for sessionID and stores it in their swarm.
// expireSeconds > 0 attaches a disappearing-message timer.
func (c *Client) Send(sessionID, text string, expireSeconds int, expireAfterRead bool) (map[string]any, error) {
	if _, err := SessionIDToX25519(sessionID); err != nil {
		return nil, err
	}
	if text == "" {
		return nil, fmt.Errorf("refusing to send an empty message")
	}
	timestampMS := NowMS()
	var expire *int
	if expireSeconds > 0 {
		expire = &expireSeconds
	}
	content := BuildContent(text, timestampMS, nil, 0, expire, expireAfterRead)
	return c.sendContent(sessionID, content, timestampMS, DefaultTTLMS)
}

// SendAttachment uploads a file to Session's file server, then sends an envelope
// referencing it (with an optional caption as the message body).
func (c *Client) SendAttachment(sessionID string, fileBytes []byte, contentType, fileName, caption string, voice bool, expireSeconds int, expireAfterRead bool) (map[string]any, *UploadResult, error) {
	if _, err := SessionIDToX25519(sessionID); err != nil {
		return nil, nil, err
	}
	pool, err := c.getPool()
	if err != nil {
		return nil, nil, err
	}
	uploaded, err := UploadAttachment(pool, fileBytes, contentType, fileName, voice)
	if err != nil {
		return nil, nil, err
	}
	timestampMS := NowMS()
	var expire *int
	if expireSeconds > 0 {
		expire = &expireSeconds
	}
	content := BuildContent(caption, timestampMS, [][]byte{uploaded.Pointer}, 0, expire, expireAfterRead)
	stored, err := c.sendContent(sessionID, content, timestampMS, DefaultTTLMS)
	if err != nil {
		return nil, uploaded, err
	}
	return stored, uploaded, nil
}

// DownloadAttachment fetches and decrypts an attachment from receive output.
func (c *Client) DownloadAttachment(att Attachment) ([]byte, error) {
	pool, err := c.getPool()
	if err != nil {
		return nil, err
	}
	return DownloadAttachment(pool, att.URL, att.Key, att.Digest)
}

// Receive fetches and decrypts everything waiting in this account's swarm, newest
// last, paging until the swarm stops advancing. lastHash resumes after an earlier
// message; the returned nextHash is the resume point for the next call.
func (c *Client) Receive(lastHash string, maxMessages int) ([]Message, string, error) {
	pool, swarm, err := c.getSwarm(c.SessionID())
	if err != nil {
		return nil, "", err
	}
	out := []Message{}
	for {
		rawMessages, err := RetrieveRaw(pool, swarm, c.SessionID(), c.Keypair.Ed25519SK, lastHash, DefaultNamespace)
		if err != nil {
			// The swarm may have moved; re-resolve it on the next call.
			delete(c.swarms, c.SessionID())
			return nil, "", err
		}

		for _, m := range rawMessages {
			dataB64, _ := m["data"].(string)
			data, err := base64.StdEncoding.DecodeString(dataB64)
			if err != nil {
				continue
			}
			msg, err := DecryptEnvelope(data, c.Keypair.X25519PK, c.Keypair.X25519SK)
			if err != nil {
				continue // not for us / malformed
			}
			if hash, ok := m["hash"].(string); ok {
				msg.Hash = hash
			}
			out = append(out, *msg)
		}

		if len(rawMessages) == 0 {
			return out, lastHash, nil
		}
		nextHash, _ := rawMessages[len(rawMessages)-1]["hash"].(string)
		if nextHash == "" || nextHash == lastHash {
			return out, lastHash, nil
		}
		if maxMessages > 0 && len(out) >= maxMessages {
			return out, lastHash, nil
		}
		lastHash = nextHash
	}
}
