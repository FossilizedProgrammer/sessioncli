package session

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	crand "crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"

	"golang.org/x/crypto/curve25519"
)

var lokiSalt = []byte("LOKI")

// SnodeInfo is one service node endpoint.
type SnodeInfo struct {
	IP           string
	Port         int
	X25519PKHex  string
	Ed25519PKHex string
}

func deriveAESKey(sharedSecret []byte) []byte {
	mac := hmac.New(sha256.New, lokiSalt)
	mac.Write(sharedSecret)
	return mac.Sum(nil)
}

// encryptForPubkey encrypts plaintext for theirX25519PK using an ephemeral
// X25519 keypair. When ephemeralSK is nil a fresh keypair is generated.
// It returns the ciphertext (IV || AES-GCM output) and the ephemeral pubkey.
func encryptForPubkey(theirX25519PK, plaintext, ephemeralSK []byte) ([]byte, []byte, error) {
	if len(theirX25519PK) != 32 {
		return nil, nil, errors.New("onion target pubkey must be 32 bytes")
	}
	var ephemeralPK []byte
	if ephemeralSK == nil {
		sk := make([]byte, 32)
		if _, err := crand.Read(sk); err != nil {
			return nil, nil, err
		}
		pk, err := curve25519.X25519(sk, curve25519.Basepoint)
		if err != nil {
			return nil, nil, err
		}
		ephemeralSK, ephemeralPK = sk, pk
	} else {
		pk, err := curve25519.X25519(ephemeralSK, curve25519.Basepoint)
		if err != nil {
			return nil, nil, err
		}
		ephemeralPK = pk
	}

	sharedSecret, err := curve25519.X25519(ephemeralSK, theirX25519PK)
	if err != nil {
		return nil, nil, err
	}
	aesKey := deriveAESKey(sharedSecret)
	block, err := aes.NewCipher(aesKey)
	if err != nil {
		return nil, nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, nil, err
	}
	iv := make([]byte, 12)
	if _, err := crand.Read(iv); err != nil {
		return nil, nil, err
	}
	ciphertext := gcm.Seal(iv, iv, plaintext, nil)
	return ciphertext, ephemeralPK, nil
}

// DecryptResponse decrypts an onion reply with the shared secret used for the
// destination layer.
func DecryptResponse(sharedSecret, wireBytes []byte) ([]byte, error) {
	if len(wireBytes) < 12 {
		return nil, errors.New("onion response too short")
	}
	block, err := aes.NewCipher(deriveAESKey(sharedSecret))
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	iv, ctAndTag := wireBytes[:12], wireBytes[12:]
	return gcm.Open(nil, iv, ctAndTag, nil)
}

func encodeCiphertextPlusJSON(ciphertext []byte, obj map[string]any) ([]byte, error) {
	body, err := json.Marshal(obj)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 4, 4+len(ciphertext)+len(body))
	binary.LittleEndian.PutUint32(out, uint32(len(ciphertext)))
	out = append(out, ciphertext...)
	out = append(out, body...)
	return out, nil
}

func nestThroughPath(path []SnodeInfo, ciphertext, ephemeralPK []byte, firstLayerExtra map[string]any) ([]byte, []byte, error) {
	routing := map[string]any{}
	for k, v := range firstLayerExtra {
		routing[k] = v
	}
	routing["ephemeral_key"] = hex.EncodeToString(ephemeralPK)

	for i := len(path) - 1; i >= 0; i-- {
		hop := path[i]
		layerPlaintext, err := encodeCiphertextPlusJSON(ciphertext, routing)
		if err != nil {
			return nil, nil, err
		}
		hopPK, err := hex.DecodeString(hop.X25519PKHex)
		if err != nil {
			return nil, nil, fmt.Errorf("bad snode x25519 pubkey: %w", err)
		}
		nextCiphertext, nextEphemeralPK, err := encryptForPubkey(hopPK, layerPlaintext, nil)
		if err != nil {
			return nil, nil, err
		}
		ciphertext, ephemeralPK = nextCiphertext, nextEphemeralPK
		routing = map[string]any{
			"destination":   hop.Ed25519PKHex,
			"ephemeral_key": hex.EncodeToString(ephemeralPK),
		}
	}
	return ciphertext, ephemeralPK, nil
}

func finishOnionWire(ciphertext, ephemeralPK []byte) ([]byte, error) {
	trailer, err := json.Marshal(map[string]string{"ephemeral_key": hex.EncodeToString(ephemeralPK)})
	if err != nil {
		return nil, err
	}
	out := make([]byte, 4, 4+len(ciphertext)+len(trailer))
	binary.LittleEndian.PutUint32(out, uint32(len(ciphertext)))
	out = append(out, ciphertext...)
	out = append(out, trailer...)
	return out, nil
}

func buildOnionRequest(path []SnodeInfo, destination SnodeInfo, requestBody []byte) ([]byte, []byte, error) {
	destPK, err := hex.DecodeString(destination.X25519PKHex)
	if err != nil {
		return nil, nil, fmt.Errorf("bad destination x25519 pubkey: %w", err)
	}
	destEphemeralSK := make([]byte, 32)
	if _, err := crand.Read(destEphemeralSK); err != nil {
		return nil, nil, err
	}
	responseSharedSecret, err := curve25519.X25519(destEphemeralSK, destPK)
	if err != nil {
		return nil, nil, err
	}

	finalPayload, err := encodeCiphertextPlusJSON(requestBody, map[string]any{"headers": map[string]any{}})
	if err != nil {
		return nil, nil, err
	}
	ciphertext, ephemeralPK, err := encryptForPubkey(destPK, finalPayload, destEphemeralSK)
	if err != nil {
		return nil, nil, err
	}

	ciphertext, ephemeralPK, err = nestThroughPath(path, ciphertext, ephemeralPK, map[string]any{
		"destination": destination.Ed25519PKHex,
	})
	if err != nil {
		return nil, nil, err
	}
	wire, err := finishOnionWire(ciphertext, ephemeralPK)
	return wire, responseSharedSecret, err
}

func buildOnionRequestToHost(path []SnodeInfo, destinationX25519PKHex, host, lsrpcPath string, requestBytes []byte, protocol string, port int) ([]byte, []byte, error) {
	destPK, err := hex.DecodeString(destinationX25519PKHex)
	if err != nil {
		return nil, nil, fmt.Errorf("bad destination x25519 pubkey: %w", err)
	}
	destEphemeralSK := make([]byte, 32)
	if _, err := crand.Read(destEphemeralSK); err != nil {
		return nil, nil, err
	}
	responseSharedSecret, err := curve25519.X25519(destEphemeralSK, destPK)
	if err != nil {
		return nil, nil, err
	}
	ciphertext, ephemeralPK, err := encryptForPubkey(destPK, requestBytes, destEphemeralSK)
	if err != nil {
		return nil, nil, err
	}

	firstLayerExtra := map[string]any{
		"host":   host,
		"target": lsrpcPath,
		"method": "POST",
	}
	if protocol == "http" {
		firstLayerExtra["protocol"] = protocol
		if port == 0 {
			port = 80
		}
		firstLayerExtra["port"] = port
	}

	ciphertext, ephemeralPK, err = nestThroughPath(path, ciphertext, ephemeralPK, firstLayerExtra)
	if err != nil {
		return nil, nil, err
	}
	wire, err := finishOnionWire(ciphertext, ephemeralPK)
	return wire, responseSharedSecret, err
}

// EncodeV4Request frames an HTTP request for non-snode onion destinations:
// l<len>:<json metadata>[<bodylen>:<body>]e
func EncodeV4Request(endpoint, method string, headers map[string]string, body []byte) []byte {
	if headers == nil {
		headers = map[string]string{}
	}
	metadata, _ := json.Marshal(map[string]any{
		"endpoint": endpoint,
		"method":   method,
		"headers":  headers,
	})
	out := []byte("l")
	out = append(out, []byte(fmt.Sprintf("%d:", len(metadata)))...)
	out = append(out, metadata...)
	if len(body) > 0 {
		out = append(out, []byte(fmt.Sprintf("%d:", len(body)))...)
		out = append(out, body...)
	}
	return append(out, 'e')
}

// DecodeV4Response reverses the V4 framing: l<len>:<json><bodylen>:<body>e
func DecodeV4Response(data []byte) (map[string]any, []byte, error) {
	if len(data) < 3 || data[0] != 'l' || data[len(data)-1] != 'e' {
		return nil, nil, errors.New("malformed V4 onion response")
	}
	firstColon := indexByte(data, ':')
	if firstColon < 0 {
		return nil, nil, errors.New("malformed V4 onion response")
	}
	infoLen, err := parseDecimal(data[1:firstColon])
	if err != nil {
		return nil, nil, err
	}
	infoStart := firstColon + 1
	infoEnd := infoStart + infoLen
	if infoEnd > len(data) {
		return nil, nil, errors.New("truncated V4 onion response metadata")
	}
	var metadata map[string]any
	if err := json.Unmarshal(data[infoStart:infoEnd], &metadata); err != nil {
		return nil, nil, fmt.Errorf("bad V4 onion response metadata: %w", err)
	}

	secondColon := indexByte(data[infoEnd:], ':')
	if secondColon < 0 {
		return metadata, nil, nil
	}
	secondColon += infoEnd
	bodyLen, err := parseDecimal(data[infoEnd:secondColon])
	if err != nil {
		return nil, nil, err
	}
	bodyStart := secondColon + 1
	if bodyStart+bodyLen > len(data) {
		return nil, nil, errors.New("truncated V4 onion response body")
	}
	return metadata, data[bodyStart : bodyStart+bodyLen], nil
}

func indexByte(data []byte, b byte) int {
	for i, c := range data {
		if c == b {
			return i
		}
	}
	return -1
}

func parseDecimal(data []byte) (int, error) {
	if len(data) == 0 {
		return 0, errors.New("empty number")
	}
	n := 0
	for _, c := range data {
		if c < '0' || c > '9' {
			return 0, fmt.Errorf("invalid number %q", data)
		}
		n = n*10 + int(c-'0')
	}
	return n, nil
}
