package session

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	crand "crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

const AttachmentFlagVoiceMessage = 1

// Attachment is an incoming attachment pointer, decrypted/parsed from a message.
type Attachment struct {
	ContentType  string   `json:"content_type,omitempty"`
	FileName     string   `json:"file_name,omitempty"`
	Size         int64    `json:"size,omitempty"`
	Caption      string   `json:"caption,omitempty"`
	VoiceMessage bool     `json:"voice_message"`
	Width        int64    `json:"width,omitempty"`
	Height       int64    `json:"height,omitempty"`
	URL          string   `json:"url,omitempty"`
	Key          HexBytes `json:"key,omitempty"`
	Digest       HexBytes `json:"digest,omitempty"`
}

// HexBytes marshals as a hex string.
type HexBytes []byte

func (h HexBytes) MarshalJSON() ([]byte, error) {
	if len(h) == 0 {
		return []byte("null"), nil
	}
	return json.Marshal(fmt.Sprintf("%x", []byte(h)))
}

// UnmarshalJSON accepts a hex string.
func (h *HexBytes) UnmarshalJSON(data []byte) error {
	var s string
	if err := json.Unmarshal(data, &s); err != nil {
		return err
	}
	if s == "" {
		*h = nil
		return nil
	}
	b, err := hex.DecodeString(s)
	if err != nil {
		return err
	}
	*h = b
	return nil
}

func pkcs7Pad(data []byte, blockSize int) []byte {
	padding := blockSize - len(data)%blockSize
	out := make([]byte, len(data)+padding)
	copy(out, data)
	for i := len(data); i < len(out); i++ {
		out[i] = byte(padding)
	}
	return out
}

func pkcs7Unpad(data []byte) ([]byte, error) {
	if len(data) == 0 || len(data)%16 != 0 {
		return nil, errors.New("invalid padded attachment length")
	}
	padding := int(data[len(data)-1])
	if padding < 1 || padding > 16 || padding > len(data) {
		return nil, errors.New("invalid attachment padding")
	}
	for _, b := range data[len(data)-padding:] {
		if int(b) != padding {
			return nil, errors.New("invalid attachment padding")
		}
	}
	return data[:len(data)-padding], nil
}

func aesCBCEncrypt(key, iv, plaintext []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	padded := pkcs7Pad(plaintext, block.BlockSize())
	out := make([]byte, len(padded))
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(out, padded)
	return out, nil
}

func aesCBCDecrypt(key, iv, ciphertext []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	if len(ciphertext)%block.BlockSize() != 0 {
		return nil, errors.New("invalid attachment ciphertext length")
	}
	out := make([]byte, len(ciphertext))
	cipher.NewCBCDecrypter(block, iv).CryptBlocks(out, ciphertext)
	return pkcs7Unpad(out)
}

// EncryptAttachment runs Session's encrypt-then-MAC attachment scheme.
func EncryptAttachment(plaintext []byte) (blob, key, digest []byte, err error) {
	key = make([]byte, 64)
	if _, err := crand.Read(key); err != nil {
		return nil, nil, nil, err
	}
	iv := make([]byte, 16)
	if _, err := crand.Read(iv); err != nil {
		return nil, nil, nil, err
	}
	aesKey, macKey := key[:32], key[32:]

	ciphertext, err := aesCBCEncrypt(aesKey, iv, plaintext)
	if err != nil {
		return nil, nil, nil, err
	}
	ivAndCiphertext := append(append([]byte{}, iv...), ciphertext...)
	mac := hmac.New(sha256.New, macKey)
	mac.Write(ivAndCiphertext)
	blob = append(ivAndCiphertext, mac.Sum(nil)...)

	sum := sha256.Sum256(blob)
	return blob, key, sum[:], nil
}

// DecryptAttachment verifies the digest and MAC before decrypting.
func DecryptAttachment(blob, key, digest []byte) ([]byte, error) {
	if len(key) != 64 {
		return nil, errors.New("attachment key must be 64 bytes")
	}
	if len(blob) < 16+32 {
		return nil, errors.New("attachment blob too short")
	}
	sum := sha256.Sum256(blob)
	if !hmac.Equal(sum[:], digest) {
		return nil, errors.New("attachment digest mismatch")
	}
	aesKey, macKey := key[:32], key[32:]
	iv, ciphertext, mac := blob[:16], blob[16:len(blob)-32], blob[len(blob)-32:]
	expected := hmac.New(sha256.New, macKey)
	expected.Write(blob[:len(blob)-32])
	if !hmac.Equal(mac, expected.Sum(nil)) {
		return nil, errors.New("attachment MAC mismatch")
	}
	return aesCBCDecrypt(aesKey, iv, ciphertext)
}

// BuildPointer serializes an AttachmentPointer.
func BuildPointer(contentType string, size int64, fileName string, key, digest []byte, url, caption string, width, height int64, flags int) []byte {
	out := Fixed64Field(1, 0) // deprecated_id, required by the proto, unused
	if contentType != "" {
		out = append(out, StringField(2, contentType)...)
	}
	out = append(out, BytesField(3, key)...)
	out = append(out, VarintField(4, uint64(size))...)
	out = append(out, BytesField(6, digest)...)
	if fileName != "" {
		out = append(out, StringField(7, fileName)...)
	}
	if flags != 0 {
		out = append(out, VarintField(8, uint64(flags))...)
	}
	if width != 0 {
		out = append(out, VarintField(9, uint64(width))...)
	}
	if height != 0 {
		out = append(out, VarintField(10, uint64(height))...)
	}
	if caption != "" {
		out = append(out, StringField(11, caption)...)
	}
	out = append(out, StringField(101, url)...)
	return out
}

// ParsePointer decodes an AttachmentPointer.
func ParsePointer(pointerBytes []byte) (Attachment, error) {
	fields, err := ParseMessage(pointerBytes)
	if err != nil {
		return Attachment{}, err
	}
	str := func(n int) string {
		if b := FirstBytes(fields, n); b != nil {
			return string(b)
		}
		return ""
	}
	att := Attachment{
		ContentType: str(2),
		FileName:    str(7),
		Caption:     str(11),
		URL:         str(101),
	}
	if v, ok := FirstVarint(fields, 4); ok {
		att.Size = int64(v)
	}
	if v, ok := FirstVarint(fields, 8); ok {
		att.VoiceMessage = v&AttachmentFlagVoiceMessage != 0
	}
	if v, ok := FirstVarint(fields, 9); ok {
		att.Width = int64(v)
	}
	if v, ok := FirstVarint(fields, 10); ok {
		att.Height = int64(v)
	}
	att.Key = FirstBytes(fields, 3)
	att.Digest = FirstBytes(fields, 6)
	return att, nil
}

// UploadResult describes an uploaded attachment.
type UploadResult struct {
	URL         string
	Key         []byte
	Digest      []byte
	Pointer     []byte
	Size        int64
	FileName    string
	ContentType string
}

// UploadAttachment encrypts the file, uploads it to Session's file server, and
// builds the pointer that references it.
func UploadAttachment(pool []SnodeInfo, fileBytes []byte, contentType, fileName string, voice bool) (*UploadResult, error) {
	blob, key, digest, err := EncryptAttachment(fileBytes)
	if err != nil {
		return nil, err
	}
	_, body, err := postToFileServer(pool, "POST", fileEndpoint, blob, nil)
	if err != nil {
		return nil, err
	}
	var resp struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(body, &resp); err != nil || resp.ID == "" {
		return nil, fmt.Errorf("file server upload did not return an id: %s", truncateString(string(body), 200))
	}
	url := "http://" + fileServer + fileEndpoint + "/" + resp.ID

	flags := 0
	if voice {
		flags = AttachmentFlagVoiceMessage
	}
	pointer := BuildPointer(contentType, int64(len(fileBytes)), fileName, key, digest, url, "", 0, 0, flags)
	return &UploadResult{
		URL:         url,
		Key:         key,
		Digest:      digest,
		Pointer:     pointer,
		Size:        int64(len(fileBytes)),
		FileName:    fileName,
		ContentType: contentType,
	}, nil
}

// DownloadAttachment fetches and decrypts an attachment from its pointer fields.
func DownloadAttachment(pool []SnodeInfo, url string, key, digest []byte) ([]byte, error) {
	trimmed := strings.TrimSuffix(url, "/")
	idx := strings.LastIndex(trimmed, "/")
	if idx < 0 || idx == len(trimmed)-1 {
		return nil, fmt.Errorf("cannot extract a file id from %q", url)
	}
	fileID := trimmed[idx+1:]
	_, blob, err := postToFileServer(pool, "GET", fileEndpoint+"/"+fileID, nil, nil)
	if err != nil {
		return nil, err
	}
	return DecryptAttachment(blob, key, digest)
}
