package session

import (
	_ "embed"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"hash/crc32"
	"strings"
)

const mnemonicPrefixLen = 3

//go:embed wordlist_english.json
var wordlistJSON []byte

var (
	wordlist     []string
	prefixToWord map[string]int
)

func init() {
	if err := json.Unmarshal(wordlistJSON, &wordlist); err != nil {
		panic("session: invalid embedded wordlist: " + err.Error())
	}
	prefixToWord = make(map[string]int, len(wordlist))
	for i, w := range wordlist {
		p := w
		if len(p) > mnemonicPrefixLen {
			p = p[:mnemonicPrefixLen]
		}
		// first match wins, mirroring JS Array.indexOf semantics for prefix collisions
		if _, ok := prefixToWord[p]; !ok {
			prefixToWord[p] = i
		}
	}
}

// DecodeMnemonic turns a 13-word Session recovery phrase into its 16-byte seed.
func DecodeMnemonic(phrase string) ([]byte, error) {
	words := strings.Fields(phrase)
	if len(words) != 13 {
		return nil, fmt.Errorf("expected 13 words, got %d", len(words))
	}
	dataWords := words[:12]
	checksumWord := words[12]

	if len(checksumWord) < mnemonicPrefixLen {
		return nil, fmt.Errorf("checksum word %q is too short", checksumWord)
	}
	expectedIndex := mnemonicChecksumIndex(dataWords)
	expectedPrefix := truncate(dataWords[expectedIndex])
	if truncate(checksumWord) != expectedPrefix {
		return nil, fmt.Errorf("checksum word does not match — phrase is invalid or mistyped")
	}

	out := make([]byte, 0, 16)
	for i := 0; i < 12; i += 3 {
		w1, err := mnemonicWordIndex(dataWords[i])
		if err != nil {
			return nil, err
		}
		w2, err := mnemonicWordIndex(dataWords[i+1])
		if err != nil {
			return nil, err
		}
		w3, err := mnemonicWordIndex(dataWords[i+2])
		if err != nil {
			return nil, err
		}
		n := uint64(len(wordlist))
		x := w1 + n*((n-w1+w2)%n) + n*n*((n-w2+w3)%n)
		if x%n != w1 {
			return nil, fmt.Errorf("invalid mnemonic word triplet")
		}
		out = binary.LittleEndian.AppendUint32(out, uint32(x))
	}
	return out, nil
}

// EncodeMnemonic turns a 16-byte seed back into a 13-word recovery phrase.
func EncodeMnemonic(seed []byte) (string, error) {
	if len(seed) != 16 {
		return "", fmt.Errorf("seed must be 16 bytes, got %d", len(seed))
	}
	n := uint64(len(wordlist))
	words := make([]string, 0, 13)
	for i := 0; i < 16; i += 4 {
		x := uint64(binary.LittleEndian.Uint32(seed[i:]))
		w1 := x % n
		w2 := (x/n + w1) % n
		w3 := (x/n/n + w2) % n
		words = append(words, wordlist[w1], wordlist[w2], wordlist[w3])
	}
	words = append(words, words[mnemonicChecksumIndex(words)])
	return strings.Join(words, " "), nil
}

func truncate(word string) string {
	if len(word) > mnemonicPrefixLen {
		return word[:mnemonicPrefixLen]
	}
	return word
}

func mnemonicWordIndex(word string) (uint64, error) {
	prefix := truncate(word)
	idx, ok := prefixToWord[prefix]
	if !ok {
		return 0, fmt.Errorf("unknown mnemonic word: %q", word)
	}
	return uint64(idx), nil
}

func mnemonicChecksumIndex(words []string) int {
	var sb strings.Builder
	for _, w := range words {
		sb.WriteString(truncate(w))
	}
	checksum := crc32.ChecksumIEEE([]byte(sb.String()))
	return int(checksum % uint32(len(words)))
}
