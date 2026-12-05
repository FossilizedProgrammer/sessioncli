package session

import (
	"fmt"
)

const (
	wireVarint  = 0
	wireFixed64 = 1
	wireLen     = 2
)

// Field is one decoded protobuf field occurrence.
type Field struct {
	IsBytes bool
	Varint  uint64
	Bytes   []byte
}

func appendVarint(out []byte, n uint64) []byte {
	for {
		b := byte(n & 0x7f)
		n >>= 7
		if n != 0 {
			out = append(out, b|0x80)
			continue
		}
		return append(out, b)
	}
}

func tag(fieldNumber, wireType int) []byte {
	return appendVarint(nil, uint64(fieldNumber<<3|wireType))
}

// VarintField encodes a varint field.
func VarintField(fieldNumber int, value uint64) []byte {
	return append(tag(fieldNumber, wireVarint), appendVarint(nil, value)...)
}

// Fixed64Field encodes a fixed64 field.
func Fixed64Field(fieldNumber int, value uint64) []byte {
	out := tag(fieldNumber, wireFixed64)
	for i := 0; i < 8; i++ {
		out = append(out, byte(value>>(8*uint(i))))
	}
	return out
}

// BytesField encodes a length-delimited field.
func BytesField(fieldNumber int, value []byte) []byte {
	out := tag(fieldNumber, wireLen)
	out = appendVarint(out, uint64(len(value)))
	return append(out, value...)
}

// StringField encodes a length-delimited UTF-8 string field.
func StringField(fieldNumber int, value string) []byte {
	return BytesField(fieldNumber, []byte(value))
}

// MessageField encodes an already-serialized nested message.
func MessageField(fieldNumber int, submessage []byte) []byte {
	return BytesField(fieldNumber, submessage)
}

func readVarint(data []byte, i int) (uint64, int, error) {
	var val uint64
	var shift uint
	for {
		if i >= len(data) {
			return 0, i, fmt.Errorf("truncated varint")
		}
		b := data[i]
		i++
		val |= uint64(b&0x7f) << shift
		if b&0x80 == 0 {
			return val, i, nil
		}
		shift += 7
		if shift > 63 {
			return 0, i, fmt.Errorf("varint overflow")
		}
	}
}

// ParseMessage decodes top-level fields, keeping every occurrence of a field.
func ParseMessage(data []byte) (map[int][]Field, error) {
	i := 0
	fields := map[int][]Field{}
	for i < len(data) {
		key, next, err := readVarint(data, i)
		if err != nil {
			return nil, err
		}
		i = next
		fieldNumber := int(key >> 3)
		wireType := int(key & 7)
		switch wireType {
		case wireVarint:
			val, next, err := readVarint(data, i)
			if err != nil {
				return nil, err
			}
			i = next
			fields[fieldNumber] = append(fields[fieldNumber], Field{Varint: val})
		case wireLen:
			length, next, err := readVarint(data, i)
			if err != nil {
				return nil, err
			}
			i = next
			if uint64(len(data)-i) < length {
				return nil, fmt.Errorf("truncated length-delimited field %d", fieldNumber)
			}
			val := data[i : i+int(length)]
			i += int(length)
			fields[fieldNumber] = append(fields[fieldNumber], Field{IsBytes: true, Bytes: val})
		case wireFixed64:
			if len(data)-i < 8 {
				return nil, fmt.Errorf("truncated fixed64 field %d", fieldNumber)
			}
			val := data[i : i+8]
			i += 8
			fields[fieldNumber] = append(fields[fieldNumber], Field{IsBytes: true, Bytes: val})
		default:
			return nil, fmt.Errorf("unsupported wiretype %d", wireType)
		}
	}
	return fields, nil
}

// FirstBytes returns the first length-delimited value of a field, if any.
func FirstBytes(fields map[int][]Field, fieldNumber int) []byte {
	vals := fields[fieldNumber]
	for _, f := range vals {
		if f.IsBytes {
			return f.Bytes
		}
	}
	return nil
}

// FirstVarint returns the first varint value of a field, if any.
func FirstVarint(fields map[int][]Field, fieldNumber int) (uint64, bool) {
	vals := fields[fieldNumber]
	for _, f := range vals {
		if !f.IsBytes {
			return f.Varint, true
		}
	}
	return 0, false
}

// VarintList returns every varint value of a field, in order.
func VarintList(fields map[int][]Field, fieldNumber int) []uint64 {
	var out []uint64
	for _, f := range fields[fieldNumber] {
		if !f.IsBytes {
			out = append(out, f.Varint)
		}
	}
	return out
}

// BytesList returns every length-delimited value of a field, in order.
func BytesList(fields map[int][]Field, fieldNumber int) [][]byte {
	var out [][]byte
	for _, f := range fields[fieldNumber] {
		if f.IsBytes {
			out = append(out, f.Bytes)
		}
	}
	return out
}
