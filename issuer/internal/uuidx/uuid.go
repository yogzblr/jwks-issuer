// Package uuidx generates and validates UUIDs without a third-party dependency.
package uuidx

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"strings"
	"time"
)

// New4 returns a random (version 4) UUID in canonical lowercase form.
func New4() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic("uuidx: no randomness: " + err.Error())
	}
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return format(b)
}

// New7 returns a time-ordered (version 7) UUID; used for ids that benefit from ordering (tests, audit).
func New7(now time.Time) string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic("uuidx: no randomness: " + err.Error())
	}
	ms := uint64(now.UnixMilli())
	b[0], b[1], b[2], b[3], b[4], b[5] = byte(ms>>40), byte(ms>>32), byte(ms>>24), byte(ms>>16), byte(ms>>8), byte(ms)
	b[6] = b[6]&0x0f | 0x70
	b[8] = b[8]&0x3f | 0x80
	return format(b)
}

func format(b [16]byte) string {
	var out [36]byte
	hex.Encode(out[0:8], b[0:4])
	out[8] = '-'
	hex.Encode(out[9:13], b[4:6])
	out[13] = '-'
	hex.Encode(out[14:18], b[6:8])
	out[18] = '-'
	hex.Encode(out[19:23], b[8:10])
	out[23] = '-'
	hex.Encode(out[24:], b[10:])
	return string(out[:])
}

// ErrInvalid is returned for anything that is not a canonical lowercase v4 or v7 UUID.
var ErrInvalid = errors.New("not a canonical lowercase UUID of version 4 or 7")

// Validate accepts only the canonical lowercase 8-4-4-4-12 form, version 4 or 7, RFC 4122 variant,
// and never the nil UUID.
func Validate(s string) error {
	if len(s) != 36 || s != strings.ToLower(s) {
		return ErrInvalid
	}
	for i, c := range []byte(s) {
		switch i {
		case 8, 13, 18, 23:
			if c != '-' {
				return ErrInvalid
			}
		default:
			if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
				return ErrInvalid
			}
		}
	}
	if s[14] != '4' && s[14] != '7' {
		return ErrInvalid
	}
	if v := s[19]; v != '8' && v != '9' && v != 'a' && v != 'b' {
		return ErrInvalid
	}
	return nil
}
