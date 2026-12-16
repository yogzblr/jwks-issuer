//go:build e2e

package scenarios

import (
	cryptorand "crypto/rand"
	"fmt"
	"strconv"
)

// NewUUID returns a canonical lowercase version 4 UUID.
func NewUUID() string {
	var b [16]byte
	_, _ = cryptorand.Read(b[:])
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

func parseFloat(s string) (float64, error) { return strconv.ParseFloat(s, 64) }

func errMetric(name string) error { return fmt.Errorf("metric %s not found", name) }
