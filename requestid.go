package envector

import (
	"crypto/rand"
	"encoding/hex"
)

const MaxRequestIDLength = 30 // mirrors envector-msa
const requestIDByteLen = 14 // 28-char hex string

func newRequestID() string {
	var b [requestIDByteLen]byte
	if _, err := rand.Read(b[:]); err != nil {
		return ""
	}
	return hex.EncodeToString(b[:])
}
