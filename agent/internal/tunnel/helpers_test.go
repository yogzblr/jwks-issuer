package tunnel

import (
	"bufio"
	"github.com/yogzblr/jwks-issuer/agent/internal/redact"
	"io"
)

func bufioReader(r io.Reader) *bufio.Reader { return bufio.NewReader(r) }

func redactSecret(s string) redact.Secret { return redact.Secret(s) }
