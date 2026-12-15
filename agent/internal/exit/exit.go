// Package exit defines the process exit codes and an error type that carries one.
package exit

import (
	"errors"
	"fmt"
)

const (
	OK     = 0
	Fatal  = 1  // other fatal errors
	Config = 78 // configuration error (EX_CONFIG), including a token 401 three times in a row
)

// Error is an error with an exit code. The message is one line and never contains a secret.
type Error struct {
	Code int
	Msg  string
}

func (e *Error) Error() string { return e.Msg }

// Configf returns an exit-78 error.
func Configf(format string, a ...any) error {
	return &Error{Code: Config, Msg: fmt.Sprintf(format, a...)}
}

// Fatalf returns an exit-1 error.
func Fatalf(format string, a ...any) error {
	return &Error{Code: Fatal, Msg: fmt.Sprintf(format, a...)}
}

// CodeOf returns the exit code for err: 0 for nil, the carried code, or 1.
func CodeOf(err error) int {
	if err == nil {
		return OK
	}
	var e *Error
	if errors.As(err, &e) {
		return e.Code
	}
	return Fatal
}
