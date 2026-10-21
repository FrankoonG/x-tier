package cli

import (
	"errors"

	"github.com/FrankoonG/x-tier/internal/enrollment"
)

// BookErrorCode returns the public code the CLI reports for a book store,
// governance, directory or enrollment error. Typed clients of the daemon use
// it so a failure is classified exactly as `local book ...` classifies it.
func BookErrorCode(err error) string {
	var mapped error
	var rejected *enrollment.Error
	if errors.As(err, &rejected) {
		mapped = enrollmentCommandError(err)
	} else {
		mapped = directoryCommandError(err)
	}
	var coded commandError
	if errors.As(mapped, &coded) {
		return coded.code
	}
	return "book.unavailable"
}
