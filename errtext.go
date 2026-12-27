package saml

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

// maxErrorText is the longest error text Accept returns, in characters, the
// "…" that marks a cut not counted. Accept's errors quote values of the
// document, directly or through a library, at whatever length the sender
// chose.
const maxErrorText = 2 * maxReason

// boundText cuts the text of an error of Accept at maxErrorText, makes it
// valid UTF-8 and keeps it on one line. errors.Is and errors.As still reach err. A StatusError is
// returned as it is: its fields are cut when it is built, and its Error cuts
// the whole.
func boundText(err error) error {
	// A library may quote the bytes of the document as they are.
	if err != nil && !utf8.ValidString(err.Error()) {
		err = validError{err}
	}
	// And the ends of lines among them.
	if err != nil && oneLine(err.Error()) != err.Error() {
		err = oneLineError{err}
	}
	if _, ok := err.(*StatusError); ok || err == nil {
		return err
	}
	if s := err.Error(); clip(s, maxErrorText) != s {
		return clippedError{err}
	}
	return err
}

type validError struct{ err error }

func (e validError) Error() string { return strings.ToValidUTF8(e.err.Error(), "\uFFFD") }

func (e validError) Unwrap() error { return e.err }

// oneLine replaces with U+FFFD the control characters (C0, DEL and C1), the
// Unicode line and paragraph separators and the format characters (category
// Cf) of s. Among the last are the bidirectional controls of UAX #9, which
// reorder what is shown, and characters that show nothing.
func oneLine(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || r == '\u2028' || r == '\u2029' {
			return utf8.RuneError
		}
		if unicode.Is(unicode.Cf, r) {
			return utf8.RuneError
		}
		return r
	}, s)
}

type oneLineError struct{ err error }

func (e oneLineError) Error() string { return oneLine(e.err.Error()) }

func (e oneLineError) Unwrap() error { return e.err }

type clippedError struct{ err error }

func (e clippedError) Error() string { return clip(e.err.Error(), maxErrorText) }

func (e clippedError) Unwrap() error { return e.err }
