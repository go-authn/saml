// SPDX-License-Identifier: BSD-3-Clause

package saml

import (
	"errors"
	"testing"
)

// The name of this file puts these first: every accepted Response passes a nil
// error through boundText, so getting that wrong stops the run at the first
// accepted one, before a later test could say why.
func TestBoundText(t *testing.T) {
	func() {
		defer func() {
			if r := recover(); r != nil {
				t.Errorf("boundText(nil) panicked: %v", r)
			}
		}()
		if err := boundText(nil); err != nil {
			t.Errorf("no error became %v", err)
		}
	}()
	short := errors.New("refused")
	if boundText(short) != short {
		t.Error("a short error was replaced")
	}
	cause := errors.New(longValue)
	err := boundText(cause)
	if want := longValue[:maxErrorText] + "…"; err.Error() != want {
		t.Errorf("error text is %d bytes, want %d", len(err.Error()), len(want))
	}
	if !errors.Is(err, cause) {
		t.Error("the cause is no longer reachable")
	}
	// A run of bytes that are not UTF-8 becomes one U+FFFD.
	raw := errors.New("name a\xff\xfe")
	err = boundText(raw)
	if want := "name a\uFFFD"; err.Error() != want {
		t.Errorf("error text is %q, want %q", err.Error(), want)
	}
	if !errors.Is(err, raw) {
		t.Error("the cause of an invalid text is no longer reachable")
	}
}

// Every control and both separators are replaced, and the cause stays reachable.
func TestBoundTextKeepsOneLine(t *testing.T) {
	raw := errors.New("a\x00b\x1fc\x7fd\u0080e\u009ff\u2028g\u2029h i\u00a0j")
	err := boundText(raw)
	if want := "a\uFFFDb\uFFFDc\uFFFDd\uFFFDe\uFFFDf\uFFFDg\uFFFDh i\u00a0j"; err.Error() != want {
		t.Errorf("error text is %q, want %q", err.Error(), want)
	}
	if !errors.Is(err, raw) {
		t.Error("the cause is no longer reachable")
	}
}

// Every format character (category Cf) is replaced; letters outside ASCII are
// not.
func TestBoundTextReplacesFormatCharacters(t *testing.T) {
	for _, r := range []rune{
		'\u00ad', '\u200b', '\u200c', '\u200d', '\u202e',
		'\u2066', '\u2067', '\u2068', '\u2069', '\ufeff', '\U000e0001',
	} {
		raw := errors.New("a" + string(r) + "b")
		err := boundText(raw)
		if want := "a\uFFFDb"; err.Error() != want {
			t.Errorf("%U: error text is %q, want %q", r, err.Error(), want)
		}
		if !errors.Is(err, raw) {
			t.Errorf("%U: the cause is no longer reachable", r)
		}
	}
	plain := errors.New("é 漢")
	if boundText(plain) != plain {
		t.Errorf("%q was replaced", plain)
	}
}
