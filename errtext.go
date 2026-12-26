package saml

// maxErrorText is the longest error text Accept returns, in characters, the
// "…" that marks a cut not counted. Accept's errors quote values of the
// document, directly or through a library, at whatever length the sender
// chose.
const maxErrorText = 2 * maxReason

// boundText cuts the text of an error of Accept at maxErrorText. errors.Is and
// errors.As still reach err. A StatusError is returned as it is: its fields are
// cut when it is built.
func boundText(err error) error {
	if _, ok := err.(*StatusError); ok || err == nil {
		return err
	}
	if s := err.Error(); clip(s, maxErrorText) != s {
		return clippedError{err}
	}
	return err
}

type clippedError struct{ err error }

func (e clippedError) Error() string { return clip(e.err.Error(), maxErrorText) }

func (e clippedError) Unwrap() error { return e.err }
