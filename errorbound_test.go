// SPDX-License-Identifier: BSD-3-Clause

package saml

import (
	"crypto/x509"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

// The error text of Accept is logged by its consumer on every refusal, so it
// must not grow with what the sender wrote. These need no xmlsec1: each refusal
// comes before a signature has to verify.

// longValue is far over maxErrorText, and far under maxResponse.
var longValue = strings.Repeat("x", 8<<10)

func boundSP() (*SP, Pending) {
	idp := &IdP{EntityID: idpEntity, Keys: []*x509.Certificate{{}}}
	return &SP{
		EntityID:   spEntity,
		ACS:        acsURL,
		Federation: &Metadata{IdPs: map[string]*IdP{idpEntity: idp}, ValidUntil: judgeNow.Add(time.Hour)},
		Now:        func() time.Time { return judgeNow },
	}, Pending{ID: "_req", IdP: idpEntity, Issued: judgeNow}
}

func post(t *testing.T, sp *SP, p Pending, doc string) error {
	t.Helper()
	_, err := sp.Accept(base64.StdEncoding.EncodeToString([]byte(doc)), p)
	return err
}

// envelope is an unsigned Response holding inner; attrs replace the Version
// and Destination it would have.
func envelope(attrs, inner string) string {
	if attrs == "" {
		attrs = `Version="2.0"`
	}
	return `<samlp:Response xmlns:samlp="` + nsProtocol + `" xmlns:saml="` + nsAssertion + `" xmlns:ds="` + nsDSig +
		`" xmlns:xenc="` + nsXEnc + `" ID="_r" InResponseTo="_req" ` + attrs + `>` + inner + `</samlp:Response>`
}

const success = `<samlp:Status><samlp:StatusCode Value="` + statusSuccess + `"/></samlp:Status>`

func signatureWith(canon, method, digest string) string {
	return `<ds:Signature><ds:SignedInfo><ds:CanonicalizationMethod Algorithm="` + canon + `"/><ds:SignatureMethod Algorithm="` + method +
		`"/><ds:Reference URI="#_r"><ds:DigestMethod Algorithm="` + digest + `"/><ds:DigestValue>AAAA</ds:DigestValue></ds:Reference></ds:SignedInfo>` +
		`<ds:SignatureValue>AAAA</ds:SignatureValue></ds:Signature>`
}

func statusOf(value string) string {
	return envelope("", `<samlp:Status><samlp:StatusCode Value="`+value+`"><samlp:StatusCode Value="`+value+
		`"/></samlp:StatusCode><samlp:StatusMessage>`+value+`</samlp:StatusMessage></samlp:Status>`)
}

func TestAcceptErrorTextIsBounded(t *testing.T) {
	long := longValue
	const rsaSHA256 = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"
	for _, c := range []struct{ name, doc, want string }{
		{"root element", `<` + long + `/>`, "<x"},
		{"response version", envelope(`Version="`+long+`"`, ""), "response version"},
		{"destination", envelope(`Version="2.0" Destination="`+long+`"`, ""), "addressed to"},
		{"issuer format", envelope("", `<saml:Issuer Format="`+long+`">x</saml:Issuer>`), "issuer format"},
		{"issuer", envelope("", `<saml:Issuer>`+long+`</saml:Issuer>`), "issued by"},
		{"content encryption", envelope("", success+`<saml:EncryptedAssertion><xenc:EncryptedData><xenc:EncryptionMethod Algorithm="`+long+
			`"/></xenc:EncryptedData></saml:EncryptedAssertion>`), "content encryption"},
		{"signature algorithm", envelope("", signatureWith("", long, "")), "signature algorithm"},
		{"digest algorithm", envelope("", signatureWith("", rsaSHA256, long)), "digest algorithm"},
		{"signature library", envelope("", signatureWith(long, rsaSHA256, dSHA256)), "does not verify"},
		{"XML name", `<1` + long + `/>`, "does not parse"},
		{"XML declaration", `<?xml version="` + long + `"?><a/>`, "does not parse"},
	} {
		t.Run(c.name, func(t *testing.T) {
			sp, p := boundSP()
			sp.Key = testSP(t).Key
			err := post(t, sp, p, c.doc)
			if err == nil {
				t.Fatalf("ACCEPTED; want a refusal about %q", c.want)
			}
			s := err.Error()
			if n := utf8.RuneCountInString(s); n != maxErrorText+1 || !strings.HasSuffix(s, "…") {
				t.Fatalf("error text is %d characters, want %d and an ellipsis: %.120s", n, maxErrorText, s)
			}
			if !strings.Contains(s, c.want) {
				t.Fatalf("refused for another reason: %.120s (want %q)", s, c.want)
			}
		})
	}
}

// A short refusal is the error it was, and a StatusError stays one: its own
// fields are what is cut.
func TestStatusErrorFieldsAreClipped(t *testing.T) {
	long := strings.Repeat("é€", 4<<10)
	sp, p := boundSP()
	err := post(t, sp, p, statusOf(long))
	se, ok := err.(*StatusError)
	if !ok {
		t.Fatalf("err is a %T, want a *StatusError", err)
	}
	want := strings.Repeat("é€", maxReason/2) + "…"
	for name, got := range map[string]string{"Code": se.Code, "Sub": se.Sub, "Message": se.Message} {
		if got != want || !utf8.ValidString(got) {
			t.Errorf("%s is %d bytes, want the first %d characters and an ellipsis", name, len(got), maxReason)
		}
	}
}

func TestBoundText(t *testing.T) {
	// Every accepted Response passes a nil error through here.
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
}
