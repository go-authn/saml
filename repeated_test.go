// SPDX-License-Identifier: BSD-3-Clause

package saml

import (
	"strings"
	"testing"
)

// An element read at most once, found twice, refuses the Response and the
// error names it.
func TestRepeatedAssertionElement(t *testing.T) {
	const class = "urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport"
	for _, c := range []struct {
		name, want string
		edit       func(*assertion)
	}{
		{"AuthnContext", "2 <AuthnContext> in <AuthnStatement>", func(a *assertion) {
			a.AuthnContext = class + `</saml:AuthnContextClassRef></saml:AuthnContext><saml:AuthnContext><saml:AuthnContextClassRef>` + class
		}},
		{"AuthnContextClassRef", "2 <AuthnContextClassRef> in <AuthnContext>", func(a *assertion) {
			a.AuthnContext = class + `</saml:AuthnContextClassRef><saml:AuthnContextClassRef>` + class
		}},
		{"NameID in a value", "2 <NameID> in <AttributeValue>", func(a *assertion) {
			a.Attributes[EduPersonTargetedID] = []string{`<saml:NameID>one</saml:NameID><saml:NameID>two</saml:NameID>`}
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			w := newWorld(t)
			a := defaultAssertion()
			c.edit(&a)
			refused(t, w, w.newSP(), a, response{signResponse: true}, c.want)
		})
	}
}

// The elements of the encryption envelope. The Response is unsigned so that
// they can be edited after xmlsec1 wrote them.
func TestRepeatedEncryptionElement(t *testing.T) {
	const (
		dsig   = `xmlns:ds="http://www.w3.org/2000/09/xmldsig#"`
		digest = `<ds:DigestMethod ` + dsig + ` Algorithm="http://www.w3.org/2000/09/xmldsig#sha1"/>`
		mgf    = `<m:MGF xmlns:m="http://www.w3.org/2009/xmlenc11#" Algorithm="http://www.w3.org/2009/xmlenc11#mgf1sha1"/>`
		params = `<xenc:OAEPparams></xenc:OAEPparams>`
		method = `rsa-oaep-mgf1p">`
	)
	// insert puts add right after, or before, the first mark.
	insert := func(mark, add string, before bool) func(string) string {
		return func(s string) string {
			i := strings.Index(s, mark)
			if i < 0 {
				t.Fatalf("no %q in the response", mark)
			}
			if !before {
				i += len(mark)
			}
			return s[:i] + add + s[i:]
		}
	}
	// oaep11With is RSA-OAEP 1.1 with SHA-1 and MGF1-SHA1, which opens what
	// rsa-oaep-mgf1p sealed.
	oaep11With := func(add string) func(string) string {
		return func(s string) string {
			const old = "http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p\">"
			if !strings.Contains(s, old) {
				t.Fatalf("no %q in the response", old)
			}
			return strings.Replace(s, old, "http://www.w3.org/2009/xmlenc11#rsa-oaep\">"+add, 1)
		}
	}
	// ahead puts a key holding method, and two CipherData, before the real one.
	ahead := func(method string) func(string) string {
		return insert(`<xenc:EncryptedKey`, `<xenc:EncryptedKey xmlns:xenc="http://www.w3.org/2001/04/xmlenc#">`+
			method+`<xenc:CipherData/><xenc:CipherData/></xenc:EncryptedKey>`, true)
	}
	const (
		rsa15    = `<xenc:EncryptionMethod Algorithm="http://www.w3.org/2001/04/xmlenc#rsa-1_5"/>`
		accepted = `<xenc:EncryptionMethod Algorithm="http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p">`
		md4      = `<ds:DigestMethod xmlns:ds="http://www.w3.org/2000/09/xmldsig#" Algorithm="urn:example:md4"/>`
	)
	for _, c := range []struct {
		name, want string // want is empty when the Response is accepted
		tamper     func(string) string
	}{
		// A key that would not be tried is skipped, whatever it repeats.
		{"ahead, an unaccepted transport", "", ahead(rsa15)},
		{"ahead, no EncryptionMethod", "", ahead("")},
		{"ahead, two unaccepted EncryptionMethod", "", ahead(rsa15 + rsa15)},
		{"ahead, an unaccepted digest", "", ahead(accepted + md4 + `</xenc:EncryptionMethod>`)},
		{"as written", "", nil},
		{"one MGF", "", oaep11With(mgf)},
		{"one OAEPparams", "", insert(method, params, false)},
		{"two KeyInfo", "2 <KeyInfo> in <EncryptedData>", insert("<ds:KeyInfo", `<ds:KeyInfo `+dsig+`/>`, true)},
		{"two MGF", "2 <MGF> in <EncryptionMethod>", oaep11With(mgf + mgf)},
		{"two DigestMethod", "2 <DigestMethod> in <EncryptionMethod>", insert(method, digest, false)},
		{"two OAEPparams", "2 <OAEPparams> in <EncryptionMethod>", insert(method, params+params, false)},
		// The EncryptedKey and its CipherData come first in the document.
		{"two EncryptionMethod in a key", "2 <EncryptionMethod> in <EncryptedKey>", insert(`<xenc:CipherData>`, `<xenc:EncryptionMethod/>`, true)},
		{"two CipherData in a key", "more than one <CipherData> in <EncryptedKey>, where exactly one is required", insert(`<xenc:CipherData>`, `<xenc:CipherData/>`, true)},
		{"two CipherValue in a key", "more than one <CipherValue> in <CipherData>, where exactly one is required", insert(`<xenc:CipherData>`, `<xenc:CipherValue/>`, false)},
		// A key without one is only a key that does not open.
		{"no CipherData in a key", "no key in the encrypted assertion opens", func(s string) string {
			return strings.Replace(strings.Replace(s, "<xenc:CipherData>", "<xenc:Other>", 1), "</xenc:CipherData>", "</xenc:Other>", 1)
		}},
		// The key would open: only the name of its transport is wrong.
		{"an unaccepted key transport", "no key in the encrypted assertion opens", func(s string) string {
			return strings.Replace(s, "xmlenc#rsa-oaep-mgf1p", "xmlenc#rsa-1_5", 1)
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			w := newWorld(t)
			r := response{signAssertion: true, encrypt: aes128GCM, tamper: c.tamper}
			if c.want != "" {
				refused(t, w, w.newSP(), defaultAssertion(), r, c.want)
				return
			}
			if _, err := w.newSP().Accept(w.build(defaultAssertion(), r), w.pending); err != nil {
				t.Fatal(err)
			}
		})
	}
}
