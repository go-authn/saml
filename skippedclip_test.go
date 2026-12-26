// SPDX-License-Identifier: BSD-3-Clause

package saml

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"math/big"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/beevik/etree"
)

// certRefusedForURI returns, in base64, a certificate that crypto/x509 refuses
// with an error quoting uri, together with the reason entity() gives for it.
// uri must parse as a URL whose host is not a domain name.
func certRefusedForURI(t *testing.T, uri string) (b64, reason string) {
	t.Helper()
	san, err := asn1.Marshal([]asn1.RawValue{{Class: asn1.ClassContextSpecific, Tag: 6, Bytes: []byte(uri)}})
	if err != nil {
		t.Fatal(err)
	}
	return certWithExtension(t, asn1.ObjectIdentifier{2, 5, 29, 17}, san),
		`a signing certificate: x509: cannot parse URI "` + uri + `": invalid domain`
}

// certWithExtension returns, in base64, a self-signed certificate carrying this
// extension as written.
func certWithExtension(t *testing.T, oid asn1.ObjectIdentifier, value []byte) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:    big.NewInt(1),
		ExtraExtensions: []pkix.Extension{{Id: oid, Value: value}},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(der)
}

// skippedFor reads one IdP with these signing certificates and returns the line
// Skipped holds about them.
func skippedFor(t *testing.T, certs ...string) string {
	t.Helper()
	text := `<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:d="http://www.w3.org/2000/09/xmldsig#" entityID="idp">` +
		`<md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"><md:KeyDescriptor>`
	for _, c := range certs {
		text += `<d:X509Certificate>` + c + `</d:X509Certificate>`
	}
	text += `</md:KeyDescriptor>` +
		`<md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://idp.example.org/redirect"/>` +
		`</md:IDPSSODescriptor></md:EntityDescriptor>`
	doc := etree.NewDocument()
	if err := doc.ReadFromString(text); err != nil {
		t.Fatal(err)
	}
	md := &Metadata{}
	if _, err := entity(doc.Root(), md); err != nil {
		t.Fatal(err)
	}
	if len(md.Skipped) == 0 {
		t.Fatal("nothing was skipped")
	}
	for _, line := range md.Skipped {
		if !utf8.ValidString(line) {
			t.Errorf("a character is split: %q", line)
		}
	}
	return md.Skipped[0]
}

// uriForReason returns a refused URI whose reason is n characters long.
func uriForReason(n int) string {
	const around = len(`a signing certificate: x509: cannot parse URI "": invalid domain`)
	const head = "https://a..b/"
	return head + strings.Repeat("p", n-around-len(head))
}

// TestSkippedReasonClip: an entity's Skipped line gives at most 200 characters
// of the reason, and marks a cut with "…".
func TestSkippedReasonClip(t *testing.T) {
	for name, n := range map[string]int{"one under": 199, "exactly": 200, "one over": 201, "far over": 1000} {
		t.Run(name, func(t *testing.T) {
			cert, reason := certRefusedForURI(t, uriForReason(n))
			if len(reason) != n {
				t.Fatalf("the reason is %d characters, want %d", len(reason), n)
			}
			want := "idp: " + reason
			if n > 200 {
				want = "idp: " + reason[:200] + "…"
			}
			if got := skippedFor(t, cert); got != want {
				t.Errorf("got  %q\nwant %q", got, want)
			}
		})
	}
}

// TestSkippedCountsTheOtherReasons: the line gives the first reason, clipped,
// and counts the others after the cut.
func TestSkippedCountsTheOtherReasons(t *testing.T) {
	first, reason := certRefusedForURI(t, uriForReason(300))
	got := skippedFor(t, first, "!", "", "!")
	want := "idp: " + reason[:200] + "… (and 3 more of its signing certificates left out)"
	if got != want {
		t.Errorf("got  %q\nwant %q", got, want)
	}
}

// TestSkippedCountsOneOtherReason: with two bad certificates, the second is
// counted.
func TestSkippedCountsOneOtherReason(t *testing.T) {
	got := skippedFor(t, "", "!")
	const end = " (and 1 more of its signing certificates left out)"
	if !strings.HasSuffix(got, end) {
		t.Errorf("got %q, want it to end with %q", got, end)
	}
}

// TestSkippedReasonClipBeyondASCII: a reason can carry characters beyond ASCII,
// and is cut after 200 characters, not 200 bytes. A name constraint that is not
// an IA5String is refused with an error quoting it, and %q leaves printable
// characters as they are.
func TestSkippedReasonClipBeyondASCII(t *testing.T) {
	// The "a" puts byte 200 of the reason inside an "é".
	name := "a" + strings.Repeat("é", 300)
	// NameConstraints { permittedSubtrees [0] { GeneralSubtree { dNSName [2] } } }
	der, err := asn1.Marshal(struct {
		Permitted []struct{ Base asn1.RawValue } `asn1:"tag:0"`
	}{[]struct{ Base asn1.RawValue }{{asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 2, Bytes: []byte(name)}}}})
	if err != nil {
		t.Fatal(err)
	}
	cert := certWithExtension(t, asn1.ObjectIdentifier{2, 5, 29, 30}, der)
	reason := []rune(`a signing certificate: x509: invalid constraint value: x509: "` + name + `" cannot be encoded as an IA5String`)
	want := "idp: " + string(reason[:200]) + "…"
	if got := skippedFor(t, cert); got != want {
		t.Errorf("got  %q\nwant %q", got, want)
	}
}

// TestClipCountsRunes: the cut counts characters, not bytes, and never splits
// one.
func TestClipCountsRunes(t *testing.T) {
	// Characters of 1, 2, 3 and 4 bytes, repeating every 11 bytes, so that a
	// cut at byte 200 falls inside the "é".
	long := []rune(strings.Repeat("xé€𝄞x", 100))
	for name, n := range map[string]int{"one under": 199, "exactly": 200, "one over": 201, "far over": 400} {
		t.Run(name, func(t *testing.T) {
			want := string(long[:n])
			if n > 200 {
				want = string(long[:200]) + "…"
			}
			got := clip(string(long[:n]), maxReason)
			if !utf8.ValidString(got) {
				t.Errorf("a character is split: %q", got)
			}
			if got != want {
				t.Errorf("got  %q\nwant %q", got, want)
			}
		})
	}
}
