// SPDX-License-Identifier: BSD-3-Clause

package saml

import (
	"runtime"
	"strings"
	"testing"

	"github.com/beevik/etree"
)

// TestSkippedDoesNotAmplify: what Skipped holds stays smaller than the
// document it was read from, however many of an entity's certificates are bad.
// One line per certificate, each naming a 1024-character entity ID, held 50
// times the document's size for empty certificates.
func TestSkippedDoesNotAmplify(t *testing.T) {
	const certs = 100_000
	id := strings.Repeat("e", maxEntityID)
	for name, cert := range map[string]string{
		"not a certificate": `<d:X509Certificate/>`,
		"not base64":        `<d:X509Certificate>!</d:X509Certificate>`,
	} {
		t.Run(name, func(t *testing.T) {
			text := `<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:d="http://www.w3.org/2000/09/xmldsig#" entityID="` + id + `">` +
				`<md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">` +
				`<md:KeyDescriptor>` + strings.Repeat(cert, certs) + `</md:KeyDescriptor>` +
				`<md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://idp.example.org/redirect"/>` +
				`</md:IDPSSODescriptor></md:EntityDescriptor>`
			doc := etree.NewDocument()
			if err := doc.ReadFromString(text); err != nil {
				t.Fatal(err)
			}
			md := &Metadata{}
			var before, after runtime.MemStats
			runtime.ReadMemStats(&before)
			idp, err := entity(doc.Root(), md)
			runtime.ReadMemStats(&after)
			if err != nil || idp != nil {
				t.Fatalf("an entity with no certificate that parses: idp %v, err %v", idp != nil, err)
			}
			held := 0
			for _, s := range md.Skipped {
				held += len(s)
			}
			t.Logf("document %d bytes, %d Skipped lines holding %d bytes (%.3f x), %d bytes allocated",
				len(text), len(md.Skipped), held, float64(held)/float64(len(text)), after.TotalAlloc-before.TotalAlloc)
			if len(md.Skipped) != 2 {
				t.Fatalf("%d Skipped lines, want one for the certificates and one for the entity", len(md.Skipped))
			}
			if held > 4*maxEntityID {
				t.Errorf("Skipped holds %d bytes for one entity", held)
			}
			if !strings.Contains(md.Skipped[0], "and 99999 more") {
				t.Errorf("the other certificates are not counted: %q", md.Skipped[0][maxEntityID:])
			}
		})
	}
}
