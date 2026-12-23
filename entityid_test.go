// SPDX-License-Identifier: BSD-3-Clause

package saml

import (
	"strings"
	"testing"

	"github.com/beevik/etree"
)

// TestEntityIDLength holds the 1024-character bound on entity() itself, with
// no signature and no xmlsec1, so that it runs on every host:
// TestMetadataShapes covers the same bound through ParseMetadata but skips
// where xmlsec1 is not installed.
func TestEntityIDLength(t *testing.T) {
	read := func(id string) (*IdP, *Metadata) {
		t.Helper()
		doc := etree.NewDocument()
		if err := doc.ReadFromString(`<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="` + id + `">` +
			`<md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">` +
			`<md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://idp.example.org/redirect"/>` +
			`</md:IDPSSODescriptor></md:EntityDescriptor>`); err != nil {
			t.Fatal(err)
		}
		md := &Metadata{}
		idp, err := entity(doc.Root(), md)
		if err != nil {
			t.Fatalf("entity: %v", err)
		}
		return idp, md
	}

	// At the cap, in characters: 2047 bytes.
	atCap := "a" + strings.Repeat("é", maxEntityID-1)
	if idp, md := read(atCap); idp == nil || idp.EntityID != atCap || len(md.Skipped) != 0 {
		t.Errorf("1024 characters: idp %v, skipped %q", idp != nil, md.Skipped)
	}

	pastCap := strings.Repeat("x", maxEntityID+1)
	idp, md := read(pastCap)
	if idp != nil {
		t.Error("an entity ID of 1025 characters was kept")
	}
	if len(md.Skipped) != 1 || !strings.Contains(md.Skipped[0], "1025 characters") || len(md.Skipped[0]) > 256 {
		t.Errorf("skipped = %q", md.Skipped)
	}
}
