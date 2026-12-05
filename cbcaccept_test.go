// SPDX-License-Identifier: BSD-3-Clause

package saml

import (
	"encoding/base64"
	"strings"
	"testing"

	"github.com/beevik/etree"
	dsig "github.com/russellhaering/goxmldsig"
)

// cbcResponse is w.sealed with its EncryptedAssertion replaced by the same
// assertion encrypted with AES-128-CBC, and the Response signed again by the
// IdP, so that only the cipher differs from a response Accept opens.
func (w *fzWorld) cbcResponse(t *testing.T) string {
	t.Helper()
	root, err := parse(w.sealed, responseLimits)
	if err != nil {
		t.Fatal(err)
	}
	gcm := children(root, nsAssertion, "EncryptedAssertion")[0]
	plainRoot, err := w.newSP().decrypt(gcm, true)
	if err != nil {
		t.Fatal(err)
	}
	doc := etree.NewDocument()
	doc.SetRoot(plainRoot.Copy())
	plain, _ := doc.WriteToBytes()
	cbc := mustEA(t, cbcAssertion(t, plain, &w.sp.Key.PublicKey))

	rdoc := etree.NewDocument()
	if err := rdoc.ReadFromBytes(w.sealed); err != nil {
		t.Fatal(err)
	}
	resp := rdoc.Root()
	for _, c := range resp.ChildElements() {
		switch c.Tag {
		case "Signature":
			resp.RemoveChild(c)
		case "EncryptedAssertion":
			resp.RemoveChild(c)
			resp.AddChild(detach(cbc))
		}
	}
	ctx, err := dsig.NewSigningContext(w.idp.Key, [][]byte{w.idp.Cert.Raw})
	if err != nil {
		t.Fatal(err)
	}
	ctx.Canonicalizer = dsig.MakeC14N10ExclusiveCanonicalizerWithPrefixList("")
	ctx.IdAttribute = "ID"
	sig, err := ctx.ConstructSignature(resp, true)
	if err != nil {
		t.Fatal(err)
	}
	resp.InsertChildAt(resp.SelectElement("Issuer").Index()+1, sig)
	out, err := rdoc.WriteToBytes()
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(out)
}

// A correctly signed Response around an AES-CBC assertion is refused by
// Accept under the default configuration, not only by decrypt; the same
// response is accepted with AllowCBC, which shows the refusal is about the
// cipher and nothing else.
func TestAcceptRefusesCBCByDefault(t *testing.T) {
	w := newFzWorld(t)
	resp := w.cbcResponse(t)
	p := Pending{ID: fzReq, IdP: fzIdP, Issued: w.at}

	for _, c := range []struct {
		name    string
		allow   bool
		require bool
		refused bool
	}{
		{"default", false, false, true},
		{"RequireGCM alone", false, true, true},
		{"AllowCBC and RequireGCM", true, true, true},
		{"AllowCBC", true, false, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			sp := w.newSP()
			sp.AllowCBC, sp.RequireGCM = c.allow, c.require
			a, err := sp.Accept(resp, p)
			if !c.refused {
				if err != nil {
					t.Fatalf("a signed CBC response is refused with AllowCBC: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), "reads AES-GCM only") {
				t.Fatalf("Accept = %v, %v; want a refusal naming AES-GCM", a, err)
			}
			if a != nil {
				t.Fatalf("an assertion came back with the refusal: %v", a)
			}
		})
	}
}
