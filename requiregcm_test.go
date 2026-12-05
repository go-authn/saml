package saml

import (
	"strings"
	"testing"

	"github.com/beevik/etree"
)

// RequireGCM refuses an AES-CBC assertion even when a signature covered it,
// and leaves AES-GCM, and CBC without the option, as they were.
func TestRequireGCM(t *testing.T) {
	w := newFzWorld(t)
	root, err := parse(w.sealed, responseLimits)
	if err != nil {
		t.Fatal(err)
	}
	gcm := children(root, nsAssertion, "EncryptedAssertion")[0]
	plainRoot, err := w.newSP().decrypt(gcm, true)
	if err != nil {
		t.Fatalf("a genuine GCM assertion does not open: %v", err)
	}
	doc := etree.NewDocument()
	doc.SetRoot(plainRoot.Copy())
	plain, _ := doc.WriteToBytes()
	cbc := cbcAssertion(t, plain, &w.sp.Key.PublicKey)

	cases := []struct {
		name          string
		allow         bool
		require       bool
		ea            *etree.Element
		authenticated bool
		refused       string
	}{
		{"CBC, signed, default", false, false, mustEA(t, cbc), true, "reads AES-GCM only"},
		{"CBC, unsigned, default", false, false, mustEA(t, cbc), false, "reads AES-GCM only"},
		{"CBC, signed, AllowCBC", true, false, mustEA(t, cbc), true, ""},
		{"CBC, unsigned, AllowCBC", true, false, mustEA(t, cbc), false, "unsigned response"},
		{"CBC, signed, AllowCBC and RequireGCM", true, true, mustEA(t, cbc), true, "reads AES-GCM only"},
		{"GCM, signed, default", false, false, gcm.Copy(), true, ""},
		{"GCM, unsigned, default", false, false, gcm.Copy(), false, ""},
		{"GCM, signed, AllowCBC", true, false, gcm.Copy(), true, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			sp := w.newSP()
			sp.AllowCBC = c.allow
			sp.RequireGCM = c.require
			_, err := sp.decrypt(c.ea, c.authenticated)
			switch {
			case c.refused == "" && err != nil:
				t.Fatalf("refused: %v", err)
			case c.refused != "" && (err == nil || !strings.Contains(err.Error(), c.refused)):
				t.Fatalf("error %v, want one containing %q", err, c.refused)
			}
		})
	}
}
