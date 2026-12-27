package saml

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/beevik/etree"
)

// uriLiterals is every URI written as a string in the package's own code, so
// that an algorithm added to any one list becomes a candidate without being
// copied here.
func uriLiterals(t *testing.T) map[string]bool {
	t.Helper()
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	uris := map[string]bool{}
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(token.NewFileSet(), name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(f, func(n ast.Node) bool {
			if l, ok := n.(*ast.BasicLit); ok && l.Kind == token.STRING {
				if s, err := strconv.Unquote(l.Value); err == nil && strings.HasPrefix(s, "http") {
					uris[s] = true
				}
			}
			return true
		})
	}
	return uris
}

// The key transports are listed three times: in unwrap, in offersTransport and
// in the published metadata. The three must agree on every URI.
func TestKeyTransportListsAgree(t *testing.T) {
	sp := testSP(t)
	out, err := sp.Metadata(Description{Names: map[string]string{"en": "x"}})
	if err != nil {
		t.Fatal(err)
	}
	ed, err := parse(out, responseLimits)
	if err != nil {
		t.Fatal(err)
	}
	candidates := uriLiterals(t)
	const unknown = "http://example.org/no-such-transport"
	candidates[unknown] = true

	advertised := map[string]bool{}
	for _, em := range ed.FindElements("//EncryptionMethod") {
		a := em.SelectAttrValue("Algorithm", "")
		if _, content := contentAlgorithms[a]; !content {
			advertised[a] = true
			candidates[a] = true
		}
	}
	if len(advertised) == 0 {
		t.Fatal("the metadata advertises no key transport")
	}

	for a := range candidates {
		ek := etree.NewElement("xenc:EncryptedKey")
		ek.CreateAttr("xmlns:xenc", nsXEnc)
		ek.CreateElement("xenc:EncryptionMethod").CreateAttr("Algorithm", a)

		// The key carries no CipherData, so unwrap always fails: what counts is
		// whether it stops at the transport.
		_, err := sp.unwrap(ek)
		if err == nil {
			t.Fatalf("%s: a key with no CipherData was unwrapped", a)
		}
		unwraps := err.Error() != fmt.Sprintf("key transport %q is not accepted", a)

		if offers := offersTransport(ek); offers != advertised[a] || unwraps != advertised[a] {
			t.Errorf("%s: advertised=%t offersTransport=%t unwrap accepts=%t (%v)", a, advertised[a], offers, unwraps, err)
		}
	}
}
