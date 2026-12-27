// SPDX-License-Identifier: BSD-3-Clause

package saml

import (
	"fmt"
	"go/ast"
	"go/build"
	"go/constant"
	"go/importer"
	"go/parser"
	"go/token"
	"go/types"
	"strings"
	"testing"

	"github.com/beevik/etree"
)

// uriConstants is the value of every constant string expression in the
// package's own code that starts with "http", such as a literal, a named
// constant, or a namespace and a suffix.
func uriConstants(t *testing.T) []string {
	t.Helper()
	pkg, err := build.ImportDir(".", 0)
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	var files []*ast.File
	for _, name := range pkg.GoFiles {
		f, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		files = append(files, f)
	}
	info := &types.Info{Types: map[ast.Expr]types.TypeAndValue{}}
	conf := types.Config{Importer: importer.ForCompiler(fset, "source", nil)}
	if _, err := conf.Check("saml", fset, files, info); err != nil {
		t.Fatal(err)
	}
	var uris []string
	for _, tv := range info.Types {
		if tv.Value != nil && tv.Value.Kind() == constant.String {
			if s := constant.StringVal(tv.Value); strings.HasPrefix(s, "http") {
				uris = append(uris, s)
			}
		}
	}
	return uris
}

const unknownTransport = "http://example.org/no-such-transport"

// keyAlgorithms is every way XML Encryption 1.1 gives to carry a key in an
// EncryptedKey: Key Transport (section 5.5) and Symmetric Key Wrap (section
// 5.7), and a control URI that names nothing. They are written in full, so that
// these are probed whatever the sources say; uriConstants adds what the sources
// name beyond them.
var keyAlgorithms = []string{
	"http://www.w3.org/2001/04/xmlenc#rsa-1_5",
	"http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p",
	"http://www.w3.org/2009/xmlenc11#rsa-oaep",
	"http://www.w3.org/2001/04/xmlenc#kw-aes128",
	"http://www.w3.org/2001/04/xmlenc#kw-aes192",
	"http://www.w3.org/2001/04/xmlenc#kw-aes256",
	"http://www.w3.org/2001/04/xmlenc#kw-tripledes",
	unknownTransport,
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
	candidates := map[string]bool{}
	for _, a := range append(uriConstants(t), keyAlgorithms...) {
		candidates[a] = true
	}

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
