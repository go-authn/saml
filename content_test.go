// SPDX-License-Identifier: BSD-3-Clause

package saml

import (
	"testing"

	"github.com/beevik/etree"
)

func TestText(t *testing.T) {
	for _, c := range []struct {
		name, content, want string
	}{
		{"plain", " urn:a:b ", "urn:a:b"},
		{"empty", "", ""},
		{"comment", "urn:a<!--c-->:b", "urn:a:b"},
		{"leading comment", "<!--c-->urn:a:b", "urn:a:b"},
		{"processing instruction", "urn:a<?p q?>:b", "urn:a:b"},
		{"CDATA", "urn:a<![CDATA[:b]]>", "urn:a:b"},
		{"element", "urn:a<x/>:b", ""},
		{"element last", "urn:a<x/>", ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			doc := etree.NewDocument()
			if err := doc.ReadFromString("<v>" + c.content + "</v>"); err != nil {
				t.Fatal(err)
			}
			if got := text(doc.Root()); got != c.want {
				t.Errorf("text = %q, want %q", got, c.want)
			}
		})
	}
}

// An element of a simple type with a child element refuses the Response.
func TestElementInText(t *testing.T) {
	const more = "<x/>:b"
	responder := `<samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Responder"/>`
	success := `<samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/>`
	message := `<samlp:StatusMessage>no<x/>session</samlp:StatusMessage>`
	for _, c := range []struct {
		name, element string
		edit          func(*assertion)
		status        string
	}{
		{"Issuer", "Issuer", func(a *assertion) { a.Issuer += more }, ""},
		{"NameID of the subject", "NameID", func(a *assertion) { a.NameID += more }, ""},
		{"NameID of an attribute", "NameID", func(a *assertion) {
			a.Attributes[EduPersonTargetedID] = []string{`<saml:NameID>opaque` + more + `</saml:NameID>`}
		}, ""},
		{"Audience", "Audience", func(a *assertion) { a.Audience += more }, ""},
		{"AuthnContextClassRef", "AuthnContextClassRef", func(a *assertion) { a.AuthnContext = "urn:a" + more }, ""},
		{"StatusMessage", "StatusMessage", nil, responder + message},
		{"StatusMessage under Success", "StatusMessage", nil, success + message},
	} {
		t.Run(c.name, func(t *testing.T) {
			w := newWorld(t)
			a := defaultAssertion()
			if c.edit != nil {
				c.edit(&a)
			}
			refused(t, w, w.newSP(), a, response{signResponse: true, status: c.status},
				"<"+c.element+">: "+errElementInText.Error())
		})
	}
}

// Comments and processing instructions are not elements: the text around them
// is read whole.
func TestTextAroundComments(t *testing.T) {
	const class = "urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport"
	const mark = "<!--c--><?p q?>"
	split := func(s string) string { return s[:4] + mark + s[4:] }
	w := newWorld(t)
	a := defaultAssertion()
	a.Issuer = split(a.Issuer)
	a.NameID = split(a.NameID)
	a.Audience = split(a.Audience)
	a.AuthnContext = split(class)
	a.Attributes = map[string][]string{Mail: {split("alice@univ-example.example")}}
	got, err := w.newSP().Accept(w.build(a, response{signResponse: true}), w.pending)
	if err != nil {
		t.Fatal(err)
	}
	if got.AuthnContext != class || got.NameID.Value != "AAdzZWNyZXQx" {
		t.Errorf("context %q, NameID %q", got.AuthnContext, got.NameID.Value)
	}
	if m := got.Attributes[Mail]; len(m) != 1 || m[0] != "alice@univ-example.example" {
		t.Errorf("mail = %q", m)
	}
}

// An AttributeValue may hold anything, so a child element does not refuse the
// Response; the value is left out rather than read up to that element.
func TestAttributeValueWithElement(t *testing.T) {
	w := newWorld(t)
	a := defaultAssertion()
	a.Attributes = map[string][]string{Mail: {"alice@univ-example.example<x/>.other", "bob@univ-example.example"}}
	got, err := w.newSP().Accept(w.build(a, response{signResponse: true}), w.pending)
	if err != nil {
		t.Fatal(err)
	}
	if m := got.Attributes[Mail]; len(m) != 1 || m[0] != "bob@univ-example.example" {
		t.Errorf("mail = %q", m)
	}
}
