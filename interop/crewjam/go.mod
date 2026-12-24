module github.com/go-authn/saml/interop/crewjam

go 1.27.5

replace github.com/go-authn/saml => ../..

require (
	github.com/beevik/etree v1.8.1
	github.com/crewjam/saml v0.6.5
	github.com/go-authn/saml v0.0.0-00010101000000-000000000000
	github.com/russellhaering/goxmldsig v1.6.1
)

require (
	code.dny.dev/ssrf v0.3.0 // indirect
	github.com/go-authn/harden v0.4.2 // indirect
	github.com/jonboulle/clockwork v0.5.0 // indirect
	github.com/mattermost/xml-roundtrip-validator v0.1.0 // indirect
	golang.org/x/crypto v0.62.0 // indirect
)
