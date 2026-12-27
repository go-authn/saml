# Changelog

## Unreleased

- Behaviour change: a `file://` source has to be a regular file, or a link to
  one. A pipe with no writer blocked `Refresh` for ever, whatever its context,
  and every later call behind it; a device was read up to `MaxSize`.
- A `Federation.MaxSize` of `math.MaxInt64` read nothing: the limit wrapped.
- Documented: the element and token bounds cap a document shaped like eduGAIN's
  at about 350 MB, so raising `MaxSize` past that has no effect.

## v0.10.12

- Behaviour change: metadata may hold at most 2,000,000 elements and
  8,000,000 tokens, about 3.6 and 3.8 times eduGAIN's aggregate of
  2026-12-27 (552,697 elements, 2,092,893 tokens, 96,899,729 bytes). Until
  now only `Federation.MaxSize` bounded it, before the signature was checked.
- Behaviour change: `Federation.MaxSize` (256 MB by default) now bounds a
  `file://` source too, which had no size limit.

## v0.10.11

- Behaviour change: a Response, and the plaintext of an `EncryptedAssertion`,
  may hold at most 20,000 tokens: tags, runs of text, CDATA sections,
  comments, processing instructions and directives. Until now only elements
  were counted, and the others cost as much to read. Metadata has no such
  limit.

## v0.10.10

- Behaviour change: an `Issuer`, `NameID`, `Audience`, `AuthnContextClassRef`
  or `StatusMessage` with a child element refuses the Response: the schema
  gives them text only. In an `AttributeValue` or a metadata value, a child
  element now leaves the value out, instead of the text before it being read.
- A processing instruction inside such a value no longer ends it: the text on
  both sides is read, as around a comment. The three base64 values read apart
  from these (`OAEPparams`, `CipherValue`, `X509Certificate`) still stop at
  one, and a value cut short that way is refused.

## v0.10.9

- The text of an error of `SP.Accept` no longer carries Unicode format
  characters (category Cf), such as the bidirectional controls of UAX #9 or a
  zero width space: each becomes U+FFFD, as control characters already did.

## v0.10.8

- Behaviour change: `SP.Accept` refuses an assertion that holds more than one
  `AuthnStatement`. SAML 2.0 Core (section 2.7.2) and the Web Browser SSO
  profile (section 4.1.4.2) allow several; exactly one is now accepted. Until
  now the first was read and the others were ignored.

## v0.10.7

- `SP.Accept` refuses a Response whose `EncryptedKey`, among those it tries,
  holds two `EncryptionMethod`, two `CipherData`, or a `CipherData` with two
  `CipherValue`, and the error names the element (XML Encryption 1.1, sections
  3.1 and 3.5.1). Until now such a key was skipped, and the error said that no
  key opens. A key that would not be tried (no `EncryptionMethod`, or an
  algorithm that is not accepted) is still skipped, whatever it repeats.

## v0.10.6

- `SP.Accept` refuses a Response that holds two of an element it reads at most
  once, and the error names it: `AuthnContext`, `AuthnContextClassRef`, a
  `NameID` in an `AttributeValue`, and in the encryption envelope `KeyInfo` of
  `EncryptedData` and `MGF`, `DigestMethod` and `OAEPparams` of an
  `EncryptedKey` that is tried. Until now six of these seven were accepted and
  read as absent; a repeated `KeyInfo` already failed, with another error.

## v0.10.5

- `SP.Accept` refuses a Response whose `Status` holds more than one nested
  `StatusCode`, or more than one `StatusMessage`, under any top-level code. The
  schema allows one of each (SAML 2.0 Core, sections 3.2.2.1 and 3.2.2.2). Until
  now such a `Success` Response was accepted, and any other one returned a
  `StatusError` with `Sub` or `Message` left empty.

## v0.10.4

- The length of `SP.Accept`'s error text is bounded, whatever the Response holds:
  400 characters plus "…", on one line of valid UTF-8, library errors that quote
  the document and `StatusError` included: control characters and line
  separators are replaced with U+FFFD. `errors.Is` and `errors.As` still reach
  the underlying error. `StatusError`'s `Code`, `Sub` and `Message` are each cut at
  200 characters plus "…" when the error is built, and `Error` now quotes them,
  so the error stays on one line. Those fields come from the Response envelope
  and are not authenticated when the Response is unsigned.

## v0.10.3

- `Metadata.Skipped` has one line for all of an entity's signing certificates
  that do not parse, instead of one line each: the first reason (cut at 200
  characters) and how many more. Each line repeated the entity ID, so a document
  with many small bad certificates made `Skipped` 54 times its own size
  (100 000 of them in 2 MB held 108 MB; now about 2 KB). The type is unchanged;
  a consumer that counts lines now counts entities, not certificates. With one
  bad certificate the line reads as before.

## v0.10.2

- An IdP whose entity ID is longer than 1024 characters, the `maxLength` of
  the metadata schema's `entityIDType`, is left out of `Metadata.IdPs` and
  named in `Metadata.Skipped` (its first 64 characters). The federation's
  other IdPs stay. Until now any length was kept, and every consumer that
  indexes IdPs by entity ID paid for it: a 200 025-byte one cost a first
  lookup 1.32 s. The bound counts characters, as the schema does.
- The module now requires Go 1.27.5 (was 1.27.4), whose standard library
  carries net/http fixes for the federation metadata fetch (#44).

## v0.10.1

- A stale comment about CBC was corrected, the v0.9.1 entry was added to this
  changelog, and CBC is now also tested through `SP.Accept` (#41).

## v0.10.0

- **Breaking: AES-GCM only by default (MINOR, below v1).** An encrypted
  assertion whose content cipher is AES-CBC is now refused, signed or not. CBC
  has no integrity, so a padding oracle stays open to whoever can get a
  ciphertext signed into a response, such as a malicious IdP of the federation
  (Jager and Somorovsky, CCS 2011; XML Encryption 1.1, 5.2). Until now CBC was
  read when a signature covered it (v0.9.1's `SP.RequireGCM` refused it on
  request). **Migration:** if an IdP installed before GCM (an older Shibboleth)
  still sends CBC, set `SP.AllowCBC = true`, which restores the previous
  behaviour (CBC is read only under a verified signature) and costs the oracle
  above; drop it once that IdP has moved. `SP.RequireGCM` is deprecated: it
  now only adds a refusal when `AllowCBC` is also set. `TestRequireGCM` covers
  CBC and GCM, signed and unsigned, with every combination of the two options.
- The decrypt, parse and accept paths already have fuzz targets with committed
  corpora (`FuzzDecrypt`, `FuzzAccept`, `FuzzLimits`, `FuzzParseMetadata`).

## v0.9.1

- `SP.RequireGCM` refuses an encrypted assertion whose content cipher is
  AES-CBC even when a signature covers it. The Response signature is verified
  before CBC is decrypted, so the risk is not a signature checked after
  decryption but an IdP of the federation that signs CBC around a key wrapped
  for this SP (padding oracle; Jager and Somorovsky, CCS 2011; XML Encryption
  1.1, 5.2). Off by default in this release. `TestRequireGCM` covers CBC and
  GCM, signed and unsigned, with and without the option.
- CI reads its pinned tools from a `tools/` side module instead of
  `go run`/`go install pkg@version`; the Renovate preset the organisation
  already inherits is removed.

## v0.9.0

- A REFEDS security contact without a given name is refused.

## v0.8.0

- `Description` gains optional `Organization` (saml-metadata-2.0-os 2.3.2.1),
  `Contacts` (2.3.2.2, with the REFEDS security-contact marker), `Logos`
  (`mdui:Logo`, width and height required) and the per-language
  `InformationURLs` and `PrivacyStatementURLs`. `Organization` and the
  `ContactPerson`s are written after the `SPSSODescriptor`, as the schema's
  sequence requires.
- `Description.Validate` refuses what a federation would: URLs that are not
  https, a logo without a positive width and height, an unknown contact type, an
  address that is not a bare one, a language given twice, an incomplete
  Organization. `SP.Metadata` calls it; so can a caller reading its
  configuration at start.
- With none of the new fields set the bytes are those of v0.7.3
  (`TestMetadataGoldenWithoutNewBlocks`, golden files generated by v0.7.3).
  The output is validated against the OASIS metadata and mdui schemas by
  xmllint (`testdata/xsd`, the published schemas unmodified; skipped where
  xmllint is absent, a failure with `SAML_REQUIRE_JUDGE=1`).

## v0.7.3

- The loopback rule and the redirect policy of `Federation` come from
  `github.com/go-authn/harden/redirect`, shared with oidc, rp, awscred and
  wireguard. Loopback now also means `*.localhost`, in any letter case and with
  a trailing dot; an IPv6 zone such as `::1%eth0` is no longer loopback; the
  redirect error names the scheme and host only.

## v0.7.2

Two fixes from the 2026-11-21 security audit. Neither refuses anything a
conforming IdP sends, hence a patch release: the only signature layout newly
refused is one that no IdP produces (see below), and
`TestASignatureOnBothTheResponseAndTheAssertionStaysAccepted` pins that a
Response and its Assertion both signed with RSA-SHA256 (ADFS, Okta, Shibboleth
by option) is still accepted.

- Fixed: the signature-algorithm allow-list looked only at the direct
  `ds:Signature` children of the Response or Assertion, while goxmldsig
  verifies the first signature in document order, at any depth, that
  references the element. A SHA-1 signature nested under `<Extensions>`, next
  to an allow-listed decoy signature, passed the allow-list. A signature that
  references the element being verified and is not its direct child is now
  refused. A signature on the Assertion inside the Response references the
  Assertion's ID, so it is not affected. Placing the decoy takes the signer
  or a SHA-1 collision; this is not a bypass for an outsider.
- Fixed: the replay-cache entry of a Response lasted until the first bearer
  SubjectConfirmation's `NotOnOrAfter`, while the Response stays acceptable
  until the latest confirmation that still holds. A second confirmation with a
  later deadline let the same Response be delivered again after the entry was
  evicted (saml-profiles 4.1.4.5). The entry now lasts as long as the Response
  can be accepted, including the clock skew.

## v0.7.1

- Fixed: `Federation` treated any DNS name starting with `127.` as loopback
  (`127.evil.example`), which let it fetch metadata over cleartext http and
  follow an https to http redirect to such a host. Loopback is now `localhost`
  or an IP literal that is loopback (`127.0.0.0/8`, `::1`).

## v0.7.0

- Added to `samltest.Assertion` (#28), for an SP's tests that until now had to
  build these responses with xmlsec1. A zero value writes what v0.6.1 wrote.
  - `Status`: the StatusCode and its nested codes (`Responder` then
    `NoPassive`, for a refused passive login). A Response whose top-level code
    is not Success carries no assertion, encrypted or not.
  - `Subject`: the Subject's NameID in full (`samltest.NameID`: value, format,
    NameQualifier, SPNameQualifier), in place of the transient `NameID`
    string; setting both is refused.
  - `AuthnInstant`: when the IdP says the person authenticated, apart from
    `Now`, so the authentication moves without moving the validity window.
- Added: `samltest.Attribute.NameIDs`, values that are a `saml:NameID`
  element (eduPersonTargetedID as a Shibboleth IdP releases it).
- Each shape is read back by this module's SP, and verified and decrypted by
  xmlsec1 (`TestResponseOptions`, `TestJudgedByXMLSec1`). Without xmlsec1, a
  planted fault (a refusal that keeps its assertion) still turns
  `TestResponseOptions` red.

## v0.6.1

- Added: fuzz targets next to the parser (#21). `FuzzAccept` (a response the
  fuzzer rearranged is refused, or says exactly what the IdP signed; seeded
  with a signed assertion in the clear, a signed Response around an encrypted
  one, and the signature-wrapping layouts XSW1-8), `FuzzParseMetadata`,
  `FuzzDecrypt` (GCM and CBC, the EncryptedKey inside EncryptedData's KeyInfo
  and beside it; CBC is never opened unauthenticated, and what GCM opens is
  what was sealed) and `FuzzLimits` (`limits.check` and `parse` agree on what
  is refused, and `check` allocates in proportion to its input). Seeds come
  from `samltest`; the corpus is committed under `testdata/fuzz` and replayed
  by every `go test`. A planted fault (the CBC gate removed) turns
  `FuzzDecrypt` red from its seeds alone.
- Fuzzed, 130 s each, 16 workers, on one machine at load > 8 (executions, not
  times, are the measure): `FuzzAccept` 1,502,094; `FuzzParseMetadata`
  2,120,800; `FuzzDecrypt` 5,146,715; `FuzzLimits` 1,119,772. No crash, hang or
  property violation was found.
- Added: `TestHostileInputsAreRefusedCheaply`. Under a soft memory limit, an
  entity-expansion bomb (billion laughs), an external entity, 80,000 and
  1,048,576 levels of nesting, 60,000 sibling elements, a 150 KiB CipherValue,
  a response over the cap and an all-whitespace one are each REFUSED, with
  `TotalAlloc` bounded (4 to 8 MiB).
- CI: a `fuzz` job runs each target for 30 s on every push and pull request,
  and keeps the input that broke one as an artifact. (go-authn/kdc and
  go-authn/ldap have no fuzz step; they replay their corpus in `go test`, which
  this repository does too.)
