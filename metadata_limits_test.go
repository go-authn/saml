// SPDX-License-Identifier: BSD-3-Clause

package saml

import (
	"context"
	"errors"
	"io/fs"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
)

// What eduGAIN's aggregate held on 2026-12-27.
const (
	eduGAINElements = 552697
	eduGAINTokens   = 2092893
)

// Metadata over either bound is refused before anything costly reads it: the
// budget is far under what one element or token each would cost the round-trip
// check, which makes 4 KiB per token.
func TestMetadataBombRefused(t *testing.T) {
	_, cert := renater(t)
	// The sizes are written out, not taken from metadataLimits, so that a
	// bound that moves or goes is seen here. Each is one over.
	for name, c := range map[string]struct{ doc, want string }{
		"elements": {"<r>" + strings.Repeat("<a/>", 2_000_000) + "</r>", "more than 2000000 elements"},
		"tokens":   {"<r>" + strings.Repeat("<!---->", 7_999_999) + "</r>", "more than 8000000 tokens"},
	} {
		t.Run(name, func(t *testing.T) {
			doc := []byte(c.doc)
			// First the count alone: without its bound, what comes after it
			// would spend tens of gigabytes before the test could say so.
			if err := metadataLimits.check(doc); err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("counted: %v, want %q", err, c.want)
			}
			// The pass that counts allocates for each token it reads, and
			// nothing it keeps.
			hostile(t, 2<<30, func() error {
				_, err := ParseMetadata(doc, cert, at(renaterNow))
				if err != nil && !strings.Contains(err.Error(), c.want) {
					t.Errorf("refused for %v, want %q", err, c.want)
				}
				return err
			})
		})
	}
}

// Both bounds are inclusive, and eduGAIN's counts are well inside them.
func TestMetadataLimitsAccept(t *testing.T) {
	// n elements and, with the extra comments, exactly tokens tokens.
	doc := func(elements, tokens int) []byte {
		used := 2 * elements // a start and an end for each
		return []byte("<r>" + strings.Repeat("<a></a>", elements-1) + strings.Repeat("<!---->", tokens-used) + "</r>")
	}
	for name, c := range map[string]struct{ elements, tokens int }{
		"eduGAIN":     {eduGAINElements, eduGAINTokens},
		"both bounds": {2_000_000, 8_000_000},
	} {
		if err := metadataLimits.check(doc(c.elements, c.tokens)); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// A signed aggregate far larger than a Response may be is read.
func TestLargeAggregateAccepted(t *testing.T) {
	w := newWorld(t)
	const entities = 1000
	var b strings.Builder
	b.WriteString(`validUntil="2026-10-12T00:00:00Z"><!--SIG-->`)
	for i := range entities {
		b.WriteString(feedEntity("idp"+strconv.Itoa(i)+".fr", b64(w.sp.cert.Raw)))
	}
	b.WriteString(`</md:EntitiesDescriptor>`)
	data := signedFeed(w, b.String())
	if err := responseLimits.check(data); err == nil {
		t.Fatal("the aggregate is within the bounds of a Response")
	}
	md, err := ParseMetadata(data, w.idp.cert, judgeNow)
	if err != nil {
		t.Fatal(err)
	}
	if len(md.IdPs) != entities {
		t.Fatalf("%d IdPs, want %d", len(md.IdPs), entities)
	}
}

// A source that cannot be read says why, rather than being parsed as what was
// read of it, and an unknown scheme is named.
func TestFederationSourceErrors(t *testing.T) {
	_, cert := renater(t)
	ctx := context.Background()
	dir := t.TempDir()

	err := (&Federation{URL: fileURL(filepath.Join(dir, "absent.xml")), Cert: cert}).Refresh(ctx)
	if !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("a missing file: %v", err)
	}
	// And one that goes between the look and the open.
	if _, err := (&Federation{}).openRegular(filepath.Join(dir, "absent.xml")); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("a file gone before the open: %v", err)
	}
	err = (&Federation{URL: fileURL(dir), Cert: cert}).Refresh(ctx)
	if err == nil || !strings.Contains(err.Error(), "not a regular file") {
		t.Errorf("a directory: %v", err)
	}
	// A regular file that opens, and fails when read.
	if runtime.GOOS == "linux" {
		err = (&Federation{URL: "file:///proc/self/mem", Cert: cert}).Refresh(ctx)
		var pe *fs.PathError
		if !errors.As(err, &pe) || pe.Op != "read" {
			t.Errorf("a file that cannot be read: %v", err)
		}
	}
	err = (&Federation{URL: "ftp://x/y", Cert: cert}).Refresh(ctx)
	if err == nil || !strings.Contains(err.Error(), `scheme "ftp"`) {
		t.Errorf("an unknown scheme: %v", err)
	}
}

// A file:// copy is bounded by MaxSize, to the byte, as a download is.
func TestFederationFileSize(t *testing.T) {
	data, cert := renater(t)
	p := filepath.Join(t.TempDir(), "md.xml")
	if err := os.WriteFile(p, data, 0o644); err != nil {
		t.Fatal(err)
	}
	now := func() time.Time { return at(renaterNow) }
	f := &Federation{URL: fileURL(p), Cert: cert, MaxSize: int64(len(data)), Now: now}
	if err := f.Refresh(context.Background()); err != nil {
		t.Fatalf("a file of exactly MaxSize: %v", err)
	}
	f = &Federation{URL: fileURL(p), Cert: cert, MaxSize: int64(len(data)) - 1, Now: now}
	err := f.Refresh(context.Background())
	if err == nil || !strings.Contains(err.Error(), "larger than "+strconv.Itoa(len(data)-1)+" bytes") {
		t.Fatalf("a file one byte over MaxSize: %v", err)
	}
	if f.Metadata() != nil {
		t.Fatal("an oversized file was kept")
	}
}

// The largest MaxSize there is reads the whole source: one byte more than it
// would wrap to a negative limit, and read nothing.
func TestFederationLargestMaxSize(t *testing.T) {
	data, cert := renater(t)
	p := filepath.Join(t.TempDir(), "md.xml")
	if err := os.WriteFile(p, data, 0o644); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Write(data)
	}))
	defer srv.Close()
	now := func() time.Time { return at(renaterNow) }
	for name, url := range map[string]string{"file": fileURL(p), "download": srv.URL} {
		f := &Federation{URL: url, Cert: cert, MaxSize: math.MaxInt64, Now: now}
		if err := f.Refresh(context.Background()); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}
