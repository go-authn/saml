// SPDX-License-Identifier: BSD-3-Clause

package saml

import (
	"runtime"
	"strings"
	"testing"
)

// laidOut is a document of n elements, one tag to a line, followed inside the
// root by extra comments.
func laidOut(n, extra int) string {
	return "<r>\n" + strings.Repeat("<a>\n</a>\n", n-1) + strings.Repeat("<!---->", extra) + "</r>"
}

// The largest Response the other bounds allow, 4000 elements laid out one tag
// to a line, is read, with room left for comments up to the last token; one
// token more is refused.
func TestTokenBound(t *testing.T) {
	const elements = 4000
	// Two tags and two runs of text for each element, less the run that would
	// follow the root's end.
	used := 4*elements - 1
	if used >= responseLimits.tokens {
		t.Fatalf("a laid-out document of %d elements is %d tokens, the bound %d", elements, used, responseLimits.tokens)
	}
	room := responseLimits.tokens - used
	doc := []byte(laidOut(elements, room))

	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	_, err := parse(doc, responseLimits)
	runtime.ReadMemStats(&after)
	if err != nil {
		t.Fatalf("%d tokens: %v", responseLimits.tokens, err)
	}
	t.Logf("%d elements, %d tokens, %d bytes: parse allocated %d bytes", elements, responseLimits.tokens, len(doc), after.TotalAlloc-before.TotalAlloc)

	_, err = parse([]byte(laidOut(elements, room+1)), responseLimits)
	if err == nil || err.Error() != "more than 20000 tokens" {
		t.Fatalf("one token over the bound: %v", err)
	}
	if _, err := parse([]byte(laidOut(elements, room+1)), metadataLimits); err != nil {
		t.Fatalf("metadata has no bound on tokens: %v", err)
	}
}
