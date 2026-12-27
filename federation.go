// SPDX-License-Identifier: BSD-3-Clause

package saml

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"time"

	"github.com/go-authn/harden/redirect"
)

// A Federation keeps a federation's metadata fresh: it fetches it, verifies
// it, and fetches it again before it goes stale.
//
//	f := &saml.Federation{
//	    URL:  "https://pub.federation.renater.fr/metadata/fer/idps.xml",
//	    Cert: renaterCert,
//	}
//	if err := f.Refresh(ctx); err != nil { ... }
//	go f.Run(ctx, func(err error) { log.Print(err) })
//
// When a refresh fails, the last good copy stays in use -- a federation
// server being briefly unreachable must not log everybody out -- but only
// until its own validUntil. After that there is nothing left that anybody
// vouches for, and every IdP disappears.
type Federation struct {
	// URL is where the metadata is: https://, or file:// for a copy kept by
	// something else. Plain http is refused except on loopback, not
	// because the signature would not catch a change -- it would -- but
	// because somebody on the path could hold back the NEW document and
	// keep serving an old one with a revoked key until it expires.
	URL string

	// Cert is the federation's metadata signing certificate, checked once by
	// its fingerprint and kept locally.
	Cert *x509.Certificate

	// Client fetches it. A client with a two-minute timeout when
	// nil: eduGAIN's aggregate is over 50 MB.
	Client *http.Client

	// MaxSize bounds a download, and a file:// copy, which has to be a
	// regular file. 256 MB by default.
	//
	// A document is also bounded by what it holds, 2,000,000 elements and
	// 8,000,000 tokens, whatever MaxSize says. An aggregate shaped like
	// eduGAIN's reaches the first at about 350 MB and the second at about
	// 370 MB, so raising MaxSize past that has no effect on one.
	MaxSize int64

	// MaxValidity is the longest validUntil a document may carry, from now:
	// 28 days by default (RENATER publishes about two weeks, eduGAIN five
	// days); a negative value removes the bound. A document valid for years
	// is one a replay keeps alive for years.
	MaxValidity time.Duration

	// Now is the clock. time.Now by default.
	Now func() time.Time

	mu      sync.RWMutex
	current *Metadata
	etag    string

	// refreshing serialises Refresh: two at once could each replace the
	// other's newer document with an older one.
	refreshing sync.Mutex
}

func (f *Federation) now() time.Time {
	if f.Now != nil {
		return f.Now()
	}
	return time.Now()
}

// IdP implements IdPs, from the current metadata if it is still valid.
func (f *Federation) IdP(entityID string) (*IdP, bool) {
	md := f.Metadata()
	if md == nil {
		return nil, false
	}
	return md.IdP(entityID)
}

// Metadata is the current metadata, or nil when there is none that is still
// valid.
func (f *Federation) Metadata() *Metadata {
	f.mu.RLock()
	defer f.mu.RUnlock()
	if f.current == nil || !f.now().Before(f.current.ValidUntil) {
		return nil
	}
	return f.current
}

// Refresh fetches and verifies the metadata once. A document that fails
// verification does not replace the one in use.
func (f *Federation) Refresh(ctx context.Context) error {
	f.refreshing.Lock()
	defer f.refreshing.Unlock()
	if f.Cert == nil {
		return errors.New("a federation needs its metadata signing certificate")
	}
	u, err := url.Parse(f.URL)
	if err != nil {
		return err
	}
	var data []byte
	var etag string
	switch u.Scheme {
	case "file":
		if data, err = f.readFile(localPath(u)); err != nil {
			return err
		}
	case "https", "http":
		if u.Scheme == "http" && !redirect.Loopback(u.Hostname()) {
			return fmt.Errorf("%s: metadata over cleartext http is refused", f.URL)
		}
		if data, etag, err = f.fetch(ctx); err != nil || data == nil {
			return err // nil data: not modified since the document in use
		}
	default:
		return fmt.Errorf("%s: scheme %q", f.URL, u.Scheme)
	}
	now := f.now()
	md, err := ParseMetadata(data, f.Cert, now)
	if err != nil {
		return err
	}
	maxValidity := f.MaxValidity
	if maxValidity == 0 {
		maxValidity = 28 * 24 * time.Hour
	}
	if maxValidity > 0 && md.ValidUntil.After(now.Add(maxValidity)) {
		return fmt.Errorf("%s: valid until %s, more than %s from now", f.URL, md.ValidUntil.Format(time.RFC3339), maxValidity)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	// ⛔ Never back to an older document. It is validly signed and not
	// yet expired, so nothing else refuses it -- and it may be the one with
	// the key since revoked, served by whoever stands on the path (a proxy,
	// a mirror, the writer of the file:// copy). Measured: after a newer
	// document, an older one served next replaced it without a word.
	if cur := f.current; cur != nil && md.ValidUntil.Before(cur.ValidUntil) {
		return fmt.Errorf("%s: valid until %s, older than the document in use (%s): a rollback is refused", f.URL,
			md.ValidUntil.Format(time.RFC3339), cur.ValidUntil.Format(time.RFC3339))
	}
	f.current = md
	// The ETag only now: one kept for a document that failed would make the
	// server answer 304 to every later refresh, each reported as success.
	f.etag = etag
	return nil
}

// readFile reads a file:// copy, bounded as a download is. It counts what it
// reads rather than asking the file its size, which may change under it.
//
// Only a regular file, or a link to one, is read. Opening a pipe nobody writes
// to waits for ever, deaf to any context, and every later Refresh would queue
// behind it; a device such as /dev/zero never ends.
func (f *Federation) readFile(path string) ([]byte, error) {
	// Looked at first, so that a device is not even opened.
	info, err := os.Stat(path)
	if err == nil && !info.Mode().IsRegular() {
		err = f.notRegular()
	}
	if err != nil {
		return nil, err
	}
	file, err := f.openRegular(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	max := f.MaxSize
	if max == 0 {
		max = 256 << 20
	}
	data, err := io.ReadAll(io.LimitReader(file, oneOver(max)))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > max {
		return nil, fmt.Errorf("%s: larger than %d bytes", f.URL, max)
	}
	return data, nil
}

// openRegular opens path and checks what was opened, which may not be what was
// there a moment before. openNonBlock keeps the open of a pipe from waiting for
// a writer; it changes nothing for a regular file.
func (f *Federation) openRegular(path string) (*os.File, error) {
	file, err := os.OpenFile(path, os.O_RDONLY|openNonBlock, 0)
	if err != nil {
		return nil, err
	}
	info, err := file.Stat()
	if err == nil && !info.Mode().IsRegular() {
		err = f.notRegular()
	}
	if err != nil {
		file.Close()
		return nil, err
	}
	return file, nil
}

func (f *Federation) notRegular() error {
	return fmt.Errorf("%s: not a regular file", f.URL)
}

// oneOver is how much to read to tell that a source is larger than max: one
// byte more, where there is one more to count.
func oneOver(max int64) int64 {
	if max == math.MaxInt64 {
		return max
	}
	return max + 1
}

// fetch downloads the metadata and its ETag, returning nil data when the
// server says it has not changed.
func (f *Federation) fetch(ctx context.Context) ([]byte, string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, f.URL, nil)
	if err != nil {
		return nil, "", err
	}
	f.mu.RLock()
	if f.etag != "" && f.current != nil {
		req.Header.Set("If-None-Match", f.etag)
	}
	f.mu.RUnlock()
	c := f.Client
	if c == nil {
		c = &http.Client{Timeout: 2 * time.Minute, CheckRedirect: redirect.CheckRedirect}
	}
	resp, err := c.Do(req)
	if err != nil {
		return nil, "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotModified {
		return nil, "", nil
	}
	if resp.StatusCode != http.StatusOK {
		return nil, "", fmt.Errorf("%s: %s", f.URL, resp.Status)
	}
	max := f.MaxSize
	if max == 0 {
		max = 256 << 20
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, oneOver(max)))
	if err != nil {
		return nil, "", err
	}
	if int64(len(data)) > max {
		return nil, "", fmt.Errorf("%s: larger than %d bytes", f.URL, max)
	}
	return data, resp.Header.Get("ETag"), nil
}

// Run refreshes the metadata until ctx ends: at once, then at three
// quarters of its cacheDuration, which is what Shibboleth does -- never
// more often than every five minutes nor less often than every twelve
// hours, and never past half of what remains of its validity. With no valid
// metadata it tries again within a minute, then backs off to an hour: a
// federation server down at start must not leave the SP without IdPs for
// twelve hours. errs, when not nil, is told about every failed refresh.
func (f *Federation) Run(ctx context.Context, errs func(error)) {
	retry := time.Minute
	for {
		if err := f.Refresh(ctx); err != nil && errs != nil {
			errs(err)
		}
		md := f.Metadata()
		var wait time.Duration
		if md == nil {
			wait, retry = retry, min(retry*2, time.Hour)
		} else {
			retry = time.Minute
			wait = 12 * time.Hour
			if md.CacheDuration > 0 {
				wait = md.CacheDuration * 3 / 4
			}
			wait = min(wait, md.ValidUntil.Sub(f.now())/2)
			wait = min(max(wait, 5*time.Minute), 12*time.Hour)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}

// localPath is a file:/// URL's path on this system: file:///C:/x is C:\x on
// Windows, whose paths do not start at a slash.
func localPath(u *url.URL) string {
	p := u.Path
	if runtime.GOOS == "windows" && len(p) >= 3 && p[0] == '/' && p[2] == ':' {
		p = p[1:]
	}
	return filepath.FromSlash(p)
}
