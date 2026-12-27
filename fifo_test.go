// SPDX-License-Identifier: BSD-3-Clause

//go:build unix

package saml

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// within fails the test, rather than hanging it, when f waits for a writer
// that will never come.
func within(t *testing.T, f func() error) error {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- f() }()
	select {
	case err := <-done:
		return err
	case <-time.After(10 * time.Second):
		t.Fatal("blocked on a source that is not a regular file")
		return nil
	}
}

func notRegular(t *testing.T, name string, err error) {
	t.Helper()
	if err == nil || !strings.Contains(err.Error(), "not a regular file") {
		t.Errorf("%s: %v, want it refused as not a regular file", name, err)
	}
}

// A pipe nobody writes to, a device that never ends and a socket are refused
// rather than read.
func TestFederationFileNotRegular(t *testing.T) {
	_, cert := renater(t)
	// Not t.TempDir: the path of a unix socket is limited to about 100 bytes.
	dir, err := os.MkdirTemp("", "md")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	fifo := filepath.Join(dir, "fifo")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(fifo, link); err != nil {
		t.Fatal(err)
	}
	// A socket cannot be opened at all: refusing it by its kind shows the
	// source is looked at before it is opened.
	sock := filepath.Join(dir, "sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()

	for _, p := range []string{fifo, link, sock, "/dev/zero"} {
		f := &Federation{URL: fileURL(p), Cert: cert, MaxSize: 1 << 10}
		notRegular(t, p, within(t, func() error { return f.Refresh(context.Background()) }))
	}

	// The check after the open, which is what holds when the file is swapped
	// between the look and the open.
	for _, p := range []string{fifo, "/dev/zero", dir} {
		f := &Federation{URL: fileURL(p)}
		notRegular(t, "opened "+p, within(t, func() error {
			file, err := f.openRegular(p)
			if err == nil {
				file.Close()
			}
			return err
		}))
	}
}
