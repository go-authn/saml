// SPDX-License-Identifier: BSD-3-Clause

//go:build js || wasip1

package saml

// openNonBlock is nothing here: syscall has no such flag, and the kind of the
// file is still checked before and after the open.
const openNonBlock = 0
