// SPDX-License-Identifier: BSD-3-Clause

//go:build !unix

package saml

// openNonBlock is nothing here, where there is no pipe in the file system to
// wait on, or no flag for it. The kind of the file is still checked before and
// after the open.
const openNonBlock = 0
