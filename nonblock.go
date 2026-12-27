// SPDX-License-Identifier: BSD-3-Clause

//go:build !js && !wasip1

package saml

import "syscall"

// openNonBlock keeps the open of a pipe from waiting for a writer.
const openNonBlock = syscall.O_NONBLOCK
