//go:build !windows && !linux

package crypto

import "github.com/google/go-tpm/tpm2/transport"

// openTPM has no implementation on this platform (notably macOS: the
// equivalent hardware root there is the Secure Enclave, reached through the
// Security framework's SecKey APIs — an Objective-C/Swift surface with no
// pure-Go binding, genuinely out of reach of this codebase without cgo and
// a platform-specific bridge). LoadOrCreateRootHW treats ErrNoTPM as
// "fall back to the software-sealed placeholder," so this is a normal,
// expected path here — not a build-time error.
func openTPM() (transport.TPMCloser, error) {
	return nil, ErrNoTPM
}
