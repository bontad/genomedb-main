//go:build linux

package crypto

import (
	"fmt"

	"github.com/google/go-tpm/tpm2/transport"
	"github.com/google/go-tpm/tpm2/transport/linuxtpm"
)

// openTPM opens the resource-managed TPM device. /dev/tpmrm0 (not the raw
// /dev/tpm0) is used deliberately: the kernel's TPM resource manager
// multiplexes sessions and transient-object slots across every process
// talking to the TPM, which is what makes it safe for this program to open
// and close a connection per operation instead of coordinating with every
// other TPM user on the machine.
//
// Written and cross-compiled against this same interface as the Windows
// path, but — unlike Windows, where this session ran on real hardware —
// not exercised live against a physical TPM in this environment; see the
// project README's existing precedent for the Windows RDP detector, which
// carries the same caveat for the reverse platform.
func openTPM() (transport.TPMCloser, error) {
	t, err := linuxtpm.Open("/dev/tpmrm0")
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrNoTPM, err)
	}
	return t, nil
}
