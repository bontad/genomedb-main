//go:build windows

package crypto

import (
	"fmt"

	"github.com/google/go-tpm/tpm2/transport"
	"github.com/google/go-tpm/tpm2/transport/windowstpm"
)

// openTPM opens the platform TPM via Windows TBS (TPM Base Services). TBS is
// the interface ordinary, non-elevated processes use to seal/unseal data —
// it is a different, narrower surface than the TPM *management* APIs
// (Get-Tpm, the WMI Win32_Tpm class), which do require administrator
// rights and are not needed for anything this file does.
func openTPM() (transport.TPMCloser, error) {
	t, err := windowstpm.Open()
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrNoTPM, err)
	}
	return t, nil
}
