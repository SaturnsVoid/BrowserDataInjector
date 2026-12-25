//go:build windows

package chromium

import (
	"errors"
	"unsafe"

	"golang.org/x/sys/windows"
)

// dpapiProtect wraps data with CryptProtectData under the current user's
// Windows login credentials — the same call Chromium makes for the
// Local State os_crypt.encrypted_key value.
func dpapiProtect(data []byte) ([]byte, error) {
	if len(data) == 0 {
		return nil, errors.New("dpapi: empty input")
	}
	in := windows.DataBlob{Size: uint32(len(data)), Data: &data[0]}
	var out windows.DataBlob
	if err := windows.CryptProtectData(&in, nil, nil, 0, nil, 0, &out); err != nil {
		return nil, err
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(out.Data)))
	return unsafe.Slice(out.Data, out.Size), nil
}

// dpapiUnprotect reverses dpapiProtect.
func dpapiUnprotect(data []byte) ([]byte, error) {
	if len(data) == 0 {
		return nil, errors.New("dpapi: empty input")
	}
	in := windows.DataBlob{Size: uint32(len(data)), Data: &data[0]}
	var out windows.DataBlob
	if err := windows.CryptUnprotectData(&in, nil, nil, 0, nil, 0, &out); err != nil {
		return nil, err
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(out.Data)))
	cp := make([]byte, out.Size)
	copy(cp, unsafe.Slice(out.Data, out.Size))
	return cp, nil
}
