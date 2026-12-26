//go:build linux

package hostcontext

import (
	"path"
	"regexp"
	"strings"

	"koda.local/security-sbom-linux/internal/model"
)

var cryptoLibraryVersion = regexp.MustCompile(`^(?:\.[0-9]+)*$`)

var cryptoLibraryFamily = map[string]string{
	"libssl": "openssl-compatible", "libcrypto": "openssl-compatible",
	"libgnutls": "gnutls", "libnettle": "nettle", "libhogweed": "nettle",
	"libgcrypt": "libgcrypt", "libnss3": "nss", "libssl3": "nss", "libsmime3": "nss", "libsoftokn3": "nss",
	"libmbedtls": "mbedtls", "libmbedcrypto": "mbedtls", "libmbedx509": "mbedtls",
	"libwolfssl": "wolfssl", "libsodium": "libsodium", "libkcapi": "libkcapi",
}

// A well-known shared-library filename in an executable mapping is evidence
// of the mapping. It supplies neither a version nor evidence of algorithm use.
func mappedCryptoLibraries(files []model.RuntimeFile) []model.MappedCryptoLibrary {
	var out []model.MappedCryptoLibrary
	for _, f := range files {
		name, suffix, ok := strings.Cut(path.Base(f.Path), ".so")
		if !f.ExecutableMapping || !ok || !cryptoLibraryVersion.MatchString(suffix) {
			continue
		}
		if family := cryptoLibraryFamily[name]; family != "" {
			out = append(out, model.MappedCryptoLibrary{
				Family: family, Path: f.Path, Device: f.Device, Inode: f.Inode, DiskState: f.State, Deleted: f.Deleted,
			})
		}
	}
	return out
}
