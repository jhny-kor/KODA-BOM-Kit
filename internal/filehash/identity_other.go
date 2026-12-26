//go:build !linux && !darwin

package filehash

import (
	"fmt"
	"os"
)

func identityOf(os.FileInfo) (Identity, bool) { return Identity{}, false }
func bootScope() (string, error)              { return "", fmt.Errorf("persistent hash cache requires Linux") }
func cacheableFS(*os.File) bool               { return false }
