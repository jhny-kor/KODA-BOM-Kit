//go:build !linux

package localfs

import (
	"context"
	"fmt"
	"os"
)

func BuildSharedModels(context.Context, string) (Plan, error) {
	return Plan{}, fmt.Errorf("shared model directories are supported only on Linux")
}

func openSharedModelHeader(*os.Root, string) (*os.File, os.FileInfo, error) {
	return nil, nil, fmt.Errorf("shared model directories are supported only on Linux")
}
