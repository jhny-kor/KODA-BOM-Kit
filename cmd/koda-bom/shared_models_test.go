package main

import (
	"context"
	"testing"
)

func TestSharedModelsRejectTooManyDirectories(t *testing.T) {
	if _, err := discoverSharedModels(context.Background(), make([]string, 13), t.TempDir()); err == nil {
		t.Fatal("directory limit ignored")
	}
}

func TestSharedModelsRejectOverlappingOutput(t *testing.T) {
	dir := t.TempDir()
	if _, err := discoverSharedModels(context.Background(), []string{dir}, dir); err == nil {
		t.Fatal("accepted output inside shared directory")
	}
}
