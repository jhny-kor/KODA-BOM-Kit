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

func TestSharedModelOptOut(t *testing.T) {
	d := domainFlags{skipSharedModelDiscovery: true}
	found, err := d.hostSharedModels(context.Background(), t.TempDir(), true)
	if err != nil || len(found) != 0 {
		t.Fatalf("opt-out returned %v, %v", found, err)
	}
	d.sharedModelDirs = stringsFlag{"/mnt/models"}
	if _, err := d.startHashing(true); err == nil {
		t.Fatal("conflicting scope accepted")
	}
}
