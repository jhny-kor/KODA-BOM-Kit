package main

import (
	"slices"
	"testing"
)

func TestDefaultCommandArgs(t *testing.T) {
	for _, test := range []struct {
		goos string
		want []string
	}{
		{"linux", []string{"scan"}},
		{"darwin", []string{"platform-inventory", "--output-dir", "./bom-output"}},
		{"windows", []string{"platform-inventory", "--output-dir", "./bom-output"}},
		{"freebsd", []string{"scan"}},
	} {
		t.Run(test.goos, func(t *testing.T) {
			if got := defaultCommandArgs(test.goos); !slices.Equal(got, test.want) {
				t.Fatalf("default arguments = %q, want %q", got, test.want)
			}
		})
	}
}
