package main

import (
	"slices"
	"testing"
)

func TestCommandArgs(t *testing.T) {
	for _, test := range []struct {
		goos string
		args []string
		want []string
	}{
		{"linux", nil, []string{"scan"}},
		{"darwin", nil, []string{"platform-inventory"}},
		{"windows", nil, []string{"platform-inventory"}},
		{"freebsd", nil, []string{"scan"}},
		{"linux", []string{"--output-dir", "out"}, []string{"scan", "--output-dir", "out"}},
		{"darwin", []string{"--output-dir", "out"}, []string{"platform-inventory", "--output-dir", "out"}},
		{"windows", []string{"--output-dir", "out"}, []string{"platform-inventory", "--output-dir", "out"}},
		{"windows", []string{"scan", "--output-dir", "out"}, []string{"scan", "--output-dir", "out"}},
		{"darwin", []string{"--help"}, []string{"--help"}},
		{"windows", []string{"--version"}, []string{"--version"}},
	} {
		t.Run(test.goos, func(t *testing.T) {
			if got := commandArgs(test.goos, test.args); !slices.Equal(got, test.want) {
				t.Fatalf("command arguments = %q, want %q", got, test.want)
			}
		})
	}
}
