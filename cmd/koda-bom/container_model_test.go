package main

import "testing"

func TestMappedModelPath(t *testing.T) {
	host := "1 0 8:1 / / rw - ext4 /dev/root rw\n2 1 8:1 /srv/models /alias rw - ext4 /dev/root rw\n"
	for _, tc := range []struct{ mounts, selector, want string }{
		{"3 1 8:1 /srv/models /models rw - ext4 /dev/root rw", "models/Q/config.json", ""}, // two host aliases are ambiguous
		{"3 1 9:1 /srv/models /models rw - ext4 /dev/root rw", "models/Q/config.json", ""},
	} {
		if got := mappedModelPath(tc.mounts, host, tc.selector); got != tc.want {
			t.Errorf("got %q want %q", got, tc.want)
		}
	}
	host = "1 0 8:1 / / rw - ext4 /dev/root rw\n"
	mounts := "3 1 8:1 /srv/models /models rw - ext4 /dev/root rw\n4 3 9:1 / /models/private rw - ext4 /dev/other rw\n"
	if got := mappedModelPath(mounts, host, "models/Q/config.json"); got != "srv/models/Q/config.json" {
		t.Fatal(got)
	}
	if got := mappedModelPath(mounts, host, "models/private/Q"); got != "" {
		t.Fatal("nested mount bypassed", got)
	}
}

func TestLocalModelMountBoundary(t *testing.T) {
	mounts := "1 0 8:1 / / rw - ext4 /dev/root rw\n2 1 9:1 / /remote rw - nfs server:/ rw\n"
	if !localModelPath(mounts, "models/M") || localModelPath(mounts, "remote/M") || localModelPath("", "models/M") {
		t.Fatal("remote or unknown mount admitted")
	}
}
