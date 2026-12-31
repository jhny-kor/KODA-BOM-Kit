package hostcontext

import (
	"reflect"
	"strings"
	"testing"
)

func TestModelReferenceEvidence(t *testing.T) {
	for _, tc := range []struct {
		args        []string
		refs, paths []string
	}{
		{[]string{"curl", "vllm", "--model", "Org/Private"}, nil, nil},
		{[]string{"python", "-m", "sglang.launch_server", "--model-path", "Org/M"}, []string{"Org/M"}, nil},
		{[]string{"python3", "-m", "vllm", "serve", "Org/M"}, []string{"Org/M"}, nil},
		{[]string{"ollama", "runner", "--model", "/models/blobs/sha256-abc"}, []string{"models/blobs/sha256-abc"}, []string{"models/blobs/sha256-abc"}},
		{[]string{"ollama", "serve", "--model", "Org/M"}, nil, nil},
		{[]string{"vllm", "--", "--model", "Org/M"}, nil, nil},
	} {
		refs, paths := modelReferenceEvidence(strings.Join(tc.args, "\x00"), nil)
		if !reflect.DeepEqual(refs, tc.refs) || !reflect.DeepEqual(paths, tc.paths) {
			t.Errorf("%v: refs=%v paths=%v", tc.args, refs, paths)
		}
	}
}
