//go:build linux

package hostcontext

import (
	"fmt"
	"os"
	"strconv"
	"strings"

	"koda.local/security-sbom-linux/internal/model"
)

func processCredentials(root *os.Root, prefix string) *model.ProcessCredentials {
	data, err := readBounded(root, prefix+"/status")
	if err != nil {
		return nil
	}
	c := parseProcessCredentials(string(data))
	if c == nil {
		return nil
	}
	if self, err := root.Readlink("proc/self/ns/user"); err == nil && self != "" {
		if namespace, err := root.Readlink(prefix + "/ns/user"); err == nil && namespace != "" {
			c.UserNamespace = "different"
			if namespace == self {
				c.UserNamespace = "same-as-collector"
			}
		}
	}
	return c
}

func parseProcessCredentials(status string) *model.ProcessCredentials {
	var c model.ProcessCredentials
	seen := map[string]bool{}
	for line := range strings.SplitSeq(status, "\n") {
		field, value, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		value = strings.TrimSpace(value)
		switch field {
		case "Uid", "Gid", "CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb", "NoNewPrivs", "Seccomp":
			if seen[field] {
				return nil
			}
			seen[field] = true
		}
		switch field {
		case "Uid":
			c.UID = parseProcessIDs(value)
		case "Gid":
			c.GID = parseProcessIDs(value)
		case "CapInh":
			c.InheritableCaps = capabilityMask(value)
		case "CapPrm":
			c.PermittedCaps = capabilityMask(value)
		case "CapEff":
			c.EffectiveCaps = capabilityMask(value)
		case "CapBnd":
			c.BoundingCaps = capabilityMask(value)
		case "CapAmb":
			c.AmbientCaps = capabilityMask(value)
		case "NoNewPrivs":
			if value == "0" || value == "1" {
				enabled := value == "1"
				c.NoNewPrivileges = &enabled
			}
		case "Seccomp":
			if value == "0" || value == "1" || value == "2" {
				mode := uint32(value[0] - '0')
				c.SeccompMode = &mode
			}
		}
	}
	if c == (model.ProcessCredentials{}) {
		return nil
	}
	return &c
}

func parseProcessIDs(value string) *model.ProcessIDs {
	parts := strings.Fields(value)
	if len(parts) != 4 {
		return nil
	}
	var ids [4]uint32
	for i, part := range parts {
		n, err := strconv.ParseUint(part, 10, 32)
		if err != nil {
			return nil
		}
		ids[i] = uint32(n)
	}
	return &model.ProcessIDs{Real: ids[0], Effective: ids[1], Saved: ids[2], Filesystem: ids[3]}
}

func capabilityMask(value string) string {
	if len(value) != 16 {
		return ""
	}
	n, err := strconv.ParseUint(value, 16, 64)
	if err != nil {
		return ""
	}
	return fmt.Sprintf("%016x", n)
}
