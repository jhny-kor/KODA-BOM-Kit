package hardware

import (
	"bytes"
	"compress/gzip"
	_ "embed"
	"io"
	"strings"
	"unicode"
	"unicode/utf8"
)

var pciIDPaths = []string{"usr/share/hwdata/pci.ids", "usr/share/misc/pci.ids", "usr/share/pci.ids"}

const pciIDsLimit = 8 << 20

// The PCI ID Project database (https://pci-ids.ucw.cz/), used under its
// 3-clause BSD option; see PCI-IDS-LICENSE. Refresh with
// `curl -s https://pci-ids.ucw.cz/v2.2/pci.ids | gzip -9 -n > pci.ids.gz`.
//
//go:embed pci.ids.gz
var embeddedPCIIDs []byte

// pciNames sets vendor and product names on PCI devices from the newer of the
// pci.ids database in the scanned root and the one built into this program.
// The database is read once, only when a PCI device exists, and only the
// observed IDs are kept. Names are a lookup by numeric ID, not a device
// self-report, so nameSource records the origin.
func (c *collector) pciNames() {
	type key struct{ vendor, device string }
	wantVendor, wantDevice := map[string]string{}, map[key]string{}
	idx := map[int][2]string{}
	for i := range c.assets {
		a := &c.assets[i]
		if a.Name != "PCI device" || !strings.HasPrefix(a.Source, "sys/bus/pci/devices/") {
			continue
		}
		v, d := pciHex(a.Properties["vendorId"]), pciHex(a.Properties["deviceId"])
		if v == "" {
			continue
		}
		wantVendor[v] = ""
		if d != "" {
			wantDevice[key{v, d}] = ""
		}
		idx[i] = [2]string{v, d}
	}
	if len(idx) == 0 {
		return
	}
	if c.ctx.Err() != nil {
		return
	}
	data, source := c.readPCIIDs(), "pci.ids"
	if zr, err := gzip.NewReader(bytes.NewReader(embeddedPCIIDs)); err == nil {
		if b, err := io.ReadAll(io.LimitReader(zr, pciIDsLimit)); err == nil && pciIDsVersion(string(b)) > pciIDsVersion(data) {
			data, source = string(b), "pci.ids:embedded"
		}
	}
	if data == "" {
		return
	}
	vendor, wanted := "", false
	for _, line := range strings.Split(data, "\n") {
		if line == "" || line[0] == '#' || line[0] == '\r' {
			continue
		}
		if strings.HasPrefix(line, "C ") {
			break // device class section: not vendors
		}
		if line[0] == '\t' {
			if !wanted || len(line) < 7 || line[1] == '\t' || line[5] != ' ' {
				continue
			}
			if k := (key{vendor, strings.ToLower(line[1:5])}); wantDevice[k] == "" {
				if _, ok := wantDevice[k]; ok {
					wantDevice[k] = cleanName(line[5:])
				}
			}
			continue
		}
		if len(line) < 6 || line[4] != ' ' || pciHex("0x"+line[:4]) == "" {
			continue
		}
		vendor = strings.ToLower(line[:4])
		_, wanted = wantVendor[vendor]
		if wanted && wantVendor[vendor] == "" {
			wantVendor[vendor] = cleanName(line[4:])
		}
	}
	for i, ids := range idx {
		a := &c.assets[i]
		name, product := wantVendor[ids[0]], wantDevice[key{ids[0], ids[1]}]
		if name == "" && product == "" {
			continue
		}
		a.Vendor, a.Model = name, product
		a.Properties["nameSource"] = source
	}
}

// pciHex returns the lower-case four-digit hex ID of a sysfs value like "0x1af4".
func pciHex(s string) string {
	s = strings.ToLower(strings.TrimPrefix(s, "0x"))
	if len(s) != 4 {
		return ""
	}
	for _, r := range s {
		if !(r >= '0' && r <= '9' || r >= 'a' && r <= 'f') {
			return ""
		}
	}
	return s
}

// pciIDsVersion returns the date of a database's "Version: 2026.12.12" header
// line, or "" when it has none: such a file never outranks the built-in one.
func pciIDsVersion(data string) string {
	_, rest, _ := strings.Cut(data[:min(len(data), 1024)], "Version:")
	if fields := strings.Fields(rest); len(fields) > 0 && len(fields[0]) == 10 && strings.Trim(fields[0], "0123456789.") == "" {
		return fields[0]
	}
	return ""
}

// readPCIIDs reads the first pci.ids below the scanned root, capped at 8 MiB.
func (c *collector) readPCIIDs() string {
	for _, p := range pciIDPaths {
		f, err := c.root.Open(p)
		if err != nil {
			continue
		}
		st, err := f.Stat()
		var b []byte
		if err == nil && st.Mode().IsRegular() {
			b, err = io.ReadAll(io.LimitReader(f, pciIDsLimit+1))
		}
		f.Close()
		if err != nil || len(b) > pciIDsLimit {
			c.issue(p, "incomplete", "hardware ID database unreadable or over limit")
			return ""
		}
		return string(b)
	}
	return ""
}

// cleanName trims untrusted database text, drops control characters and
// invalid UTF-8, and caps the result at 128 bytes.
func cleanName(s string) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || r == utf8.RuneError {
			return -1
		}
		return r
	}, s)
	s = strings.TrimSpace(s)
	if len(s) > 128 {
		s = s[:128]
		for !utf8.ValidString(s) {
			s = s[:len(s)-1]
		}
		s = strings.TrimSpace(s)
	}
	return s
}
