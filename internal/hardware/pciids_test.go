package hardware

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"koda.local/security-sbom-linux/internal/model"
)

// A header newer than the built-in database, so the scanned root's file is used.
const fixturePCIIDs = "#\tVersion: 9999.01.01\n" +
	"1af4  Red Hat, Inc.\n" +
	"\t1041  Virtio 1.0 network device\n" +
	"\t\t1af4 1100  QEMU Virtual Machine\n" +
	"\t1042  Virtio block\x01 device  \n" +
	"8086  Intel Corporation\n" +
	"\t10d3  82574L Gigabit Network Connection\n" +
	"garbage line without structure\n" +
	"\tzzzz  not hex\n" +
	"9999  " + "Long" + "\n" +
	"C 02  Network controller\n" +
	"\t00  Ethernet controller\n" +
	"1af4  Class section must not be a vendor\n" +
	"\t1041  Wrong device\n"

func writeTree(t *testing.T, root string, files map[string]string) {
	t.Helper()
	for p, v := range files {
		p = filepath.Join(root, p)
		if err := os.MkdirAll(filepath.Dir(p), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(v), 0644); err != nil {
			t.Fatal(err)
		}
	}
}

func pciFiles(addr, vendor, device string) map[string]string {
	d := "sys/bus/pci/devices/" + addr + "/"
	return map[string]string{d + "vendor": vendor, d + "device": device, d + "class": "0x020000", d + "subsystem_vendor": "0x1af4", d + "subsystem_device": "0x1100"}
}

func pciAssets(assets []model.Asset) map[string]model.Asset {
	m := map[string]model.Asset{}
	for _, a := range assets {
		if a.Name == "PCI device" {
			m[filepath.Base(a.Source)] = a
		}
	}
	return m
}

func TestPCINamesFromDatabase(t *testing.T) {
	files := pciFiles("0000:00:03.0", "0x1af4", "0x1041")
	for k, v := range pciFiles("0000:00:04.0", "0x8086", "0xffff") { // known vendor, unknown device
		files[k] = v
	}
	for k, v := range pciFiles("0000:00:05.0", "0x1234", "0x0001") { // unknown vendor
		files[k] = v
	}
	for k, v := range pciFiles("0000:00:06.0", "0x1af4", "0x1042") { // control characters
		files[k] = v
	}
	plain := t.TempDir()
	writeTree(t, plain, files)
	before, _ := Collect(context.Background(), plain)

	root := t.TempDir()
	writeTree(t, root, files)
	writeTree(t, root, map[string]string{"usr/share/hwdata/pci.ids": fixturePCIIDs})
	after, _ := Collect(context.Background(), root)
	got, base := pciAssets(after), pciAssets(before)

	a := got["0000:00:03.0"]
	if a.Vendor != "Red Hat, Inc." || a.Model != "Virtio 1.0 network device" || a.Properties["nameSource"] != "pci.ids" || a.Name != "PCI device" {
		t.Fatalf("resolved device: %+v", a)
	}
	if a.Properties[functionProperty] != "network" || a.Properties[locationProperty] != "PCI 0000:00:03.0" {
		t.Fatalf("device taxonomy: %+v", a.Properties)
	}
	if a.Properties["vendorId"] != "0x1af4" || a.Properties["deviceId"] != "0x1041" || a.Properties["subsystemDeviceId"] != "0x1100" {
		t.Fatalf("numeric IDs changed: %+v", a.Properties)
	}
	if v := got["0000:00:04.0"]; v.Vendor != "Intel Corporation" || v.Model != "" || v.Properties["nameSource"] != "pci.ids" {
		t.Fatalf("vendor only: %+v", v)
	}
	if u := got["0000:00:05.0"]; u.Vendor != "" || u.Model != "" || u.Properties["nameSource"] != "" {
		t.Fatalf("unresolved device changed: %+v", u)
	}
	if s := got["0000:00:06.0"]; s.Model != "Virtio block device" {
		t.Fatalf("sanitisation: %q", s.Model)
	}
	for _, d := range got {
		if d.CPE != "" {
			t.Fatalf("PCI device must not gain a CPE: %+v", d)
		}
	}
	// Without a database in the scanned root, the built-in one names the device.
	if b := base["0000:00:03.0"]; b.Vendor != "Red Hat, Inc." || b.Model != "Virtio 1.0 network device" || b.Properties["nameSource"] != "pci.ids:embedded" {
		t.Fatalf("built-in database: %+v", b)
	}
}

func TestDeviceTaxonomy(t *testing.T) {
	asset := func(name, source string, props map[string]string) model.Asset {
		return model.Asset{Kind: "device", Name: name, Source: source, Properties: props}
	}
	c := collector{assets: []model.Asset{
		asset("System slot", "smbios/9/1", map[string]string{"designation": "PCIe Slot 3", "pciAddress": "0000:3b:00.0"}),
		asset("PCI device", "sys/bus/pci/devices/0000:3b:00.1", map[string]string{"class": "0x010802"}), // second function of the card in the slot
		asset("Memory module", "smbios/17/2", map[string]string{"locator": "DIMM_A1"}),
		asset("CPU", "proc/cpuinfo/0", map[string]string{"socket": "1"}),
		asset("USB device", "sys/bus/usb/devices/1-1.2", map[string]string{}),
		asset("System board", "sys/class/dmi/id", map[string]string{}),
		{Kind: "firmware", Name: "CPU microcode", Properties: map[string]string{}},
	}}
	c.taxonomy()
	want := [][2]string{{"connector", "PCIe Slot 3"}, {"storage", "PCIe Slot 3"}, {"memory", "DIMM_A1"}, {"microprocessor", "socket 1"}, {"", "USB 1-1.2"}, {"", ""}, {"", ""}}
	for i, a := range c.assets {
		if got := [2]string{a.Properties[functionProperty], a.Properties[locationProperty]}; got != want[i] {
			t.Fatalf("%s: %v, want %v", a.Name, got, want[i])
		}
	}
}

// A root database without a version header never outranks the built-in one.
func TestPCINamesAbsentDatabaseUnchanged(t *testing.T) {
	files := pciFiles("0000:00:03.0", "0x1af4", "0x1041")
	r1, r2 := t.TempDir(), t.TempDir()
	writeTree(t, r1, files)
	writeTree(t, r2, files)
	writeTree(t, r2, map[string]string{"usr/share/hwdata/pci.ids": "# nothing relevant\n0001  Other\n"})
	a1, _ := Collect(context.Background(), r1)
	a2, _ := Collect(context.Background(), r2)
	if len(a1) == 0 || len(a1) != len(a2) {
		t.Fatalf("len %d %d", len(a1), len(a2))
	}
	for i := range a1 {
		before, after := a1[i], a2[i]
		for _, stamp := range []string{before.ObservedAt, after.ObservedAt} {
			if _, err := time.Parse(time.RFC3339, stamp); err != nil {
				t.Fatalf("asset %d has invalid ObservedAt %q: %v", i, stamp, err)
			}
		}
		before.ObservedAt, after.ObservedAt = "", ""
		if !reflect.DeepEqual(before, after) {
			t.Fatalf("output differs:\n%+v\n%+v", before, after)
		}
	}
}

func TestPCINamesOversizedDatabaseAndLongName(t *testing.T) {
	files := pciFiles("0000:00:03.0", "0x1af4", "0x1041")
	root := t.TempDir()
	writeTree(t, root, files)
	writeTree(t, root, map[string]string{"usr/share/misc/pci.ids": "1af4  " + strings.Repeat("é", 200) + "\n" + strings.Repeat("x", 9<<20)})
	assets, issues := Collect(context.Background(), root)
	if a := pciAssets(assets)["0000:00:03.0"]; a.Vendor != "Red Hat, Inc." || a.Properties["nameSource"] != "pci.ids:embedded" {
		t.Fatalf("over-limit database used: %+v", a)
	}
	if len(issues) == 0 {
		t.Fatal("over-limit database must be reported")
	}
	if n := cleanName(strings.Repeat("é", 200)); len(n) > 128 || strings.ContainsRune(n, '�') {
		t.Fatalf("cleanName len=%d", len(n))
	}
}
