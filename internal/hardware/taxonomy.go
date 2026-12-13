package hardware

import (
	"path"
	"strings"
)

// Names from the CycloneDX device property taxonomy (cdx:device namespace).
const (
	functionProperty = "cdx:device:function"
	locationProperty = "cdx:device:location"
)

var deviceFunctions = map[string]string{
	"CPU": "microprocessor", "Memory module": "memory", "Power supply": "power supply",
	"NVMe controller": "storage", "SCSI storage device": "storage", "Storage host adapter": "storage",
	"RDMA adapter": "network", "GPU": "display", "TPM": "security", "BMC": "management controller",
	"System slot": "connector", "Fan speed sensor": "sensor",
}

// PCI base class codes, from the PCI Code and ID Assignment Specification.
var pciFunctions = map[string]string{
	"01": "storage", "02": "network", "03": "display", "04": "multimedia", "05": "memory",
	"06": "bridge", "07": "communication", "08": "system peripheral", "09": "input",
	"0a": "docking station", "0b": "microprocessor", "0c": "serial bus", "0d": "wireless",
	"0e": "intelligent I/O", "0f": "satellite communication", "10": "encryption",
	"11": "signal processing", "12": "processing accelerator", "13": "instrumentation",
}

// taxonomy states each device's purpose and, where the platform reports one,
// its place on the board. A PCI device takes the SMBIOS slot designation when
// a slot names its address, and its bus address otherwise.
func (c *collector) taxonomy() {
	device := func(address string) string { // domain:bus:device, without the function
		if i := strings.LastIndexByte(address, '.'); i >= 0 {
			return address[:i]
		}
		return address
	}
	slots := map[string]string{}
	for _, a := range c.assets {
		if a.Name == "System slot" && a.Properties["pciAddress"] != "" {
			slots[device(a.Properties["pciAddress"])] = a.Properties["designation"]
		}
	}
	for i := range c.assets {
		a := &c.assets[i]
		if a.Kind != "device" {
			continue
		}
		function, location := deviceFunctions[a.Name], ""
		switch a.Name {
		case "PCI device":
			if class := a.Properties["class"]; len(class) >= 4 && strings.HasPrefix(class, "0x") {
				function = pciFunctions[class[2:4]]
			}
			address := path.Base(a.Source)
			if location = slots[device(address)]; location == "" {
				location = "PCI " + address
			}
		case "USB device":
			location = "USB " + strings.TrimPrefix(path.Base(a.Source), "usb") // usb1 is the root hub of bus 1
		case "Memory module":
			location = a.Properties["locator"]
		case "System slot":
			location = a.Properties["designation"]
		case "CPU":
			if socket := a.Properties["socket"]; socket != "" {
				location = "socket " + socket
			}
		}
		if function != "" {
			a.Properties[functionProperty] = function
		}
		if location != "" {
			a.Properties[locationProperty] = location
		}
	}
}
