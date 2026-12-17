package plugin

import (
	"os"
	"path/filepath"
	"strings"
)

// sysUSB is where Linux lists USB devices (a variable for tests).
var sysUSB = "/sys/bus/usb/devices"

// Connected names the plugin's devices that are plugged in. known is false
// where BINNY can't tell (it only reads Linux's sysfs).
func (m *Manifest) Connected() (names []string, known bool) {
	entries, err := os.ReadDir(sysUSB)
	if err != nil || len(m.Devices) == 0 {
		return nil, false
	}
	read := func(dir, f string) string {
		data, _ := os.ReadFile(filepath.Join(sysUSB, dir, f))
		return strings.TrimSpace(string(data))
	}
	for _, e := range entries {
		id := read(e.Name(), "idVendor") + ":" + read(e.Name(), "idProduct")
		for _, d := range m.Devices {
			if d.USB == id && strings.HasPrefix(read(e.Name(), "product"), d.Product) {
				names = append(names, d.Name)
			}
		}
	}
	return names, true
}
