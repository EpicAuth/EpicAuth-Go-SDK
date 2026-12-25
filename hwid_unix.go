//go:build !windows

package epicauth

import (
	"os"
	"os/exec"
	"runtime"
	"strings"
)

func platformHWID() string {
	switch runtime.GOOS {
	case "linux":
		for _, path := range []string{"/etc/machine-id", "/var/lib/dbus/machine-id"} {
			if data, err := os.ReadFile(path); err == nil {
				if id := strings.TrimSpace(string(data)); len(id) > 10 {
					return id
				}
			}
		}
	case "darwin":
		cmd := exec.Command("ioreg", "-rd1", "-c", "IOPlatformExpertDevice")
		if out, err := cmd.Output(); err == nil {
			for _, line := range strings.Split(string(out), "\n") {
				if strings.Contains(line, "IOPlatformSerialNumber") {
					if idx := strings.Index(line, "="); idx != -1 {
						serial := strings.TrimSpace(strings.ReplaceAll(line[idx+1:], `"`, ""))
						if serial != "" {
							return serial
						}
					}
				}
			}
		}
	}
	return ""
}
