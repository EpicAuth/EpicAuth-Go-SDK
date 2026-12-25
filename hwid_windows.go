//go:build windows

package epicauth

import (
	"fmt"
	"os"
	"os/exec"
	"strings"
	"syscall"
)

const createNoWindow = 0x08000000

func platformHWID() string {
	// 1. Primary: Query HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid without flashing a console window.
	cmd := exec.Command("reg", "query", `HKLM\SOFTWARE\Microsoft\Cryptography`, "/v", "MachineGuid")
	cmd.SysProcAttr = &syscall.SysProcAttr{
		HideWindow:    true,
		CreationFlags: createNoWindow,
	}
	if out, err := cmd.Output(); err == nil {
		for _, line := range strings.Split(string(out), "\n") {
			if strings.Contains(line, "MachineGuid") {
				parts := strings.Fields(line)
				if len(parts) >= 3 && strings.TrimSpace(parts[2]) != "" {
					return strings.TrimSpace(parts[2])
				}
			}
		}
	}

	// 2. Fallback: Query Windows user SID via wmic.
	if user := os.Getenv("USERNAME"); user != "" {
		wmic := exec.Command("wmic", "useraccount", "where", fmt.Sprintf("name='%s'", user), "get", "sid")
		wmic.SysProcAttr = &syscall.SysProcAttr{
			HideWindow:    true,
			CreationFlags: createNoWindow,
		}
		if out, err := wmic.Output(); err == nil {
			var lines []string
			for _, raw := range strings.Split(string(out), "\n") {
				if trimmed := strings.TrimSpace(raw); trimmed != "" {
					lines = append(lines, trimmed)
				}
			}
			if len(lines) >= 2 && len(lines[1]) > 10 {
				return lines[1]
			}
		}
	}

	return ""
}
