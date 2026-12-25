package epicauth

import (
	"os"
	"runtime"
)

// GetHWID returns a stable hardware identifier (HWID) for the current machine.
// On Windows it queries the Registry MachineGuid (falling back to user SID);
// on Linux it reads /etc/machine-id; on macOS it queries IOPlatformSerialNumber.
// If platform-specific queries fail, a deterministic SHA-256 fingerprint is returned.
func GetHWID() string {
	if id := platformHWID(); id != "" {
		return id
	}
	return fallbackHWID()
}

func fallbackHWID() string {
	hostname, err := os.Hostname()
	if err != nil || hostname == "" {
		hostname = os.Getenv("COMPUTERNAME")
		if hostname == "" {
			hostname = os.Getenv("HOSTNAME")
		}
		if hostname == "" {
			hostname = "unknown_host"
		}
	}

	user := currentUsername()
	payload := hostname + "|" + user + "|" + runtime.GOARCH
	digest := sha256Hex([]byte(payload))
	if len(digest) > 32 {
		return digest[:32]
	}
	return digest
}

func currentUsername() string {
	if u := os.Getenv("USERNAME"); u != "" {
		return u
	}
	if u := os.Getenv("USER"); u != "" {
		return u
	}
	return "unknown_user"
}
