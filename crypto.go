package epicauth

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
)

const (
	// DefaultBaseURL is the official EpicAuth API v1.3 endpoint.
	DefaultBaseURL = "https://epicauth.cc/api/1.3/"

	// DefaultPublicKey is the official EpicAuth Ed25519 public key (hex-encoded).
	DefaultPublicKey = "95b38710f40927b16528a073b87d942e03bd4578d49963a19ebae177945f89ac"

	// maxClockDriftSeconds is the maximum allowed difference between server timestamp and local UTC time.
	maxClockDriftSeconds int64 = 25
)

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func verifySignature(publicKeyHex, signatureHex string, message []byte) (bool, error) {
	pubBytes, err := hex.DecodeString(publicKeyHex)
	if err != nil {
		return false, fmt.Errorf("epicauth: failed to decode public key hex: %w", err)
	}
	if len(pubBytes) != ed25519.PublicKeySize {
		return false, fmt.Errorf("epicauth: invalid public key length: got %d, want %d", len(pubBytes), ed25519.PublicKeySize)
	}

	sigBytes, err := hex.DecodeString(signatureHex)
	if err != nil {
		return false, fmt.Errorf("epicauth: failed to decode signature hex: %w", err)
	}
	if len(sigBytes) != ed25519.SignatureSize {
		return false, fmt.Errorf("epicauth: invalid signature length: got %d, want %d", len(sigBytes), ed25519.SignatureSize)
	}

	return ed25519.Verify(ed25519.PublicKey(pubBytes), message, sigBytes), nil
}
