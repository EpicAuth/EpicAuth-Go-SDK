package epicauth

import (
	"net/http"
	"time"
)

// Config holds the configuration required to construct an EpicAuth [Client].
// Name, OwnerID, and Version are required and can be obtained from https://epicauth.cc/app.
type Config struct {
	// Name is the EpicAuth application name (required).
	Name string

	// OwnerID is your EpicAuth account OwnerID (required).
	OwnerID string

	// Version is the configured application version, e.g. "1.0.0" (required).
	Version string

	// HashToCheck is an optional SHA-256 binary integrity hash verified on Init.
	HashToCheck string

	// BaseURL overrides the EpicAuth API endpoint (defaults to DefaultBaseURL).
	BaseURL string

	// TokenPath is an optional path to a local token file sent during Init.
	TokenPath string

	// PublicKey overrides the Ed25519 hex public key used to verify server responses
	// (defaults to DefaultPublicKey).
	PublicKey string

	// HTTPClient overrides the underlying *http.Client used for API requests.
	// If nil, a default client with a 15-second timeout is used.
	HTTPClient *http.Client

	// Timeout sets the HTTP request timeout when HTTPClient is nil (defaults to 15s).
	Timeout time.Duration
}

// Option customizes a [Client] during construction with [New].
type Option func(*Config)

// WithBaseURL overrides the EpicAuth API endpoint URL.
func WithBaseURL(baseURL string) Option {
	return func(c *Config) {
		c.BaseURL = baseURL
	}
}

// WithHashToCheck configures an optional binary hash verified on Init.
func WithHashToCheck(hash string) Option {
	return func(c *Config) {
		c.HashToCheck = hash
	}
}

// WithTokenPath configures an optional token file path read during Init.
func WithTokenPath(path string) Option {
	return func(c *Config) {
		c.TokenPath = path
	}
}

// WithPublicKey overrides the hex-encoded Ed25519 public key used for response verification.
func WithPublicKey(publicKeyHex string) Option {
	return func(c *Config) {
		c.PublicKey = publicKeyHex
	}
}

// WithHTTPClient provides a custom *http.Client for API requests.
func WithHTTPClient(httpClient *http.Client) Option {
	return func(c *Config) {
		c.HTTPClient = httpClient
	}
}

// WithTimeout configures the default HTTP client timeout (ignored if WithHTTPClient is set).
func WithTimeout(timeout time.Duration) Option {
	return func(c *Config) {
		c.Timeout = timeout
	}
}

// LoginOptions contains credentials and optional overrides for [Client.Login].
type LoginOptions struct {
	Username string
	Password string
	// Code is an optional 2FA verification code.
	Code string
	// HWID is an optional custom hardware ID; if empty, [GetHWID] is used.
	HWID string
}

// LicenseOptions contains a license key and optional overrides for [Client.LicenseWithOptions].
type LicenseOptions struct {
	Key string
	// Code is an optional 2FA verification code.
	Code string
	// HWID is an optional custom hardware ID; if empty, [GetHWID] is used.
	HWID string
}

// RegisterOptions contains user registration fields for [Client.Register].
type RegisterOptions struct {
	Username string
	Password string
	Key      string
	// HWID is an optional custom hardware ID; if empty, [GetHWID] is used.
	HWID string
}

// UpgradeOptions contains fields for [Client.Upgrade].
type UpgradeOptions struct {
	Username string
	Key      string
}

// WebhookOptions contains parameters for [Client.Webhook].
type WebhookOptions struct {
	ID          string
	Param       string
	Body        string
	ContentType string
}
