package epicauth

import (
	"errors"
	"fmt"
)

// Sentinel errors returned by the EpicAuth SDK. Use [errors.Is] to match them.
var (
	// ErrInvalidConfig is returned when required client configuration fields are missing or invalid.
	ErrInvalidConfig = errors.New("epicauth: invalid configuration")

	// ErrInvalidApplication is returned when the server reports "EpicAuth_Invalid".
	ErrInvalidApplication = errors.New("epicauth: this application does not exist")

	// ErrOutdatedVersion is returned when the application version is outdated.
	// Use [errors.As] with [*APIError] to inspect DownloadURL if provided by the server.
	ErrOutdatedVersion = errors.New("epicauth: application version is outdated")

	// ErrNotInitialized is returned when a session-bound method is called before [Client.Init].
	ErrNotInitialized = errors.New("epicauth: client is not initialized; call Init first")

	// ErrAlreadyInitialized is returned when [Client.Init] is called on an already-initialized client.
	ErrAlreadyInitialized = errors.New("epicauth: client is already initialized")

	// ErrMissingSignatureHeaders is returned when a response omits required Ed25519 signature headers.
	ErrMissingSignatureHeaders = errors.New("epicauth: missing signature or timestamp in response headers")

	// ErrClockDesync is returned when the server timestamp differs from local UTC time by more than 25 seconds.
	ErrClockDesync = errors.New("epicauth: clock drift exceeds allowed window")

	// ErrSignatureVerificationFailed is returned when Ed25519 signature verification fails.
	ErrSignatureVerificationFailed = errors.New("epicauth: signature verification failed")

	// ErrMissingSubscriptions is returned when an authentication response lacks user subscription data.
	ErrMissingSubscriptions = errors.New("epicauth: missing or invalid user subscriptions")

	// ErrBlacklisted is returned by [Client.CheckBlacklist] when the client's HWID or IP is blacklisted.
	ErrBlacklisted = errors.New("epicauth: client is blacklisted")

	// ErrAPI is the sentinel error wrapped by [*APIError] for general EpicAuth API failures.
	ErrAPI = errors.New("epicauth: api error")
)

// APIError represents a structured error returned by the EpicAuth API or response verifier.
// It implements Unwrap so callers can use both [errors.Is] and [errors.As].
type APIError struct {
	// Message is the human-readable error message from the server or verifier.
	Message string

	// StatusCode is the HTTP status code when the error resulted from a non-2xx HTTP response.
	StatusCode int

	// DownloadURL is populated when Err is [ErrOutdatedVersion] and the server supplied an update URL.
	DownloadURL string

	// ClockDiff is the absolute timestamp drift in seconds when Err is [ErrClockDesync].
	ClockDiff int64

	// Err is the underlying sentinel error (such as [ErrAPI], [ErrOutdatedVersion], [ErrClockDesync], or [ErrBlacklisted]).
	Err error
}

// Error implements the error interface.
func (e *APIError) Error() string {
	if e == nil {
		return "<nil>"
	}
	if e.DownloadURL != "" {
		return fmt.Sprintf("epicauth: application is outdated; download update at: %s", e.DownloadURL)
	}
	if e.ClockDiff > 0 && errors.Is(e.Err, ErrClockDesync) {
		return fmt.Sprintf("epicauth: time difference is too large (%ds); sync your system clock", e.ClockDiff)
	}
	if e.StatusCode != 0 && e.Message == "" {
		return fmt.Sprintf("epicauth: HTTP %d", e.StatusCode)
	}
	if e.Message != "" {
		return fmt.Sprintf("epicauth: %s", e.Message)
	}
	if e.Err != nil {
		return e.Err.Error()
	}
	return ErrAPI.Error()
}

// Unwrap returns the underlying sentinel error for [errors.Is] matching.
func (e *APIError) Unwrap() error {
	if e == nil {
		return nil
	}
	if e.Err != nil {
		return e.Err
	}
	return ErrAPI
}
