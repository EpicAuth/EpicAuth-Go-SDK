package epicauth

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"strconv"
	"strings"
)

// Init establishes the EpicAuth session for this client.
//
// Init must be called once before invoking any session-bound methods. Calling
// Init on an already-initialized client returns [ErrAlreadyInitialized].
// Concurrent calls to Init and Logout are serialized internally.
func (c *Client) Init(ctx context.Context) error {
	c.lifecycleMu.Lock()
	defer c.lifecycleMu.Unlock()

	if c.IsInitialized() {
		return ErrAlreadyInitialized
	}

	params := url.Values{}
	params.Set("type", "init")
	params.Set("ownerid", c.ownerID)
	params.Set("version", c.version)
	params.Set("name", c.name)

	if c.hashToCheck != "" {
		params.Set("hash", c.hashToCheck)
	}

	if c.tokenPath != "" {
		raw, err := os.ReadFile(c.tokenPath)
		if err != nil {
			return fmt.Errorf("epicauth: read token file %q: %w", c.tokenPath, err)
		}
		token := strings.TrimSpace(string(raw))
		params.Set("token", token)
		params.Set("thash", sha256Hex([]byte(token)))
	}

	resp, err := c.request(ctx, "init", params)
	if err != nil {
		return err
	}

	if resp.Message == "invalidver" {
		return &APIError{
			Message:     "application version is outdated",
			DownloadURL: resp.Download,
			Err:         ErrOutdatedVersion,
		}
	}

	if !resp.isSuccess() {
		msg := resp.Message
		if msg == "" {
			msg = "init failed"
		}
		return &APIError{Message: msg, Err: ErrAPI}
	}

	sid := strings.TrimSpace(resp.sessionID())
	if sid == "" {
		return &APIError{Message: "server response missing sessionid", Err: ErrAPI}
	}

	c.mu.Lock()
	c.sessionID = sid
	c.initialized = true
	if info := resp.appInfo(); info != nil {
		ad := info.toAppData()
		c.appData = &ad
	}
	c.mu.Unlock()

	return nil
}

// License authenticates the current machine using a license key on the active session.
// For optional 2FA codes or custom HWID overrides, use [Client.LicenseWithOptions].
func (c *Client) License(ctx context.Context, key string) error {
	return c.LicenseWithOptions(ctx, LicenseOptions{Key: key})
}

// LicenseWithOptions authenticates using a license key with optional 2FA code and HWID override.
func (c *Client) LicenseWithOptions(ctx context.Context, opts LicenseOptions) error {
	hwid := opts.HWID
	if hwid == "" {
		hwid = c.GetHWID()
	}

	extra := url.Values{}
	extra.Set("key", opts.Key)
	extra.Set("hwid", hwid)
	if opts.Code != "" {
		extra.Set("code", opts.Code)
	}

	resp, err := c.sessionRequest(ctx, "license", extra)
	if err != nil {
		return err
	}
	if !resp.isSuccess() {
		msg := resp.Message
		if msg == "" {
			msg = "license verification failed"
		}
		return &APIError{Message: msg, Err: ErrAPI}
	}
	return c.loadUserData(resp.Info)
}

// Login authenticates an existing user with username and password on the active session.
func (c *Client) Login(ctx context.Context, opts LoginOptions) error {
	hwid := opts.HWID
	if hwid == "" {
		hwid = c.GetHWID()
	}

	extra := url.Values{}
	extra.Set("username", opts.Username)
	extra.Set("pass", opts.Password)
	extra.Set("hwid", hwid)
	if opts.Code != "" {
		extra.Set("code", opts.Code)
	}

	resp, err := c.sessionRequest(ctx, "login", extra)
	if err != nil {
		return err
	}
	if !resp.isSuccess() {
		msg := resp.Message
		if msg == "" {
			msg = "login failed"
		}
		return &APIError{Message: msg, Err: ErrAPI}
	}
	return c.loadUserData(resp.Info)
}

// Register creates a new user account with a license key on the active session.
func (c *Client) Register(ctx context.Context, opts RegisterOptions) error {
	hwid := opts.HWID
	if hwid == "" {
		hwid = c.GetHWID()
	}

	extra := url.Values{}
	extra.Set("username", opts.Username)
	extra.Set("pass", opts.Password)
	extra.Set("key", opts.Key)
	extra.Set("hwid", hwid)

	resp, err := c.sessionRequest(ctx, "register", extra)
	if err != nil {
		return err
	}
	if !resp.isSuccess() {
		msg := resp.Message
		if msg == "" {
			msg = "registration failed"
		}
		return &APIError{Message: msg, Err: ErrAPI}
	}
	return c.loadUserData(resp.Info)
}

// Upgrade applies an unused license key to extend an existing user's subscription.
func (c *Client) Upgrade(ctx context.Context, opts UpgradeOptions) (string, error) {
	extra := url.Values{}
	extra.Set("username", opts.Username)
	extra.Set("key", opts.Key)

	resp, err := c.sessionRequest(ctx, "upgrade", extra)
	if err != nil {
		return "", err
	}
	if !resp.isSuccess() {
		msg := resp.Message
		if msg == "" {
			msg = "upgrade failed"
		}
		return "", &APIError{Message: msg, Err: ErrAPI}
	}
	if resp.Message != "" {
		return resp.Message, nil
	}
	return "Restart the application to apply the changes.", nil
}

// Check verifies that the current session is still active on the EpicAuth server.
func (c *Client) Check(ctx context.Context) (bool, error) {
	resp, err := c.sessionRequest(ctx, "check", nil)
	if err != nil {
		return false, err
	}
	if !resp.isSuccess() {
		msg := resp.Message
		if msg == "" {
			msg = "check failed"
		}
		return false, &APIError{Message: msg, Err: ErrAPI}
	}
	return true, nil
}

// CheckBlacklist checks whether the current machine's HWID or IP is blacklisted.
// It returns (false, nil) when the client is clean, or (true, *APIError) wrapping
// [ErrBlacklisted] when blacklisted.
func (c *Client) CheckBlacklist(ctx context.Context) (bool, error) {
	extra := url.Values{}
	extra.Set("hwid", c.GetHWID())

	resp, err := c.sessionRequest(ctx, "checkblacklist", extra)
	if err != nil {
		return false, err
	}
	// In EpicAuth backend:
	// - Blacklisted: success = true, message = "Client is blacklisted"
	// - Clean:       success = false, message = "Client is not blacklisted"
	if resp.isSuccess() {
		msg := resp.Message
		if msg == "" {
			msg = "Client is blacklisted"
		}
		return true, &APIError{Message: msg, Err: ErrBlacklisted}
	}
	return false, nil
}

// Var retrieves a global server-side variable defined in the EpicAuth dashboard.
func (c *Client) Var(ctx context.Context, name string) (string, error) {
	extra := url.Values{}
	extra.Set("varid", name)

	resp, err := c.sessionRequest(ctx, "var", extra)
	if err != nil {
		return "", err
	}
	if !resp.isSuccess() {
		msg := resp.Message
		if msg == "" {
			msg = "var error"
		}
		return "", &APIError{Message: msg, Err: ErrAPI}
	}
	return resp.Message, nil
}

// GetVar retrieves a user-scoped variable for the authenticated user.
func (c *Client) GetVar(ctx context.Context, name string) (string, error) {
	extra := url.Values{}
	extra.Set("var", name)

	resp, err := c.sessionRequest(ctx, "getvar", extra)
	if err != nil {
		return "", err
	}
	if !resp.isSuccess() {
		msg := resp.Message
		if msg == "" {
			msg = "getvar error"
		}
		return "", &APIError{Message: msg, Err: ErrAPI}
	}
	return resp.Response, nil
}

// SetVar creates or updates a user-scoped variable for the authenticated user.
func (c *Client) SetVar(ctx context.Context, name, value string) error {
	extra := url.Values{}
	extra.Set("varid", name)
	extra.Set("data", value)

	resp, err := c.sessionRequest(ctx, "setvar", extra)
	if err != nil {
		return err
	}
	if !resp.isSuccess() {
		msg := resp.Message
		if msg == "" {
			msg = "setvar error"
		}
		return &APIError{Message: msg, Err: ErrAPI}
	}
	return nil
}

// Ban bans the currently authenticated user on the active session.
func (c *Client) Ban(ctx context.Context) error {
	resp, err := c.sessionRequest(ctx, "ban", nil)
	if err != nil {
		return err
	}
	if !resp.isSuccess() {
		msg := resp.Message
		if msg == "" {
			msg = "ban error"
		}
		return &APIError{Message: msg, Err: ErrAPI}
	}
	return nil
}

// File downloads a protected binary file by ID from EpicAuth storage.
func (c *Client) File(ctx context.Context, fileID string) ([]byte, error) {
	extra := url.Values{}
	extra.Set("fileid", fileID)

	resp, err := c.sessionRequest(ctx, "file", extra)
	if err != nil {
		return nil, err
	}
	if !resp.isSuccess() {
		msg := resp.Message
		if msg == "" {
			msg = "file error"
		}
		return nil, &APIError{Message: msg, Err: ErrAPI}
	}
	return []byte(resp.Contents), nil
}

// Webhook executes a server-configured webhook on the active session.
func (c *Client) Webhook(ctx context.Context, opts WebhookOptions) (string, error) {
	extra := url.Values{}
	extra.Set("webid", opts.ID)
	extra.Set("params", opts.Param)
	if opts.Body != "" {
		extra.Set("body", opts.Body)
	}
	if opts.ContentType != "" {
		extra.Set("conttype", opts.ContentType)
	}

	resp, err := c.sessionRequest(ctx, "webhook", extra)
	if err != nil {
		return "", err
	}
	if !resp.isSuccess() {
		msg := resp.Message
		if msg == "" {
			msg = "webhook error"
		}
		return "", &APIError{Message: msg, Err: ErrAPI}
	}
	if resp.Response != "" {
		return resp.Response, nil
	}
	return resp.Message, nil
}

// Log sends an audit log message to EpicAuth (or its configured webhook).
func (c *Client) Log(ctx context.Context, message string) error {
	extra := url.Values{}
	extra.Set("message", message)
	extra.Set("pcuser", currentUsername())

	_, err := c.sessionRequest(ctx, "log", extra)
	return err
}

// FetchOnline fetches the current number of online users, if reported by the server.
// The second return value is false if the server did not include an online count.
func (c *Client) FetchOnline(ctx context.Context) (uint64, bool, error) {
	resp, err := c.sessionRequest(ctx, "fetchOnline", nil)
	if err != nil {
		return 0, false, err
	}
	if !resp.isSuccess() || len(resp.Users) == 0 {
		return 0, false, nil
	}

	var count uint64
	if err := json.Unmarshal(resp.Users, &count); err == nil {
		return count, true, nil
	}

	var s string
	if err := json.Unmarshal(resp.Users, &s); err == nil {
		if parsed, err := strconv.ParseUint(strings.TrimSpace(s), 10, 64); err == nil {
			return parsed, true, nil
		}
	}

	var arr []json.RawMessage
	if err := json.Unmarshal(resp.Users, &arr); err == nil {
		return uint64(len(arr)), true, nil
	}

	return 0, false, nil
}

// FetchStats retrieves and caches aggregate application statistics.
func (c *Client) FetchStats(ctx context.Context) (AppData, error) {
	resp, err := c.sessionRequest(ctx, "fetchStats", nil)
	if err != nil {
		return AppData{}, err
	}
	if resp.isSuccess() {
		if info := resp.appInfo(); info != nil {
			ad := info.toAppData()
			c.mu.Lock()
			c.appData = &ad
			c.mu.Unlock()
			return ad, nil
		}
	}
	msg := resp.Message
	if msg == "" {
		msg = "failed to fetch stats"
	}
	return AppData{}, &APIError{Message: msg, Err: ErrAPI}
}

// ChatGet retrieves chat messages from the specified channel.
func (c *Client) ChatGet(ctx context.Context, channel string) ([]ChatMessage, error) {
	extra := url.Values{}
	extra.Set("channel", channel)

	resp, err := c.sessionRequest(ctx, "chatget", extra)
	if err != nil {
		return nil, err
	}
	if !resp.isSuccess() {
		msg := resp.Message
		if msg == "" {
			msg = "chatget failed"
		}
		return nil, &APIError{Message: msg, Err: ErrAPI}
	}

	msgs := make([]ChatMessage, len(resp.Messages))
	for i, m := range resp.Messages {
		msgs[i] = ChatMessage{
			Author:    m.Author,
			Message:   m.Message,
			Timestamp: int64(m.Timestamp),
		}
	}
	return msgs, nil
}

// ChatSend sends a message to the specified chat channel.
func (c *Client) ChatSend(ctx context.Context, channel, message string) (bool, error) {
	extra := url.Values{}
	extra.Set("channel", channel)
	extra.Set("message", message)

	resp, err := c.sessionRequest(ctx, "chatsend", extra)
	if err != nil {
		return false, err
	}
	return resp.isSuccess(), nil
}

// ChangeUsername changes the authenticated user's username on the server and in cached UserData.
func (c *Client) ChangeUsername(ctx context.Context, newUsername string) (bool, error) {
	extra := url.Values{}
	extra.Set("newUsername", newUsername)

	resp, err := c.sessionRequest(ctx, "changeUsername", extra)
	if err != nil {
		return false, err
	}
	if resp.isSuccess() {
		c.mu.Lock()
		if c.userData != nil {
			c.userData.Username = newUsername
		}
		c.mu.Unlock()
	}
	return resp.isSuccess(), nil
}

// Logout terminates the active session on the server and clears local session state.
// After Logout completes, the client becomes uninitialized until [Client.Init] is called again.
func (c *Client) Logout(ctx context.Context) error {
	c.lifecycleMu.Lock()
	defer c.lifecycleMu.Unlock()

	resp, err := c.sessionRequest(ctx, "logout", nil)

	c.mu.Lock()
	c.sessionID = ""
	c.userData = nil
	c.initialized = false
	c.mu.Unlock()

	if err != nil {
		return err
	}
	if !resp.isSuccess() {
		msg := resp.Message
		if msg == "" {
			msg = "logout failed"
		}
		return &APIError{Message: msg, Err: ErrAPI}
	}
	return nil
}

// Enable2FA initiates (when code is empty) or confirms (when code is non-empty)
// two-factor authentication for the authenticated user.
func (c *Client) Enable2FA(ctx context.Context, code string) (*TwoFactorData, error) {
	extra := url.Values{}
	if code != "" {
		extra.Set("code", code)
	}

	resp, err := c.sessionRequest(ctx, "2faenable", extra)
	if err != nil {
		return nil, err
	}
	if !resp.isSuccess() {
		msg := resp.Message
		if msg == "" {
			msg = "2faenable failed"
		}
		return nil, &APIError{Message: msg, Err: ErrAPI}
	}
	tf := resp.twoFactor()
	if tf == nil {
		return nil, nil
	}
	cp := *tf
	return &cp, nil
}

// Disable2FA deactivates two-factor authentication using a valid verification code.
func (c *Client) Disable2FA(ctx context.Context, code string) error {
	extra := url.Values{}
	extra.Set("code", code)

	resp, err := c.sessionRequest(ctx, "2fadisable", extra)
	if err != nil {
		return err
	}
	if !resp.isSuccess() {
		msg := resp.Message
		if msg == "" {
			msg = "2fadisable failed"
		}
		return &APIError{Message: msg, Err: ErrAPI}
	}
	return nil
}
