package epicauth

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

const defaultHTTPTimeout = 15 * time.Second

// Client is a stateful, concurrency-safe client for the EpicAuth API v1.3.
//
// Create one Client per EpicAuth application via [New], call [Client.Init] once
// at startup, and reuse that same *Client across goroutines for all subsequent
// operations. Internal session state (including the server-issued session ID)
// is fully encapsulated and protected by a sync.RWMutex.
type Client struct {
	name        string
	ownerID     string
	version     string
	hashToCheck string
	baseURL     string
	tokenPath   string
	publicKey   string
	httpClient  *http.Client
	nowFunc     func() time.Time

	mu          sync.RWMutex
	sessionID   string
	initialized bool
	userData    *UserData
	appData     *AppData

	lifecycleMu sync.Mutex
}

// New validates cfg, applies any optional functional [Option] overrides, and
// returns a new uninitialized [*Client].
//
// Required fields in cfg: Name, OwnerID, and Version.
func New(cfg Config, opts ...Option) (*Client, error) {
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}

	if strings.TrimSpace(cfg.Name) == "" {
		return nil, fmt.Errorf("%w: Name is required", ErrInvalidConfig)
	}
	if strings.TrimSpace(cfg.OwnerID) == "" {
		return nil, fmt.Errorf("%w: OwnerID is required", ErrInvalidConfig)
	}
	if strings.TrimSpace(cfg.Version) == "" {
		return nil, fmt.Errorf("%w: Version is required", ErrInvalidConfig)
	}

	baseURL := strings.TrimSpace(cfg.BaseURL)
	if baseURL == "" {
		baseURL = DefaultBaseURL
	}
	if _, err := url.ParseRequestURI(baseURL); err != nil {
		return nil, fmt.Errorf("%w: invalid BaseURL %q: %v", ErrInvalidConfig, baseURL, err)
	}

	publicKey := strings.TrimSpace(cfg.PublicKey)
	if publicKey == "" {
		publicKey = DefaultPublicKey
	}

	httpClient := cfg.HTTPClient
	if httpClient == nil {
		timeout := cfg.Timeout
		if timeout <= 0 {
			timeout = defaultHTTPTimeout
		}
		httpClient = &http.Client{Timeout: timeout}
	}

	return &Client{
		name:        cfg.Name,
		ownerID:     cfg.OwnerID,
		version:     cfg.Version,
		hashToCheck: cfg.HashToCheck,
		baseURL:     baseURL,
		tokenPath:   cfg.TokenPath,
		publicKey:   publicKey,
		httpClient:  httpClient,
		nowFunc:     time.Now,
	}, nil
}

// String returns a safe summary of the client state without exposing the private session ID.
func (c *Client) String() string {
	c.mu.RLock()
	initialized := c.initialized
	authenticated := c.userData != nil
	c.mu.RUnlock()

	return fmt.Sprintf("epicauth.Client{name=%q ownerID=%q version=%q baseURL=%q initialized=%t authenticated=%t}",
		c.name, c.ownerID, c.version, c.baseURL, initialized, authenticated)
}

// Name returns the configured application name.
func (c *Client) Name() string { return c.name }

// OwnerID returns the configured EpicAuth owner ID.
func (c *Client) OwnerID() string { return c.ownerID }

// Version returns the configured application version.
func (c *Client) Version() string { return c.version }

// BaseURL returns the configured EpicAuth API endpoint URL.
func (c *Client) BaseURL() string { return c.baseURL }

// GetHWID returns the hardware identifier (HWID) for the current machine.
func (c *Client) GetHWID() string { return GetHWID() }

// IsInitialized reports whether [Client.Init] has succeeded and an active session is held.
func (c *Client) IsInitialized() bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.initialized && c.sessionID != ""
}

// IsAuthenticated reports whether a user is currently authenticated on this client.
func (c *Client) IsAuthenticated() bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.userData != nil
}

// CheckInit returns nil if the client has an active initialized session, or [ErrNotInitialized].
func (c *Client) CheckInit() error {
	if !c.IsInitialized() {
		return ErrNotInitialized
	}
	return nil
}

// UserData returns an owned snapshot copy of the authenticated user's metadata.
// The second return value is false if no user is currently authenticated.
func (c *Client) UserData() (UserData, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.userData == nil {
		return UserData{}, false
	}
	return c.userData.clone(), true
}

// AppData returns an owned snapshot copy of the cached application statistics.
// The second return value is false if application statistics have not been fetched yet.
func (c *Client) AppData() (AppData, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.appData == nil {
		return AppData{}, false
	}
	return *c.appData, true
}

func (c *Client) activeSessionID() (string, error) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if !c.initialized || c.sessionID == "" {
		return "", ErrNotInitialized
	}
	return c.sessionID, nil
}

func (c *Client) sessionRequest(ctx context.Context, requestType string, extra url.Values) (*rawAPIResponse, error) {
	sessionID, err := c.activeSessionID()
	if err != nil {
		return nil, err
	}

	params := url.Values{}
	params.Set("type", requestType)
	params.Set("name", c.name)
	params.Set("ownerid", c.ownerID)
	params.Set("sessionid", sessionID)
	for k, vals := range extra {
		for _, v := range vals {
			params.Set(k, v)
		}
	}

	return c.request(ctx, requestType, params)
}

func (c *Client) request(ctx context.Context, requestType string, params url.Values) (*rawAPIResponse, error) {
	if ctx == nil {
		ctx = context.Background()
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL, strings.NewReader(params.Encode()))
	if err != nil {
		return nil, fmt.Errorf("epicauth: build request: %w", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("epicauth: http request failed: %w", err)
	}
	defer resp.Body.Close()

	bodyBytes, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("epicauth: read response body: %w", err)
	}
	rawBody := string(bodyBytes)

	if rawBody == "EpicAuth_Invalid" {
		return nil, ErrInvalidApplication
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, &APIError{
			StatusCode: resp.StatusCode,
			Message:    fmt.Sprintf("HTTP %d", resp.StatusCode),
			Err:        ErrAPI,
		}
	}

	var parsed rawAPIResponse
	if err := json.Unmarshal(bodyBytes, &parsed); err != nil {
		return nil, fmt.Errorf("epicauth: decode response JSON: %w", err)
	}

	if !isSignatureExempt(requestType) {
		sigHeader := resp.Header.Get("x-signature-ed25519")
		timeHeader := resp.Header.Get("x-signature-timestamp")
		if sigHeader == "" || timeHeader == "" {
			return nil, ErrMissingSignatureHeaders
		}

		if serverTS, err := strconv.ParseInt(timeHeader, 10, 64); err == nil {
			nowTS := c.nowFunc().UTC().Unix()
			diff := serverTS - nowTS
			if diff < 0 {
				diff = -diff
			}
			if diff > maxClockDriftSeconds {
				return nil, &APIError{
					ClockDiff: diff,
					Err:       ErrClockDesync,
				}
			}
		}

		msg := make([]byte, 0, len(timeHeader)+len(bodyBytes))
		msg = append(msg, timeHeader...)
		msg = append(msg, bodyBytes...)

		valid, err := verifySignature(c.publicKey, sigHeader, msg)
		if err != nil {
			return nil, err
		}
		if !valid {
			return nil, ErrSignatureVerificationFailed
		}
	}

	return &parsed, nil
}

func isSignatureExempt(requestType string) bool {
	switch requestType {
	case "file", "log", "2faenable", "2fadisable":
		return true
	default:
		return false
	}
}

func (c *Client) loadUserData(info *rawUserInfo) error {
	if info == nil || len(info.Subscriptions) == 0 {
		return ErrMissingSubscriptions
	}

	first := info.Subscriptions[0]
	expiryNum, _ := strconv.ParseInt(strings.TrimSpace(first.Expiry), 10, 64)

	subs := make([]Subscription, len(info.Subscriptions))
	for i, s := range info.Subscriptions {
		subs[i] = Subscription{
			Subscription: s.Subscription,
			Key:          s.Key,
			Expiry:       s.Expiry,
			TimeLeft:     int64(s.TimeLeft),
			Level:        s.Level,
		}
	}

	hwid := "N/A"
	if info.HWID != nil {
		hwid = *info.HWID
	}

	user := UserData{
		Username:      info.Username,
		IP:            info.IP,
		HWID:          hwid,
		Expires:       expiryNum,
		CreateDate:    int64(info.CreateDate),
		LastLogin:     int64(info.LastLogin),
		Subscription:  first.Subscription,
		Subscriptions: subs,
	}

	c.mu.Lock()
	c.userData = &user
	c.mu.Unlock()
	return nil
}
