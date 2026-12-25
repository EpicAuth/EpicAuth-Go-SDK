package epicauth

import (
	"bytes"
	"encoding/json"
	"strconv"
	"strings"
)

// UserData holds an authenticated user's profile and subscription metadata.
type UserData struct {
	Username      string         `json:"username"`
	IP            string         `json:"ip"`
	HWID          string         `json:"hwid"`
	Expires       int64          `json:"expires"`
	CreateDate    int64          `json:"createdate"`
	LastLogin     int64          `json:"lastlogin"`
	Subscription  string         `json:"subscription"`
	Subscriptions []Subscription `json:"subscriptions"`
}

// clone returns a deep copy of UserData so callers cannot mutate internal state.
func (u UserData) clone() UserData {
	cp := u
	if len(u.Subscriptions) > 0 {
		cp.Subscriptions = make([]Subscription, len(u.Subscriptions))
		copy(cp.Subscriptions, u.Subscriptions)
	}
	return cp
}

// Subscription describes a single subscription entry attached to a user.
type Subscription struct {
	Subscription string `json:"subscription"`
	Key          string `json:"key"`
	Expiry       string `json:"expiry"`
	TimeLeft     int64  `json:"timeleft"`
	Level        string `json:"level"`
}

// AppData holds aggregate application statistics returned by Init or FetchStats.
type AppData struct {
	NumUsers      uint64 `json:"num_users"`
	NumKeys       uint64 `json:"num_keys"`
	AppVersion    string `json:"app_ver"`
	CustomerPanel string `json:"customer_panel"`
	OnlineUsers   uint64 `json:"online_users"`
}

// ChatMessage represents a single message in an EpicAuth chat channel.
type ChatMessage struct {
	Author    string `json:"author"`
	Message   string `json:"message"`
	Timestamp int64  `json:"timestamp"`
}

// TwoFactorData holds the TOTP secret and QR code URI returned when enabling 2FA.
type TwoFactorData struct {
	SecretCode string `json:"secret_code"`
	QRCode     string `json:"QRCode"`
}

// flexInt64 unmarshals JSON numbers, numeric strings, "N/A", or null into an int64.
type flexInt64 int64

func (f *flexInt64) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		*f = 0
		return nil
	}
	if trimmed[0] == '"' {
		var s string
		if err := json.Unmarshal(trimmed, &s); err != nil {
			return err
		}
		s = strings.TrimSpace(s)
		if s == "" || strings.EqualFold(s, "n/a") || strings.EqualFold(s, "null") {
			*f = 0
			return nil
		}
		if v, err := strconv.ParseInt(s, 10, 64); err == nil {
			*f = flexInt64(v)
			return nil
		}
		if fv, err := strconv.ParseFloat(s, 64); err == nil {
			*f = flexInt64(int64(fv))
			return nil
		}
		*f = 0
		return nil
	}
	var num json.Number
	if err := json.Unmarshal(trimmed, &num); err == nil {
		if v, err := num.Int64(); err == nil {
			*f = flexInt64(v)
			return nil
		}
		if fv, err := num.Float64(); err == nil {
			*f = flexInt64(int64(fv))
			return nil
		}
	}
	*f = 0
	return nil
}

// flexUint64 unmarshals JSON numbers, numeric strings, "N/A", or null into a uint64.
type flexUint64 uint64

func (f *flexUint64) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		*f = 0
		return nil
	}
	if trimmed[0] == '"' {
		var s string
		if err := json.Unmarshal(trimmed, &s); err != nil {
			return err
		}
		s = strings.TrimSpace(s)
		if s == "" || strings.EqualFold(s, "n/a") || strings.EqualFold(s, "null") {
			*f = 0
			return nil
		}
		if v, err := strconv.ParseUint(s, 10, 64); err == nil {
			*f = flexUint64(v)
			return nil
		}
		if fv, err := strconv.ParseFloat(s, 64); err == nil && fv >= 0 {
			*f = flexUint64(uint64(fv))
			return nil
		}
		*f = 0
		return nil
	}
	var num json.Number
	if err := json.Unmarshal(trimmed, &num); err == nil {
		if v, err := strconv.ParseUint(num.String(), 10, 64); err == nil {
			*f = flexUint64(v)
			return nil
		}
		if fv, err := num.Float64(); err == nil && fv >= 0 {
			*f = flexUint64(uint64(fv))
			return nil
		}
	}
	*f = 0
	return nil
}

type rawAppInfo struct {
	NumUsers          flexUint64 `json:"numUsers"`
	NumOnlineUsers    flexUint64 `json:"numOnlineUsers"`
	NumKeys           flexUint64 `json:"numKeys"`
	Version           string     `json:"version"`
	CustomerPanelLink string     `json:"customerPanelLink"`
}

func (r rawAppInfo) toAppData() AppData {
	return AppData{
		NumUsers:      uint64(r.NumUsers),
		NumKeys:       uint64(r.NumKeys),
		AppVersion:    r.Version,
		CustomerPanel: r.CustomerPanelLink,
		OnlineUsers:   uint64(r.NumOnlineUsers),
	}
}

type rawSubscriptionInfo struct {
	Subscription string    `json:"subscription"`
	Key          string    `json:"key"`
	Expiry       string    `json:"expiry"`
	TimeLeft     flexInt64 `json:"timeleft"`
	Level        string    `json:"level"`
}

type rawUserInfo struct {
	Username      string                `json:"username"`
	Subscriptions []rawSubscriptionInfo `json:"subscriptions"`
	IP            string                `json:"ip"`
	HWID          *string               `json:"hwid"`
	CreateDate    flexInt64             `json:"createdate"`
	LastLogin     flexInt64             `json:"lastlogin"`
}

type rawChatMessage struct {
	Author    string    `json:"author"`
	Message   string    `json:"message"`
	Timestamp flexInt64 `json:"timestamp"`
}

type rawAPIResponse struct {
	Success    *bool            `json:"success"`
	Sucess     *bool            `json:"sucess"` // handles occasional server typo
	Code       *int64           `json:"code"`
	Message    string           `json:"message"`
	SessionID  string           `json:"sessionid"`
	SessionID2 string           `json:"sessionId"`
	Download   string           `json:"download"`
	Nonce      string           `json:"nonce"`
	AppInfo    *rawAppInfo      `json:"appinfo"`
	AppInfo2   *rawAppInfo      `json:"appInfo"`
	Info       *rawUserInfo     `json:"info"`
	Response   string           `json:"response"`
	Contents   string           `json:"contents"`
	Users      json.RawMessage  `json:"users"`
	Messages   []rawChatMessage `json:"messages"`
	TwoFactor  *TwoFactorData   `json:"2fa"`
	TwoFactor2 *TwoFactorData   `json:"twoFactor"`
}

func (r *rawAPIResponse) isSuccess() bool {
	if r.Success != nil {
		return *r.Success
	}
	if r.Sucess != nil {
		return *r.Sucess
	}
	return false
}

func (r *rawAPIResponse) sessionID() string {
	if r.SessionID != "" {
		return r.SessionID
	}
	return r.SessionID2
}

func (r *rawAPIResponse) appInfo() *rawAppInfo {
	if r.AppInfo != nil {
		return r.AppInfo
	}
	return r.AppInfo2
}

func (r *rawAPIResponse) twoFactor() *TwoFactorData {
	if r.TwoFactor != nil {
		return r.TwoFactor
	}
	return r.TwoFactor2
}
