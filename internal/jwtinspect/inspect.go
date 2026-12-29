package jwtinspect

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
)

// Report holds a decoded JWT and Entra ID-specific claim evaluation.
type Report struct {
	Header        map[string]any `json:"header"`
	Claims        map[string]any `json:"claims"`
	Algorithm     string         `json:"algorithm,omitempty"`
	KeyID         string         `json:"key_id,omitempty"`
	Issuer        string         `json:"issuer,omitempty"`
	Audience      []string       `json:"audience,omitempty"`
	TenantID      string         `json:"tenant_id,omitempty"`
	ObjectID      string         `json:"object_id,omitempty"`
	AppID         string         `json:"app_id,omitempty"`
	Scopes        []string       `json:"scopes,omitempty"`
	Roles         []string       `json:"roles,omitempty"`
	IssuedAt      *time.Time     `json:"issued_at,omitempty"`
	NotBefore     *time.Time     `json:"not_before,omitempty"`
	ExpiresAt     *time.Time     `json:"expires_at,omitempty"`
	Expired       bool           `json:"expired"`
	NotYetValid   bool           `json:"not_yet_valid"`
	ExpiryStatus  string         `json:"expiry_status"`
	RequiredScope string         `json:"required_scope,omitempty"`
	HasReqScope   *bool          `json:"has_required_scope,omitempty"`
	SignatureNote string         `json:"signature_note"`
}

// Inspect decodes a JWT locally without verifying its cryptographic signature.
func Inspect(raw string, now time.Time, requireScope string) (*Report, error) {
	token := strings.TrimSpace(raw)
	if strings.HasPrefix(strings.ToLower(token), "bearer ") {
		token = strings.TrimSpace(token[7:])
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, errors.New("expected a 3-part JWT (header.payload.signature)")
	}

	headerBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, fmt.Errorf("invalid base64url header: %w", err)
	}
	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, fmt.Errorf("invalid base64url payload: %w", err)
	}

	var header map[string]any
	if err := json.Unmarshal(headerBytes, &header); err != nil {
		return nil, fmt.Errorf("invalid JSON header: %w", err)
	}
	var claims map[string]any
	if err := json.Unmarshal(payloadBytes, &claims); err != nil {
		return nil, fmt.Errorf("invalid JSON payload: %w", err)
	}

	rep := &Report{
		Header:        header,
		Claims:        claims,
		Algorithm:     strClaim(header, "alg"),
		KeyID:         strClaim(header, "kid"),
		Issuer:        strClaim(claims, "iss"),
		Audience:      strSliceClaim(claims, "aud"),
		TenantID:      strClaim(claims, "tid"),
		ObjectID:      strClaim(claims, "oid"),
		AppID:         firstNonEmpty(strClaim(claims, "azp"), strClaim(claims, "appid")),
		Scopes:        parseScopes(strClaim(claims, "scp")),
		Roles:         strSliceClaim(claims, "roles"),
		IssuedAt:      timeClaim(claims, "iat"),
		NotBefore:     timeClaim(claims, "nbf"),
		ExpiresAt:     timeClaim(claims, "exp"),
		ExpiryStatus:  "No exp claim present",
		SignatureNote: "Decoded locally — signature NOT verified (never skip JWKS validation in production)",
	}

	if rep.NotBefore != nil && now.Before(*rep.NotBefore) {
		rep.NotYetValid = true
	}

	if rep.ExpiresAt != nil {
		diff := rep.ExpiresAt.Sub(now)
		if diff <= 0 {
			rep.Expired = true
			rep.ExpiryStatus = fmt.Sprintf("Expired %s ago", humanDuration(-diff))
		} else {
			rep.ExpiryStatus = fmt.Sprintf("Valid — expires in %s", humanDuration(diff))
		}
	}

	if req := strings.TrimSpace(requireScope); req != "" {
		rep.RequiredScope = req
		ok := contains(rep.Scopes, req) || contains(rep.Roles, req)
		rep.HasReqScope = &ok
	}

	return rep, nil
}

// SampleToken returns a deterministic unsigned-demo Entra ID JWT for offline testing.
func SampleToken(now time.Time) string {
	header := map[string]any{
		"typ": "JWT",
		"alg": "RS256",
		"kid": "sample-entra-jwks-key-2026",
	}
	payload := map[string]any{
		"iss":   "https://login.microsoftonline.com/00000000-0000-0000-0000-000000000001/v2.0",
		"aud":   "api://rock-automaton-mcp",
		"tid":   "00000000-0000-0000-0000-000000000001",
		"oid":   "7f4c2a1b-91d4-4e20-9c31-112233445566",
		"azp":   "a1b2c3d4-e5f6-7890-abcd-ef1234567890",
		"scp":   "mcp.invoke user.read",
		"roles": []string{"Mcp.Reader"},
		"iat":   now.Add(-5 * time.Minute).Unix(),
		"nbf":   now.Add(-5 * time.Minute).Unix(),
		"exp":   now.Add(55 * time.Minute).Unix(),
	}
	hb, _ := json.Marshal(header)
	pb, _ := json.Marshal(payload)
	return base64.RawURLEncoding.EncodeToString(hb) + "." +
		base64.RawURLEncoding.EncodeToString(pb) + ".sample-signature-not-for-prod"
}

func strClaim(m map[string]any, key string) string {
	if v, ok := m[key]; ok {
		if s, ok := v.(string); ok {
			return s
		}
	}
	return ""
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}

func strSliceClaim(m map[string]any, key string) []string {
	v, ok := m[key]
	if !ok {
		return nil
	}
	switch t := v.(type) {
	case string:
		if t == "" {
			return nil
		}
		return []string{t}
	case []any:
		out := make([]string, 0, len(t))
		for _, item := range t {
			if s, ok := item.(string); ok {
				out = append(out, s)
			}
		}
		return out
	default:
		return nil
	}
}

func parseScopes(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	fields := strings.Fields(raw)
	sort.Strings(fields)
	return fields
}

func timeClaim(m map[string]any, key string) *time.Time {
	v, ok := m[key]
	if !ok {
		return nil
	}
	f, ok := v.(float64)
	if !ok {
		return nil
	}
	t := time.Unix(int64(f), 0).UTC()
	return &t
}

func contains(list []string, target string) bool {
	for _, item := range list {
		if item == target {
			return true
		}
	}
	return false
}

func humanDuration(d time.Duration) string {
	if d < time.Minute {
		return fmt.Sprintf("%ds", int(d.Seconds()))
	}
	if d < time.Hour {
		return fmt.Sprintf("%dm %ds", int(d.Minutes()), int(d.Seconds())%60)
	}
	if d < 48*time.Hour {
		return fmt.Sprintf("%dh %dm", int(d.Hours()), int(d.Minutes())%60)
	}
	return fmt.Sprintf("%dd %dh", int(d.Hours())/24, int(d.Hours())%24)
}
