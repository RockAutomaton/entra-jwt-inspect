package jwtinspect

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func makeToken(t *testing.T, claims map[string]any) string {
	t.Helper()
	hb, _ := json.Marshal(map[string]any{"alg": "RS256", "typ": "JWT", "kid": "k1"})
	pb, _ := json.Marshal(claims)
	return base64.RawURLEncoding.EncodeToString(hb) + "." +
		base64.RawURLEncoding.EncodeToString(pb) + ".sig"
}

func TestInspectValidEntraToken(t *testing.T) {
	now := time.Date(2026, 12, 29, 15, 0, 0, 0, time.UTC)
	tok := "Bearer " + SampleToken(now)

	rep, err := Inspect(tok, now, "mcp.invoke")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if rep.Expired {
		t.Fatalf("expected token to be valid")
	}
	if rep.TenantID != "00000000-0000-0000-0000-000000000001" {
		t.Fatalf("unexpected tid: %q", rep.TenantID)
	}
	if rep.HasReqScope == nil || !*rep.HasReqScope {
		t.Fatalf("expected mcp.invoke scope to match")
	}
	if !strings.Contains(rep.ExpiryStatus, "Valid") {
		t.Fatalf("unexpected expiry status: %q", rep.ExpiryStatus)
	}
}

func TestInspectExpiredAndMissingScope(t *testing.T) {
	now := time.Date(2026, 12, 29, 15, 0, 0, 0, time.UTC)
	tok := makeToken(t, map[string]any{
		"aud": "api://demo",
		"scp": "user.read",
		"exp": now.Add(-15 * time.Minute).Unix(),
	})

	rep, err := Inspect(tok, now, "mcp.invoke")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !rep.Expired {
		t.Fatalf("expected token to be expired")
	}
	if !strings.Contains(rep.ExpiryStatus, "Expired 15m") {
		t.Fatalf("unexpected expiry status: %q", rep.ExpiryStatus)
	}
	if rep.HasReqScope == nil || *rep.HasReqScope {
		t.Fatalf("expected missing required scope")
	}
}

func TestInspectRejectsMalformedToken(t *testing.T) {
	if _, err := Inspect("not-a-jwt", time.Now(), ""); err == nil {
		t.Fatalf("expected error for malformed token")
	}
}
