package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/RockAutomaton/entra-jwt-inspect/internal/jwtinspect"
)

func main() {
	asJSON := flag.Bool("json", false, "output decoded report as JSON")
	sample := flag.Bool("sample", false, "inspect a built-in sample Entra ID token")
	requireScope := flag.String("require-scope", "", "exit non-zero if scp/roles does not contain this value")
	flag.Parse()

	now := time.Now().UTC()
	var raw string

	if *sample {
		raw = jwtinspect.SampleToken(now)
	} else if flag.NArg() > 0 {
		raw = flag.Arg(0)
	} else {
		stat, err := os.Stdin.Stat()
		if err == nil && (stat.Mode()&os.ModeCharDevice) == 0 {
			data, err := io.ReadAll(os.Stdin)
			if err != nil {
				fmt.Fprintf(os.Stderr, "error reading stdin: %v\n", err)
				os.Exit(2)
			}
			raw = string(data)
		}
	}

	if strings.TrimSpace(raw) == "" {
		fmt.Fprintln(os.Stderr, "usage: entra-jwt-inspect [--json] [--require-scope SCOPE] [--sample | <jwt>]")
		os.Exit(2)
	}

	report, err := jwtinspect.Inspect(raw, now, *requireScope)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(2)
	}

	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(report)
	} else {
		printHuman(report)
	}

	if report.Expired || report.NotYetValid {
		os.Exit(1)
	}
	if report.HasReqScope != nil && !*report.HasReqScope {
		os.Exit(1)
	}
}

func printHuman(r *jwtinspect.Report) {
	fmt.Println("Entra ID JWT Inspection (offline)")
	fmt.Println("---------------------------------")
	fmt.Printf("Algorithm : %s (kid: %s)\n", valueOrDash(r.Algorithm), valueOrDash(r.KeyID))
	fmt.Printf("Status    : %s\n", r.ExpiryStatus)
	if r.ExpiresAt != nil {
		fmt.Printf("Expires   : %s\n", r.ExpiresAt.Format(time.RFC3339))
	}
	fmt.Printf("Issuer    : %s\n", valueOrDash(r.Issuer))
	fmt.Printf("Audience  : %s\n", sliceOrDash(r.Audience))
	fmt.Printf("Tenant ID : %s\n", valueOrDash(r.TenantID))
	fmt.Printf("Object ID : %s\n", valueOrDash(r.ObjectID))
	fmt.Printf("App ID    : %s\n", valueOrDash(r.AppID))
	fmt.Printf("Scopes    : %s\n", sliceOrDash(r.Scopes))
	fmt.Printf("Roles     : %s\n", sliceOrDash(r.Roles))
	if r.RequiredScope != "" && r.HasReqScope != nil {
		verdict := "MISSING"
		if *r.HasReqScope {
			verdict = "OK"
		}
		fmt.Printf("Check     : require %q -> %s\n", r.RequiredScope, verdict)
	}
	fmt.Printf("\nNote: %s\n", r.SignatureNote)
}

func valueOrDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func sliceOrDash(items []string) string {
	if len(items) == 0 {
		return "-"
	}
	return strings.Join(items, ", ")
}
