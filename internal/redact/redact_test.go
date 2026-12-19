package redact

import (
	"strings"
	"testing"
)

func TestStringMasksSecretsAndPII(t *testing.T) {
	awsKey := "AKIA" + "IOSFODNN7EXAMPLE"
	githubToken := "ghp_" + "abcdefghijklmnopqrstuvwxyz0123456789"
	stripeKey := "sk_live_" + "51AbCdEfGhIjKlMnOpQrStUv"
	jwt := "eyJ" + "hbGciOiJIUzI1NiJ9." + "eyJzdWIiOiIxMjM0NTY3ODkwIn0." + "SflKxwRJSMeKKF2QT4fwpMeJf36POk6y"
	input := strings.Join([]string{
		`bvn: "23456789012"`,
		`aws_key = ` + awsKey,
		`github_token = ` + githubToken,
		`stripe = ` + stripeKey,
		`token = ` + jwt,
		`api_key: "sk_test_demo_1234567890abcdef"`,
		`DATABASE_URL=postgres://demo_user:supersecret@db.example.test/app`,
		`email: customer@example.com`,
		`phone: 08031234567`,
		`tin: "12345678-0001"`,
		`-----BEGIN PRIVATE KEY-----`,
		`ZGVtb2tleWRlbW9rZXk=`,
		`-----END PRIVATE KEY-----`,
	}, "\n")
	out := String(input)
	for _, leak := range []string{
		"23456789012", awsKey, githubToken, stripeKey,
		"eyJhbGciOiJIUzI1NiJ9", "sk_test_demo_1234567890abcdef", "supersecret",
		"customer@example.com", "08031234567", "12345678-0001", "ZGVtb2tleWRlbW9rZXk=",
	} {
		if strings.Contains(out, leak) {
			t.Errorf("redacted output still contains %q:\n%s", leak, out)
		}
	}
	if !strings.Contains(out, "[REDACTED") {
		t.Errorf("expected redaction markers, got:\n%s", out)
	}
}

func TestMaskMatch(t *testing.T) {
	line := `const key = "AKIAIOSFODNN7EXAMPLE"; // demo`
	start := strings.Index(line, "AKIA")
	end := start + len("AKIAIOSFODNN7EXAMPLE")
	out := MaskMatch(line, start, end)
	if strings.Contains(out, "AKIAIOSFODNN7EXAMPLE") {
		t.Fatalf("match leaked: %s", out)
	}
	if !strings.Contains(out, "[REDACTED]") || !strings.Contains(out, "const key") {
		t.Fatalf("unexpected mask output: %s", out)
	}
}

func TestSnippetTruncatesAndMasks(t *testing.T) {
	long := "token=" + strings.Repeat("a", 400)
	out := Snippet(long)
	if len([]rune(out)) > 200 {
		t.Fatalf("snippet too long: %d", len([]rune(out)))
	}
	if strings.Contains(out, strings.Repeat("a", 50)) {
		t.Fatalf("long value was not masked: %s", out)
	}
}

func TestHashStable(t *testing.T) {
	if Hash("same") != Hash("same") {
		t.Fatal("hash should be stable")
	}
	if Hash("same") == Hash("different") {
		t.Fatal("different inputs should hash differently")
	}
}

func TestMaskNumber(t *testing.T) {
	got := MaskNumber("23456789012")
	if got != "23*******12" {
		t.Fatalf("unexpected mask: %q", got)
	}
}
