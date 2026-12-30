package guard

import "testing"

func TestWithholdCredentialFields(t *testing.T) {
	for _, input := range []string{"AIza" + "synthetic-token", "gsk_" + "synthetic-token", "hf_" + "synthetic-token", `{"client_secret":"two words"}`, "Password = example", "postgres://user:example@db/service", "-----BEGIN OPENSSH PRIVATE KEY-----\nexample", "access_token: example"} {
		if Redact(input) != "[redacted]" {
			t.Error("structured credential was retained")
		}
	}
	const message = "Failed password for user from 192.0.2.4"
	if Redact(message) != message {
		t.Error("ordinary journal message withheld")
	}
}
