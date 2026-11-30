package auth

import "testing"

func TestMatch(t *testing.T) {
	keys := []string{"test-key-correct-1", "second-key-value"}
	if !Match("test-key-correct-1", keys) {
		t.Fatal("rejected the first key")
	}
	if !Match("second-key-value", keys) {
		t.Fatal("rejected the second key")
	}
	if Match("test-key-correct-1-extra", keys) {
		t.Fatal("accepted a longer key")
	}
	if Match("test-key-correct-", keys) {
		t.Fatal("accepted a prefix")
	}
	if Match("", keys) {
		t.Fatal("accepted an empty key")
	}
	if Match("test-key-correct-1", nil) {
		t.Fatal("accepted when no keys are configured")
	}
	if Match(string(make([]byte, 257)), keys) {
		t.Fatal("accepted an overlong key")
	}
	if Match("wrong-key-value", keys) {
		t.Fatal("accepted an unknown key")
	}
}
