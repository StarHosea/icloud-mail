package secure

import "testing"

func TestStrictDerivedTokenPolicyIssuesKeyedOTPLinks(t *testing.T) {
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 1)
	}
	apiKeyHash := HashToken("test-api-key")

	legacy, err := NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	legacy.SetV2WriteEnabled(false)
	legacyToken, err := legacy.OTPToken(6, apiKeyHash)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, keyed, ok := InspectDerivedToken(legacyToken); !ok || keyed {
		t.Fatalf("legacy OTP token inspection = keyed:%v ok:%v", keyed, ok)
	}

	strict, err := NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	strict.SetV2WriteEnabled(false)
	strict.SetRejectUnkeyedTokens(true)
	token, err := strict.OTPToken(6, apiKeyHash)
	if err != nil {
		t.Fatal(err)
	}
	kind, kid, keyed, ok := InspectDerivedToken(token)
	if !ok || !keyed || kind != "otp" || kid != PrimaryKeyID {
		t.Fatalf("strict OTP token inspection = kind:%q kid:%q keyed:%v ok:%v", kind, kid, keyed, ok)
	}
	if !strict.VerifyOTPToken(token, 6, apiKeyHash) {
		t.Fatal("strictly issued OTP token did not verify")
	}
	if strict.VerifyOTPToken(legacyToken, 6, apiKeyHash) {
		t.Fatal("strict policy accepted a legacy OTP token")
	}
}
