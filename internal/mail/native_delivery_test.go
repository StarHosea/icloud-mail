package mail

import (
	"icloud-api/internal/domain"
	"strings"
	"testing"
)

func TestNativeLateHMERequiresConsistentAppleDelivery(t *testing.T) {
	raw := strings.Join([]string{
		"Original-Recipient: rfc822;owner@icloud.com",
		"Received: from p00-icloudmta-smtpin-us-1 by p123-mailgateway-smtp-42",
		"X-Apple-UUID: delivery",
		"Received: from mx.example.org by p00-icloudmta-smtpin-us-1",
		"From: sender@example.org",
		"To: Private <alias@icloud.com>",
		"Subject: hello",
		"X-JNJ: stamp",
		"X-ICLOUD-HME: p=alias@icloud.com; f=owner@icloud.com; r=to",
		"", ""}, "\r\n")
	for _, tc := range []struct {
		name, old, new string
		want           bool
	}{
		{"valid", "", "", true},
		{"wrong envelope", "rfc822;owner", "rfc822;other", false},
		{"wrong route", "f=owner", "f=other", false},
		{"wrong visible", "<alias", "<other", false},
		{"missing stamp", "X-JNJ", "X-Other", false},
		{"missing gateway", "-mailgateway-", "-untrusted-", false},
		{"external stamp", "X-Apple-UUID", "X-Other", false},
		{"forged before stamp", "X-JNJ", "X-ICLOUD-HME: p=other@icloud.com; f=owner@icloud.com\r\nX-JNJ", false},
		{"other recipient", "Subject:", "Cc: other@icloud.com\r\nSubject:", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := domain.Account{ReceiveMode: domain.ReceiveModeNative, Email: "login@example.org", DirectDeliveryEmails: []string{"owner@icloud.com"}}
			header := []byte(strings.Replace(raw, tc.old, tc.new, 1))
			for _, mode := range []string{domain.ReceiveModeNative, domain.ReceiveModeIMAP} {
				a.ReceiveMode = mode
				c, ok, _ := classifyCandidateFromHeader(archiveCandidate{uid: 1}, header, map[string][]int64{"alias@icloud.com": {2}}, a, fetchSettings{})
				if ok != (tc.want && mode == domain.ReceiveModeNative) || ok && (len(c.aliasIDs) != 1 || c.aliasIDs[0] != 2) {
					t.Fatalf("mode=%s included=%v", mode, ok)
				}
			}
		})
	}
}
