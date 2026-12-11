package revocations

import (
	"crypto/ed25519"
	"strings"
	"testing"
	"time"
)

func TestSignRemovalTrafficObservation(t *testing.T) {
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	const audience = "00112233-4455-4677-8899-aabbccddeeff"
	const operation = "20112233-4455-4677-8899-aabbccddeeff"
	const account = "30112233-4455-4677-8899-aabbccddeeff"
	const server = "40112233-4455-4677-8899-aabbccddeeff"
	authority, err := NewRemovalVerificationAuthority(audience, pub)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().Truncate(time.Microsecond)
	challenge := RemovalTrafficChallenge{
		Audience: audience, OperationID: operation, AccountID: account, ServerID: server,
		AgentReportDigest: strings.Repeat("a", 64), ResultReceivedAt: now.Add(-time.Second),
		ExpectedContinuity: RemovalRemainingAccountReconnected, TrafficVerifierKeyHash: authority.KeyHash(),
	}
	observation := RemovalTrafficObservation{
		Audience: audience, OperationID: operation, AccountID: account, ServerID: server,
		ObservedAt: now, OldSessionTerminated: true, CachedRejected: true,
		Continuity: RemovalRemainingAccountReconnected,
	}
	signed, err := SignRemovalTrafficObservation(challenge, observation, key, now)
	if err != nil || signed.Proof.AgentReportDigest != challenge.AgentReportDigest ||
		verifyRemovalVerificationSignature(signed.Proof, authority, signed.Signature) != nil {
		t.Fatal("canonical signed proof was not accepted", err)
	}
	for _, tc := range []struct {
		name string
		edit func(*RemovalTrafficChallenge, *RemovalTrafficObservation)
	}{
		{"other verifier key", func(c *RemovalTrafficChallenge, _ *RemovalTrafficObservation) {
			c.TrafficVerifierKeyHash = strings.Repeat("b", 64)
		}},
		{"other node", func(_ *RemovalTrafficChallenge, o *RemovalTrafficObservation) { o.ServerID = account }},
		{"wrong continuity", func(_ *RemovalTrafficChallenge, o *RemovalTrafficObservation) {
			o.Continuity = RemovalEmptyListenerVerified
		}},
		{"target session unverified", func(_ *RemovalTrafficChallenge, o *RemovalTrafficObservation) { o.OldSessionTerminated = false }},
		{"pre-result observation", func(_ *RemovalTrafficChallenge, o *RemovalTrafficObservation) {
			o.ObservedAt = now.Add(-2 * time.Second)
		}},
		{"stale observation", func(c *RemovalTrafficChallenge, o *RemovalTrafficObservation) {
			c.ResultReceivedAt = now.Add(-3 * time.Minute)
			o.ObservedAt = now.Add(-3 * time.Minute)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, o := challenge, observation
			tc.edit(&c, &o)
			if got, err := SignRemovalTrafficObservation(c, o, key, now); err == nil || len(got.Signature) != 0 {
				t.Fatal("invalid observation produced a signed proof")
			}
		})
	}
}
