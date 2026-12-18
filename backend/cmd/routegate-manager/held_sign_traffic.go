package main

import (
	"encoding/json"
	"errors"
	"flag"
	"io"
	"time"

	"github.com/routegate/routegate/backend/internal/revocations"
)

func runHeldSignTraffic(args []string, input io.Reader, output io.Writer) error {
	flags := flag.NewFlagSet("held-sign-traffic", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	keyPath := flags.String("key", "", "independent traffic verifier's Ed25519 PKCS#8 PEM file")
	observedAt := flags.String("observed-at", "", "time when the last traffic check completed, in RFC 3339")
	var observation revocations.RemovalTrafficObservation
	flags.StringVar(&observation.Audience, "audience", "", "trusted deployment UUID")
	flags.StringVar(&observation.OperationID, "operation", "", "observed operation UUID")
	flags.StringVar(&observation.AccountID, "account", "", "observed account UUID")
	flags.StringVar(&observation.ServerID, "server", "", "observed server UUID")
	flags.BoolVar(&observation.OldSessionTerminated, "old-session-terminated", false, "observed termination of the existing target session")
	flags.BoolVar(&observation.CachedRejected, "cached-credential-rejected", false, "observed refusal of the cached target credential")
	flags.StringVar(&observation.Continuity, "continuity", "", "observed remaining_account_reconnected or empty_listener_verified")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 || *keyPath == "" ||
		!observation.OldSessionTerminated || !observation.CachedRejected {
		return errors.New("usage: routegate-manager held-sign-traffic --key FILE --audience UUID --operation UUID --account UUID --server UUID --observed-at TIMESTAMP --old-session-terminated --cached-credential-rejected --continuity OBSERVATION")
	}
	at, err := time.Parse(time.RFC3339Nano, *observedAt)
	if err != nil {
		return errors.New("invalid time of independent traffic observation")
	}
	observation.ObservedAt = at
	body, err := readHeldInput(input)
	if err != nil {
		return err
	}
	var challenge revocations.RemovalTrafficChallenge
	if err := decodeHeldJSON(body, &challenge); err != nil {
		return err
	}
	key, err := readHeldSigningKey(*keyPath)
	if err != nil {
		return err
	}
	defer clear(key)
	request, err := revocations.SignRemovalTrafficObservation(challenge, observation, key, time.Now())
	if err != nil {
		return errors.New("traffic observations do not match the operation, verifier key or result time")
	}
	return json.NewEncoder(output).Encode(request)
}
