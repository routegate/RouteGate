package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"io"
	"os"
	"syscall"
	"time"

	"github.com/ikaevus/routegate/backend/internal/revocations"
)

func runHeldSignDispatch(args []string, input io.Reader, output io.Writer) error {
	flags := flag.NewFlagSet("held-sign-dispatch", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	keyPath := flags.String("key", "", "private Ed25519 PKCS#8 PEM file")
	audience := flags.String("audience", "", "trusted deployment UUID")
	verifierHex := flags.String("verifier-public-key", "", "trusted traffic verifier Ed25519 public key in hex")
	var review revocations.RemovalDispatchReview
	flags.StringVar(&review.OperationID, "operation", "", "reviewed operation UUID")
	flags.StringVar(&review.AccountID, "account", "", "reviewed account UUID")
	flags.StringVar(&review.ServerID, "server", "", "reviewed server UUID")
	flags.StringVar(&review.CandidateHash, "candidate-hash", "", "reviewed candidate hash")
	flags.BoolVar(&review.ConfirmSharedProcessRestart, "confirm-shared-restart", false, "approve the shared sing-box restart")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 || *keyPath == "" ||
		!review.ConfirmSharedProcessRestart || review.OperationID == "" || review.AccountID == "" ||
		review.ServerID == "" || review.CandidateHash == "" {
		return errors.New("usage: routegate-manager held-sign-dispatch --key FILE --audience UUID --verifier-public-key HEX --operation UUID --account UUID --server UUID --candidate-hash HASH --confirm-shared-restart")
	}
	public, err := hex.DecodeString(*verifierHex)
	if err != nil {
		return errors.New("invalid traffic verifier public key")
	}
	verifier, err := revocations.NewRemovalVerificationAuthority(*audience, ed25519.PublicKey(public))
	if err != nil {
		return errors.New("invalid deployment audience or traffic verifier public key")
	}
	body, err := readHeldInput(input)
	if err != nil {
		return err
	}
	var draft revocations.RemovalDispatchDecision
	if err := decodeHeldJSON(body, &draft); err != nil {
		return err
	}
	key, err := readHeldDispatchKey(*keyPath)
	if err != nil {
		return err
	}
	defer clear(key)
	request, err := revocations.SignReviewedRemovalDispatch(draft, review, verifier, key, time.Now())
	if err != nil {
		return errors.New("unsigned decision did not match the reviewed operation, trust configuration or approval lifetime")
	}
	return json.NewEncoder(output).Encode(request)
}

func readHeldDispatchKey(path string) (ed25519.PrivateKey, error) {
	invalidKey := errors.New("dispatch key must be an owner-only regular Ed25519 PKCS#8 PEM file")
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, invalidKey
	}
	file := os.NewFile(uintptr(fd), path)
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 {
		return nil, invalidKey
	}
	if stats, ok := info.Sys().(*syscall.Stat_t); !ok || int(stats.Uid) != os.Geteuid() {
		return nil, invalidKey
	}
	const maxKey = 4096
	raw, err := io.ReadAll(io.LimitReader(file, maxKey+1))
	defer clear(raw)
	if err != nil || len(raw) > maxKey {
		return nil, invalidKey
	}
	block, rest := pem.Decode(bytes.TrimSpace(raw))
	if block == nil || block.Type != "PRIVATE KEY" || len(bytes.TrimSpace(rest)) != 0 {
		return nil, invalidKey
	}
	defer clear(block.Bytes)
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	key, ok := parsed.(ed25519.PrivateKey)
	if err != nil || !ok {
		return nil, invalidKey
	}
	return key, nil
}
