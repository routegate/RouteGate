package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"time"

	"github.com/routegate/routegate/backend/internal/db"
	"github.com/jackc/pgx/v5"
)

func checkConversionTarget(ctx context.Context, input io.Reader) error {
	raw, err := io.ReadAll(io.LimitReader(input, 4097))
	if err != nil || len(raw) > 4096 {
		return errors.New("invalid credential conversion target size")
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	var target db.CredentialConversionTarget
	if err := decoder.Decode(&target); err != nil {
		return errors.New("invalid credential conversion target")
	}
	if err := decoder.Decode(new(json.RawMessage)); err != io.EOF {
		return errors.New("unexpected data in credential conversion target")
	}

	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	admin, err := connectConversion(ctx, "ROUTEGATE_MIGRATOR_DATABASE_URL")
	if err != nil {
		return err
	}
	defer admin.Close(context.Background())
	runtime, err := connectConversion(ctx, "ROUTEGATE_DATABASE_URL")
	if err != nil {
		return err
	}
	defer runtime.Close(context.Background())
	return db.VerifyCredentialConversionDatabase(ctx, admin, runtime, target, "migrations")
}

func connectConversion(ctx context.Context, variable string) (*pgx.Conn, error) {
	url := os.Getenv(variable)
	if url == "" {
		return nil, errors.New("missing connection for " + variable)
	}
	conn, err := pgx.Connect(ctx, url)
	if err != nil {
		return nil, errors.New("credential conversion could not connect using " + variable)
	}
	return conn, nil
}
