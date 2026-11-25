package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestPublishedTokenLifecycle(t *testing.T) {
	path := filepath.Join(t.TempDir(), "services.json")
	store, err := openRegistry(path)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	app, first, err := store.createToken("owner-a", "Publisher", "app", 7, now)
	if err != nil {
		t.Fatal(err)
	}
	_, agent, err := store.createToken("owner-b", "Reader", "agent", 30, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(store.ownerTokens("owner-a")) != 1 || len(store.ownerTokens("owner-b")) != 1 {
		t.Fatal("token list was not isolated per owner")
	}
	if _, _, err := store.changeToken("owner-b", app.ID, "rotate", now); !errors.Is(err, errTokenNotFound) {
		t.Fatal("another owner could rotate the token")
	}
	onDisk, err := os.ReadFile(path + ".tokens.json")
	if err != nil || bytes.Contains(onDisk, []byte(first)) || bytes.Contains(onDisk, []byte(agent)) {
		t.Fatal("token file missing or contains a bearer secret")
	}
	store, err = openRegistry(path)
	if err != nil {
		t.Fatal(err)
	}
	if grant, ok := store.verifyIssuedToken(first, now); !ok || grant.scope != "app" || grant.id != app.ServiceID {
		t.Fatal("persisted application token did not retain its binding")
	}
	if grant, ok := store.verifyIssuedToken(agent, now); !ok || grant.scope != "agent" {
		t.Fatal("Agent credential has the wrong grant")
	}
	if _, ok := store.verifyIssuedToken(first, app.ExpiresAt); ok {
		t.Fatal("expired token still works")
	}
	rotated, second, err := store.changeToken("owner-a", app.ID, "rotate", now.Add(time.Hour))
	if err != nil || rotated.ServiceID != app.ServiceID || first == second {
		t.Fatal("rotation changed the service ID or kept the same token")
	}
	if _, ok := store.verifyIssuedToken(first, now); ok {
		t.Fatal("rotated token still works")
	}
	if _, ok := store.verifyIssuedToken(second, now); !ok {
		t.Fatal("new token did not activate")
	}
	if _, _, err := store.changeToken("owner-a", app.ID, "revoke", now); err != nil {
		t.Fatal(err)
	}
	if _, ok := store.verifyIssuedToken(second, now); ok {
		t.Fatal("revoked token still works")
	}
	if _, _, err := store.changeToken("owner-a", app.ID, "remove", now); err != nil || len(store.ownerTokens("owner-a")) != 0 {
		t.Fatal("revoked token record could not be removed")
	}
}
