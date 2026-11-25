package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

const maxTokenTTL = 90 * 24 * time.Hour

type tokenGrant struct{ scope, id string }

func machineKey() ([]byte, error) {
	value := os.Getenv("MOON_HOME_MACHINE_KEY")
	if value == "" {
		return nil, nil
	}
	key, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil || len(key) != 32 {
		return nil, errors.New("MOON_HOME_MACHINE_KEY must be 32 random bytes encoded as unpadded base64url")
	}
	return key, nil
}

func validGrant(scope, id string) bool {
	return (scope == "app" || scope == "agent") && slug.MatchString(id)
}

func tokenMAC(key []byte, body string) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte("moon-home/v1." + body))
	return mac.Sum(nil)
}

func signToken(key []byte, scope, id string, expires time.Time) string {
	body := base64.RawURLEncoding.EncodeToString([]byte(fmt.Sprintf("%s:%s:%d", scope, id, expires.Unix())))
	return "mh1." + body + "." + base64.RawURLEncoding.EncodeToString(tokenMAC(key, body))
}

func bearerValue(header string) string {
	scheme, raw, ok := strings.Cut(header, " ")
	if !ok || !strings.EqualFold(scheme, "bearer") || len(raw) > 512 {
		return ""
	}
	return raw
}

func verifyToken(key []byte, header string, now time.Time) (tokenGrant, bool) {
	raw := bearerValue(header)
	if len(key) != 32 || raw == "" {
		return tokenGrant{}, false
	}
	parts := strings.Split(raw, ".")
	if len(parts) != 3 || parts[0] != "mh1" {
		return tokenGrant{}, false
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || !hmac.Equal(sig, tokenMAC(key, parts[1])) {
		return tokenGrant{}, false
	}
	body, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return tokenGrant{}, false
	}
	values := strings.Split(string(body), ":")
	if len(values) != 3 || !validGrant(values[0], values[1]) {
		return tokenGrant{}, false
	}
	exp, err := strconv.ParseInt(values[2], 10, 64)
	if err != nil || exp <= now.Unix() {
		return tokenGrant{}, false
	}
	return tokenGrant{scope: values[0], id: values[1]}, true
}

func issueToken(args []string) error {
	if len(args) != 3 || !validGrant(args[0], args[1]) {
		return errors.New("usage: moon-home issue-token app|agent ID TTL (e.g. 720h)")
	}
	ttl, err := time.ParseDuration(args[2])
	if err != nil || ttl < time.Minute || ttl > maxTokenTTL {
		return errors.New("TTL must be between one minute and 90 days")
	}
	key, err := machineKey()
	if err != nil {
		return err
	}
	if len(key) == 0 {
		return errors.New("MOON_HOME_MACHINE_KEY is not configured")
	}
	fmt.Println(signToken(key, args[0], args[1], time.Now().Add(ttl)))
	return nil
}
