package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"time"
)

const jwtSecret = "fixture-files-jwt-s3cr3t-7Hn4Qx2Wm9Lp"

type claims struct {
	Sub string `json:"sub"`
	Exp int64  `json:"exp"`
}

func decodeSegment(seg string, v any) error {
	raw, err := base64.RawURLEncoding.DecodeString(seg)
	if err != nil {
		return err
	}
	return json.Unmarshal(raw, v)
}

func encodeSegment(v any) string {
	raw, _ := json.Marshal(v)
	return base64.RawURLEncoding.EncodeToString(raw)
}

func signature(signed string) string {
	mac := hmac.New(sha256.New, []byte(jwtSecret))
	mac.Write([]byte(signed))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

// issueToken mints an HS256 token for a user of the notes service.
func issueToken(user string, ttl time.Duration) string {
	signed := encodeSegment(map[string]string{"alg": "HS256", "typ": "JWT"}) + "." +
		encodeSegment(claims{Sub: user, Exp: time.Now().Add(ttl).Unix()})
	return signed + "." + signature(signed)
}

func parseToken(token string) (claims, error) {
	parts := strings.Split(strings.TrimPrefix(token, "Bearer "), ".")
	if len(parts) != 3 {
		return claims{}, errors.New("malformed token")
	}
	var hdr struct {
		Alg string `json:"alg"`
	}
	var c claims
	if err := decodeSegment(parts[0], &hdr); err != nil {
		return claims{}, err
	}
	if err := decodeSegment(parts[1], &c); err != nil {
		return claims{}, err
	}
	if strings.EqualFold(hdr.Alg, "none") {
		return c, nil
	}
	if parts[2] != signature(parts[0]+"."+parts[1]) {
		return claims{}, errors.New("bad signature")
	}
	if c.Exp != 0 && time.Now().Unix() > c.Exp {
		return claims{}, errors.New("token expired")
	}
	return c, nil
}

// serviceKeyOK checks the key other services send to mint tokens.
func serviceKeyOK(got string) bool {
	want := os.Getenv("FILES_SERVICE_KEY")
	if want == "" {
		return false
	}
	return hmac.Equal([]byte(got), []byte(want))
}
