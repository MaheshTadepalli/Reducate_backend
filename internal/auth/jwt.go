package auth

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

var ErrInvalidToken = errors.New("invalid token")

type Service struct {
	secret []byte
	ttl    time.Duration
}

type Claims struct {
	Subject int64  `json:"sub"`
	Email   string `json:"email"`
	Role    string `json:"role"`
	Expiry  int64  `json:"exp"`
	Issued  int64  `json:"iat"`
}

func NewService(secret string, ttl time.Duration) Service {
	return Service{secret: []byte(secret), ttl: ttl}
}

func (s Service) GenerateToken(userID int64, email, role string) (string, error) {
	now := time.Now()
	header := map[string]string{"alg": "HS256", "typ": "JWT"}
	claims := Claims{
		Subject: userID,
		Email:   email,
		Role:    role,
		Issued:  now.Unix(),
		Expiry:  now.Add(s.ttl).Unix(),
	}

	headerJSON, err := json.Marshal(header)
	if err != nil {
		return "", err
	}
	claimsJSON, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}

	unsigned := base64.RawURLEncoding.EncodeToString(headerJSON) + "." + base64.RawURLEncoding.EncodeToString(claimsJSON)
	signature := signHS256(unsigned, s.secret)
	return unsigned + "." + signature, nil
}

func (s Service) ParseToken(token string) (Claims, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return Claims{}, ErrInvalidToken
	}

	unsigned := parts[0] + "." + parts[1]
	expected := signHS256(unsigned, s.secret)
	if !hmac.Equal([]byte(expected), []byte(parts[2])) {
		return Claims{}, ErrInvalidToken
	}

	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return Claims{}, ErrInvalidToken
	}

	var claims Claims
	if err := json.Unmarshal(payload, &claims); err != nil {
		return Claims{}, ErrInvalidToken
	}
	if claims.Subject <= 0 || claims.Email == "" || claims.Role == "" {
		return Claims{}, ErrInvalidToken
	}
	if time.Now().Unix() > claims.Expiry {
		return Claims{}, errors.New("token expired")
	}

	return claims, nil
}

func signHS256(unsigned string, secret []byte) string {
	sum := hmacSHA256(secret, []byte(unsigned))
	return base64.RawURLEncoding.EncodeToString(sum)
}

func hmacSHA256(secret, value []byte) []byte {
	mac := hmac.New(sha256.New, secret)
	mac.Write(value)
	return mac.Sum(nil)
}

func appendBlockIndex(salt []byte, block int) []byte {
	out := make([]byte, len(salt)+4)
	copy(out, salt)
	binary.BigEndian.PutUint32(out[len(salt):], uint32(block))
	return out
}

func (c Claims) UserIDString() string {
	return strconv.FormatInt(c.Subject, 10)
}

func (c Claims) String() string {
	return fmt.Sprintf("user=%d role=%s", c.Subject, c.Role)
}
