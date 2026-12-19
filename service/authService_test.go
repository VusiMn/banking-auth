package service

import (
	"testing"
	"time"

	"github.com/VusiMn/banking-auth/domain"
	"github.com/golang-jwt/jwt/v4"
)

func TestJWTTokenFromStringRejectsUnexpectedSigningMethod(t *testing.T) {
	claims := &domain.AccessTokenClaims{
		StandardClaims: jwt.StandardClaims{ExpiresAt: time.Now().Add(time.Hour).Unix()},
	}
	token := jwt.NewWithClaims(jwt.SigningMethodHS384, claims)
	signedToken, err := token.SignedString([]byte(domain.HMAC_SAMPLE_SECRET))
	if err != nil {
		t.Fatalf("failed to sign test token: %v", err)
	}

	if _, err := jwtTokenFromString(signedToken); err == nil {
		t.Fatal("expected token with an unexpected signing method to be rejected")
	}
}
