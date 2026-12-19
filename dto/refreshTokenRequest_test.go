package dto

import (
	"testing"
	"time"

	"github.com/VusiMn/banking-auth/domain"
	"github.com/golang-jwt/jwt/v4"
)

func TestIsAccessTokenValidReturnsExpiredForValidExpiredToken(t *testing.T) {
	claims := &jwt.StandardClaims{ExpiresAt: time.Now().Add(-time.Hour).Unix()}
	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	signedToken, err := token.SignedString([]byte(domain.HMAC_SAMPLE_SECRET))
	if err != nil {
		t.Fatalf("failed to sign test token: %v", err)
	}

	validationErr := (RefreshTokenRequest{AccessToken: signedToken}).IsAccessTokenValid()
	if validationErr == nil || validationErr.Errors != jwt.ValidationErrorExpired {
		t.Fatalf("expected only an expired-token validation error, got %v", validationErr)
	}
}

func TestIsAccessTokenValidDoesNotTreatInvalidSignatureAsExpired(t *testing.T) {
	claims := &jwt.StandardClaims{ExpiresAt: time.Now().Add(-time.Hour).Unix()}
	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	signedToken, err := token.SignedString([]byte("incorrect-test-signing-key"))
	if err != nil {
		t.Fatalf("failed to sign test token: %v", err)
	}

	validationErr := (RefreshTokenRequest{AccessToken: signedToken}).IsAccessTokenValid()
	if validationErr == nil {
		t.Fatal("expected invalid signature to fail validation")
	}
	if validationErr.Errors&jwt.ValidationErrorSignatureInvalid == 0 {
		t.Errorf("expected signature-invalid error, got %v", validationErr.Errors)
	}
	if validationErr.Errors&jwt.ValidationErrorExpired != 0 {
		t.Errorf("invalid signature must not be classified as expired, got %v", validationErr.Errors)
	}
}
