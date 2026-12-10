package security

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"strings"
)

// sealedPrefix names the format and key of a sealed value, so a later key or
// algorithm can be told apart from this one.
const sealedPrefix = "v1:"

var (
	ErrNoKey  = errors.New("no encryption key")
	ErrSealed = errors.New("sealed value cannot be opened")
)

// DeriveKey derives a 32-byte key for one purpose from secret with
// HKDF-SHA256. An empty secret has no key.
func DeriveKey(secret, purpose string) ([]byte, error) {
	if secret == "" {
		return nil, ErrNoKey
	}
	return hkdf.Key(sha256.New, []byte(secret), nil, purpose, 32)
}

// Seal encrypts plaintext with AES-256-GCM and a random nonce, bound to aad.
// The result is "v1:" + base64url(nonce || ciphertext).
func Seal(key []byte, plaintext, aad string) (string, error) {
	gcm, err := newGCM(key)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	out := gcm.Seal(nonce, nonce, []byte(plaintext), []byte(aad))
	return sealedPrefix + base64.RawURLEncoding.EncodeToString(out), nil
}

func IsSealed(s string) bool { return strings.HasPrefix(s, sealedPrefix) }

// Open reverses Seal. A wrong key, a different aad or any tampering fails.
func Open(key []byte, sealed, aad string) (string, error) {
	if !IsSealed(sealed) {
		return "", ErrSealed
	}
	gcm, err := newGCM(key)
	if err != nil {
		return "", err
	}
	raw, err := base64.RawURLEncoding.DecodeString(sealed[len(sealedPrefix):])
	if err != nil || len(raw) < gcm.NonceSize() {
		return "", ErrSealed
	}
	n := gcm.NonceSize()
	plain, err := gcm.Open(nil, raw[:n], raw[n:], []byte(aad))
	if err != nil {
		return "", ErrSealed
	}
	return string(plain), nil
}

func newGCM(key []byte) (cipher.AEAD, error) {
	if len(key) != 32 {
		return nil, ErrNoKey
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}
