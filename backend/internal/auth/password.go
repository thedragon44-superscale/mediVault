package auth

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"

	"golang.org/x/crypto/argon2"
)

const (
	argonMemoryKiB  uint32 = 64 * 1024 // 64 MiB
	argonTime       uint32 = 3
	argonThreads    uint8  = 2
	argonKeyLen     uint32 = 32
	argonSaltLen           = 16
	maxArgonMemKiB  uint32 = 256 * 1024
	maxArgonTime    uint32 = 10
	maxArgonThreads uint8  = 8
)

// HashAuthKey hashes a client-derived 32-byte AuthKey with Argon2id (PHC format).
func HashAuthKey(authKey []byte) (string, error) {
	if len(authKey) != 32 {
		return "", errors.New("auth_key must be exactly 32 bytes")
	}
	salt := make([]byte, argonSaltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", fmt.Errorf("generate argon2 salt: %w", err)
	}
	hash := argon2.IDKey(authKey, salt, argonTime, argonMemoryKiB, argonThreads, argonKeyLen)
	b64Salt := base64.RawStdEncoding.EncodeToString(salt)
	b64Hash := base64.RawStdEncoding.EncodeToString(hash)
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version, argonMemoryKiB, argonTime, argonThreads, b64Salt, b64Hash), nil
}

// VerifyAuthKey verifies a 32-byte client AuthKey against a stored PHC Argon2id hash in constant time.
func VerifyAuthKey(authKey []byte, encoded string) (bool, error) {
	if len(authKey) != 32 {
		return false, nil
	}
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[0] != "" || parts[1] != "argon2id" {
		return false, errors.New("invalid argon2id hash format")
	}

	var version int
	if _, err := fmt.Sscanf(parts[2], "v=%d", &version); err != nil || version != argon2.Version {
		return false, errors.New("unsupported argon2id version")
	}

	var mem, timeCost uint32
	var threads uint8
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &mem, &timeCost, &threads); err != nil {
		return false, errors.New("invalid argon2id parameters")
	}
	if mem == 0 || mem > maxArgonMemKiB || timeCost == 0 || timeCost > maxArgonTime || threads == 0 || threads > maxArgonThreads {
		return false, errors.New("argon2id parameters out of safe bounds")
	}

	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil || len(salt) < 8 {
		return false, errors.New("invalid argon2id salt")
	}
	expected, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil || len(expected) < 16 {
		return false, errors.New("invalid argon2id digest")
	}

	computed := argon2.IDKey(authKey, salt, timeCost, mem, threads, uint32(len(expected)))
	return subtle.ConstantTimeCompare(computed, expected) == 1, nil
}
