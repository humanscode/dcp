// Package dcp provides 9-layer zero-knowledge AES-256-GCM encryption.
//
// Usage:
//
//	import "github.com/dna-ecosystem/dcp-sdk-go"
//
//	key := dcp.GenerateMasterKey()
//	envelope, _ := dcp.Encrypt("secret", key, map[string]string{"collection": "notes"})
//	plaintext, _ := dcp.Decrypt(envelope, key, map[string]string{"collection": "notes"})
package dcp

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"
	"time"

	"golang.org/x/crypto/hkdf"
	"golang.org/x/crypto/pbkdf2"
)

const (
	Version = "dcp-v1"
	Rounds  = 9
)

type Layer struct {
	Layer int    `json:"layer"`
	Salt  string `json:"salt"`
	Nonce string `json:"nonce"`
}

type Envelope struct {
	Version    string  `json:"version"`
	Alg        string  `json:"alg"`
	Rounds     int     `json:"rounds"`
	Ciphertext string  `json:"ciphertext"`
	Layers     []Layer `json:"layers"`
	AAD        string  `json:"aad"`
	CreatedAt  string  `json:"created_at"`
	HMAC       string  `json:"hmac,omitempty"`
}

// GenerateMasterKey returns a random 256-bit key as 64 hex chars.
func GenerateMasterKey() string {
	key := make([]byte, 32)
	rand.Read(key)
	return hex.EncodeToString(key)
}

// GenerateSalt returns a random 128-bit salt as 32 hex chars.
func GenerateSalt() string {
	salt := make([]byte, 16)
	rand.Read(salt)
	return hex.EncodeToString(salt)
}

// DeriveKeyFromPassword derives a 256-bit key from password using PBKDF2-SHA256.
func DeriveKeyFromPassword(password, salt string, iterations int) (string, error) {
	if len(password) < 8 {
		return "", fmt.Errorf("password must be at least 8 characters")
	}
	if len(salt) < 16 {
		return "", fmt.Errorf("salt must be at least 16 characters")
	}
	if iterations == 0 {
		iterations = 600000
	}
	key := pbkdf2.Key([]byte(password), []byte(salt), iterations, 32, sha256.New)
	return hex.EncodeToString(key), nil
}

func hkdfDerive(master, salt, info []byte) ([]byte, error) {
	h := hkdf.New(sha256.New, master, salt, info)
	key := make([]byte, 32)
	if _, err := io.ReadFull(h, key); err != nil {
		return nil, err
	}
	return key, nil
}

func sortedJSON(v interface{}) ([]byte, error) {
	data, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	// Re-marshal with sorted keys
	var m map[string]interface{}
	if err := json.Unmarshal(data, &m); err != nil {
		return data, nil // not an object, return as-is
	}
	return marshalSorted(m)
}

func marshalSorted(m map[string]interface{}) ([]byte, error) {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var buf strings.Builder
	buf.WriteByte('{')
	for i, k := range keys {
		if i > 0 {
			buf.WriteByte(',')
		}
		kb, _ := json.Marshal(k)
		buf.Write(kb)
		buf.WriteByte(':')
		switch v := m[k].(type) {
		case map[string]interface{}:
			vb, _ := marshalSorted(v)
			buf.Write(vb)
		default:
			vb, _ := json.Marshal(v)
			buf.Write(vb)
		}
	}
	buf.WriteByte('}')
	return []byte(buf.String()), nil
}

// Encrypt encrypts plaintext through 9 layers of AES-256-GCM with HMAC envelope.
func Encrypt(plaintext, masterKeyHex string, aad map[string]string) (*Envelope, error) {
	if len(masterKeyHex) != 64 {
		return nil, fmt.Errorf("master key must be 64 hex characters")
	}
	master, err := hex.DecodeString(masterKeyHex)
	if err != nil {
		return nil, fmt.Errorf("invalid hex master key: %w", err)
	}

	aadJSON, _ := sortedJSON(aad)
	current := []byte(plaintext)
	layers := make([]Layer, 0, Rounds)

	for i := 1; i <= Rounds; i++ {
		salt := make([]byte, 16)
		rand.Read(salt)
		nonce := make([]byte, 12)
		rand.Read(nonce)

		info := []byte(fmt.Sprintf("dcp-adv9-layer-%d", i))
		layerAAD := append(aadJSON, []byte(fmt.Sprintf("|layer=%d", i))...)

		key, err := hkdfDerive(master, salt, info)
		if err != nil {
			return nil, fmt.Errorf("hkdf layer %d: %w", i, err)
		}

		block, err := aes.NewCipher(key)
		if err != nil {
			return nil, err
		}
		aesgcm, err := cipher.NewGCMWithNonceSize(block, 12)
		if err != nil {
			return nil, err
		}
		current = aesgcm.Seal(nil, nonce, current, layerAAD)

		layers = append(layers, Layer{
			Layer: i,
			Salt:  base64.StdEncoding.EncodeToString(salt),
			Nonce: base64.StdEncoding.EncodeToString(nonce),
		})
	}

	envelope := &Envelope{
		Version:    Version,
		Alg:        "AES-256-GCM",
		Rounds:     Rounds,
		Ciphertext: base64.StdEncoding.EncodeToString(current),
		Layers:     layers,
		AAD:        base64.StdEncoding.EncodeToString(aadJSON),
		CreatedAt:  time.Now().UTC().Format(time.RFC3339),
	}

	// HMAC
	hmacKey, err := hkdfDerive(master, []byte("dcp-hmac-salt"), []byte("dcp-hmac-v1"))
	if err != nil {
		return nil, err
	}
	envJSON, _ := sortedJSON(envelope)
	mac := hmac.New(sha256.New, hmacKey)
	mac.Write(envJSON)
	envelope.HMAC = base64.StdEncoding.EncodeToString(mac.Sum(nil))

	return envelope, nil
}

// Decrypt decrypts a DCP envelope through 9 layers.
func Decrypt(envelope *Envelope, masterKeyHex string, aad map[string]string) (string, error) {
	if envelope.Version != Version {
		return "", fmt.Errorf("unsupported version: %s", envelope.Version)
	}
	if envelope.Rounds != Rounds || len(envelope.Layers) != Rounds {
		return "", fmt.Errorf("expected %d rounds/layers", Rounds)
	}

	master, err := hex.DecodeString(masterKeyHex)
	if err != nil {
		return "", fmt.Errorf("invalid hex master key: %w", err)
	}

	// Verify HMAC first
	if envelope.HMAC != "" {
		hmacKey, err := hkdfDerive(master, []byte("dcp-hmac-salt"), []byte("dcp-hmac-v1"))
		if err != nil {
			return "", err
		}
		unsigned := *envelope
		unsigned.HMAC = ""
		unsignedJSON, _ := sortedJSON(&unsigned)
		mac := hmac.New(sha256.New, hmacKey)
		mac.Write(unsignedJSON)
		expected := mac.Sum(nil)
		actual, _ := base64.StdEncoding.DecodeString(envelope.HMAC)
		if !hmac.Equal(expected, actual) {
			return "", fmt.Errorf("HMAC verification failed — envelope tampered")
		}
	}

	aadJSON, _ := sortedJSON(aad)
	current, err := base64.StdEncoding.DecodeString(envelope.Ciphertext)
	if err != nil {
		return "", err
	}

	for i := Rounds; i >= 1; i-- {
		layer := envelope.Layers[i-1]
		salt, _ := base64.StdEncoding.DecodeString(layer.Salt)
		nonce, _ := base64.StdEncoding.DecodeString(layer.Nonce)
		info := []byte(fmt.Sprintf("dcp-adv9-layer-%d", i))
		layerAAD := append(aadJSON, []byte(fmt.Sprintf("|layer=%d", i))...)

		key, err := hkdfDerive(master, salt, info)
		if err != nil {
			return "", err
		}

		block, err := aes.NewCipher(key)
		if err != nil {
			return "", err
		}
		aesgcm, err := cipher.NewGCMWithNonceSize(block, 12)
		if err != nil {
			return "", err
		}
		current, err = aesgcm.Open(nil, nonce, current, layerAAD)
		if err != nil {
			return "", fmt.Errorf("decrypt layer %d failed: %w", i, err)
		}
	}

	return string(current), nil
}
