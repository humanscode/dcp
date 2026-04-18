package dcp

import (
	"encoding/json"
	"testing"
)

func TestEncryptDecrypt(t *testing.T) {
	key := GenerateMasterKey()
	aad := map[string]string{"collection": "test"}

	envelope, err := Encrypt(`{"name":"John","ssn":"123-45-6789"}`, key, aad)
	if err != nil {
		t.Fatalf("encrypt: %v", err)
	}
	if envelope.Version != "dcp-v1" {
		t.Fatalf("version: %s", envelope.Version)
	}
	if len(envelope.Layers) != 9 {
		t.Fatalf("layers: %d", len(envelope.Layers))
	}
	if envelope.HMAC == "" {
		t.Fatal("no HMAC")
	}

	plain, err := Decrypt(envelope, key, aad)
	if err != nil {
		t.Fatalf("decrypt: %v", err)
	}

	var data map[string]string
	json.Unmarshal([]byte(plain), &data)
	if data["name"] != "John" || data["ssn"] != "123-45-6789" {
		t.Fatalf("wrong data: %s", plain)
	}
}

func TestTamperDetection(t *testing.T) {
	key := GenerateMasterKey()
	aad := map[string]string{"collection": "test"}
	envelope, _ := Encrypt("secret", key, aad)

	// Modify ciphertext
	tampered := *envelope
	ct := tampered.Ciphertext
	tampered.Ciphertext = ct[:len(ct)-4] + "XXXX"
	_, err := Decrypt(&tampered, key, aad)
	if err == nil {
		t.Fatal("accepted tampered ciphertext")
	}
}

func TestWrongKey(t *testing.T) {
	key := GenerateMasterKey()
	aad := map[string]string{"collection": "test"}
	envelope, _ := Encrypt("secret", key, aad)

	wrongKey := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	_, err := Decrypt(envelope, wrongKey, aad)
	if err == nil {
		t.Fatal("accepted wrong key")
	}
}

func TestPBKDF2(t *testing.T) {
	salt := GenerateSalt()
	key1, _ := DeriveKeyFromPassword("correct horse battery staple", salt, 1000)
	key2, _ := DeriveKeyFromPassword("correct horse battery staple", salt, 1000)
	if key1 != key2 {
		t.Fatal("determinism failed")
	}
	key3, _ := DeriveKeyFromPassword("wrong password!!", salt, 1000)
	if key1 == key3 {
		t.Fatal("different password same key")
	}
}
