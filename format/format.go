package format

import (
	"bytes"
	"encoding/base64"
	"errors"
	"io"
	"strings"
	"time"

	"filippo.io/age"
	"gopkg.in/yaml.v3"
)

type SecretFile struct {
	Version    int               `yaml:"version"`
	Recipients []string          `yaml:"recipients"`
	Attributes map[string]string `yaml:"attributes,omitempty"`
	Created    time.Time         `yaml:"created"`
	Modified   time.Time         `yaml:"modified"`
	Payload    string            `yaml:"payload"`
}

func Encode(w io.Writer, sf *SecretFile) error {
	enc := yaml.NewEncoder(w)
	defer enc.Close()
	return enc.Encode(sf)
}

func Decode(r io.Reader) (*SecretFile, error) {
	var sf SecretFile
	if err := yaml.NewDecoder(r).Decode(&sf); err != nil {
		return nil, err
	}
	return &sf, nil
}

func Encrypt(plaintext []byte, recipients []string) (string, error) {
	return EncryptOptions{}.Encrypt(plaintext, recipients)
}

type EncryptOptions struct {
	AllowMixed bool
}

func (opts EncryptOptions) Encrypt(plaintext []byte, recipients []string) (string, error) {
	rcpts := make([]age.Recipient, len(recipients))
	var hybrids int
	for i, s := range recipients {
		var err error
		switch {
		case strings.HasPrefix(s, "age1pq1"):
			rcpts[i], err = age.ParseHybridRecipient(s)
			hybrids++
		case strings.HasPrefix(s, "age1"):
			rcpts[i], err = age.ParseX25519Recipient(s)
		default:
			return "", errors.New("expected an age public recipient key")
		}
		if err != nil {
			return "", err
		}
	}
	if hybrids > 0 && hybrids < len(rcpts) {
		if !opts.AllowMixed {
			return "", errors.New("classical and PQ recipients together are not PQ-secure; use --allow-mixed during migration")
		}
		for i, r := range rcpts {
			if _, ok := r.(*age.HybridRecipient); ok {
				// Hide age's postquantum label only for an explicitly mixed file
				rcpts[i] = struct{ age.Recipient }{r}
			}
		}
	}
	var buf bytes.Buffer
	w, err := age.Encrypt(&buf, rcpts...)
	if err != nil {
		return "", err
	}
	if _, err := w.Write(plaintext); err != nil {
		return "", err
	}
	if err := w.Close(); err != nil {
		return "", err
	}
	encoded := base64.StdEncoding.EncodeToString(buf.Bytes())
	var wrapped strings.Builder
	for i := 0; i < len(encoded); i += 76 {
		end := min(i+76, len(encoded))
		wrapped.WriteString(encoded[i:end])
		wrapped.WriteByte('\n')
	}
	return wrapped.String(), nil
}

func Decrypt(payload string, identities []age.Identity) ([]byte, error) {
	ciphertext, err := base64.StdEncoding.DecodeString(strings.ReplaceAll(payload, "\n", ""))
	if err != nil {
		return nil, err
	}
	r, err := age.Decrypt(bytes.NewReader(ciphertext), identities...)
	if err != nil {
		return nil, err
	}
	return io.ReadAll(r)
}
