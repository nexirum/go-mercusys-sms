package mercusyssms

import (
	"bytes"
	"testing"
)

func TestPKCS7Pad(t *testing.T) {
	got := pkcs7Pad([]byte("123456789012345"), 16)
	if len(got) != 16 || got[15] != 1 {
		t.Fatalf("unexpected padding: %v", got)
	}
}

func TestAESRoundTrip(t *testing.T) {
	c := &Client{aesKey: "1234567890123456", aesIV: "6543210987654321"}
	plain := []byte(`{"hello":"world"}\r\n`)
	enc, err := c.encryptAES(plain)
	if err != nil {
		t.Fatal(err)
	}
	dec, err := c.decryptAES(enc)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(dec, plain) {
		t.Fatalf("roundtrip mismatch: %q", dec)
	}
}

func TestExtractJSValue(t *testing.T) {
	got, err := extractJSValue(`var ee="010001";`, "ee")
	if err != nil {
		t.Fatal(err)
	}
	if got != "010001" {
		t.Fatalf("got %q", got)
	}
}
