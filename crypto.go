package mercusyssms

import (
	"crypto/aes"
	"crypto/md5"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"strings"
)

func (c *Client) encryptAES(plain []byte) (string, error) {
	block, err := aes.NewCipher([]byte(c.aesKey))
	if err != nil {
		return "", err
	}

	padded := pkcs7Pad(plain, aes.BlockSize)
	encrypted := make([]byte, len(padded))
	iv := []byte(c.aesIV)

	for offset := 0; offset < len(padded); offset += aes.BlockSize {
		blockData := make([]byte, aes.BlockSize)
		copy(blockData, padded[offset:offset+aes.BlockSize])
		for i := range blockData {
			blockData[i] ^= iv[i]
		}
		block.Encrypt(encrypted[offset:offset+aes.BlockSize], blockData)
		iv = encrypted[offset : offset+aes.BlockSize]
	}

	return base64.StdEncoding.EncodeToString(encrypted), nil
}

func (c *Client) decryptAES(encoded string) ([]byte, error) {
	ciphertext, err := base64.StdEncoding.DecodeString(strings.TrimSpace(encoded))
	if err != nil {
		return nil, err
	}
	if len(ciphertext)%aes.BlockSize != 0 {
		return nil, fmt.Errorf("invalid ciphertext length: %d", len(ciphertext))
	}

	block, err := aes.NewCipher([]byte(c.aesKey))
	if err != nil {
		return nil, err
	}

	plain := make([]byte, len(ciphertext))
	iv := []byte(c.aesIV)
	for offset := 0; offset < len(ciphertext); offset += aes.BlockSize {
		current := ciphertext[offset : offset+aes.BlockSize]
		tmp := make([]byte, aes.BlockSize)
		block.Decrypt(tmp, current)
		for i := 0; i < aes.BlockSize; i++ {
			plain[offset+i] = tmp[i] ^ iv[i]
		}
		iv = current
	}

	if len(plain) == 0 {
		return plain, nil
	}
	padding := int(plain[len(plain)-1])
	if padding < 1 || padding > aes.BlockSize || padding > len(plain) {
		return nil, errors.New("invalid PKCS#7 padding")
	}
	for _, b := range plain[len(plain)-padding:] {
		if int(b) != padding {
			return nil, errors.New("invalid PKCS#7 padding")
		}
	}
	return plain[:len(plain)-padding], nil
}

func (c *Client) rsaEncryptRaw(text string) (string, error) {
	if c.nn == nil || c.ee == nil {
		return "", errors.New("RSA key not initialized")
	}

	const blockSize = 64 // MB520 V1 uses a 512-bit RSA public key.
	data := []byte(text)
	var result strings.Builder

	for len(data) > 0 {
		n := blockSize
		if len(data) < n {
			n = len(data)
		}
		block := make([]byte, blockSize)
		copy(block, data[:n])
		m := new(big.Int).SetBytes(block)
		if m.Cmp(c.nn) >= 0 {
			return "", errors.New("RSA plaintext block >= modulus")
		}
		encrypted := new(big.Int).Exp(m, c.ee, c.nn)
		result.WriteString(fmt.Sprintf("%0128x", encrypted))
		data = data[n:]
	}
	return result.String(), nil
}

func pkcs7Pad(data []byte, blockSize int) []byte {
	padding := blockSize - len(data)%blockSize
	result := make([]byte, len(data)+padding)
	copy(result, data)
	for i := len(data); i < len(result); i++ {
		result[i] = byte(padding)
	}
	return result
}

func md5Hex(value string) string {
	sum := md5.Sum([]byte(value))
	return hex.EncodeToString(sum[:])
}

func randomASCII(length int) (string, error) {
	const alphabet = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
	result := make([]byte, length)
	random := make([]byte, length)
	if _, err := rand.Read(random); err != nil {
		return "", err
	}
	for i := range result {
		result[i] = alphabet[int(random[i])%len(alphabet)]
	}
	return string(result), nil
}
