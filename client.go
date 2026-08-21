package mercusyssms

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/cookiejar"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	defaultUsername = "user"
	stackValue      = "0,0,0,0,0,0"
)

// Config configures a Client.
type Config struct {
	// BaseURL is the router management URL, for example https://192.168.1.254.
	BaseURL string

	// Password is the local router management password.
	Password string

	// Username is the internal local-login username. When empty, New uses
	// "user", which is the value verified on the MB520-5G V1.
	Username string

	// InsecureSkipVerify disables TLS certificate verification. It is commonly
	// required by routers using a local self-signed certificate and should only
	// be enabled on a trusted network.
	InsecureSkipVerify bool

	// Timeout controls the HTTP client timeout. When zero, New uses 15 seconds.
	Timeout time.Duration
}

// Client communicates with a compatible Mercusys router internal web API.
//
// A Client is safe for concurrent use. Operations are serialized because the
// router protocol maintains per-session cryptographic state.
type Client struct {
	baseURL  string
	password string
	username string
	http     *http.Client

	nn  *big.Int
	ee  *big.Int
	seq int

	aesKey string
	aesIV  string
	hash   string

	tokenID  string
	loggedIn bool
	mu       sync.Mutex
}

// New creates a Client from cfg.
//
// The MB520-5G V1 normally uses a self-signed certificate, so
// Config.InsecureSkipVerify is commonly required on a trusted local network.
func New(cfg Config) (*Client, error) {
	if strings.TrimSpace(cfg.BaseURL) == "" {
		return nil, errors.New("mercusyssms: BaseURL is required")
	}
	if cfg.Password == "" {
		return nil, errors.New("mercusyssms: Password is required")
	}
	if cfg.Username == "" {
		cfg.Username = defaultUsername
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 15 * time.Second
	}

	jar, err := cookiejar.New(nil)
	if err != nil {
		return nil, err
	}
	transport := &http.Transport{
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: cfg.InsecureSkipVerify, //nolint:gosec // required for router self-signed cert when explicitly enabled
			NextProtos:         []string{"http/1.1"},
		},
		ForceAttemptHTTP2: false,
		DisableKeepAlives: true,
	}

	return &Client{
		baseURL:  strings.TrimRight(cfg.BaseURL, "/"),
		password: cfg.Password,
		username: cfg.Username,
		http:     &http.Client{Transport: transport, Jar: jar, Timeout: cfg.Timeout},
	}, nil
}

// Login establishes the encrypted router session and obtains the web UI
// TokenID. Most callers do not need to call Login explicitly because SMS
// operations authenticate automatically on first use.
func (c *Client) Login(ctx context.Context) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.loginLocked(ctx)
}

func (c *Client) loginLocked(ctx context.Context) error {
	if err := c.getGDPRParameters(ctx); err != nil {
		return fmt.Errorf("mercusyssms: get GDPR parameters: %w", err)
	}

	c.hash = md5Hex(c.username + c.password)
	key, err := randomASCII(16)
	if err != nil {
		return err
	}
	iv, err := randomASCII(16)
	if err != nil {
		return err
	}
	c.aesKey, c.aesIV = key, iv

	payload := map[string]any{
		"data": map[string]string{
			"UserName": base64.StdEncoding.EncodeToString([]byte(c.username)),
			"Passwd":   base64.StdEncoding.EncodeToString([]byte(c.password)),
			"Action":   "1",
			"stack":    stackValue,
			"pstack":   stackValue,
		},
		"operation": "cgi",
		"oid":       "/cgi/login",
	}

	plain, err := c.encryptedRequest(ctx, payload, true)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrAuthentication, err)
	}
	if !strings.Contains(string(plain), "$.ret=0") {
		return fmt.Errorf("%w: router response %q", ErrAuthentication, strings.TrimSpace(string(plain)))
	}
	if err := c.obtainTokenID(ctx); err != nil {
		return fmt.Errorf("mercusyssms: obtain TokenID: %w", err)
	}
	c.loggedIn = true
	return nil
}

func (c *Client) ensureLoginLocked(ctx context.Context) error {
	if c.loggedIn && c.tokenID != "" {
		return nil
	}
	return c.loginLocked(ctx)
}

func (c *Client) requestGDPRParameters(ctx context.Context) ([]byte, int, error) {
	req, err := http.NewRequestWithContext(
		ctx,
		http.MethodPost,
		c.baseURL+"/cgi/getGDPRParm",
		http.NoBody,
	)
	if err != nil {
		return nil, 0, err
	}

	req.Header.Set(
		"User-Agent",
		"Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:154.0) Gecko/20100101 Firefox/154.0",
	)
	req.Header.Set("Accept", "*/*")
	req.Header.Set("Accept-Language", "pt-PT,pt;q=0.9,en-US;q=0.8,en;q=0.7")
	req.Header.Set("Referer", c.baseURL+"/")
	req.Header.Set("Origin", c.baseURL)
	req.Header.Set("Sec-Fetch-Dest", "empty")
	req.Header.Set("Sec-Fetch-Mode", "cors")
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	req.Header.Set("Pragma", "no-cache")
	req.Header.Set("Cache-Control", "no-cache")

	resp, err := c.http.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, resp.StatusCode, err
	}

	return body, resp.StatusCode, nil
}

func (c *Client) getGDPRParameters(ctx context.Context) error {
	body, status, err := c.requestGDPRParameters(ctx)
	if err != nil {
		return err
	}

	if status == http.StatusNotAcceptable {
		timer := time.NewTimer(300 * time.Millisecond)
		defer timer.Stop()

		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-timer.C:
		}

		body, status, err = c.requestGDPRParameters(ctx)
		if err != nil {
			return err
		}
	}

	if status != http.StatusOK {
		return fmt.Errorf(
			"HTTP %d: %s",
			status,
			string(body),
		)
	}

	text := string(body)

	nnString, err := extractJSValue(text, "nn")
	if err != nil {
		return err
	}

	eeString, err := extractJSValue(text, "ee")
	if err != nil {
		return err
	}

	seqString, err := extractJSValue(text, "seq")
	if err != nil {
		return err
	}

	c.nn = new(big.Int)
	if _, ok := c.nn.SetString(nnString, 16); !ok {
		return errors.New("invalid RSA modulus")
	}

	c.ee = new(big.Int)
	if _, ok := c.ee.SetString(eeString, 16); !ok {
		return errors.New("invalid RSA exponent")
	}

	c.seq, err = strconv.Atoi(seqString)
	if err != nil {
		return fmt.Errorf("invalid seq: %w", err)
	}

	return nil
}

func (c *Client) encryptedRequest(ctx context.Context, payload any, login bool) ([]byte, error) {
	jsonData, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	plain := append(jsonData, '\r', '\n')
	encryptedData, err := c.encryptAES(plain)
	if err != nil {
		return nil, err
	}

	signPlain := fmt.Sprintf("h=%s&s=%d", c.hash, c.seq+len(encryptedData))
	if login {
		signPlain = fmt.Sprintf("key=%s&iv=%s&h=%s&s=%d", c.aesKey, c.aesIV, c.hash, c.seq+len(encryptedData))
	}
	sign, err := c.rsaEncryptRaw(signPlain)
	if err != nil {
		return nil, err
	}
	requestBody := fmt.Sprintf("sign=%s\r\ndata=%s\r\n", sign, encryptedData)

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+"/cgi_gdpr?9", strings.NewReader(requestBody))
	if err != nil {
		return nil, err
	}
	setEncryptedHeaders(req, c.baseURL)
	if c.tokenID != "" {
		req.Header.Set("TokenID", c.tokenID)
	}

	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d: %s", resp.StatusCode, string(body))
	}
	if len(body) == 0 {
		return body, nil
	}
	decrypted, err := c.decryptAES(string(body))
	if err != nil {
		return nil, fmt.Errorf("decrypt response: %w", err)
	}
	return decrypted, nil
}

func (c *Client) obtainTokenID(ctx context.Context) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+"/", nil)
	if err != nil {
		return err
	}
	setPageHeaders(req, c.baseURL)
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("GET / returned HTTP %d", resp.StatusCode)
	}
	re := regexp.MustCompile(`var\s+token\s*=\s*"([^"]+)"`)
	match := re.FindStringSubmatch(string(body))
	if len(match) != 2 {
		return errors.New("token not found in router page")
	}
	c.tokenID = match[1]
	return nil
}

func extractJSValue(text, name string) (string, error) {
	re := regexp.MustCompile(`var\s+` + regexp.QuoteMeta(name) + `\s*=\s*"([^"]+)"`)
	match := re.FindStringSubmatch(text)
	if len(match) != 2 {
		return "", fmt.Errorf("%s not found", name)
	}
	return match[1], nil
}

func setParameterHeaders(req *http.Request, baseURL string) {
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:154.0) Gecko/20100101 Firefox/154.0")
	req.Header.Set("Accept", "*/*")
	req.Header.Set("Accept-Language", "pt-PT,pt;q=0.9,en-US;q=0.8,en;q=0.7")
	req.Header.Set("Referer", baseURL+"/")
	req.Header.Set("Origin", baseURL)
	req.Header.Set("Sec-Fetch-Dest", "empty")
	req.Header.Set("Sec-Fetch-Mode", "cors")
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	req.Header.Set("Pragma", "no-cache")
	req.Header.Set("Cache-Control", "no-cache")
}

func setEncryptedHeaders(req *http.Request, baseURL string) {
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:154.0) Gecko/20100101 Firefox/154.0")
	req.Header.Set("Accept", "text/plain, */*; q=0.01")
	req.Header.Set("Accept-Language", "pt-PT,pt;q=0.9,en-US;q=0.8,en;q=0.7")
	req.Header.Set("Content-Type", "text/plain")
	req.Header.Set("X-Requested-With", "XMLHttpRequest")
	req.Header.Set("Origin", baseURL)
	req.Header.Set("Referer", baseURL+"/")
	req.Header.Set("Sec-Fetch-Dest", "empty")
	req.Header.Set("Sec-Fetch-Mode", "cors")
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	req.Header.Set("Pragma", "no-cache")
	req.Header.Set("Cache-Control", "no-cache")
	req.Header.Set("Connection", "close")
	req.Close = true
}

func setPageHeaders(req *http.Request, baseURL string) {
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:154.0) Gecko/20100101 Firefox/154.0")
	req.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
	req.Header.Set("Accept-Language", "pt-PT,pt;q=0.9,en-US;q=0.8,en;q=0.7")
	req.Header.Set("Referer", baseURL+"/")
	req.Header.Set("Cache-Control", "no-cache")
	req.Header.Set("Pragma", "no-cache")
	req.Header.Set("Connection", "close")
	req.Close = true
}
