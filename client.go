package mercusyssms

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httputil"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	defaultMB520Username = "user"
	defaultMB115Username = "admin"
	stackValue           = "0,0,0,0,0,0"
)

// Model identifies a Mercusys router web-API protocol.
type Model string

const (
	// ModelMB5205G selects the protocol verified on the MB520-5G V1. It is the
	// default when Config.Model is empty, preserving compatibility with earlier
	// versions of this package.
	ModelMB5205G Model = "MB520-5G"

	// ModelMB1154G selects the MB115-4G V1 protocol.
	ModelMB1154G Model = "MB115-4G"
)

// Config configures a Client.
type Config struct {
	// BaseURL is the router management URL, for example https://192.168.1.254.
	BaseURL string

	// Model selects the router protocol. When empty, New uses ModelMB5205G for
	// backwards compatibility. Set it explicitly when configuring a new client.
	Model Model

	// Password is the local router management password.
	Password string

	// Username is the internal local-login username. When empty, New uses
	// "user" for ModelMB5205G and "admin" for ModelMB1154G.
	Username string

	// ForceLogin allows ModelMB1154G to end another active web-management
	// session before logging in. It is false by default to avoid logging another
	// user out unexpectedly.
	ForceLogin bool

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
	baseURL    string
	password   string
	username   string
	model      Model
	forceLogin bool
	insecure   bool
	http       *http.Client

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
	if cfg.Model == "" {
		cfg.Model = ModelMB5205G
	}
	if cfg.Model != ModelMB5205G && cfg.Model != ModelMB1154G {
		return nil, fmt.Errorf("mercusyssms: unsupported router model %q", cfg.Model)
	}
	if cfg.Username == "" {
		if cfg.Model == ModelMB1154G {
			cfg.Username = defaultMB115Username
		} else {
			cfg.Username = defaultMB520Username
		}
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
		// The MB520 web server is most reliable with one connection per request,
		// while the MB115 expects persistent HTTP/1.1 connections for encrypted
		// CGI requests.
		DisableKeepAlives: cfg.Model == ModelMB5205G,
	}

	return &Client{
		baseURL:    strings.TrimRight(cfg.BaseURL, "/"),
		password:   cfg.Password,
		username:   cfg.Username,
		model:      cfg.Model,
		forceLogin: cfg.ForceLogin,
		insecure:   cfg.InsecureSkipVerify,
		http:       &http.Client{Transport: transport, Jar: jar, Timeout: cfg.Timeout},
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
	// A forced login deliberately lets the router decide whether to replace an
	// existing session. Some MB115 firmware revisions answer getBusy with HTTP
	// 500 while another management session is being released, so probing it
	// would otherwise defeat ForceLogin before the actual login is attempted.
	if c.model == ModelMB1154G && !c.forceLogin {
		if err := c.checkMB115LoginAvailability(ctx); err != nil {
			return err
		}
	}

	if err := c.getSecurityParameters(ctx); err != nil {
		return fmt.Errorf("mercusyssms: get security parameters: %w", err)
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

	if c.model == ModelMB1154G {
		err = c.loginMB115Locked(ctx)
	} else {
		err = c.loginMB520Locked(ctx)
	}
	if err != nil {
		return err
	}
	if err := c.obtainTokenID(ctx); err != nil {
		return fmt.Errorf("mercusyssms: obtain TokenID: %w", err)
	}
	c.loggedIn = true
	return nil
}

func (c *Client) loginMB520Locked(ctx context.Context) error {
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
	return nil
}

func (c *Client) loginMB115Locked(ctx context.Context) error {
	encryptedData, err := c.encryptAES([]byte(c.username + "\n" + c.password))
	if err != nil {
		return fmt.Errorf("%w: encrypt login data: %v", ErrAuthentication, err)
	}

	signPlain := fmt.Sprintf("key=%s&iv=%s&h=%s&s=%d", c.aesKey, c.aesIV, c.hash, c.seq+len(encryptedData))
	sign, err := c.rsaEncryptRaw(signPlain)
	if err != nil {
		return fmt.Errorf("%w: sign login request: %v", ErrAuthentication, err)
	}

	query := url.Values{
		"data":        []string{encryptedData},
		"sign":        []string{sign},
		"Action":      []string{"1"},
		"LoginStatus": []string{"0"},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+"/cgi/login?"+query.Encode(), http.NoBody)
	if err != nil {
		return fmt.Errorf("%w: create login request: %v", ErrAuthentication, err)
	}
	setParameterHeaders(req, c.baseURL)

	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("%w: submit login request: %v", ErrAuthentication, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return fmt.Errorf("%w: read login response: %v", ErrAuthentication, err)
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%w: HTTP %d: %s", ErrAuthentication, resp.StatusCode, string(body))
	}

	var result struct {
		Ret int `json:"ret"`
	}
	if err := json.Unmarshal(body, &result); err != nil {
		return fmt.Errorf("%w: decode login response: %v", ErrAuthentication, err)
	}
	if result.Ret != 0 {
		return fmt.Errorf("%w: router returned ret=%d", ErrAuthentication, result.Ret)
	}
	return nil
}

func (c *Client) ensureLoginLocked(ctx context.Context) error {
	if c.loggedIn && c.tokenID != "" {
		return nil
	}
	return c.loginLocked(ctx)
}

func (c *Client) requestSecurityParameters(ctx context.Context) ([]byte, int, error) {
	path := "/cgi/getGDPRParm"
	if c.model == ModelMB1154G {
		path = "/cgi/getParm"
	}
	req, err := http.NewRequestWithContext(
		ctx,
		http.MethodPost,
		c.baseURL+path,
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

func (c *Client) getSecurityParameters(ctx context.Context) error {
	maxAttempts := 2 // Preserve the existing retry for HTTP 406.
	if c.model == ModelMB1154G {
		// This firmware can briefly return 500 from getParm while it releases a
		// previous web-management session. It is before authentication, so a
		// retry is safe and does not transmit the password.
		maxAttempts = 3
	}

	var (
		body   []byte
		status int
		err    error
	)
	for attempt := 0; attempt < maxAttempts; attempt++ {
		body, status, err = c.requestSecurityParameters(ctx)
		if err != nil {
			return err
		}

		retryable := status == http.StatusNotAcceptable ||
			(c.model == ModelMB1154G && status == http.StatusInternalServerError)
		if !retryable || attempt == maxAttempts-1 {
			break
		}

		timer := time.NewTimer(300 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}

	if status != http.StatusOK {
		return fmt.Errorf(
			"HTTP %d: %s",
			status,
			string(body),
		)
	}

	var nnString, eeString, seqString string
	if c.model == ModelMB1154G {
		var parameters struct {
			NN  string `json:"nn"`
			EE  string `json:"ee"`
			Seq string `json:"seq"`
			Ret int    `json:"ret"`
		}
		if err := json.Unmarshal(body, &parameters); err != nil {
			return fmt.Errorf("decode JSON response: %w", err)
		}
		if parameters.Ret != 0 {
			return fmt.Errorf("router returned ret=%d", parameters.Ret)
		}
		nnString, eeString, seqString = parameters.NN, parameters.EE, parameters.Seq
	} else {
		text := string(body)
		var err error
		nnString, err = extractJSValue(text, "nn")
		if err != nil {
			return err
		}
		eeString, err = extractJSValue(text, "ee")
		if err != nil {
			return err
		}
		seqString, err = extractJSValue(text, "seq")
		if err != nil {
			return err
		}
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

func (c *Client) checkMB115LoginAvailability(ctx context.Context) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+"/cgi/getBusy", http.NoBody)
	if err != nil {
		return err
	}
	setParameterHeaders(req, c.baseURL)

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
		return fmt.Errorf("get busy: HTTP %d: %s", resp.StatusCode, string(body))
	}

	var state struct {
		IsLogined int `json:"isLogined"`
		IsBusy    int `json:"isBusy"`
		Ret       int `json:"ret"`
	}
	if err := json.Unmarshal(body, &state); err != nil {
		return fmt.Errorf("decode get busy response: %w", err)
	}
	if state.Ret != 0 {
		return fmt.Errorf("get busy returned ret=%d", state.Ret)
	}
	if state.IsBusy != 0 {
		return ErrRouterBusy
	}
	if state.IsLogined != 0 && !c.forceLogin {
		return ErrSessionActive
	}
	return nil
}

func (c *Client) encryptedRequest(ctx context.Context, payload any, login bool) ([]byte, error) {
	var plain []byte
	if actions, ok := payload.(mb115Actions); ok {
		plain = []byte(actions.encode())
	} else {
		jsonData, err := json.Marshal(payload)
		if err != nil {
			return nil, err
		}
		plain = append(jsonData, '\r', '\n')
	}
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
	// The GDPR CGI takes CRLF-delimited fields. This is shared by the legacy
	// MB520 JSON API and the MB115 action-list API.
	requestBody := fmt.Sprintf("sign=%s\r\ndata=%s\r\n", sign, encryptedData)

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+c.encryptedRequestPath(), strings.NewReader(requestBody))
	if err != nil {
		return nil, err
	}
	setEncryptedHeaders(req, c.baseURL, c.model)
	if c.tokenID != "" {
		req.Header.Set("TokenID", c.tokenID)
	}

	body, status, err := c.doEncryptedHTTP(ctx, req)
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d: %s", status, string(body))
	}
	if len(body) == 0 {
		return body, nil
	}
	decrypted, err := c.decryptAES(strings.TrimSpace(string(body)))
	if err != nil {
		return nil, fmt.Errorf("decrypt response: %w", err)
	}
	return decrypted, nil
}

func (c *Client) doEncryptedHTTP(ctx context.Context, req *http.Request) ([]byte, int, error) {
	if c.model == ModelMB1154G {
		return c.doMB115EncryptedHTTP(ctx, req)
	}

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

// doMB115EncryptedHTTP handles a firmware HTTP framing bug observed on the
// MB115-4G V1. Its encrypted CGI sometimes returns a valid chunked body without
// first sending an HTTP status line. Standard Go transports reject that reply
// before exposing the body, so this path reads the single request directly and
// accepts both normal HTTP/1.x responses and the headerless chunked variant.
func (c *Client) doMB115EncryptedHTTP(ctx context.Context, req *http.Request) ([]byte, int, error) {
	hostPort := req.URL.Host
	if _, _, err := net.SplitHostPort(hostPort); err != nil {
		port := "80"
		if req.URL.Scheme == "https" {
			port = "443"
		}
		hostPort = net.JoinHostPort(req.URL.Hostname(), port)
	}

	dialer := &net.Dialer{}
	rawConn, err := dialer.DialContext(ctx, "tcp", hostPort)
	if err != nil {
		return nil, 0, err
	}
	var conn net.Conn = rawConn
	defer conn.Close()

	switch req.URL.Scheme {
	case "http":
	case "https":
		tlsConn := tls.Client(rawConn, &tls.Config{
			ServerName:         req.URL.Hostname(),
			InsecureSkipVerify: c.insecure, //nolint:gosec // explicitly configured for a trusted local router
			NextProtos:         []string{"http/1.1"},
		})
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			return nil, 0, err
		}
		conn = tlsConn
	default:
		return nil, 0, fmt.Errorf("unsupported URL scheme %q", req.URL.Scheme)
	}

	deadline := time.Now().Add(c.http.Timeout)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}
	if err := conn.SetDeadline(deadline); err != nil {
		return nil, 0, err
	}

	if c.http.Jar != nil {
		for _, cookie := range c.http.Jar.Cookies(req.URL) {
			req.AddCookie(cookie)
		}
	}
	// A dedicated connection prevents an ambiguous, malformed response from
	// contaminating a later request. The chunk terminator still delimits the
	// response body even if this firmware ignores Connection: close.
	req.Close = true
	req.Header.Set("Connection", "close")
	if err := req.Write(conn); err != nil {
		return nil, 0, err
	}

	resp, err := readMB115WireResponse(bufio.NewReader(conn), req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, resp.StatusCode, err
	}
	if c.http.Jar != nil && len(resp.Cookies()) > 0 {
		c.http.Jar.SetCookies(req.URL, resp.Cookies())
	}
	return body, resp.StatusCode, nil
}

func readMB115WireResponse(reader *bufio.Reader, req *http.Request) (*http.Response, error) {
	prefix, err := reader.Peek(len("HTTP/"))
	if err != nil {
		return nil, err
	}
	if string(prefix) == "HTTP/" {
		return http.ReadResponse(reader, req)
	}

	return &http.Response{
		Status:        "200 OK",
		StatusCode:    http.StatusOK,
		Proto:         "HTTP/1.1",
		ProtoMajor:    1,
		ProtoMinor:    1,
		Header:        make(http.Header),
		Body:          io.NopCloser(httputil.NewChunkedReader(reader)),
		ContentLength: -1,
		Request:       req,
	}, nil
}

func (c *Client) encryptedRequestPath() string {
	if c.model == ModelMB1154G {
		return "/cgi_gdpr"
	}
	return "/cgi_gdpr?9"
}

func (c *Client) obtainTokenID(ctx context.Context) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+"/", nil)
	if err != nil {
		return err
	}
	setPageHeaders(req, c.baseURL, c.model)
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

func setEncryptedHeaders(req *http.Request, baseURL string, model Model) {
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
	if model == ModelMB5205G {
		req.Header.Set("Connection", "close")
		req.Close = true
	}
}

func setPageHeaders(req *http.Request, baseURL string, model Model) {
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:154.0) Gecko/20100101 Firefox/154.0")
	req.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
	req.Header.Set("Accept-Language", "pt-PT,pt;q=0.9,en-US;q=0.8,en;q=0.7")
	req.Header.Set("Referer", baseURL+"/")
	req.Header.Set("Cache-Control", "no-cache")
	req.Header.Set("Pragma", "no-cache")
	if model == ModelMB5205G {
		req.Header.Set("Connection", "close")
		req.Close = true
	}
}
