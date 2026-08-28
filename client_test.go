package mercusyssms

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

const testRSAModulus = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"

func TestNewSelectsModelDefaults(t *testing.T) {
	mb520, err := New(Config{BaseURL: "http://router.invalid", Password: "password"})
	if err != nil {
		t.Fatal(err)
	}
	if mb520.model != ModelMB5205G || mb520.username != defaultMB520Username {
		t.Fatalf("unexpected MB520 defaults: model=%q username=%q", mb520.model, mb520.username)
	}

	mb115, err := New(Config{BaseURL: "http://router.invalid", Model: ModelMB1154G, Password: "password"})
	if err != nil {
		t.Fatal(err)
	}
	if mb115.username != defaultMB115Username {
		t.Fatalf("unexpected MB115 username %q", mb115.username)
	}

	_, err = New(Config{BaseURL: "http://router.invalid", Model: Model("unknown"), Password: "password"})
	if err == nil || !strings.Contains(err.Error(), "unsupported router model") {
		t.Fatalf("unexpected unsupported-model error: %v", err)
	}
}

func TestLoginMB115Protocol(t *testing.T) {
	var client *Client
	var paths []string

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.URL.RequestURI())
		switch r.URL.Path {
		case "/cgi/getBusy":
			_, _ = w.Write([]byte(`{"isLogined":0,"isBusy":0,"ret":0}`))
		case "/cgi/getParm":
			_, _ = w.Write([]byte(`{"ee":"010001","nn":"` + testRSAModulus + `","seq":"42","ret":0}`))
		case "/cgi/login":
			if r.Method != http.MethodPost {
				t.Errorf("login method = %s, want POST", r.Method)
			}
			if got := r.URL.Query().Get("Action"); got != "1" {
				t.Errorf("Action = %q, want 1", got)
			}
			if got := r.URL.Query().Get("LoginStatus"); got != "0" {
				t.Errorf("LoginStatus = %q, want 0", got)
			}
			if r.URL.Query().Get("data") == "" || r.URL.Query().Get("sign") == "" {
				t.Error("login must provide encrypted data and signature")
			}
			body, err := io.ReadAll(r.Body)
			if err != nil {
				t.Error(err)
			}
			if len(body) != 0 {
				t.Errorf("login body = %q, want empty", body)
			}
			plain, err := client.decryptAES(r.URL.Query().Get("data"))
			if err != nil {
				t.Errorf("decrypt login data: %v", err)
			} else if got, want := string(plain), "admin\npassword"; got != want {
				t.Errorf("login plaintext = %q, want %q", got, want)
			}
			_, _ = w.Write([]byte(`{"ret":0}`))
		case "/":
			if r.Close {
				t.Error("MB115 token request must keep the HTTP connection alive")
			}
			_, _ = w.Write([]byte(`<script>var token="mb115-token";</script>`))
		default:
			t.Errorf("unexpected request %s", r.URL.RequestURI())
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	var err error
	client, err = New(Config{BaseURL: server.URL, Model: ModelMB1154G, Password: "password"})
	if err != nil {
		t.Fatal(err)
	}
	if err := client.Login(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !client.loggedIn || client.tokenID != "mb115-token" {
		t.Fatalf("MB115 login state = loggedIn:%v token:%q", client.loggedIn, client.tokenID)
	}

	wantPaths := []string{"/cgi/getBusy", "/cgi/getParm", "/cgi/login?Action=1&LoginStatus=0&data="}
	if len(paths) != 4 {
		t.Fatalf("request count = %d, want 4: %v", len(paths), paths)
	}
	for i, want := range wantPaths[:2] {
		if paths[i] != want {
			t.Errorf("request %d = %q, want %q", i, paths[i], want)
		}
	}
	if !strings.HasPrefix(paths[2], wantPaths[2]) || !strings.Contains(paths[2], "&sign=") {
		t.Errorf("login URI = %q, want encrypted query parameters", paths[2])
	}
	if paths[3] != "/" {
		t.Errorf("token page URI = %q, want /", paths[3])
	}
}

func TestMB115EncryptedRequestsUseCGIGDPRWithoutQuerySuffix(t *testing.T) {
	var client *Client
	loginComplete := false
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/cgi/getBusy":
			_, _ = w.Write([]byte(`{"isLogined":0,"isBusy":0,"ret":0}`))
		case "/cgi/getParm":
			_, _ = w.Write([]byte(`{"ee":"010001","nn":"` + testRSAModulus + `","seq":"42","ret":0}`))
		case "/cgi/login":
			loginComplete = true
			_, _ = w.Write([]byte(`{"ret":0}`))
		case "/cgi_gdpr":
			if !loginComplete {
				t.Error("encrypted request arrived before login")
			}
			if got, want := r.Header.Get("Content-Type"), "text/plain"; got != want {
				t.Errorf("Content-Type = %q, want %q", got, want)
			}
			body, err := io.ReadAll(r.Body)
			if err != nil {
				t.Error(err)
			}
			if !strings.HasPrefix(string(body), "sign=") || !strings.Contains(string(body), "\r\ndata=") {
				t.Errorf("MB115 encrypted body = %q, want CRLF-delimited sign and data", body)
			}
			if r.URL.RawQuery != "" {
				t.Errorf("MB115 cgi_gdpr query = %q, want empty", r.URL.RawQuery)
			}
			if got := r.Header.Get("TokenID"); got != "mb115-token" {
				t.Errorf("TokenID = %q, want mb115-token", got)
			}
			response, err := client.encryptAES([]byte(`{"success":true}`))
			if err != nil {
				t.Error(err)
			}
			_, _ = w.Write([]byte(response))
		case "/":
			_, _ = w.Write([]byte(`<script>var token="mb115-token";</script>`))
		default:
			t.Errorf("unexpected request %s", r.URL.RequestURI())
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	var err error
	client, err = New(Config{BaseURL: server.URL, Model: ModelMB1154G, Password: "password"})
	if err != nil {
		t.Fatal(err)
	}
	if err := client.Login(context.Background()); err != nil {
		t.Fatal(err)
	}
	plain, err := client.encryptedRequest(context.Background(), map[string]string{"operation": "go"}, false)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := string(plain), `{"success":true}`; got != want {
		t.Errorf("response = %s, want %s", got, want)
	}
}

func TestMB115LoginRefusesExistingSessionByDefault(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/cgi/getBusy" {
			t.Errorf("unexpected request %s", r.URL.RequestURI())
		}
		_, _ = w.Write([]byte(`{"isLogined":1,"isBusy":0,"ret":0}`))
	}))
	defer server.Close()

	client, err := New(Config{BaseURL: server.URL, Model: ModelMB1154G, Password: "password"})
	if err != nil {
		t.Fatal(err)
	}
	err = client.Login(context.Background())
	if !errors.Is(err, ErrSessionActive) {
		t.Fatalf("Login error = %v, want ErrSessionActive", err)
	}
}

func TestMB115ForceLoginSkipsAvailabilityCheck(t *testing.T) {
	var client *Client
	var paths []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.URL.Path)
		switch r.URL.Path {
		case "/cgi/getBusy":
			t.Error("ForceLogin must not call getBusy")
		case "/cgi/getParm":
			_, _ = w.Write([]byte(`{"ee":"010001","nn":"` + testRSAModulus + `","seq":"42","ret":0}`))
		case "/cgi/login":
			_, _ = w.Write([]byte(`{"ret":0}`))
		case "/":
			_, _ = w.Write([]byte(`<script>var token="mb115-token";</script>`))
		default:
			t.Errorf("unexpected request %s", r.URL.RequestURI())
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	var err error
	client, err = New(Config{
		BaseURL:    server.URL,
		Model:      ModelMB1154G,
		Password:   "password",
		ForceLogin: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := client.Login(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got, want := strings.Join(paths, ","), "/cgi/getParm,/cgi/login,/"; got != want {
		t.Errorf("request paths = %q, want %q", got, want)
	}
}

func TestMB115RetriesTransientGetParmFailure(t *testing.T) {
	var getParmCalls int
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/cgi/getParm":
			getParmCalls++
			if getParmCalls == 1 {
				http.Error(w, "temporary router error", http.StatusInternalServerError)
				return
			}
			_, _ = w.Write([]byte(`{"ee":"010001","nn":"` + testRSAModulus + `","seq":"42","ret":0}`))
		case "/cgi/login":
			_, _ = w.Write([]byte(`{"ret":0}`))
		case "/":
			_, _ = w.Write([]byte(`<script>var token="mb115-token";</script>`))
		default:
			t.Errorf("unexpected request %s", r.URL.RequestURI())
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	client, err := New(Config{
		BaseURL:    server.URL,
		Model:      ModelMB1154G,
		Password:   "password",
		ForceLogin: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := client.Login(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got, want := getParmCalls, 2; got != want {
		t.Errorf("getParm calls = %d, want %d", got, want)
	}
}

func TestLoginMB520KeepsLegacyEndpoints(t *testing.T) {
	var client *Client
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/cgi/getGDPRParm":
			_, _ = w.Write([]byte(`var nn="` + testRSAModulus + `";var ee="010001";var seq="42";`))
		case "/cgi_gdpr":
			if got := r.URL.RawQuery; got != "9" {
				t.Errorf("MB520 cgi_gdpr query = %q, want 9", got)
			}
			response, err := client.encryptAES([]byte("$.ret=0"))
			if err != nil {
				t.Error(err)
			}
			_, _ = w.Write([]byte(response))
		case "/":
			_, _ = w.Write([]byte(`<script>var token="mb520-token";</script>`))
		default:
			t.Errorf("unexpected request %s", r.URL.RequestURI())
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	var err error
	client, err = New(Config{BaseURL: server.URL, Password: "password"})
	if err != nil {
		t.Fatal(err)
	}
	if err := client.Login(context.Background()); err != nil {
		t.Fatal(err)
	}
	if client.tokenID != "mb520-token" {
		t.Errorf("TokenID = %q, want mb520-token", client.tokenID)
	}
}

func TestReadMB115WireResponseAcceptsHeaderlessChunks(t *testing.T) {
	req, err := http.NewRequest(http.MethodPost, "http://router.invalid/cgi_gdpr", http.NoBody)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := readMB115WireResponse(bufio.NewReader(strings.NewReader("c\r\nhello world!\r\n0\r\n\r\n")), req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := string(body), "hello world!"; got != want {
		t.Fatalf("body = %q, want %q", got, want)
	}
}

func TestReadMB115WireResponseAcceptsNormalHTTP(t *testing.T) {
	req, err := http.NewRequest(http.MethodPost, "http://router.invalid/cgi_gdpr", http.NoBody)
	if err != nil {
		t.Fatal(err)
	}
	wire := "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
	resp, err := readMB115WireResponse(bufio.NewReader(strings.NewReader(wire)), req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := string(body), "ok"; got != want {
		t.Fatalf("body = %q, want %q", got, want)
	}
}

func TestListSMSMB115StopsAfterEmptyInbox(t *testing.T) {
	var client *Client
	cgiCalls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/cgi/getParm":
			_, _ = w.Write([]byte(`{"ee":"010001","nn":"` + testRSAModulus + `","seq":"42","ret":0}`))
		case "/cgi/login":
			_, _ = w.Write([]byte(`{"ret":0}`))
		case "/":
			_, _ = w.Write([]byte(`<script>var token="mb115-token";</script>`))
		case "/cgi_gdpr":
			cgiCalls++
			body, err := io.ReadAll(r.Body)
			if err != nil {
				t.Error(err)
			}
			data := string(body)
			data = strings.TrimPrefix(data, "sign=")
			separator := strings.Index(data, "\r\ndata=")
			if separator < 0 {
				t.Errorf("invalid encrypted body %q", body)
				return
			}
			data = strings.TrimSuffix(data[separator+len("\r\ndata="):], "\r\n")
			plain, err := client.decryptAES(data)
			if err != nil {
				t.Errorf("decrypt action payload: %v", err)
			}
			want := "2&5\r\n" +
				"[LTE_SMS_RECVMSGBOX#" + stackValue + "#" + stackValue + "]0,1\r\nPageNumber=1\r\n" +
				"[LTE_SMS_RECVMSGENTRY#" + stackValue + "#" + stackValue + "]1,5\r\nindex\r\nfrom\r\ncontent\r\nreceivedTime\r\nunread\r\n"
			if got := string(plain); got != want {
				t.Errorf("action payload = %q, want %q", got, want)
			}
			response, err := client.encryptAES([]byte("$.ret=0;\r\n"))
			if err != nil {
				t.Error(err)
			}
			_, _ = w.Write([]byte(response))
		default:
			t.Errorf("unexpected request %s", r.URL.RequestURI())
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	var err error
	client, err = New(Config{
		BaseURL:    server.URL,
		Model:      ModelMB1154G,
		Password:   "password",
		ForceLogin: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	messages, err := client.ListSMS(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(messages) != 0 {
		t.Fatalf("messages = %v, want empty inbox", messages)
	}
	if got, want := cgiCalls, 1; got != want {
		t.Fatalf("encrypted request count = %d, want %d", got, want)
	}
}

func TestMB115SMSOperationsKeepMB520PublicContract(t *testing.T) {
	var client *Client
	cgiCalls := 0
	wantRequests := []string{
		"2\r\n" +
			"[LTE_SMS_SENDNEWMSG#" + stackValue + "#" + stackValue + "]0,3\r\nindex=1\r\nto=+351900000000\r\ntextContent=hello\r\n",
		"2&5\r\n" +
			"[LTE_SMS_SENDMSGBOX#" + stackValue + "#" + stackValue + "]0,1\r\nPageNumber=1\r\n" +
			"[LTE_SMS_SENDMSGENTRY#" + stackValue + "#" + stackValue + "]1,4\r\nindex\r\nto\r\ncontent\r\nsendTime\r\n",
		"2\r\n" +
			"[LTE_SMS_RECVMSGENTRY#9,0,0,0,0,0#" + stackValue + "]0,1\r\nunread=0\r\n",
		"4\r\n" +
			"[LTE_SMS_RECVMSGENTRY#9,0,0,0,0,0#" + stackValue + "]0,0\r\n\r\n",
		"4\r\n" +
			"[LTE_SMS_SENDMSGENTRY#2,0,0,0,0,0#" + stackValue + "]0,0\r\n\r\n",
	}
	responses := []string{
		"$.ret=0;\r\n",
		"[2,0,0,0,0,0]1\r\nindex=2\r\nto=+351911111111\r\ncontent=sent message\r\nsendTime=2026-08-28 14:00:00\r\n",
		"[error]0\r\n",
		"$.ret=0;\r\n",
		"$.ret=0;\r\n",
	}

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/cgi/getParm":
			_, _ = w.Write([]byte(`{"ee":"010001","nn":"` + testRSAModulus + `","seq":"42","ret":0}`))
		case "/cgi/login":
			_, _ = w.Write([]byte(`{"ret":0}`))
		case "/":
			_, _ = w.Write([]byte(`<script>var token="mb115-token";</script>`))
		case "/cgi_gdpr":
			body, err := io.ReadAll(r.Body)
			if err != nil {
				t.Error(err)
				return
			}
			data := strings.TrimPrefix(string(body), "sign=")
			separator := strings.Index(data, "\r\ndata=")
			if separator < 0 {
				t.Errorf("invalid encrypted body %q", body)
				return
			}
			plain, err := client.decryptAES(strings.TrimSuffix(data[separator+len("\r\ndata="):], "\r\n"))
			if err != nil {
				t.Errorf("decrypt action payload: %v", err)
				return
			}
			if cgiCalls >= len(wantRequests) {
				t.Errorf("unexpected encrypted request %q", plain)
				return
			}
			if got, want := string(plain), wantRequests[cgiCalls]; got != want {
				t.Errorf("request %d = %q, want %q", cgiCalls, got, want)
			}
			response, err := client.encryptAES([]byte(responses[cgiCalls]))
			if err != nil {
				t.Error(err)
				return
			}
			cgiCalls++
			_, _ = w.Write([]byte(response))
		default:
			t.Errorf("unexpected request %s", r.URL.RequestURI())
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	var err error
	client, err = New(Config{
		BaseURL:    server.URL,
		Model:      ModelMB1154G,
		Password:   "password",
		ForceLogin: true,
	})
	if err != nil {
		t.Fatal(err)
	}

	result, err := client.SendSMS(context.Background(), "+351900000000", "hello")
	if err != nil {
		t.Fatal(err)
	}
	if !result.Success || result.Recipient != "+351900000000" || result.ErrorCode != 0 {
		t.Fatalf("unexpected send result: %+v", result)
	}

	sent, err := client.ListSentSMS(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if got, want := sent, []SentSMSMessage{{
		Index: "2", To: "+351911111111", Content: "sent message",
		SendTime: "2026-08-28 14:00:00", Stack: "2,0,0,0,0,0",
	}}; len(got) != 1 || got[0] != want[0] {
		t.Fatalf("sent messages = %+v, want %+v", got, want)
	}

	inboxMessage := SMSMessage{Stack: "9,0,0,0,0,0"}
	if err := client.MarkSMSRead(context.Background(), inboxMessage); err != nil {
		t.Fatal(err)
	}
	if err := client.DeleteSMS(context.Background(), inboxMessage); err != nil {
		t.Fatal(err)
	}
	if err := client.DeleteSentSMS(context.Background(), sent[0]); err != nil {
		t.Fatal(err)
	}
	if got, want := cgiCalls, len(wantRequests); got != want {
		t.Fatalf("encrypted request count = %d, want %d", got, want)
	}
}
