package curlparser

import (
	"encoding/base64"
	"net/http"
	"net/url"
	"testing"
)

func TestParseCommonRequest(t *testing.T) {
	got, err := Parse(`curl 'http://127.0.0.1:8080/path?q=x' -H 'Content-Type: application/json' -H 'X-Test: yes' -b 'a=1; b=2' -X POST -d '{"test":true}' -u 'alice:secret' -A 'agent/1'`)
	if err != nil {
		t.Fatal(err)
	}
	if got.Method != http.MethodPost || got.URL.Path != "/path" || got.URL.Query().Get("q") != "x" {
		t.Fatalf("request target/method not preserved: %#v %s", got.URL, got.Method)
	}
	if got.Header.Get("Content-Type") != "application/json" || got.Header.Get("X-Test") != "yes" || got.Header.Get("Cookie") != "a=1; b=2" || got.Header.Get("User-Agent") != "agent/1" {
		t.Fatalf("headers not preserved: %#v", got.Header)
	}
	if string(got.Body) != `{"test":true}` {
		t.Fatalf("body = %q", got.Body)
	}
	if got.Header.Get("Authorization") != "Basic "+base64.StdEncoding.EncodeToString([]byte("alice:secret")) {
		t.Fatalf("basic auth missing: %q", got.Header.Get("Authorization"))
	}
	a, _ := got.NewRequest()
	b, _ := got.NewRequest()
	a.Body.Close()
	data := make([]byte, len(got.Body))
	if _, err := b.Body.Read(data); err != nil {
		t.Fatal(err)
	}
	if string(data) != string(got.Body) {
		t.Fatalf("request body reader was shared: %q", data)
	}
}

func TestParseMultilineCurlCommand(t *testing.T) {
	commands := []string{
		"curl --request POST \\\n\t--url http://127.0.0.1:8090/echo \\\n\t--header 'Content-Type: application/json' \\\n\t--data-raw '{\"probe\":\"dashboard-e2e\"}'",
		"curl --request POST \\\r\n\t--url http://127.0.0.1:8090/echo \\\r\n\t--header 'Content-Type: application/json' \\\r\n\t--data-raw '{\"probe\":\"dashboard-e2e\"}'",
		"curl\n--request POST\n--url http://127.0.0.1:8090/echo\n--header 'Content-Type: application/json'\n--data-raw '{\"probe\":\"dashboard-e2e\"}'",
	}
	for _, command := range commands {
		got, err := Parse(command)
		if err != nil {
			t.Fatalf("Parse multiline command: %v", err)
		}
		if got.Method != http.MethodPost || got.URL.String() != "http://127.0.0.1:8090/echo" || string(got.Body) != `{"probe":"dashboard-e2e"}` {
			t.Fatalf("multiline request was not preserved: method=%q URL=%q body=%q", got.Method, got.URL, got.Body)
		}
	}
}

func TestParseQueryAndForm(t *testing.T) {
	got, err := Parse(`curl -G 'https://example.test/search?existing=1' --data-urlencode 'q=hello world'`)
	if err != nil {
		t.Fatal(err)
	}
	if got.Method != "GET" || got.Body != nil || got.URL.Query().Get("existing") != "1" || got.URL.Query().Get("q") != "hello world" {
		t.Fatalf("GET query not parsed: %#v %q", got.URL, got.Body)
	}
	form, err := Parse(`curl https://example.test/form -F 'name=alice' -F 'active=true'`)
	if err != nil {
		t.Fatal(err)
	}
	if form.Method != "POST" || form.Header.Get("Content-Type") == "" || len(form.Body) == 0 {
		t.Fatalf("form request incomplete: %#v", form)
	}
}
func TestProtocolTimeoutRedirectAndHeaders(t *testing.T) {
	got, err := Parse(`curl --http2 -L --max-redirs 4 --max-time 2.5 --connect-timeout 0.2 -H 'Host: virtual.test' https://example.test/a`)
	if err != nil {
		t.Fatal(err)
	}
	if got.Protocol != ProtocolHTTP2 || !got.FollowRedirects || got.MaxRedirects != 4 || got.Host != "virtual.test" || got.RequestTimeout.String() != "2.5s" || got.ConnectTimeout.String() != "200ms" {
		t.Fatalf("options lost: %#v", got)
	}
}
func TestUnsupportedAndMalformedCommandsFail(t *testing.T) {
	for _, cmd := range []string{`curl --proxy http://proxy.example http://example.test`, `curl --insecure https://example.test`, `curl -F file=@/etc/passwd https://example.test`, `curl -b cookies.txt http://example.test`, `curl --http2 http://example.test`, `curl -X 'BAD METHOD' http://example.test`, `curl http://example.test; touch /tmp/pwned`, `curl 'http://example.test`} {
		if _, err := Parse(cmd); err == nil {
			t.Errorf("Parse(%q) succeeded", cmd)
		}
	}
}
func TestParseURLRejectsNonHTTP(t *testing.T) {
	u, _ := url.Parse("file:///etc/passwd")
	if u.Host != "" {
		t.Fatal("test precondition")
	}
	if _, err := Parse(`curl file:///etc/passwd`); err == nil {
		t.Fatal("accepted a non-HTTP URL")
	}
}
