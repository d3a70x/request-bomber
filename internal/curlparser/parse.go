// Package curlparser converts a safe subset of curl command lines into native
// HTTP request templates. It never invokes a shell.
package curlparser

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"mime/multipart"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

type Protocol string

const (
	ProtocolAuto  Protocol = "auto"
	ProtocolHTTP1 Protocol = "http1"
	ProtocolHTTP2 Protocol = "http2"
)

// Template contains immutable data used to construct one independent request
// body reader per execution.
type Template struct {
	URL             *url.URL
	Method          string
	Header          http.Header
	Host            string
	Body            []byte
	RequestTimeout  time.Duration
	ConnectTimeout  time.Duration
	Protocol        Protocol
	FollowRedirects bool
	MaxRedirects    int
}

type formField struct{ name, value string }

func Parse(command string) (*Template, error) {
	args, err := lex(command)
	if err != nil {
		return nil, err
	}
	if len(args) == 0 {
		return nil, errors.New("empty curl command")
	}
	if args[0] == "curl" {
		args = args[1:]
	}
	if len(args) == 0 {
		return nil, errors.New("curl URL is required")
	}

	t := &Template{Method: http.MethodGet, Header: make(http.Header), RequestTimeout: 30 * time.Second, ConnectTimeout: 5 * time.Second, Protocol: ProtocolAuto, MaxRedirects: 10}
	var rawURL, basicAuth string
	var data []string
	var forms []formField
	getWithData, methodSet := false, false
	var formContentType string
	for i := 0; i < len(args); i++ {
		arg := args[i]
		value := func() (string, error) {
			if i+1 >= len(args) {
				return "", fmt.Errorf("option %s requires an argument", arg)
			}
			i++
			return args[i], nil
		}
		switch arg {
		case "--url":
			rawURL, err = value()
		case "-X", "--request":
			t.Method, err = value()
			methodSet = true
		case "-H", "--header":
			var h string
			h, err = value()
			if err == nil {
				err = addHeader(t, h)
			}
		case "-b", "--cookie":
			var c string
			c, err = value()
			if err == nil {
				if !strings.Contains(c, "=") {
					err = errors.New("cookie files are unsupported; pass cookie pairs such as name=value")
				} else {
					addHeaderValue(t.Header, "Cookie", c)
				}
			}
		case "-u", "--user":
			basicAuth, err = value()
		case "-d", "--data", "--data-raw", "--data-binary", "--data-ascii", "--data-urlencode":
			var d string
			d, err = value()
			if err == nil {
				if arg == "--data-urlencode" {
					d, err = encodeFormValue(d)
				}
				if err == nil {
					data = append(data, d)
				}
			}
		case "-F", "--form":
			var f string
			f, err = value()
			if err == nil {
				name, val, ok := strings.Cut(f, "=")
				if !ok || name == "" {
					err = fmt.Errorf("invalid form field %q", f)
				} else if strings.HasPrefix(val, "@") {
					err = errors.New("file uploads with -F name=@file are unsupported")
				} else {
					forms = append(forms, formField{name, val})
				}
			}
		case "-G", "--get":
			getWithData = true
		case "-A", "--user-agent":
			var v string
			v, err = value()
			if err == nil {
				t.Header.Set("User-Agent", v)
			}
		case "-e", "--referer":
			var v string
			v, err = value()
			if err == nil {
				t.Header.Set("Referer", v)
			}
		case "--max-time":
			var v string
			v, err = value()
			if err == nil {
				t.RequestTimeout, err = parseSeconds(v)
			}
		case "--connect-timeout":
			var v string
			v, err = value()
			if err == nil {
				t.ConnectTimeout, err = parseSeconds(v)
			}
		case "--max-redirs":
			var v string
			v, err = value()
			if err == nil {
				t.MaxRedirects, err = strconv.Atoi(v)
				if err == nil && (t.MaxRedirects < 0 || t.MaxRedirects > 50) {
					err = errors.New("--max-redirs must be between 0 and 50")
				}
			}
		case "--http1.1":
			if t.Protocol == ProtocolHTTP2 {
				err = errors.New("--http1.1 and --http2 cannot be combined")
			} else {
				t.Protocol = ProtocolHTTP1
			}
		case "--http2":
			if t.Protocol == ProtocolHTTP1 {
				err = errors.New("--http1.1 and --http2 cannot be combined")
			} else {
				t.Protocol = ProtocolHTTP2
			}
		case "--http2-prior-knowledge":
			err = errors.New("--http2-prior-knowledge (h2c) is unsupported; use --http2 for TLS ALPN")
		case "-L", "--location":
			t.FollowRedirects = true
		case "--compressed":
			t.Header.Set("Accept-Encoding", "gzip")
		case "--":
			if i+1 < len(args) && rawURL == "" {
				rawURL = args[i+1]
				i++
			}
			if i+1 < len(args) {
				err = errors.New("positional arguments after URL are unsupported")
			}
		default:
			if strings.HasPrefix(arg, "-") {
				err = fmt.Errorf("unsupported curl option %q", arg)
			} else if rawURL == "" {
				rawURL = arg
			} else {
				err = fmt.Errorf("unexpected positional argument %q", arg)
			}
		}
		if err != nil {
			return nil, err
		}
	}
	if rawURL == "" {
		return nil, errors.New("curl URL is required")
	}
	if !validToken(t.Method) {
		return nil, fmt.Errorf("invalid HTTP method %q", t.Method)
	}
	u, err := url.Parse(rawURL)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return nil, fmt.Errorf("URL must be an absolute http or https URL")
	}
	if t.Protocol == ProtocolHTTP2 && u.Scheme == "http" {
		return nil, errors.New("--http2 on cleartext HTTP (h2c) is unsupported; use an HTTPS URL")
	}
	if u.User != nil {
		if basicAuth == "" {
			basicAuth = u.User.String()
		}
		u.User = nil
	}
	t.URL = u
	if len(forms) > 0 && len(data) > 0 {
		return nil, errors.New("combining -F with --data options is unsupported")
	}
	if len(forms) > 0 {
		var body bytes.Buffer
		mw := multipart.NewWriter(&body)
		for _, f := range forms {
			if err := mw.WriteField(f.name, f.value); err != nil {
				return nil, err
			}
		}
		if err := mw.Close(); err != nil {
			return nil, err
		}
		t.Body, formContentType = body.Bytes(), mw.FormDataContentType()
	} else if len(data) > 0 {
		t.Body = []byte(strings.Join(data, "&"))
	}
	if getWithData {
		q := u.Query()
		for _, d := range data {
			parsed, e := url.ParseQuery(d)
			if e != nil {
				return nil, fmt.Errorf("invalid --get data: %w", e)
			}
			for k, vals := range parsed {
				for _, v := range vals {
					q.Add(k, v)
				}
			}
		}
		u.RawQuery = q.Encode()
		t.Body = nil
		if !methodSet {
			t.Method = http.MethodGet
		}
	} else if len(data) > 0 || len(forms) > 0 {
		if !methodSet {
			t.Method = http.MethodPost
		}
		if formContentType != "" {
			t.Header.Set("Content-Type", formContentType)
		} else if t.Header.Get("Content-Type") == "" {
			t.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
	}
	if basicAuth != "" && t.Header.Get("Authorization") == "" {
		user, pass, _ := strings.Cut(basicAuth, ":")
		t.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(user+":"+pass)))
	}
	if host := t.Header.Get("Host"); host != "" {
		t.Host = host
		t.Header.Del("Host")
	}
	if !methodSet && len(data) == 0 && len(forms) == 0 && getWithData {
		t.Method = http.MethodGet
	}
	return t, nil
}

func (t *Template) NewRequest() (*http.Request, error) {
	var body *bytes.Reader
	if t.Body != nil {
		body = bytes.NewReader(t.Body)
	}
	var r *http.Request
	var err error
	if body == nil {
		r, err = http.NewRequest(t.Method, t.URL.String(), nil)
	} else {
		r, err = http.NewRequest(t.Method, t.URL.String(), body)
	}
	if err != nil {
		return nil, err
	}
	r.Header = t.Header.Clone()
	r.Host = t.Host
	return r, nil
}

func addHeader(t *Template, line string) error {
	name, value, ok := strings.Cut(line, ":")
	if !ok || strings.TrimSpace(name) == "" {
		return fmt.Errorf("invalid header %q", line)
	}
	name = http.CanonicalHeaderKey(strings.TrimSpace(name))
	value = strings.TrimSpace(value)
	if !validToken(name) {
		return fmt.Errorf("invalid header name %q", name)
	}
	for i := 0; i < len(value); i++ {
		if value[i] == '\r' || value[i] == '\n' || (value[i] < 0x20 && value[i] != '\t') || value[i] == 0x7f {
			return fmt.Errorf("invalid control character in header %q", name)
		}
	}
	if name == "Host" {
		t.Host = value
		return nil
	}
	if name == "Content-Length" {
		return errors.New("manually setting Content-Length is unsupported")
	}
	addHeaderValue(t.Header, name, value)
	return nil
}
func validToken(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.ContainsRune("!#$%&'*+-.^_`|~", rune(c))) {
			return false
		}
	}
	return true
}
func addHeaderValue(h http.Header, name, value string) {
	if h.Get(name) == "" {
		h.Set(name, value)
	} else {
		h.Add(name, value)
	}
}
func parseSeconds(s string) (time.Duration, error) {
	f, err := strconv.ParseFloat(s, 64)
	if err != nil || f <= 0 || f > 3600 {
		return 0, fmt.Errorf("timeout %q must be between 0 and 3600 seconds", s)
	}
	return time.Duration(f * float64(time.Second)), nil
}
func encodeFormValue(s string) (string, error) {
	if k, v, ok := strings.Cut(s, "="); ok {
		return url.QueryEscape(k) + "=" + url.QueryEscape(v), nil
	}
	return url.QueryEscape(s), nil
}

// lex implements quote and backslash handling for the curl command subset.
func lex(s string) ([]string, error) {
	var out []string
	var b strings.Builder
	quote := rune(0)
	escaped, started := false, false
	skipLineFeed := false
	for _, r := range s {
		if skipLineFeed {
			skipLineFeed = false
			if r == '\n' {
				continue
			}
		}
		if escaped {
			escaped = false
			if r == '\n' || r == '\r' {
				// Match the usual shell line continuation in pasted cURL commands.
				// CRLF is accepted as one continued line as well.
				skipLineFeed = r == '\r'
				continue
			}
			b.WriteRune(r)
			started = true
			continue
		}
		if r == '\\' && quote != '\'' {
			escaped = true
			continue
		}
		if quote != 0 {
			if r == quote {
				quote = 0
			} else {
				b.WriteRune(r)
			}
			started = true
			continue
		}
		if r == '\'' || r == '"' {
			quote = r
			started = true
			continue
		}
		if r == ' ' || r == '\t' || r == '\n' || r == '\r' {
			if started {
				out = append(out, b.String())
				b.Reset()
				started = false
			}
			continue
		}
		b.WriteRune(r)
		started = true
	}
	if escaped {
		return nil, errors.New("command ends with an unfinished escape")
	}
	if quote != 0 {
		return nil, errors.New("command contains an unterminated quote")
	}
	if started {
		out = append(out, b.String())
	}
	return out, nil
}
