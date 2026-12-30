package circuit

import (
	"testing"
)

func TestTryCompleteHTTPBody(t *testing.T) {
	raw := []byte("HTTP/1.0 200 OK\r\nContent-Length: 5\r\n\r\nhelloEXTRA")
	body, ok, err := tryCompleteHTTPBody(raw)
	if err != nil {
		t.Fatal(err)
	}
	if !ok {
		t.Fatal("expected complete")
	}
	if string(body) != "hello" {
		t.Fatalf("body=%q", body)
	}
	if _, ok, err := tryCompleteHTTPBody([]byte("HTTP/1.0 200 OK\r\nContent-Length: 5\r\n\r\nhel")); err != nil || ok {
		t.Fatal("incomplete should be false without error")
	}
	_, ok, err = tryCompleteHTTPBody([]byte("HTTP/1.0 503 Unavailable\r\nContent-Length: 4\r\n\r\nfail"))
	if err == nil {
		t.Fatal("non-200 with full body must error")
	}
	if ok {
		t.Fatal("non-200 must not complete successfully")
	}
}

func TestParseHTTPResponseBody(t *testing.T) {
	raw := []byte("HTTP/1.0 200 OK\r\nContent-Length: 4\r\n\r\nabcd")
	body, err := parseHTTPResponseBody(raw)
	if err != nil {
		t.Fatal(err)
	}
	if string(body) != "abcd" {
		t.Fatalf("%q", body)
	}
	_, err = parseHTTPResponseBody([]byte("HTTP/1.0 404 Not Found\r\n\r\n"))
	if err == nil {
		t.Fatal("404 must fail")
	}
}

func TestDirectoryResponseRequiresSuccessStatus(t *testing.T) {
	for _, line := range []string{"HTTP/1.0 503 expected 200", "HTTP/1.1 400 not 200", "bad 200 OK"} {
		raw := []byte(line + "\r\nContent-Length: 0\r\n\r\n")
		if _, ok, err := tryCompleteHTTPBody(raw); err == nil || ok {
			t.Fatalf("误判为成功 %q", line)
		}
		if _, err := parseHTTPResponseBody(raw); err == nil {
			t.Fatalf("流结束时误判为成功 %q", line)
		}
	}
}
