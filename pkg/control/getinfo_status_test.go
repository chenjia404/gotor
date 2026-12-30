package control

import (
	"bufio"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

func TestInfoDocumentFraming(t *testing.T) {
	server, client := net.Pipe()
	defer client.Close()
	if err := client.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	c := &connection{conn: server, writer: bufio.NewWriterSize(server, 32)}
	// 混合换行、点开头和空行必须在缓冲区边界处保持控制协议语义。
	keys := []string{"ns/all", "md/all", "ns/all"}
	values := map[string]string{"ns/all": "r entry\r\n.\n\n.extension\ns Running\n", "md/all": ""}
	go func() {
		defer server.Close()
		c.writeInfo(keys, values, true)
	}()
	got, err := io.ReadAll(client)
	if err != nil {
		t.Fatal(err)
	}
	const doc = "250+ns/all=\r\nr entry\r\n..\r\n\r\n..extension\r\ns Running\r\n.\r\n"
	if string(got) != doc+"250-md/all=\r\n"+doc+"250 OK\r\n" {
		t.Fatalf("多行应答编码不符 %q", got)
	}
}

func TestLongName(t *testing.T) {
	fp := "AABBCCDDEEFF00112233445566778899AABBCCDD"
	got := LongName(fp, "moria1")
	want := "$AABBCCDDEEFF00112233445566778899AABBCCDD~moria1"
	if got != want {
		t.Fatalf("%s", got)
	}
	if LongName("hs-rendezvous", "x") != "" {
		t.Fatal("non-hex hop must not become LongName")
	}
	if LongName("$"+strings.ToLower(fp), "") != "$"+fp {
		t.Fatal("hex case")
	}
}

func TestFormatCircuitStatusLine(t *testing.T) {
	created := time.Date(2024, 1, 1, 12, 0, 0, 0, time.UTC)
	got := FormatCircuitStatusLine(7, "BUILT", "$AABBCCDDEEFF00112233445566778899AABBCCDD~g", "NEED_CAPACITY", "GENERAL", created)
	if !strings.HasPrefix(got, "7 BUILT $AABBCCDDEEFF00112233445566778899AABBCCDD~g BUILD_FLAGS=NEED_CAPACITY PURPOSE=GENERAL TIME_CREATED=2024-01-01T12:00:00.000000") {
		t.Fatalf("%s", got)
	}
}

func TestFormatStreamStatusLine(t *testing.T) {
	e := &StreamEvent{StreamID: 70001, Status: "SUCCEEDED", CircuitID: 5, Target: "example.org:443"}
	if e.Format() != "650 STREAM 70001 SUCCEEDED 5 example.org:443" || "650 STREAM "+FormatStreamStatusLine(e.StreamID, e.Status, e.CircuitID, e.Target, "", "") != e.Format() {
		t.Fatal("流事件和状态快照应保留完整控制编号")
	}
	got := FormatStreamStatusLine(15, "SUCCEEDED", 7, "example.com:80", "USER", "")
	if got != "15 SUCCEEDED 7 example.com:80 PURPOSE=USER" {
		t.Fatalf("%s", got)
	}
	got = FormatStreamStatusLine(2, "FAILED", 1, "example.com:443", "USER", "TIMEOUT")
	if got != "2 FAILED 1 example.com:443 REASON=TIMEOUT PURPOSE=USER" {
		t.Fatalf("%s", got)
	}
}

func TestGetInfoCircuitStatusPlusData(t *testing.T) {
	server, mock := setupTestServer(t)
	mock.circuitStatus = "1 BUILT $AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA~a,$BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB~b BUILD_FLAGS=NEED_CAPACITY PURPOSE=GENERAL TIME_CREATED=2024-01-01T12:00:00.000000\n2 BUILT $CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC~c BUILD_FLAGS=ONEHOP_TUNNEL,IS_INTERNAL PURPOSE=GENERAL TIME_CREATED=2024-01-01T12:00:01.000000"
	conn := connectToServer(t, server)
	reader := bufio.NewReader(conn)
	writer := bufio.NewWriter(conn)
	readResponse(t, reader)
	writer.WriteString("AUTHENTICATE\r\n")
	writer.Flush()
	readResponse(t, reader)
	writer.WriteString("GETINFO circuit-status\r\n")
	writer.Flush()
	header := readResponse(t, reader)
	if header != "250+circuit-status=" {
		t.Fatalf("header %s", header)
	}
	var body []string
	for {
		line := readResponse(t, reader)
		if line == "." {
			break
		}
		body = append(body, line)
	}
	if len(body) != 2 || !strings.HasPrefix(body[0], "1 BUILT ") || !strings.HasPrefix(body[1], "2 BUILT ") {
		t.Fatalf("%q", body)
	}
}

func TestGetInfoStreamStatusPlusData(t *testing.T) {
	server, mock := setupTestServer(t)
	mock.streamStatus = "15 SUCCEEDED 7 example.com:80 PURPOSE=USER\n16 SENTCONNECT 7 example.net:443 PURPOSE=USER"
	conn := connectToServer(t, server)
	reader := bufio.NewReader(conn)
	writer := bufio.NewWriter(conn)
	readResponse(t, reader)
	writer.WriteString("AUTHENTICATE\r\n")
	writer.Flush()
	readResponse(t, reader)
	writer.WriteString("GETINFO stream-status\r\n")
	writer.Flush()
	header := readResponse(t, reader)
	if header != "250+stream-status=" {
		t.Fatalf("header %s", header)
	}
	var body []string
	for {
		line := readResponse(t, reader)
		if line == "." {
			break
		}
		body = append(body, line)
	}
	if len(body) != 2 || body[0] != "15 SUCCEEDED 7 example.com:80 PURPOSE=USER" || body[1] != "16 SENTCONNECT 7 example.net:443 PURPOSE=USER" {
		t.Fatalf("%q", body)
	}
}

func TestGetInfoNSByID(t *testing.T) {
	server, mock := setupTestServer(t)
	fp := "AABBCCDDEEFF00112233445566778899AABBCCDD"
	mock.nsByID = map[string]string{
		fp: "r TestRelay AAAAAAAAAAAAAAAAAAAAAA 2038-01-01 00:00:00 192.0.2.1 9001 0\ns Fast Running Valid\nw Bandwidth=100",
	}
	conn := connectToServer(t, server)
	reader := bufio.NewReader(conn)
	writer := bufio.NewWriter(conn)
	readResponse(t, reader)
	writer.WriteString("AUTHENTICATE\r\n")
	writer.Flush()
	readResponse(t, reader)
	writer.WriteString("GETINFO ns/id/$" + fp + "\r\n")
	writer.Flush()
	header := readResponse(t, reader)
	if header != "250+ns/id/$"+fp+"=" {
		t.Fatalf("header %s", header)
	}
	var body []string
	for {
		line := readResponse(t, reader)
		if line == "." {
			break
		}
		body = append(body, line)
	}
	joined := strings.Join(body, "\n")
	if !strings.HasPrefix(joined, "r TestRelay ") || !strings.Contains(joined, "s Fast Running Valid") {
		t.Fatalf("%s", joined)
	}

	writer.WriteString("GETINFO ns/id/$FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF\r\n")
	writer.Flush()
	miss := readResponse(t, reader)
	if !strings.HasPrefix(miss, "551 ") {
		t.Fatalf("missing ns/id should be 551: %s", miss)
	}
}

func TestGetInfoDescByIDUnavailable(t *testing.T) {
	server, _ := setupTestServer(t)
	conn := connectToServer(t, server)
	reader := bufio.NewReader(conn)
	writer := bufio.NewWriter(conn)
	readResponse(t, reader)
	writer.WriteString("AUTHENTICATE\r\n")
	writer.Flush()
	readResponse(t, reader)
	writer.WriteString("GETINFO desc/id/$AABBCCDDEEFF00112233445566778899AABBCCDD\r\n")
	writer.Flush()
	got := readResponse(t, reader)
	if !strings.HasPrefix(got, "551 ") || !strings.Contains(got, "Descriptor is not available") {
		t.Fatalf("desc/id 无 server descriptor 应为 551: %s", got)
	}
}
