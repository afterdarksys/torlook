package tor

import (
	"bufio"
	"strings"
	"testing"
)

func TestReadReplyDataBlock(t *testing.T) {
	raw := "250+circuit-status=\r\n" +
		"7 BUILT $AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA~a PURPOSE=GENERAL\r\n" +
		"..not-a-terminator\r\n" +
		".\r\n" +
		"250 OK\r\n"
	rep, err := readReply(bufio.NewReader(strings.NewReader(raw)))
	if err != nil {
		t.Fatal(err)
	}
	if !rep.OK || rep.Text != "OK" {
		t.Fatalf("reply: %+v", rep)
	}
	body := rep.Data["circuit-status"]
	if !strings.Contains(body, "PURPOSE=GENERAL") || !strings.Contains(body, ".not-a-terminator") {
		t.Fatalf("body %q", body)
	}
	if strings.Contains(body, "..not-a-terminator") {
		t.Fatalf("dot was not unescaped: %q", body)
	}
}

func TestReadReplyMidAndError(t *testing.T) {
	rep, err := readReply(bufio.NewReader(strings.NewReader("250-version=0.4.8.10\r\n250 OK\r\n")))
	if err != nil {
		t.Fatal(err)
	}
	if rep.Data["version"] != "0.4.8.10" {
		t.Fatalf("version %q", rep.Data["version"])
	}
	rep, err = readReply(bufio.NewReader(strings.NewReader("552 No such key\r\n")))
	if err != nil {
		t.Fatal(err)
	}
	if rep.OK || rep.Code != 552 {
		t.Fatalf("expected 552, got %+v", rep)
	}
}

func TestReadReplyTooLarge(t *testing.T) {
	prev := maxReply
	maxReply = 40
	t.Cleanup(func() { maxReply = prev })
	raw := "250+circuit-status=\r\n" + strings.Repeat("x", 80) + "\r\n.\r\n250 OK\r\n"
	_, err := readReply(bufio.NewReader(strings.NewReader(raw)))
	if err == nil || !strings.Contains(err.Error(), "exceeded") {
		t.Fatalf("expected size error, got %v", err)
	}
}
