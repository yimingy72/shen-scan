package agent

import (
	"bytes"
	"runtime"
	"strings"
	"sync"
	"testing"
)

func TestStderrTailPreservesBoundedBytes(t *testing.T) {
	for _, tc := range []struct {
		name   string
		limit  int
		chunks []string
		want   string
	}{
		{"empty", 8, []string{""}, ""},
		{"trim", 8, []string{"  ok  "}, "ok"},
		{"exact", 8, []string{"12345678", ""}, "12345678"},
		{"overflow", 8, []string{"abc", "def", "ghi"}, "bcdefghi [truncated]"},
		{"large_write", 8, []string{"ignored", "0123456789"}, "23456789 [truncated]"},
		{"zero_limit", 0, []string{"ignored"}, " [truncated]"},
		{"byte_tail", 3, []string{"éé"}, string([]byte{0xa9, 0xc3, 0xa9}) + " [truncated]"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tail := &stderrTail{limit: tc.limit}
			for _, chunk := range tc.chunks {
				if n, err := tail.Write([]byte(chunk)); n != len(chunk) || err != nil {
					t.Fatalf("Write=%d,%v want=%d,nil", n, err, len(chunk))
				}
			}
			if got := tail.String(); got != tc.want || len(tail.data) > tc.limit {
				t.Fatalf("tail=%q want=%q bytes=%d limit=%d", got, tc.want, len(tail.data), tc.limit)
			}
		})
	}
	for _, stats := range []string{
		"scan_capture: received=5 dropped=0 if_dropped=0",
		"scan_capture: received=5 dropped=1 if_dropped=0",
		"scan_capture: received=5 dropped=0 if_dropped=1",
	} {
		got := readBoundedAndDrain(strings.NewReader(strings.Repeat("progress\n", 100)+stats+"\n"), 64)
		if !strings.Contains(got, stats) || !strings.HasSuffix(got, " [truncated]") {
			t.Fatal("final capture counters lost", got)
		}
		if (captureLossError(got) == nil) != strings.Contains(stats, "dropped=0 if_dropped=0") {
			t.Fatal("capture loss interpretation changed", got)
		}
	}
}

func TestStderrTailConcurrentReadWrite(t *testing.T) {
	tail := &stderrTail{limit: 64}
	tail.Write(bytes.Repeat([]byte("s"), 64))
	chunk := bytes.Repeat([]byte("x"), 97)
	small := []byte("xyz")
	final := []byte("\nscan_capture: received=5 dropped=0 if_dropped=0\n")
	start, done := make(chan struct{}), make(chan struct{})
	var group sync.WaitGroup
	group.Add(3)
	go func() {
		defer group.Done()
		defer close(done)
		<-start
		for i := 0; i < 4096; i++ {
			if n, err := tail.Write(chunk); n != len(chunk) || err != nil {
				t.Errorf("Write=%d,%v", n, err)
			}
			if n, err := tail.Write(small); n != len(small) || err != nil {
				t.Errorf("small Write=%d,%v", n, err)
			}
			runtime.Gosched()
		}
		tail.Write(final)
	}()
	for i := 0; i < 2; i++ {
		go func() {
			defer group.Done()
			<-start
			for {
				select {
				case <-done:
					return
				default:
					if text := tail.String(); len(strings.TrimSuffix(text, " [truncated]")) > tail.limit {
						t.Error("concurrent snapshot exceeded byte limit")
					}
					runtime.Gosched()
				}
			}
		}()
	}
	close(start)
	group.Wait()
	streamEnd := append(bytes.Repeat([]byte("x"), 64), small...)
	streamEnd = append(streamEnd, final...)
	want := strings.TrimSpace(string(streamEnd[len(streamEnd)-64:])) + " [truncated]"
	if got := tail.String(); got != want || captureLossError(got) != nil {
		t.Fatalf("final tail=%q want=%q", got, want)
	}
}
