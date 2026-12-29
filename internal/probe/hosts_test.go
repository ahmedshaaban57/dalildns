package probe

import (
	"fmt"
	"reflect"
	"strings"
	"testing"
)

func TestParseHosts(t *testing.T) {
	in := "\ufeff127.0.0.1 First.example\r\n" +
		"# 9.9.9.9 comment.example\r\n" +
		"\t10.0.0.5\tBank.Example shop.example # note\r\n" +
		"10.0.0.5 bank.example\r\n" + // repeated
		"10.0.0.6 bank.example\r\n" +
		"::1 bank.example\r\n" +
		"fe80::1%3 zone.example\r\n" +
		"::ffff:1.2.3.4 mapped.example\r\n" +
		"999.1.1.1 bad.example\r\n" +
		"bank.example 1.1.1.1\r\n" +
		"5.5.5.5\r\n" +
		"7.7.7.7 " + strings.Repeat("x", 200000) + " bank.example\r\n" +
		"8.8.8.8 last.example." // no line end
	got, err := ParseHosts(strings.NewReader(in), []string{"first.example", "comment.example", "bank.example", "SHOP.example.", "zone.example", "mapped.example", "bad.example", "last.example", "absent.example"})
	want := map[string][]string{"first.example.": {"127.0.0.1"}, "bank.example.": {"10.0.0.5", "10.0.0.6", "::1"}, "shop.example.": {"10.0.0.5"},
		"zone.example.": {"fe80::1"}, "mapped.example.": {"1.2.3.4"}, "last.example.": {"8.8.8.8"}}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, %v\nwant %v", got, err, want)
	}
}

// Block lists with hundreds of thousands of lines are common.
func BenchmarkParseHosts(b *testing.B) {
	var s strings.Builder
	for i := range 300000 {
		fmt.Fprintf(&s, "0.0.0.0 ads%d.example.com\n", i)
	}
	b.SetBytes(int64(s.Len()))
	b.ReportAllocs()
	for b.Loop() {
		if m, _ := ParseHosts(strings.NewReader(s.String()), []string{"ads299999.example.com"}); len(m) != 1 {
			b.Fatal(m)
		}
	}
}
