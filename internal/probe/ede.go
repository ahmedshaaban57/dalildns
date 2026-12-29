package probe

import (
	"fmt"
	"strings"
	"unicode"

	"github.com/miekg/dns"
)

// EDE is an Extended DNS Error (RFC 8914): the server's own reason for its reply.
type EDE struct {
	Code uint16 `json:"code"`
	Text string `json:"text,omitempty"` // free text from the server, shortened
}

func (e EDE) String() string {
	name := dns.ExtendedErrorCodeToString[e.Code]
	if name == "" {
		name = "unknown reason"
	}
	s := fmt.Sprintf("%s (EDE %d)", name, e.Code)
	if e.Text != "" {
		s += fmt.Sprintf(": %q", e.Text)
	}
	return s
}

// EDEText joins the reasons of a reply; "" when the server gave none.
func (r Result) EDEText() string {
	var out []string
	for _, e := range r.EDE {
		out = append(out, e.String())
	}
	return strings.Join(out, "; ")
}

// Filtered reports whether the server says itself that it withholds the name on
// purpose: Blocked (15), Censored (16) or Filtered (17).
func (r Result) Filtered() bool {
	for _, e := range r.EDE {
		if e.Code >= dns.ExtendedErrorCodeBlocked && e.Code <= dns.ExtendedErrorCodeFiltered {
			return true
		}
	}
	return false
}

// edeFrom reads the reasons in a reply. The text comes from the network, so it
// is cut and stripped of control characters.
func edeFrom(in *dns.Msg) []EDE {
	opt := in.IsEdns0()
	if opt == nil {
		return nil
	}
	var out []EDE
	for _, o := range opt.Option {
		e, ok := o.(*dns.EDNS0_EDE)
		if !ok || len(out) == 4 {
			continue
		}
		text := strings.Map(func(r rune) rune {
			if !unicode.IsPrint(r) {
				return -1
			}
			return r
		}, strings.ToValidUTF8(e.ExtraText, ""))
		if e.InfoCode == dns.ExtendedErrorCodeOther && text == "" {
			continue // "other error", as Unbound sends it, says nothing (REA F25)
		}
		if r := []rune(text); len(r) > 200 {
			text = string(r[:200])
		}
		out = append(out, EDE{Code: e.InfoCode, Text: text})
	}
	return out
}
