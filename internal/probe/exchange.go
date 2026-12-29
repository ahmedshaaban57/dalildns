package probe

import (
	"context"
	"encoding/binary"
	"fmt"
	"strings"
	"time"

	"github.com/miekg/dns"
)

// exchange sends m to addr and reads the reply, like dns.Client.Exchange,
// but keeps the raw bytes so the reply can be checked strictly before it is
// believed (hard-test bugs BUG-2..BUG-4): a reply must be a response (QR=1),
// must repeat the question that was asked, must contain every record its
// header announces, and must not carry bytes after the message. A reply that
// fails these checks is an error, never an answer.
func exchange(ctx context.Context, c *dns.Client, m *dns.Msg, addr string) (*dns.Msg, error) {
	co, err := c.DialContext(ctx, addr)
	if err != nil {
		return nil, err
	}
	return exchangeOn(ctx, co, c.Net == "" || strings.HasPrefix(c.Net, "udp"), c.Timeout, m, addr)
}

// exchangeOn asks m on an open connection, reads the reply and closes it.
func exchangeOn(ctx context.Context, co *dns.Conn, udp bool, timeout time.Duration, m *dns.Msg, addr string) (*dns.Msg, error) {
	defer co.Close()
	if opt := m.IsEdns0(); opt != nil && opt.UDPSize() >= dns.MinMsgSize {
		co.UDPSize = opt.UDPSize()
	}
	deadline := time.Now().Add(timeout)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	co.SetDeadline(deadline)
	if err := co.WriteMsg(m); err != nil {
		return nil, err
	}
	for {
		raw, err := co.ReadMsgHeader(nil)
		if err != nil {
			return nil, err
		}
		if len(raw) >= 2 && binary.BigEndian.Uint16(raw) != m.Id {
			if udp {
				// A late reply to an earlier try, or a spoof: ignore it
				// and keep waiting, as resolvers' stubs do.
				continue
			}
			return nil, dns.ErrId
		}
		in := new(dns.Msg)
		if err := in.Unpack(raw); err != nil {
			return nil, fmt.Errorf("unreadable reply from %s: %v", addr, err)
		}
		if err := checkReply(m, in, raw); err != nil {
			return nil, fmt.Errorf("bad reply from %s: %v", addr, err)
		}
		return in, nil
	}
}

// checkReply returns a plain-English reason when in is not a believable
// reply to q.
func checkReply(q, in *dns.Msg, raw []byte) error {
	if !in.Response {
		return fmt.Errorf("the QR bit is 0, so it is a query, not an answer")
	}
	if len(in.Question) == 0 && in.Rcode != dns.RcodeSuccess && in.Rcode != dns.RcodeNameError && len(in.Answer) == 0 {
		// Some servers leave the question out of REFUSED, FORMERR and
		// SERVFAIL replies; with no data in them that is harmless.
		_, err := wireEnd(raw)
		return err
	}
	if len(in.Question) != 1 {
		return fmt.Errorf("it carries %d questions instead of repeating the 1 that was asked", len(in.Question))
	}
	want, got := q.Question[0], in.Question[0]
	if !strings.EqualFold(want.Name, got.Name) || want.Qtype != got.Qtype || want.Qclass != got.Qclass {
		return fmt.Errorf("it answers a different question (%s %s instead of %s %s)",
			strings.TrimSuffix(got.Name, "."), dns.TypeToString[got.Qtype],
			strings.TrimSuffix(want.Name, "."), dns.TypeToString[want.Qtype])
	}
	end, err := wireEnd(raw)
	if err != nil {
		return err
	}
	if end != len(raw) {
		return fmt.Errorf("%d unexpected bytes follow the end of the message", len(raw)-end)
	}
	return nil
}

// wireEnd walks a DNS message using only the counts in its header and
// returns the offset where the message ends, or an error when a section
// holds fewer records than the header announces.
func wireEnd(b []byte) (int, error) {
	if len(b) < 12 {
		return 0, fmt.Errorf("it is only %d bytes long, shorter than a DNS header", len(b))
	}
	counts := [4]int{}
	for i := range counts {
		counts[i] = int(binary.BigEndian.Uint16(b[4+2*i:]))
	}
	off := 12
	skipName := func() error {
		for {
			if off >= len(b) {
				return errShort
			}
			l := int(b[off])
			switch {
			case l == 0:
				off++
				return nil
			case l&0xC0 == 0xC0:
				off += 2
				if off > len(b) {
					return errShort
				}
				return nil
			default:
				off += 1 + l
			}
		}
	}
	names := [4]string{"questions", "answers", "authority records", "additional records"}
	for sec, n := range counts {
		for i := 0; i < n; i++ {
			if err := skipName(); err != nil {
				return 0, fmt.Errorf("its header announces %d %s but only %d are present", n, names[sec], i)
			}
			fixed := 10 // type, class, ttl, rdlength
			if sec == 0 {
				fixed = 4 // type, class
			}
			if off+fixed > len(b) {
				return 0, fmt.Errorf("its header announces %d %s but only %d are present", n, names[sec], i)
			}
			if sec > 0 {
				off += fixed + int(binary.BigEndian.Uint16(b[off+8:]))
				if off > len(b) {
					return 0, fmt.Errorf("record %d of the %s runs past the end of the message", i+1, names[sec])
				}
			} else {
				off += fixed
			}
		}
	}
	return off, nil
}

var errShort = fmt.Errorf("short")
