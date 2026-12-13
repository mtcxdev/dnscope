package probe

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/miekg/dns"
)

var RecordTypes = []string{"A", "AAAA", "CNAME", "MX", "NS", "TXT", "SOA", "CAA"}

type DNSResult struct {
	Name string `json:"name"`
	Type string `json:"type"`
	Resolver string `json:"resolver"`
	Status string `json:"status"`
	Records []string `json:"records"`
	Error string `json:"error,omitempty"`
}

func SupportedType(value string) bool {
	for _, t := range RecordTypes {
		if t == value { return true }
	}
	return value == "PTR"
}

func validLabel(label string) bool {
	if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' { return false }
	for _, r := range label {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-') { return false }
	}
	return true
}

func Domain(value string) (string, error) {
	value = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(value), "."))
	if len(value) == 0 || len(value) > 253 || net.ParseIP(value) != nil { return "", errors.New("Expected an ASCII domain name (use punycode for IDNs)") }
	for _, label := range strings.Split(value, ".") {
		if !validLabel(label) { return "", errors.New("Invalid domain name") }
	}
	return value, nil
}

func ValidSelector(value string) bool {
	if len(value) > 120 { return false }
	for _, label := range strings.Split(value, ".") {
		if !validLabel(label) { return false }
	}
	return true
}

func Resolver(value string) (string, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		cfg, err := dns.ClientConfigFromFile("/etc/resolv.conf")
		if err == nil && len(cfg.Servers) > 0 {
			return net.JoinHostPort(cfg.Servers[0], cfg.Port), nil
		}
		return "1.1.1.1:53", nil
	}
	if ip := net.ParseIP(value); ip != nil { return net.JoinHostPort(ip.String(), "53"), nil }
	host, port, err := net.SplitHostPort(value)
	if err != nil || net.ParseIP(host) == nil { return "", errors.New("Resolver must be an IP address or IP:port") }
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > 65535 { return "", errors.New("Invalid resolver port") }
	return net.JoinHostPort(host, port), nil
}

func query(ctx context.Context, name, typ, address string, timeout time.Duration) DNSResult {
	r := DNSResult{Name: name, Type: typ, Resolver: address, Status: "error", Records: []string{}}
	qtype, ok := dns.StringToType[typ]
	if !ok { r.Error = "Unsupported record type"; return r }
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	msg := new(dns.Msg)
	msg.SetQuestion(dns.Fqdn(name), qtype)
	msg.RecursionDesired = true
	msg.SetEdns0(1232, false)
	client := &dns.Client{Net: "udp", Timeout: timeout}
	reply, _, err := client.ExchangeContext(ctx, msg, address)
	if err == nil && reply.Truncated {
		client.Net = "tcp"
		reply, _, err = client.ExchangeContext(ctx, msg, address)
	}
	if err != nil { r.Error = err.Error(); return r }
	if reply.Rcode == dns.RcodeNameError { r.Status = "nxdomain"; return r }
	if reply.Rcode != dns.RcodeSuccess {
		r.Status = "dns_error"
		r.Error = fmt.Sprintf("DNS response code %d", reply.Rcode)
		return r
	}
	// Include CNAMEs in the answer when the requested record follows an alias.
	for _, rr := range reply.Answer {
		if rr.Header().Rrtype == qtype || rr.Header().Rrtype == dns.TypeCNAME {
			r.Records = append(r.Records, rr.String())
		}
	}
	sort.Strings(r.Records)
	r.Status = "no_data"
	for _, rr := range reply.Answer {
		if rr.Header().Rrtype == qtype { r.Status = "ok"; break }
	}
	return r
}

// Compare record content, not TTL values or DNS record ordering.
func normalized(records []string) []string {
	out := make([]string, 0, len(records))
	for _, raw := range records {
		rr, err := dns.NewRR(raw)
		if err == nil {
			rr.Header().Ttl = 0
			rr.Header().Name = strings.ToLower(rr.Header().Name)
			out = append(out, rr.String())
		} else { out = append(out, raw) }
	}
	sort.Strings(out)
	return out
}

func compare(results []DNSResult) string {
	if len(results) < 2 { return "insufficient responses" }
	for _, r := range results {
		if r.Status == "error" || r.Status == "dns_error" { return "incomplete (query errors)" }
	}
	first := results[0]
	want := normalized(first.Records)
	for _, r := range results[1:] {
		got := normalized(r.Records)
		if r.Status != first.Status || len(got) != len(want) { return "different responses" }
		for i := range got {
			if got[i] != want[i] { return "different responses" }
		}
	}
	return "matching responses"
}
