package probe

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func TestDomain(t *testing.T) {
	got, err := Domain(" Example.COM. ")
	if err != nil || got != "example.com" { t.Fatalf("got %q, %v", got, err) }
	for _, s := range []string{"", "https://example.com", "-example.com", "a..com", "127.0.0.1", "é.com", "a b.com"} {
		if _, err := Domain(s); err == nil { t.Errorf("accepted %q", s) }
	}
}
func TestSelector(t *testing.T) {
	if !ValidSelector("s1.mail") || ValidSelector("bad selector") || ValidSelector("_bad") { t.Fatal("selector validation failed") }
}
func TestResolver(t *testing.T) {
	for _, tc := range []struct{ input, want string }{{"1.1.1.1","1.1.1.1:53"},{"2001:db8::1","[2001:db8::1]:53"},{"127.0.0.1:5353","127.0.0.1:5353"}} {
		got, err := Resolver(tc.input)
		if err != nil || got != tc.want { t.Errorf("got %s, %v",got,err) }
	}
	for _, s := range []string{"dns.example.com","1.1.1.1:0","1.1.1.1:65536"} {
		if _, err := Resolver(s); err == nil { t.Errorf("accepted %q",s) }
	}
}
func TestCompareIgnoresTTLAndOrder(t *testing.T) {
	a := DNSResult{Status:"ok", Records:[]string{"example.com. 60 IN A 192.0.2.1","example.com. 90 IN A 192.0.2.2"}}
	b := DNSResult{Status:"ok", Records:[]string{"example.com. 300 IN A 192.0.2.2","example.com. 1 IN A 192.0.2.1"}}
	if compare([]DNSResult{a,b}) != "matching responses" { t.Fatal("TTL affected comparison") }
	b.Records[0]="example.com. 300 IN A 192.0.2.3"
	if compare([]DNSResult{a,b}) != "different responses" { t.Fatal("missed difference") }
	b.Status="error"
	if compare([]DNSResult{a,b}) != "incomplete (query errors)" { t.Fatal("missed query error") }
}
func TestMailChecks(t *testing.T) {
	r := DNSResult{Status:"ok", Records:[]string{"example.com. 60 IN TXT \"v=spf1 \" \"-all\""}}
	if recordCheck("SPF",r,"v=spf1").Status != "found" { t.Fatal("SPF not detected") }
	r.Records=append(r.Records, "example.com. 60 IN TXT \"v=spf1 ~all\"")
	if recordCheck("SPF",r,"v=spf1").Status != "multiple" { t.Fatal("multiple SPF not detected") }
	r.Records=[]string{"example.com. 60 IN MX 0 ."}
	if recordCheck("MX",r,"").Status != "null_mx" { t.Fatal("null MX not detected") }
	r.Status="error"
	if recordCheck("MX",r,"").Status != "unknown" { t.Fatal("error mistaken for missing") }
}
func TestLocalDNS(t *testing.T) {
	pc, err := net.ListenPacket("udp","127.0.0.1:0")
	if err != nil { t.Fatal(err) }
	handler := dns.HandlerFunc(func(w dns.ResponseWriter, req *dns.Msg){
		m:=new(dns.Msg);m.SetReply(req)
		switch req.Question[0].Name {
		case "missing.example.": m.Rcode=dns.RcodeNameError
		case "error.example.": m.Rcode=dns.RcodeServerFailure
		default:
			if req.Question[0].Qtype==dns.TypeA {
				rr,_:=dns.NewRR("example.com. 60 IN A 192.0.2.1")
				m.Answer=[]dns.RR{rr}
			}
		}
		_ = w.WriteMsg(m)
	})
	ready:=make(chan struct{})
	server:=&dns.Server{PacketConn:pc,Handler:handler,NotifyStartedFunc:func(){close(ready)}}
	go func(){ _=server.ActivateAndServe() }()
	t.Cleanup(func(){_ = server.Shutdown()})
	select {case <-ready:case <-time.After(time.Second):t.Fatal("server start timeout")}
	ctx:=context.Background()
	for _, tc:=range []struct{name,typ,status string}{{"example.com","A","ok"},{"example.com","AAAA","no_data"},{"missing.example","A","nxdomain"},{"error.example","A","dns_error"}} {
		r:=query(ctx,tc.name,tc.typ,pc.LocalAddr().String(),time.Second)
		if r.Status!=tc.status {t.Errorf("%s: %s (%s)",tc.name,r.Status,r.Error)}
		if tc.status=="ok" && (len(r.Records)!=1||!strings.Contains(r.Records[0],"192.0.2.1")) {t.Fatal("missing answer")}
	}
}

func TestLocalUntrustedTLS(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("Certificate inspection must not send application requests")
	}))
	defer server.Close()
	host, portString, err := net.SplitHostPort(server.Listener.Addr().String())
	if err != nil { t.Fatal(err) }
	port, err := strconv.Atoi(portString)
	if err != nil { t.Fatal(err) }
	result := inspectTLS(context.Background(), host, port, 3*time.Second)
	if result.Status != "invalid" || result.Trusted || result.NotAfter == "" {
		t.Fatalf("Expected an inspected but untrusted certificate: %+v", result)
	}
}
