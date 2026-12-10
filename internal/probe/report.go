package probe

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
)

type Options struct {
	Resolver string
	Resolvers []string
	Timeout time.Duration
	Selector string
	Port int
	Type string
}

type MailCheck struct {
	Name string `json:"name"`
	Status string `json:"status"`
	Detail string `json:"detail,omitempty"`
}

type Report struct {
	Command string `json:"command"`
	Target string `json:"target"`
	DNS []DNSResult `json:"dns,omitempty"`
	TLS *TLSResult `json:"tls,omitempty"`
	Mail []MailCheck `json:"mail,omitempty"`
	Comparison string `json:"comparison,omitempty"`
	Failed bool `json:"failed"`
	Summary string `json:"summary"`
}

type question struct { name, typ, address string }

func batch(ctx context.Context, jobs []question, timeout time.Duration) []DNSResult {
	results := make([]DNSResult, len(jobs))
	var wg sync.WaitGroup
	for i, job := range jobs {
		wg.Add(1)
		go func(i int, job question) {
			defer wg.Done()
			results[i] = query(ctx, job.name, job.typ, job.address, timeout)
		}(i, job)
	}
	wg.Wait()
	return results
}

func recordCheck(name string, result DNSResult, prefix string) MailCheck {
	c := MailCheck{Name: name, Status: "missing"}
	if result.Status == "error" || result.Status == "dns_error" {
		c.Status = "unknown"
		c.Detail = result.Error
		return c
	}
	count := 0
	for _, text := range result.Records {
		rr, err := dns.NewRR(text)
		if err != nil { continue }
		switch r := rr.(type) {
		case *dns.MX:
			if name == "MX" {
				if r.Mx == "." && r.Preference == 0 { c.Status = "null_mx"; c.Detail = "Domain explicitly does not accept email"; return c }
				count++
			}
		case *dns.TXT:
			if prefix != "" && strings.HasPrefix(strings.ToLower(strings.TrimSpace(strings.Join(r.Txt, ""))), prefix) { count++ }
		}
	}
	if count > 0 { c.Status = "found"; c.Detail = fmt.Sprintf("%d matching record(s)", count) }
	if count > 1 && (name == "SPF" || name == "DMARC" || name == "DKIM") { c.Status = "multiple" }
	return c
}

func mail(ctx context.Context, target string, opts Options) ([]DNSResult, []MailCheck) {
	jobs := []question{{target, "MX", opts.Resolver}, {target, "TXT", opts.Resolver}, {"_dmarc."+target, "TXT", opts.Resolver}}
	if opts.Selector != "" {
		jobs = append(jobs, question{opts.Selector+"._domainkey."+target, "TXT", opts.Resolver})
	}
	results := batch(ctx, jobs, opts.Timeout)
	checks := []MailCheck{recordCheck("MX", results[0], ""), recordCheck("SPF", results[1], "v=spf1"), recordCheck("DMARC", results[2], "v=dmarc1")}
	if opts.Selector != "" {
		// DKIM v= tag is optional, so detect either the version tag or a p= tag.
		c := recordCheck("DKIM", results[3], "v=dkim1")
		if c.Status == "missing" {
			for _, raw := range results[3].Records {
				rr, err := dns.NewRR(raw)
				if err != nil { continue }
				if txt, ok := rr.(*dns.TXT); ok {
					for _, tag := range strings.Split(strings.Join(txt.Txt, ""), ";") {
						if strings.HasPrefix(strings.TrimSpace(tag), "p=") { c.Status = "found"; c.Detail = "Public-key tag detected (not validated)"; break }
					}
				}
			}
		}
		checks = append(checks, c)
	} else { checks = append(checks, MailCheck{Name:"DKIM", Status:"not_checked", Detail:"Supply --selector to inspect a known selector"}) }
	return results, checks
}

func Run(ctx context.Context, command, target string, opts Options) Report {
	r := Report{Command:command, Target:target}
	switch command {
	case "lookup", "inspect":
		types := RecordTypes
		if opts.Type != "" { types = []string{opts.Type} }
		jobs := make([]question, 0, len(types))
		for _, typ := range types { jobs = append(jobs, question{target, typ, opts.Resolver}) }
		if command == "inspect" {
			// Parallelize the DNS, mail and TLS groups without shared writes.
			var wg sync.WaitGroup
			var mailDNS []DNSResult
			var checks []MailCheck
			var tlsReport TLSResult
			wg.Add(2)
			go func(){ defer wg.Done(); mailDNS, checks = mail(ctx, target, opts) }()
			go func(){ defer wg.Done(); tlsReport = inspectTLS(ctx, target, opts.Port, opts.Timeout) }()
			r.DNS = batch(ctx, jobs, opts.Timeout)
			wg.Wait()
			r.DNS = append(r.DNS, mailDNS...)
			r.Mail = checks
			r.TLS = &tlsReport
		} else { r.DNS = batch(ctx, jobs, opts.Timeout) }
	case "compare":
		typ := opts.Type
		if typ == "" { typ = "A" }
		jobs := make([]question, 0, len(opts.Resolvers))
		for _, resolver := range opts.Resolvers { jobs = append(jobs, question{target, typ, resolver}) }
		r.DNS = batch(ctx, jobs, opts.Timeout)
		r.Comparison = compare(r.DNS)
	case "reverse":
		name, err := dns.ReverseAddr(target)
		if err != nil { r.Failed = true; r.Summary = "Invalid IP"; return r }
		r.DNS = []DNSResult{query(ctx, name, "PTR", opts.Resolver, opts.Timeout)}
	case "tls":
		result := inspectTLS(ctx, target, opts.Port, opts.Timeout)
		r.TLS = &result
	case "mail":
		r.DNS, r.Mail = mail(ctx, target, opts)
	}
	warnings := 0
	for _, result := range r.DNS {
		if result.Status == "error" || result.Status == "dns_error" || result.Status == "nxdomain" { r.Failed = true }
	}
	for _, check := range r.Mail {
		if check.Status == "missing" || check.Status == "multiple" || check.Status == "unknown" || check.Status == "null_mx" { warnings++ }
	}
	if r.TLS != nil && r.TLS.Status != "valid" { r.Failed = true }
	if r.TLS != nil && r.TLS.Status == "valid" && r.TLS.DaysRemaining <= 30 { warnings++ }
	r.Summary = fmt.Sprintf("Inspection complete; %d warning(s)", warnings)
	if r.Failed { r.Summary += "; one or more queries or TLS checks failed" }
	return r
}
