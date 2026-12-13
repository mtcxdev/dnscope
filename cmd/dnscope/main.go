package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"time"

	"github.com/mtcxdev/dnscope/internal/probe"
)

const version = "0.1.0-dev"

func usage(w io.Writer) {
	fmt.Fprintln(w, "DNScope — inspect DNS, TLS and mail configuration")
	fmt.Fprintln(w, "Optional support: https://github.com/sponsors/mtcxdev")
	fmt.Fprintln(w, "Usage: dnscope <lookup|inspect|compare|reverse|tls|mail> <domain-or-ip> [options]")
	fmt.Fprintln(w, "Options: --type A --resolver 1.1.1.1 --timeout 5s --selector default --port 443 --json")
	fmt.Fprintln(w, "Use --resolvers 1.1.1.1,8.8.8.8,9.9.9.9 for compare.")
}

func printReport(w io.Writer, report probe.Report, asJSON bool) error {
	if asJSON {
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		return enc.Encode(report)
	}
	fmt.Fprintf(w, "DNScope %s | %s | %s\n", version, report.Command, report.Target)
	for _, result := range report.DNS {
		fmt.Fprintf(w, "\n%s %s @ %s [%s]\n", result.Name, result.Type, result.Resolver, result.Status)
		for _, record := range result.Records {
			// Quote untrusted DNS strings to avoid terminal escape injection.
			fmt.Fprintf(w, "  %q\n", record)
		}
		if result.Error != "" {
			fmt.Fprintf(w, "  Error: %q\n", result.Error)
		}
	}
	if report.TLS != nil {
		t := report.TLS
		fmt.Fprintf(w, "\nTLS | %s\n", t.Address)
		fmt.Fprintf(w, "  Status: %s\n", t.Status)
		if t.Subject != "" {
			fmt.Fprintf(w, "  Subject: %q\n  Issuer: %q\n  Not before: %s\n  Expires: %s\n  Hostname matched: %t\n  Chain trusted: %t\n", t.Subject, t.Issuer, t.NotBefore, t.NotAfter, t.HostnameValid, t.Trusted)
		}
		if t.Error != "" {
			fmt.Fprintf(w, "  Error: %q\n", t.Error)
		}
	}
	for _, check := range report.Mail {
		fmt.Fprintf(w, "  %s: %s\n", check.Name, check.Status)
		if check.Detail != "" {
			fmt.Fprintf(w, "    %q\n", check.Detail)
		}
	}
	if report.Comparison != "" {
		fmt.Fprintf(w, "\nResolver comparison: %s\n", report.Comparison)
	}
	fmt.Fprintf(w, "\n%s\n", report.Summary)
	return nil
}

func run(args []string, out, errOut io.Writer) int {
	if len(args) == 1 && (args[0] == "--version" || args[0] == "version") {
		fmt.Fprintln(out, version)
		return 0
	}
	if len(args) == 0 || args[0] == "--help" || args[0] == "-h" {
		usage(out)
		if len(args) == 0 { return 2 }
		return 0
	}
	if len(args) == 2 && (args[1] == "--help" || args[1] == "-h") {
		usage(out)
		return 0
	}
	if len(args) < 2 {
		usage(errOut)
		return 2
	}
	command, target := args[0], args[1]
	switch command {
	case "lookup", "inspect", "compare", "reverse", "tls", "mail":
	default:
		fmt.Fprintln(errOut, "Unknown command")
		return 2
	}
	fs := flag.NewFlagSet(command, flag.ContinueOnError)
	fs.SetOutput(errOut)
	typ := fs.String("type", "", "DNS record type (default: all for lookup; A for compare)")
	resolver := fs.String("resolver", "", "DNS resolver IP or IP:port")
	resolvers := fs.String("resolvers", "1.1.1.1,8.8.8.8,9.9.9.9", "comma-separated resolver IPs")
	timeout := fs.Duration("timeout", 5*time.Second, "timeout per query or TLS connection")
	selector := fs.String("selector", "", "optional DKIM selector")
	port := fs.Int("port", 443, "TLS port")
	asJSON := fs.Bool("json", false, "JSON output")
	if err := fs.Parse(args[2:]); err != nil {
		if err == flag.ErrHelp { return 0 }
		return 2
	}
	if fs.NArg() != 0 || *timeout <= 0 || *timeout > 30*time.Second || *port < 1 || *port > 65535 {
		fmt.Fprintln(errOut, "Invalid arguments: timeout must be >0 and <=30s; port must be 1–65535")
		return 2
	}
	if command == "reverse" {
		if net.ParseIP(target) == nil { fmt.Fprintln(errOut, "Invalid IP address"); return 2 }
	} else {
		var err error
		target, err = probe.Domain(target)
		if err != nil { fmt.Fprintln(errOut, err); return 2 }
	}
	if *selector != "" && !probe.ValidSelector(*selector) {
		fmt.Fprintln(errOut, "Invalid DKIM selector")
		return 2
	}
	if *typ != "" {
		*typ = strings.ToUpper(*typ)
		if !probe.SupportedType(*typ) { fmt.Fprintln(errOut, "Unsupported DNS record type"); return 2 }
	}
	address, err := probe.Resolver(*resolver)
	if err != nil { fmt.Fprintln(errOut, err); return 2 }
	options := probe.Options{Resolver: address, Timeout: *timeout, Selector: *selector, Port: *port, Type: *typ}
	if command == "compare" {
		for _, entry := range strings.Split(*resolvers, ",") {
			if strings.TrimSpace(entry) == "" { fmt.Fprintln(errOut, "Empty resolver"); return 2 }
			a, err := probe.Resolver(entry)
			if err != nil { fmt.Fprintln(errOut, err); return 2 }
			options.Resolvers = append(options.Resolvers, a)
		}
		if len(options.Resolvers) < 2 || len(options.Resolvers) > 8 { fmt.Fprintln(errOut, "Specify 2–8 resolvers"); return 2 }
	}
	report := probe.Run(context.Background(), command, target, options)
	if err := printReport(out, report, *asJSON); err != nil { fmt.Fprintln(errOut, "Cannot write report"); return 2 }
	if report.Failed { return 1 }
	return 0
}

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }
