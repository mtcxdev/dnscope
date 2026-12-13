# DNScope

See beyond the domain. A lightweight CLI for DNS, TLS and mail record diagnostics.

**Status:** source implementation on main; registry or binary release not implied.

## Architecture

**Runtime:** Go network diagnostic CLI.

`cmd/dnscope` parses commands; `internal/probe/dns.go` sends DNS queries, `tls.go` inspects certificates, and `report.go` builds results. DNS uses UDP and TCP fallback; TLS uses the system resolver. No hosted backend.

## Capabilities

Inspect DNS records, compare resolvers, diagnose mail DNS, verify TLS certificate details and perform reverse lookups.

## Get started

```sh
git clone https://github.com/mtcxdev/dnscope.git
cd dnscope
go mod download
go build -o dnscope ./cmd/dnscope
./dnscope inspect example.com
```

## Build from source

Requires Go 1.23 or newer.

```sh
go mod tidy
go test ./...
go build -o dnscope ./cmd/dnscope
```

## Usage

```sh
dnscope inspect example.com
dnscope lookup example.com --type MX
dnscope lookup example.com --resolver 1.1.1.1
dnscope compare example.com --type A
dnscope compare example.com --resolvers 1.1.1.1,8.8.8.8
dnscope tls example.com --port 443
dnscope mail example.com --selector default
dnscope reverse 192.0.2.10
dnscope inspect example.com --json
```

Arguments follow the command and target. DNS queries use UDP with TCP fallback when truncated. Default record types: A, AAAA, CNAME, MX, NS, TXT, SOA, CAA; PTR is available through reverse or explicit lookup. Unless overridden, the first resolver in /etc/resolv.conf is used, with 1.1.1.1 as a fallback (including systems without that file). TLS uses system hostname resolution independently of the selected DNS resolver. Domain names must be ASCII; convert international names to punycode first.

Resolver comparison ignores TTL and answer order; different responses are observations, not proof of propagation issues. Missing records, NXDOMAIN, and query failures are distinguished. Mail checks detect records and some common anomalies, but do not validate SPF mechanisms, DKIM keys, DMARC policy syntax or deliverability. A DKIM selector is required to check DKIM. TLS connects for certificate inspection only, with explicit system-trust, time and hostname verification; it does not send application data. It does not perform revocation checks. All operations make network requests to selected resolvers or target servers; there is no hosted service.

Timeout is 5s per query/connection by default, configurable up to 30s. Exit codes: 0 completed without hard errors (warnings, absent record types, or differing resolver responses may still be present); 1 query/NXDOMAIN or TLS validation failure; 2 argument/output errors.

## Development

CI runs tests (including a local DNS fixture), race detection, vet and build. A manual workflow checks cross-platform compilation without retaining artifacts. The Go module checksum file must be generated and reviewed before release. Hosted race tests, vet and build have passed. Live TLS validation remains pending.

MIT licensed.

## Support development

This project is MIT licensed. All implemented functionality is available without a donation, paid tier or license check. If it helps you, consider [sponsoring mtcxdev on GitHub](https://github.com/sponsors/mtcxdev) to support maintenance, documentation and future improvements. Sponsorship is entirely optional.
