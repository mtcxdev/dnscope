package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestInvalidArguments(t *testing.T) {
	for _, args := range [][]string{
		{}, {"unknown","example.com"}, {"reverse","not-ip"},
		{"lookup","https://example.com"}, {"lookup","example.com","--timeout","0s"},
		{"lookup","example.com","--type","BOGUS"}, {"lookup","example.com","--resolver","dns.example"},
		{"compare","example.com","--resolvers","1.1.1.1"}, {"tls","example.com","--port","65536"},
	} {
		var out, errs bytes.Buffer
		if code:=run(args,&out,&errs);code!=2 {t.Errorf("%v: exit %d",args,code)}
	}
}
func TestHelpAndVersion(t *testing.T) {
	var out, errs bytes.Buffer
	if run([]string{"--version"},&out,&errs)!=0||!strings.Contains(out.String(),"0.1.0"){t.Fatal("version")}
	out.Reset()
	if run([]string{"--help"},&out,&errs)!=0||!strings.Contains(out.String(),"Usage:"){t.Fatal("help")}
}
