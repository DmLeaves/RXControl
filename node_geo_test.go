package main

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"strings"
	"testing"
)

type nodeGeoTestTransport func(*http.Request) (*http.Response, error)

func (f nodeGeoTestTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func TestNodeGeoMapsIPQueryFields(t *testing.T) {
	address := netip.MustParseAddr("2606:4700:4700::1111")
	client := &http.Client{Transport: nodeGeoTestTransport(func(req *http.Request) (*http.Response, error) {
		if req.Method != http.MethodGet || req.URL.String() != "https://api.ipquery.io/2606:4700:4700::1111?format=json" ||
			req.Header.Get("Accept") != "application/json" || req.Header.Get("Authorization") != "" || req.Body != nil {
			t.Fatal("expected only the public IP in an HTTPS request to IPQuery")
		}
		return &http.Response{
			StatusCode: http.StatusOK,
			Body: io.NopCloser(strings.NewReader(`{
				"ip":"2606:4700:4700:0:0:0:0:1111",
				"isp":{"isp":"Test ISP","asn":"AS13335","org":"Test Network"},
				"location":{"country":"Australia","country_code":"AU","state":"Queensland","city":"Brisbane","timezone":"Australia/Brisbane"},
				"risk":{"is_datacenter":true,"is_mobile":false}
			}`)),
		}, nil
	})}
	geo, err := queryNodeGeo(context.Background(), address, client)
	want := nodeGeo{
		ISP: "Test ISP", ASN: "AS13335", Organization: "Test Network",
		Country: "Australia", CountryCode: "AU", Region: "Queensland", City: "Brisbane",
		Timezone: "Australia/Brisbane", Datacenter: true,
	}
	if err != nil || geo != want {
		t.Fatalf("got %+v, %v", geo, err)
	}
}

func TestNodeGeoRejectsUnusableResponses(t *testing.T) {
	for _, tc := range []struct {
		name    string
		code    int
		payload string
	}{
		{"mismatched IP", http.StatusOK, `{"ip":"8.8.8.8"}`},
		{"invalid JSON", http.StatusOK, `{"ip":`},
		{"too large", http.StatusOK, `{"ip":"1.1.1.1"}` + strings.Repeat(" ", maxNodeGeoResponse)},
		{"rate limited", http.StatusTooManyRequests, ""},
		{"redirect", http.StatusFound, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			client := &http.Client{
				CheckRedirect: nodeGeoHTTPClient.CheckRedirect,
				Transport: nodeGeoTestTransport(func(*http.Request) (*http.Response, error) {
					calls++
					return &http.Response{
						StatusCode: tc.code,
						Header:     http.Header{"Location": {"https://example.com"}},
						Body:       io.NopCloser(strings.NewReader(tc.payload)),
					}, nil
				}),
			}
			_, err := queryNodeGeo(context.Background(), netip.MustParseAddr("1.1.1.1"), client)
			if err == nil || calls != 1 {
				t.Fatalf("expected error and one request, got %v and %d requests", err, calls)
			}
			if errors.Is(err, errNodeGeoRateLimited) != (tc.code == http.StatusTooManyRequests) {
				t.Fatalf("unexpected rate-limit classification: %v", err)
			}
		})
	}
}

func TestNodeGeoSkipsPrivateAndReservedAddresses(t *testing.T) {
	client := &http.Client{Transport: nodeGeoTestTransport(func(*http.Request) (*http.Response, error) {
		t.Fatal("must not send a private or reserved address")
		return nil, nil
	})}
	for _, literal := range []string{"10.0.0.1", "100.64.0.1", "::ffff:192.168.0.1", "64:ff9b::7f00:1"} {
		if _, err := queryNodeGeo(context.Background(), netip.MustParseAddr(literal), client); err == nil {
			t.Fatalf("accepted %s", literal)
		}
	}
}
