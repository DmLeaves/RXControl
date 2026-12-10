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

func geoTestResponse(status int, body string) *http.Response {
	return &http.Response{
		StatusCode: status,
		Header:     http.Header{"Location": {"https://example.com"}},
		Body:       io.NopCloser(strings.NewReader(body)),
	}
}

func TestNodeGeoMapsIPIPFields(t *testing.T) {
	address := netip.MustParseAddr("2606:4700:4700::1111")
	longName := strings.Repeat("网络", 61)
	client := &http.Client{Transport: nodeGeoTestTransport(func(req *http.Request) (*http.Response, error) {
		query := req.URL.Query()
		if req.Method != http.MethodGet || req.URL.Scheme != "https" || req.URL.Host != "ipip.la" ||
			req.URL.Path != "/" || len(query) != 1 || query.Get("ip") != address.String() ||
			req.Header.Get("Accept") != "text/html" || req.Header.Get("Authorization") != "" || req.Body != nil {
			t.Fatal("expected only the public IP in an HTTPS request to IPIP")
		}
		body := `<!doctype html><script>window.__IPINFO__ = {"ip":"2606:4700:4700:0:0:0:0:1111","country":" au ","asn":{"type":" ISP ","name":" Test   ISP "},"company":{"type":" Hosting ","name":"` + longName + `"}};</script>`
		return geoTestResponse(http.StatusOK, body), nil
	})}
	geo, err := queryNodeGeo(context.Background(), address, client)
	want := nodeGeo{CountryCode: "AU", ASNType: "isp", ASNName: "Test ISP", CompanyType: "hosting", CompanyName: strings.Repeat("网络", 60)}
	if err != nil || geo != want {
		t.Fatalf("got %+v, %v", geo, err)
	}
}

func TestNodeGeoPreservesPartialMetadataWithoutCountryFallback(t *testing.T) {
	calls := 0
	client := &http.Client{Transport: nodeGeoTestTransport(func(req *http.Request) (*http.Response, error) {
		calls++
		if req.URL.Host != "ipip.la" {
			t.Fatalf("unexpected country fallback to %s", req.URL.Host)
		}
		body := `<script>window.__IPINFO__={"ip":"1.1.1.1","country":"AU","asn":{"type":"isp"},"company":{"type":" Unverified ","name":"Example"}};</script>`
		return geoTestResponse(http.StatusOK, body), nil
	})}
	geo, err := queryNodeGeo(context.Background(), netip.MustParseAddr("1.1.1.1"), client)
	want := nodeGeo{CountryCode: "AU", ASNType: "isp", CompanyType: "unverified", CompanyName: "Example"}
	if !errors.Is(err, errNodeGeoIncomplete) || geo != want || calls != 1 {
		t.Fatalf("got %+v, %v, %d requests", geo, err, calls)
	}
}

func TestNodeGeoUsesIPQueryForCountryOnly(t *testing.T) {
	for _, tc := range []struct {
		name    string
		code    int
		payload string
	}{
		{"mismatched IP", http.StatusOK, `<script>window.__IPINFO__={"ip":"8.8.8.8","country":"US","asn":{"type":"isp"},"company":{"type":"isp"}};</script>`},
		{"invalid JSON", http.StatusOK, `<script>window.__IPINFO__={"ip":;</script>`},
		{"too large", http.StatusOK, strings.Repeat(" ", maxIPIPResponse+1)},
		{"redirect", http.StatusFound, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			client := &http.Client{
				CheckRedirect: nodeGeoHTTPClient.CheckRedirect,
				Transport: nodeGeoTestTransport(func(req *http.Request) (*http.Response, error) {
					calls++
					if calls == 1 {
						if req.URL.Host != "ipip.la" {
							t.Fatalf("first request went to %s", req.URL.Host)
						}
						return geoTestResponse(tc.code, tc.payload), nil
					}
					if req.URL.String() != "https://api.ipquery.io/1.1.1.1?format=json" || req.Header.Get("Accept") != "application/json" {
						t.Fatalf("unexpected country fallback %s", req.URL)
					}
					return geoTestResponse(http.StatusOK, `{"ip":"1.1.1.1","location":{"country_code":"jp"},"isp":{"isp":"Ignored"},"risk":{"is_datacenter":true}}`), nil
				}),
			}
			geo, err := queryNodeGeo(context.Background(), netip.MustParseAddr("1.1.1.1"), client)
			if err == nil || geo != (nodeGeo{CountryCode: "JP"}) || calls != 2 {
				t.Fatalf("got %+v, %v, %d requests", geo, err, calls)
			}
		})
	}
}

func TestNodeGeoFallbackMustMatchRequestedIP(t *testing.T) {
	client := &http.Client{Transport: nodeGeoTestTransport(func(req *http.Request) (*http.Response, error) {
		if req.URL.Host == "ipip.la" {
			return geoTestResponse(http.StatusServiceUnavailable, ""), nil
		}
		return geoTestResponse(http.StatusOK, `{"ip":"8.8.8.8","location":{"country_code":"US"}}`), nil
	})}
	geo, err := queryNodeGeo(context.Background(), netip.MustParseAddr("1.1.1.1"), client)
	if err == nil || geo != (nodeGeo{}) {
		t.Fatalf("got %+v, %v", geo, err)
	}
}

func TestNodeGeoCountryFallbackPreservesConfirmedTypes(t *testing.T) {
	client := &http.Client{Transport: nodeGeoTestTransport(func(req *http.Request) (*http.Response, error) {
		if req.URL.Host == "ipip.la" {
			return geoTestResponse(http.StatusOK, `<script>window.__IPINFO__={"ip":"1.1.1.1","asn":{"type":"hosting","name":"Example ASN"},"company":{"type":"isp"}};</script>`), nil
		}
		return geoTestResponse(http.StatusOK, `{"ip":"1.1.1.1","location":{"country_code":"AU"}}`), nil
	})}
	geo, err := queryNodeGeo(context.Background(), netip.MustParseAddr("1.1.1.1"), client)
	want := nodeGeo{CountryCode: "AU", ASNType: "hosting", ASNName: "Example ASN", CompanyType: "isp"}
	if err != nil || geo != want {
		t.Fatalf("got %+v, %v", geo, err)
	}
}

func TestNodeGeoHonorsRateLimit(t *testing.T) {
	for _, provider := range []string{"ipip.la", "api.ipquery.io"} {
		t.Run(provider, func(t *testing.T) {
			calls := 0
			client := &http.Client{Transport: nodeGeoTestTransport(func(req *http.Request) (*http.Response, error) {
				calls++
				if req.URL.Host == provider {
					return geoTestResponse(http.StatusTooManyRequests, ""), nil
				}
				return geoTestResponse(http.StatusServiceUnavailable, ""), nil
			})}
			geo, err := queryNodeGeo(context.Background(), netip.MustParseAddr("1.1.1.1"), client)
			wantCalls := 1
			if provider == "api.ipquery.io" {
				wantCalls = 2
			}
			if !errors.Is(err, errNodeGeoRateLimited) || geo != (nodeGeo{}) || calls != wantCalls {
				t.Fatalf("got %+v, %v, %d requests", geo, err, calls)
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
