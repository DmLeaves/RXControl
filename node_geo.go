package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"time"
	"unicode"

	"github.com/DmLeaves/RXControl/internal/node"
)

type nodeGeo struct {
	CountryCode string `json:"countryCode"`
	ASNType     string `json:"asnType"`
	ASNName     string `json:"asnName"`
	CompanyType string `json:"companyType"`
	CompanyName string `json:"companyName"`
}

var (
	errNodeGeoRateLimited = errors.New("归属查询请求频率受限")
	errNodeGeoIncomplete  = errors.New("IPIP 未返回完整网络归属资料")

	ipipInfoAssignment = regexp.MustCompile(`\bwindow\.__IPINFO__\s*=\s*`)
)

const (
	maxIPIPResponse    = 512 * 1024
	maxIPQueryResponse = 64 * 1024
)

var nodeGeoHTTPClient = func() *http.Client {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	transport.MaxResponseHeaderBytes = maxIPQueryResponse
	return &http.Client{
		Transport: transport,
		Timeout:   5 * time.Second,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}()

func lookupNodeGeo(ctx context.Context, address netip.Addr) (nodeGeo, error) {
	return queryNodeGeo(ctx, address, nodeGeoHTTPClient)
}

func queryNodeGeo(ctx context.Context, address netip.Addr, client *http.Client) (nodeGeo, error) {
	if !node.IsPublicProbeAddress(address) {
		return nodeGeo{}, errors.New("只能查询公网 IP")
	}
	address = address.Unmap()
	geo, primaryErr := queryIPIP(ctx, address, client)
	if primaryErr == nil || geo.CountryCode != "" || errors.Is(primaryErr, errNodeGeoRateLimited) || ctx.Err() != nil {
		return geo, primaryErr
	}
	countryCode, err := queryIPQueryCountry(ctx, address, client)
	if err != nil {
		return geo, errors.Join(primaryErr, err)
	}
	geo.CountryCode = countryCode
	if normalizeISPType(geo.ASNType) == "" || normalizeISPType(geo.CompanyType) == "" {
		return geo, primaryErr
	}
	return geo, nil
}

func queryIPIP(ctx context.Context, address netip.Addr, client *http.Client) (nodeGeo, error) {
	// Read the JSON assignment from the public page without running its scripts.
	endpoint := url.URL{Scheme: "https", Host: "ipip.la", Path: "/", RawQuery: url.Values{"ip": {address.String()}}.Encode()}
	payload, err := fetchNodeGeo(ctx, client, endpoint, "text/html", maxIPIPResponse)
	if err != nil {
		return nodeGeo{}, err
	}
	match := ipipInfoAssignment.FindIndex(payload)
	if match == nil {
		return nodeGeo{}, errors.New("IPIP 页面缺少归属资料")
	}
	var result struct {
		IP      string `json:"ip"`
		Country string `json:"country"`
		ASN     struct {
			Type string `json:"type"`
			Name string `json:"name"`
		} `json:"asn"`
		Company struct {
			Type string `json:"type"`
			Name string `json:"name"`
		} `json:"company"`
	}
	script := payload[match[1]:]
	decoder := json.NewDecoder(bytes.NewReader(script))
	if err := decoder.Decode(&result); err != nil {
		return nodeGeo{}, fmt.Errorf("IPIP 页面归属资料格式无效: %w", err)
	}
	if rest := bytes.TrimSpace(script[decoder.InputOffset():]); len(rest) == 0 || rest[0] != ';' {
		return nodeGeo{}, errors.New("IPIP 页面归属资料未完整结束")
	}
	if !matchesGeoAddress(result.IP, address) {
		return nodeGeo{}, errors.New("IPIP 响应的 IP 与查询地址不符")
	}
	geo := nodeGeo{
		CountryCode: normalizeCountryCode(result.Country),
		ASNType:     strings.ToLower(cleanGeoField(result.ASN.Type)),
		ASNName:     cleanGeoField(result.ASN.Name),
		CompanyType: strings.ToLower(cleanGeoField(result.Company.Type)),
		CompanyName: cleanGeoField(result.Company.Name),
	}
	if geo.CountryCode == "" || normalizeISPType(geo.ASNType) == "" || normalizeISPType(geo.CompanyType) == "" {
		return geo, errNodeGeoIncomplete
	}
	return geo, nil
}

func cleanGeoField(value string) string {
	// Keep provider names readable when they contain tabs or line breaks.
	value = strings.Join(strings.FieldsFunc(value, func(r rune) bool {
		return unicode.IsSpace(r) || unicode.IsControl(r)
	}), " ")
	count := 0
	for offset := range value {
		if count == 120 {
			return strings.TrimSpace(value[:offset])
		}
		count++
	}
	return value
}

func queryIPQueryCountry(ctx context.Context, address netip.Addr, client *http.Client) (string, error) {
	// IPQuery accepts one IP address in the path. https://ipquery.io/developers/api/
	endpoint := url.URL{Scheme: "https", Host: "api.ipquery.io", Path: "/" + address.String(), RawQuery: "format=json"}
	payload, err := fetchNodeGeo(ctx, client, endpoint, "application/json", maxIPQueryResponse)
	if err != nil {
		return "", err
	}
	var result struct {
		IP       string `json:"ip"`
		Location struct {
			CountryCode string `json:"country_code"`
		} `json:"location"`
	}
	if err := json.Unmarshal(payload, &result); err != nil {
		return "", fmt.Errorf("IPQuery 响应格式无效: %w", err)
	}
	if !matchesGeoAddress(result.IP, address) {
		return "", errors.New("IPQuery 响应的 IP 与查询地址不符")
	}
	code := normalizeCountryCode(result.Location.CountryCode)
	if code == "" {
		return "", errors.New("IPQuery 未返回有效的国家代码")
	}
	return code, nil
}

func matchesGeoAddress(value string, expected netip.Addr) bool {
	address, err := netip.ParseAddr(value)
	return err == nil && address.Zone() == "" && address.Unmap() == expected
}

func fetchNodeGeo(ctx context.Context, client *http.Client, endpoint url.URL, accept string, limit int64) ([]byte, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint.String(), nil)
	if err != nil {
		return nil, err
	}
	request.Header.Set("Accept", accept)
	response, err := client.Do(request)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if response.StatusCode == http.StatusTooManyRequests {
		return nil, errNodeGeoRateLimited
	}
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s 返回 HTTP %d", endpoint.Host, response.StatusCode)
	}
	payload, err := io.ReadAll(io.LimitReader(response.Body, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(payload)) > limit {
		return nil, fmt.Errorf("%s 响应超过大小限制", endpoint.Host)
	}
	return payload, nil
}
