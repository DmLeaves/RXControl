package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/DmLeaves/RXControl/internal/node"
)

type nodeGeo struct {
	ISP          string `json:"isp"`
	ASN          string `json:"asn"`
	Organization string `json:"organization"`
	Country      string `json:"country"`
	CountryCode  string `json:"countryCode"`
	Region       string `json:"region"`
	City         string `json:"city"`
	Timezone     string `json:"timezone"`
	Datacenter   bool   `json:"datacenter"`
	Mobile       bool   `json:"mobile"`
}

var errNodeGeoRateLimited = errors.New("IPQuery 请求频率受限")

const maxNodeGeoResponse = 64 * 1024

var nodeGeoHTTPClient = func() *http.Client {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	transport.MaxResponseHeaderBytes = maxNodeGeoResponse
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
	// IPQuery accepts one IP address in the path. https://ipquery.io/developers/api/
	endpoint := url.URL{Scheme: "https", Host: "api.ipquery.io", Path: "/" + address.String(), RawQuery: "format=json"}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint.String(), nil)
	if err != nil {
		return nodeGeo{}, err
	}
	request.Header.Set("Accept", "application/json")
	response, err := client.Do(request)
	if err != nil {
		return nodeGeo{}, err
	}
	defer response.Body.Close()
	if response.StatusCode == http.StatusTooManyRequests {
		return nodeGeo{}, errNodeGeoRateLimited
	}
	if response.StatusCode != http.StatusOK {
		return nodeGeo{}, fmt.Errorf("IPQuery 返回 HTTP %d", response.StatusCode)
	}
	payload, err := io.ReadAll(io.LimitReader(response.Body, maxNodeGeoResponse+1))
	if err != nil {
		return nodeGeo{}, err
	}
	if len(payload) > maxNodeGeoResponse {
		return nodeGeo{}, errors.New("IPQuery 响应超过大小限制")
	}
	// Field meanings and types: https://ipquery.io/developers/fields/
	var result struct {
		IP  string `json:"ip"`
		ISP struct {
			Name         string `json:"isp"`
			ASN          string `json:"asn"`
			Organization string `json:"org"`
		} `json:"isp"`
		Location struct {
			Country     string `json:"country"`
			CountryCode string `json:"country_code"`
			Region      string `json:"state"`
			City        string `json:"city"`
			Timezone    string `json:"timezone"`
		} `json:"location"`
		Risk struct {
			Datacenter bool `json:"is_datacenter"`
			Mobile     bool `json:"is_mobile"`
		} `json:"risk"`
	}
	if err := json.Unmarshal(payload, &result); err != nil {
		return nodeGeo{}, fmt.Errorf("IPQuery 响应格式无效: %w", err)
	}
	resolved, err := netip.ParseAddr(result.IP)
	if err != nil || resolved.Zone() != "" || resolved.Unmap() != address {
		return nodeGeo{}, errors.New("IPQuery 响应的 IP 与查询地址不符")
	}
	geo := nodeGeo{
		ISP: compactMetadata(result.ISP.Name), ASN: compactMetadata(result.ISP.ASN), Organization: compactMetadata(result.ISP.Organization),
		Country: compactMetadata(result.Location.Country), CountryCode: compactMetadata(result.Location.CountryCode),
		Region: compactMetadata(result.Location.Region), City: compactMetadata(result.Location.City), Timezone: compactMetadata(result.Location.Timezone),
		Datacenter: result.Risk.Datacenter, Mobile: result.Risk.Mobile,
	}
	if geo == (nodeGeo{}) {
		return nodeGeo{}, errors.New("归属查询暂未返回资料")
	}
	return geo, nil
}

func compactMetadata(value string) string {
	value = strings.TrimSpace(value)
	const maxRunes = 48
	if len(value) <= maxRunes {
		return strings.Clone(value)
	}
	count := 0
	for position := range value {
		if count == maxRunes {
			return strings.Clone(strings.TrimSpace(value[:position]))
		}
		count++
	}
	return value
}
