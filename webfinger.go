// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"context"
	"encoding/json/v2"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"unicode"
	"unicode/utf8"
)

// IssuerDiscoveryConfig is how [DiscoverIssuer] makes its request.
type IssuerDiscoveryConfig struct {
	// FetchClient makes the request, as [Config.FetchClient] does. A client with a timeout of 10 seconds is used when it is
	// nil. It should refuse private addresses, as the end user chooses the host.
	FetchClient HTTPDoer

	// AllowInsecureLoopback permits an issuer, and a redirect, with the 'http' scheme whose host is a loopback address, for
	// development and tests. The request itself always uses 'https'.
	AllowInsecureLoopback bool
}

// DiscoverIssuer asks the host of an identifier which end users type, such as 'joe@example.com' or 'example.com/joe', for the
// issuer of their OpenID Provider, with WebFinger as defined by OpenID Connect Discovery 1.0 Section 2. The issuer is for
// [Config.Issuer] and [RegistrationConfig.Issuer].
//
// An identifier which is none is [ErrIdentifierInvalid], as is one whose host is not ASCII: write such a host in punycode, as
// the package golang.org/x/net/idna does. Other text which is not ASCII is percent encoded. A host which cannot be asked, or which names no usable issuer, is
// [ErrDiscoveryFailed].
//
// Warning: whoever runs the host chooses the issuer, which can then name any end user. The section "Finding the issuer of an
// end user" of the package documentation says what the application must do.
func DiscoverIssuer(ctx context.Context, config IssuerDiscoveryConfig, identifier string) (string, error) {
	resource, host, err := normalizeIdentifier(identifier)
	if err != nil {
		return "", err
	}

	// OpenID Connect Discovery 1.0 Section 2: the host is asked for the resource, and only for its issuer.
	// ASVS v5.0.0-12.2.1: the request only uses TLS.
	location := schemeHTTPS + "://" + host + wellKnownWebFinger + "?" + url.Values{paramResource: {resource}, paramRel: {relIssuer}}.Encode()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, location, nil)
	if err != nil {
		return "", fmt.Errorf("%w: %w", ErrDiscoveryFailed, redactRequestError(err))
	}

	req.Header.Set(headerAccept, contentTypeJRD+", "+contentTypeJSON)

	response, err := doRequest(newFetchingClient(config.FetchClient, config.AllowInsecureLoopback), req, limitDiscovery, false)
	if err != nil {
		return "", fmt.Errorf("%w: %w", ErrDiscoveryFailed, err)
	}

	if response.Status != http.StatusOK {
		return "", fmt.Errorf("%w: %w", ErrDiscoveryFailed, &ServerError{Endpoint: EndpointWebFinger, StatusCode: response.Status})
	}

	var descriptor struct {
		Links []struct {
			Rel  string `json:"rel"`
			Href string `json:"href"`
		} `json:"links"`
	}

	// The reason is not included as it may quote the body.
	if json.Unmarshal(response.Body, &descriptor) != nil {
		return "", fmt.Errorf("%w: %w: the webfinger response cannot be parsed", ErrDiscoveryFailed, ErrResponseInvalid)
	}

	for _, link := range descriptor.Links {
		if link.Rel != relIssuer {
			continue
		}

		// OpenID Connect Discovery 1.0 Section 2: the issuer has the https scheme, a host, and no query or fragment.
		if err = checkURL("issuer", link.Href, config.AllowInsecureLoopback); err != nil {
			return "", fmt.Errorf("%w: %w", ErrDiscoveryFailed, err)
		}

		if strings.ContainsAny(link.Href, "?#") {
			return "", fmt.Errorf("%w: %w: the issuer has a query or fragment", ErrDiscoveryFailed, ErrResponseInvalid)
		}

		return link.Href, nil
	}

	return "", fmt.Errorf("%w: the webfinger response names no issuer", ErrDiscoveryFailed)
}

func normalizeIdentifier(identifier string) (resource, host string, err error) {
	invalid := fmt.Errorf("%w: it must be such as joe@example.com or https://example.com/joe", ErrIdentifierInvalid)

	// OpenID Connect Discovery 1.0 Section 2.1.2: the fragment is not part of the resource, but an identifier which has one is
	// not an account.
	resource, _, fragment := strings.Cut(strings.TrimSpace(identifier), "#")

	if isReservedIdentifier(resource) {
		return "", "", invalid
	}

	if scheme, account, ok := strings.Cut(resource, ":"); ok && strings.EqualFold(scheme, schemeAccount) {
		return normalizeAccount(account, invalid)
	}

	scheme, _, ok := strings.Cut(resource, "://")

	switch {
	// RFC 3986 Section 3: what follows one of these is not the scheme, such as a URL in the query.
	case !ok || strings.ContainsAny(scheme, ":/?@"):
		// OpenID Connect Discovery 1.0 Section 2.1.2: without a scheme, a user and a host alone are an account, and all else
		// is a URL with the https scheme.
		if !fragment && strings.Contains(resource, "@") && !strings.ContainsAny(resource, ":/?") {
			return normalizeAccount(resource, invalid)
		}

		resource = schemeHTTPS + "://" + resource
	case !strings.EqualFold(scheme, schemeHTTPS) && !strings.EqualFold(scheme, schemeHTTP):
		return "", "", invalid
	}

	parsed, err := url.Parse(resource)
	if err != nil || !isWebFingerHost(parsed.Host) {
		return "", "", invalid
	}

	// A password is never sent to the host.
	if _, ok = parsed.User.Password(); ok {
		return "", "", invalid
	}

	if resource = encodeURI(resource); !isPercentEncoded(resource) {
		return "", "", invalid
	}

	return resource, parsed.Host, nil
}

func encodeURI(value string) string {
	encoded := &strings.Builder{}

	for _, char := range []byte(value) {
		// RFC 3986 Section 2: a URI has none of these, so they are percent encoded, as UTF-8.
		if char >= utf8.RuneSelf || strings.IndexByte("\"<>\\^`{|}", char) >= 0 {
			fmt.Fprintf(encoded, "%%%02X", char)
		} else {
			encoded.WriteByte(char)
		}
	}

	return encoded.String()
}

func isPercentEncoded(value string) bool {
	_, err := url.PathUnescape(value)

	return err == nil
}

func isReservedIdentifier(identifier string) bool {
	// OpenID Connect Discovery 1.0 Section 2.1.1: an identifier which begins with one of these is reserved.
	return identifier == "" || !utf8.ValidString(identifier) || strings.IndexByte("=@!", identifier[0]) >= 0 ||
		strings.ContainsFunc(identifier, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) })
}

func normalizeAccount(account string, invalid error) (resource, host string, err error) {
	at := strings.LastIndex(account, "@")

	if at < 1 || !isWebFingerHost(account[at+1:]) {
		return "", "", invalid
	}

	user := &strings.Builder{}

	for _, char := range []byte(account[:at]) {
		switch {
		// RFC 7565 Section 7: these, and what is percent encoded, are all that a user has.
		case char >= 'a' && char <= 'z', char >= 'A' && char <= 'Z', char >= '0' && char <= '9', strings.IndexByte("-._~!$&'()*+,;=%", char) >= 0:
			user.WriteByte(char)
		// OpenID Connect Discovery 1.0 Section 2.1.2, RFC 7565 Section 6: another '@', and what is not ASCII, is percent encoded.
		case char == '@' || char >= utf8.RuneSelf:
			fmt.Fprintf(user, "%%%02X", char)
		default:
			return "", "", invalid
		}
	}

	if !isPercentEncoded(user.String()) {
		return "", "", invalid
	}

	return schemeAccount + ":" + user.String() + account[at:], account[at+1:], nil
}

func isWebFingerHost(host string) bool {
	parsed, err := url.Parse(schemeHTTPS + "://" + host)

	// RFC 7565 Section 6: a host which is not ASCII is written in punycode, for which the standard library has no encoder.
	isASCII := !strings.ContainsFunc(host, func(r rune) bool { return r >= utf8.RuneSelf })

	return err == nil && isASCII && parsed.Host == host && parsed.Hostname() != "" && !strings.HasSuffix(host, ":")
}
