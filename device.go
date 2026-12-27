// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
	"unicode/utf8"
)

// DeviceAuthorization is a device authorization which [Client.DeviceAuthorize] started: what to show the end user, and
// what [Client.DeviceWait] needs. The caller may store it and give it to another process, so its JSON form is stable.
//
// Warning: a DeviceAuthorization marshals its secrets to JSON, so that it can be stored. It is redacted when it is
// formatted or is itself the value which is logged, but a struct, slice or map which has one must not be logged with a
// JSON handler.
type DeviceAuthorization struct {
	// Version is the version of this format, which is that of the content: 1, plus 1 with a DPoPThumbprint, plus 2 with a
	// RequiredACR, plus 4 with a MaxAge, plus 8 with AuthTimeRequired, plus 16 with a RequiredSubject and plus 32 with
	// LoginRequested. An authorization with another is refused, so a release which does not know one of them, or an
	// authorization which has lost it, does not go on without it.
	Version int `json:"version"`

	// Issuer is the issuer identifier of the authorization server which the request was made to.
	Issuer string `json:"issuer"`

	// ClientID is the identifier of the client which made the request.
	ClientID string `json:"client_id"`

	// DeviceCode is the device verification code, which is a secret.
	DeviceCode string `json:"device_code"`

	// UserCode is the code which the end user enters at the verification URI, and must always be shown to them. Another
	// person who has it could approve the request.
	UserCode string `json:"user_code"`

	// VerificationURI is the URL which the end user visits. The server chose it, and another process may have read it from
	// storage: open it without a shell, as it may have spaces, quotes, ';' and '&'. Its host is not compared with that of
	// the issuer.
	VerificationURI string `json:"verification_uri"`

	// VerificationURIComplete is a URL which also has the user code, for example for a QR code. It may be empty. As with the
	// VerificationURI, open it without a shell, as it may have spaces, quotes, ';' and '&', and note that its host is not
	// compared with that of the issuer.
	VerificationURIComplete string `json:"verification_uri_complete,omitempty"`

	// Interval is the number of seconds to wait between requests to the token endpoint.
	Interval int64 `json:"interval"`

	// Scopes are the scopes which were requested.
	Scopes []string `json:"scopes,omitempty"`

	// Resources are the resource indicators which were requested.
	Resources []string `json:"resources,omitempty"`

	// RequiredACR are the Authentication Context Class References one of which the ID Token must have. It is empty when
	// there is no requirement.
	RequiredACR []string `json:"required_acr,omitempty"`

	// MaxAge is the maximum age in seconds of the authentication of the end user, or nil when none was requested.
	MaxAge *int64 `json:"max_age,omitempty"`

	// AuthTimeRequired reports that the ID Token must have the 'auth_time' claim, as State.AuthTimeRequired does.
	AuthTimeRequired bool `json:"auth_time_required,omitzero"`

	// LoginRequested reports that the 'prompt' parameter asked for a new login, as State.LoginRequested does.
	LoginRequested bool `json:"login_requested,omitzero"`

	// RequiredSubject is the 'sub' claim which the ID Token must have, as State.RequiredSubject is.
	RequiredSubject string `json:"required_subject,omitempty"`

	// CreatedAt is when the request was made.
	CreatedAt time.Time `json:"created_at"`

	// ExpiresAt is when the codes are no longer valid.
	ExpiresAt time.Time `json:"expires_at"`

	// DPoPThumbprint is the [DPoPKey.Thumbprint] of the key with which the tokens are requested, DPoP of RFC 9449, or is
	// empty without [Config.DPoP]. It is not a secret.
	DPoPThumbprint string `json:"dpop_thumbprint,omitempty"`
}

// Format implements [fmt.Formatter], writing the output of [DeviceAuthorization.String] for every verb, so that no verb
// prints the codes.
func (d DeviceAuthorization) Format(state fmt.State, _ rune) {
	_, _ = io.WriteString(state, d.String())
}

// LogValue implements [slog.LogValuer] with the output of [DeviceAuthorization.String]. A JSON handler would otherwise
// write every field.
func (d DeviceAuthorization) LogValue() slog.Value {
	return slog.StringValue(d.String())
}

// String implements [fmt.Stringer]. It has only the issuer, client ID, verification URI, expiry and scopes, so that it
// is safe to log. The URI is without its user information, query and fragment, as a server may put the user code there.
func (d DeviceAuthorization) String() string {
	return "DeviceAuthorization{issuer: " + SanitizeServerText(d.Issuer) + ", client_id: " + SanitizeServerText(d.ClientID) +
		", verification_uri: " + SanitizeServerText(redactURL(d.VerificationURI)) +
		", expires_at: " + d.ExpiresAt.Format(time.RFC3339) +
		", scopes: [" + SanitizeServerText(strings.Join(d.Scopes, " ")) + "]}"
}

// GoString implements [fmt.GoStringer] with the output of [DeviceAuthorization.String].
func (d DeviceAuthorization) GoString() string {
	return d.String()
}

func (d DeviceAuthorization) formatVersion() int {
	return formatVersion(d.DPoPThumbprint != "", len(d.RequiredACR) > 0, d.MaxAge != nil, d.AuthTimeRequired, d.RequiredSubject != "",
		d.LoginRequested)
}

func (d DeviceAuthorization) requirements() requirements {
	return requirements{acr: d.RequiredACR, maxAge: d.MaxAge, authTime: d.AuthTimeRequired, subject: d.RequiredSubject, login: d.LoginRequested}
}

// DeviceAuthorizeOption changes one device authorization of [Client.DeviceAuthorize]. Every [GrantOption] and
// [AuthenticationOption] is one.
type DeviceAuthorizeOption interface {
	applyDeviceAuthorize(o *deviceAuthorizeOptions) error
}

type deviceAuthorizeOptions struct {
	grantOptions

	authentication authentication
}

func (c *Client) newDeviceAuthorizeOptions(opts []DeviceAuthorizeOption) (*deviceAuthorizeOptions, error) {
	options := &deviceAuthorizeOptions{grantOptions: *c.defaultGrantOptions()}
	options.authentication.parameters = options.parameters

	for _, opt := range opts {
		if err := opt.applyDeviceAuthorize(options); err != nil {
			return nil, err
		}
	}

	if err := options.authentication.settle(c.config.Issuer, hasOpenID(options.scopes)); err != nil {
		return nil, err
	}

	// RFC 8628 does not define 'claims' for this request, so its support says nothing of this endpoint.
	return options, options.authentication.requestACR(false)
}

// DeviceWaitOption changes one call of [Client.DeviceWait]. There are none yet.
type DeviceWaitOption func(*deviceWaitOptions) error

type deviceWaitOptions struct{}

// DeviceAuthorize starts the device authorization flow of RFC 8628. The caller shows the end user the VerificationURI
// and, always, the UserCode of the result, and then calls [Client.DeviceWait]. A caller which opens a URL of the result
// must do so without a shell.
//
// [WithRequiredACR] and [WithMaxAge] say how the end user must have been authenticated, which [Client.DeviceWait] checks in
// the ID Token. RFC 8628 does not define their parameters and Section 3.1 has a server ignore those which it does not know,
// so it may not have asked the end user for what is then refused.
//
// Before the request, the metadata is obtained and, when the scopes include 'openid', the algorithm and keys which
// validate an ID Token, and with [Config.IDTokenEncryption] the decryption keys. A response which is an error is a
// [ServerError] of [EndpointDeviceAuthorization], and one which cannot be used is [ErrResponseInvalid], which is also
// [ErrURLInsecure] for a verification URI which is not secure.
//
// With [Config.DPoP] the key of the authorization is obtained before the request, after the metadata and before the
// other keys, and its thumbprint is in the result. No key is [ErrDPoPKeyMissing], a failure to obtain it is
// [ErrKeysUnavailable], and an algorithm of the key which the metadata does not advertise is [ErrMetadataUnsupported].
// The request has no proof and no 'dpop_jkt', which RFC 9449 defines for other requests: the tokens are bound when
// [Client.DeviceWait] requests them.
func (c *Client) DeviceAuthorize(ctx context.Context, opts ...DeviceAuthorizeOption) (*DeviceAuthorization, error) {
	options, err := c.newDeviceAuthorizeOptions(opts)
	if err != nil {
		return nil, err
	}

	resolved, key, err := c.prepareGrant(ctx, hasOpenID(options.scopes), options.details, c.newDeviceKey)
	if err != nil {
		return nil, err
	}

	endpoint := resolved.endpoint(EndpointDeviceAuthorization)
	if err = c.checkEndpoint(EndpointDeviceAuthorization, endpoint); err != nil {
		return nil, err
	}

	// The lifetime counts from before the request. The time is made UTC, which also removes the monotonic reading, as
	// that does not count the time for which a computer sleeps.
	device := &DeviceAuthorization{
		Issuer:           c.config.Issuer,
		ClientID:         c.config.ClientID,
		Scopes:           options.scopes,
		Resources:        options.resources,
		RequiredACR:      options.authentication.required.acr,
		MaxAge:           options.authentication.required.maxAge,
		AuthTimeRequired: options.authentication.required.authTime,
		LoginRequested:   options.authentication.required.login,
		RequiredSubject:  options.authentication.required.subject,
		CreatedAt:        c.config.Clock().UTC(),
		DPoPThumbprint:   key.Thumbprint(),
	}
	device.Version = device.formatVersion()

	response, err := c.postForm(ctx, resolved, EndpointDeviceAuthorization, endpoint, options.grantForm(url.Values{}), limitDeviceAuthorization, nil)
	if err != nil {
		return nil, err
	}

	if err = c.parseDeviceResponse(response, device); err != nil {
		return nil, err
	}

	return device, nil
}

func (c *Client) newDeviceKey(ctx context.Context, resolved *resolvedMetadata) (*DPoPKey, error) {
	if c.config.DPoP != nil {
		if err := c.checkEndpoint(EndpointDeviceAuthorization, resolved.endpoint(EndpointDeviceAuthorization)); err != nil {
			return nil, err
		}
	}

	return c.newLoginKey(ctx, resolved)
}

func (c *Client) parseDeviceResponse(response *httpResponse, device *DeviceAuthorization) error {
	members, err := parseMembers(response)

	// A status which is not successful, or an error member at any status, is an error response.
	if response.Status/100 != 2 || members[paramError] != nil {
		return newServerError(EndpointDeviceAuthorization, response)
	}

	// The reason is not included as it may quote the body.
	if err != nil {
		return fmt.Errorf("%w: the device authorization response cannot be parsed", ErrResponseInvalid)
	}

	if err = c.applyDeviceTexts(members, device); err != nil {
		return err
	}

	expiry, ok := parseExpiry(members[paramExpiresIn], device.CreatedAt)
	if !ok || expiry.IsZero() {
		return fmt.Errorf("%w: the expires_in of the device authorization response is missing or invalid", ErrResponseInvalid)
	}

	device.ExpiresAt = expiry

	if device.Interval, ok = parseInterval(members[paramInterval]); !ok {
		return fmt.Errorf("%w: the interval of the device authorization response is invalid", ErrResponseInvalid)
	}

	return nil
}

func (c *Client) applyDeviceTexts(members map[string]any, device *DeviceAuthorization) error {
	texts := map[string]string{}

	// Some servers, Google among them, send 'verification_url'.
	for _, name := range []string{paramDeviceCode, paramUserCode, paramVerificationURI, paramVerificationURL, paramVerificationURIComplete} {
		value, ok := members[name].(string)
		if !ok && members[name] != nil {
			return fmt.Errorf("%w: the %s of the device authorization response is not a string", ErrResponseInvalid, name)
		}

		texts[name] = value
	}

	device.DeviceCode, device.UserCode = texts[paramDeviceCode], texts[paramUserCode]
	device.VerificationURI = cmp.Or(texts[paramVerificationURI], texts[paramVerificationURL])
	device.VerificationURIComplete = texts[paramVerificationURIComplete]

	switch {
	case slices.Contains([]string{device.DeviceCode, device.UserCode, device.VerificationURI}, ""):
		return fmt.Errorf("%w: a value of the device authorization response is missing", ErrResponseInvalid)
	case !utf8.ValidString(device.UserCode):
		return fmt.Errorf("%w: the user_code is not valid utf-8", ErrResponseInvalid)
	case strings.ContainsFunc(device.UserCode, isUnsafeRune):
		return fmt.Errorf("%w: the user_code has a control or formatting character", ErrResponseInvalid)
	}

	if err := c.checkVerificationURI(paramVerificationURI, device.VerificationURI); err != nil {
		return err
	}

	if device.VerificationURIComplete == "" {
		return nil
	}

	return c.checkVerificationURI(paramVerificationURIComplete, device.VerificationURIComplete)
}

func (c *Client) checkVerificationURI(name, value string) error {
	// A byte which is not UTF-8, such as a raw 0x9B, is a control character to some terminals.
	if !utf8.ValidString(value) {
		return fmt.Errorf("%w: the %s is not valid utf-8", ErrResponseInvalid, name)
	}

	if strings.ContainsFunc(value, isUnsafeRune) {
		return fmt.Errorf("%w: the %s has a control or formatting character", ErrResponseInvalid, name)
	}

	if err := checkURL(name, value, c.config.AllowInsecureLoopback); err != nil {
		return fmt.Errorf("%w: %w", ErrResponseInvalid, err)
	}

	// User information misleads the reader, as in 'https://idp.example.com@evil.example'. The URL has been parsed once.
	if parsed, err := url.Parse(value); err != nil || parsed.User != nil {
		return fmt.Errorf("%w: the %s has user information", ErrResponseInvalid, name)
	}

	return nil
}

func parseInterval(value any) (interval int64, ok bool) {
	seconds, ok := parseSeconds(value)
	if !ok || math.IsNaN(seconds) {
		return 0, false
	}

	if seconds < 1 {
		return defaultDeviceInterval, true
	}

	return int64(min(math.Ceil(seconds), math.MaxInt32)), true
}

// DeviceWait polls the token endpoint until the end user has answered the authorization which [Client.DeviceAuthorize]
// started, which may have been in another process. It returns the result, whose ID Token is validated and required when
// the scopes include 'openid'.
//
// The authorization must be that of this client and issuer, else [ErrDeviceInvalid], and must not have expired, else
// [ErrDeviceExpired]. The metadata and, with 'openid', the keys are obtained before it waits. It waits for the interval
// before each request, the first included, and 'slow_down' raises the interval by 5 seconds. When less time than that is
// left, it waits until the expiry and makes no request.
//
// A request which gets no response or whose body cannot be read, or a status 429 or 5xx without an 'error', doubles the
// wait until the next answer, and the fifth such failure in a row is returned. With 'openid' the keys are asked for again
// before each request, as their cache can end during the wait, and so are the decryption keys when
// [Config.IDTokenEncryption] is set. A failure to obtain either then counts as such a failure, and that request is not
// made.
//
// With a DPoPThumbprint each request has a DPoP proof of the key of that thumbprint, which is obtained from
// [Config.DPoP] once, before the first wait and before the keys above. A missing or other key is [ErrDPoPKeyMissing], a
// failure to obtain it is [ErrKeysUnavailable], which is returned at once, and an algorithm of the key which the metadata
// does not advertise is [ErrMetadataUnsupported]. A request which the server
// asks to have with a nonce is repeated at once with it, which is part of the same poll. Without a thumbprint there is no
// proof, whatever is configured.
//
// A denial is [ErrDeviceDenied] and an expiry [ErrDeviceExpired]; when the server says so, the error is also a
// [ServerError]. Anything else ends the wait. An ID Token which does not meet a requirement of the authorization is
// [ErrAuthenticationUnmet] when the end user may meet it by signing in again, which needs a new authorization.
//
// Ending the context ends the wait. The authorization stays usable, and DeviceWait can be called again, unless a request
// was under way whose response had the tokens.
func (c *Client) DeviceWait(ctx context.Context, device *DeviceAuthorization, opts ...DeviceWaitOption) (*Result, error) {
	options := &deviceWaitOptions{}

	for _, opt := range opts {
		if err := opt(options); err != nil {
			return nil, err
		}
	}

	if err := c.checkDevice(device); err != nil {
		return nil, err
	}

	if err := c.checkDPoPConfigured(device.DPoPThumbprint); err != nil {
		return nil, err
	}

	resolved, key, err := c.prepareGrant(ctx, hasOpenID(device.Scopes), nil, func(ctx context.Context, resolved *resolvedMetadata) (*DPoPKey, error) {
		return c.storedKey(ctx, resolved, device.DPoPThumbprint)
	})
	if err != nil {
		return nil, err
	}

	return c.pollDevice(ctx, resolved, device, key)
}

func (c *Client) checkDevice(device *DeviceAuthorization) error {
	var reason string

	switch {
	case device == nil:
		reason = reasonNone
	case device.Version != device.formatVersion():
		reason = reasonVersion
	case device.Issuer != c.config.Issuer:
		reason = reasonIssuer
	case device.ClientID != c.config.ClientID:
		reason = reasonClient
	case device.DeviceCode == "":
		reason = "the device code is missing"
	case device.CreatedAt.IsZero() || device.ExpiresAt.IsZero():
		reason = reasonTime
	case !device.requirements().valid():
		reason = reasonMaxAge
	case !hasOpenID(device.Scopes) && device.requirements().any():
		reason = reasonNoOpenID
	case device.Interval < 1 || device.Interval > math.MaxInt32:
		reason = "the interval is out of range"
	case !c.config.Clock().Before(device.ExpiresAt):
		return ErrDeviceExpired
	default:
		return nil
	}

	return fmt.Errorf("%w: %s", ErrDeviceInvalid, reason)
}

func (c *Client) pollDevice(ctx context.Context, resolved *resolvedMetadata, device *DeviceAuthorization, key *DPoPKey) (*Result, error) {
	options := &grantOptions{scopes: device.Scopes, resources: device.Resources, required: device.requirements(), requested: device.CreatedAt}
	form := url.Values{paramGrantType: {grantTypeDeviceCode}, paramDeviceCode: {device.DeviceCode}}

	if len(device.Resources) > 0 {
		form[paramResource] = slices.Clone(device.Resources)
	}

	interval, failures := device.Interval, 0

	for {
		if err := c.waitToPoll(ctx, interval<<failures, device.ExpiresAt); err != nil {
			return nil, err
		}

		result, failed, code, err := c.pollOnce(ctx, resolved, device, options, form, key)
		if err == nil {
			return result, nil
		}

		if ended := ctx.Err(); ended != nil {
			return nil, ended
		}

		if failed {
			if failures++; failures == maxDeviceFailures {
				return nil, err
			}

			continue
		}

		failures = 0

		switch code {
		case errorAuthorizationPending:
		case errorSlowDown:
			interval += slowDownIncrease
		case errorAccessDenied:
			return nil, fmt.Errorf("%w: %w", ErrDeviceDenied, err)
		case errorExpiredToken:
			return nil, fmt.Errorf("%w: %w", ErrDeviceExpired, err)
		default:
			return nil, err
		}
	}
}

func (c *Client) pollOnce(ctx context.Context, resolved *resolvedMetadata, device *DeviceAuthorization, options *grantOptions, form url.Values, key *DPoPKey) (result *Result, failed bool, code string, err error) {
	if hasOpenID(device.Scopes) {
		if err = c.loadIDTokenKeys(ctx, resolved); err != nil {
			return nil, true, "", err
		}

		if err = c.prepareDecryption(ctx, c.config.IDTokenEncryption); err != nil {
			return nil, true, "", err
		}

		// Obtaining the keys takes time when they are not cached.
		if !c.config.Clock().Before(device.ExpiresAt) {
			return nil, false, "", ErrDeviceExpired
		}
	}

	if result, err = c.grantResult(ctx, resolved, options, form, true, key); err != nil {
		failed, code = sortPollError(err)
	}

	return result, failed, code, err
}

func (c *Client) waitToPoll(ctx context.Context, seconds int64, expiresAt time.Time) error {
	wait := expiresAt.Sub(c.config.Clock())

	// They are compared in seconds, as a large interval overflows a duration once it has been doubled.
	shortened := float64(seconds) > wait.Seconds()
	if !shortened {
		wait = time.Duration(seconds) * time.Second
	}

	timer := time.NewTimer(wait)
	defer timer.Stop()

	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
	}

	// After a shortened wait the interval has not passed, so a clock which has been set back must not allow a request.
	if shortened || !c.config.Clock().Before(expiresAt) {
		return ErrDeviceExpired
	}

	return nil
}

func sortPollError(err error) (failed bool, code string) {
	var (
		authentication *authenticationError
		transport      *url.Error
		body           *bodyError
		server         *ServerError
	)

	// The order matters, as the error of [ClientSecretTryBoth] also has that of the rejected attempt, and others have a
	// [url.Error] of their own. The keys can only fail here after a response which had the tokens, as [Client.pollOnce]
	// does not give their earlier failure to this function.
	switch {
	case errors.As(err, &authentication), errors.Is(err, ErrRedirectRefused), errors.Is(err, ErrResponseTooLarge),
		errors.Is(err, ErrKeysUnavailable):
		return false, ""
	case errors.As(err, &transport), errors.As(err, &body):
		return true, ""
	case errors.As(err, &server):
		unavailable := server.StatusCode == http.StatusTooManyRequests || server.StatusCode/100 == 5

		return unavailable && server.Code == "", server.Code
	default:
		return false, ""
	}
}
