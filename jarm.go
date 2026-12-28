// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"context"
	"encoding/json/v2"
	"fmt"
	"net/url"
	"strconv"
)

func (m ResponseMode) signed() bool {
	switch m {
	case ResponseModeJWT, ResponseModeQueryJWT, ResponseModeFormPostJWT:
		return true
	default:
		return false
	}
}

func (m ResponseMode) supported() bool {
	return m == ResponseModeQuery || m == ResponseModeFormPost || m == ResponseModeFragment || m.signed()
}

func (m ResponseMode) delivery() ResponseMode {
	switch m {
	case ResponseModeJWT, ResponseModeQueryJWT:
		return ResponseModeQuery
	case ResponseModeFormPostJWT:
		return ResponseModeFormPost
	default:
		return m
	}
}

func (c *Client) checkSignedResponse(resolved *resolvedMetadata) error {
	if resolved.authorizationAlgErr != nil {
		return resolved.authorizationAlgErr
	}

	err := checkEncryptionSupport("authorization response", c.config.AuthorizationEncryption,
		resolved.metadata.AuthorizationEncryptionAlgValuesSupported, resolved.metadata.AuthorizationEncryptionEncValuesSupported)
	if err != nil {
		return err
	}

	return resolved.keysErr
}

func (c *Client) openAuthorizationResponse(ctx context.Context, mode ResponseMode, parameters url.Values) (url.Values, error) {
	responses := parameters[paramResponse]

	switch {
	case len(responses) > 1:
		return nil, fmt.Errorf("%w: %s", ErrParameterRepeated, paramResponse)
	case len(responses) == 0 || responses[0] == "":
		// An error is also refused without a signature, as anyone can send one.
		return nil, fmt.Errorf("%w: the authorization response has no 'response' parameter, which the %s response mode requires",
			ErrResponseInvalid, mode)
	}

	raw := responses[0]

	// No credential has been sent, so the decryption keys are not obtained before they are needed.
	if c.config.AuthorizationEncryption.Alg != "" {
		var err error

		if raw, err = c.decrypt(ctx, raw, c.config.AuthorizationEncryption); err != nil {
			return nil, refusedAuthorizationResponse(responseError(err))
		}
	}

	resolved, err := c.resolve(ctx)
	if err != nil {
		return nil, err
	}

	switch {
	case resolved.authorizationAlgErr != nil:
		return nil, resolved.authorizationAlgErr
	case resolved.keysErr != nil:
		return nil, resolved.keysErr
	}

	claims, err := c.authorizationResponseClaims(ctx, resolved, raw)
	if err != nil {
		return nil, refusedAuthorizationResponse(err)
	}

	inside, err := responseParameters(claims)
	if err != nil {
		return nil, refusedAuthorizationResponse(err)
	}

	return inside, nil
}

func refusedAuthorizationResponse(err error) error {
	return fmt.Errorf("the authorization response was refused: %w", err)
}

func (c *Client) authorizationResponseClaims(ctx context.Context, resolved *resolvedMetadata, raw string) (Claims, error) {
	// ASVS v5.0.0-9.1.1: no parameter is read before the signature is verified.
	payload, typ, err := c.verifyJWS(ctx, resolved.metadata.JWKSURI, raw, resolved.authorizationAlg)
	if err != nil {
		return nil, responseError(err)
	}

	var claims Claims

	// This package refuses duplicate members and trailing data. The error is not included as it may quote the payload.
	if err = json.Unmarshal(payload, &claims); err != nil || claims == nil {
		return nil, fmt.Errorf("%w: the payload is not a json object", ErrResponseInvalid)
	}

	if err = checkTokenKind(typ, claims); err != nil {
		return nil, err
	}

	// The issuer is not quoted, as the response may have been encrypted.
	// ASVS v5.0.0-10.2.2: a signed response always names its issuer.
	// RFC 9207 Section 4: a signed response names its issuer itself, which must be that of the request.
	if claims.Issuer() != c.config.Issuer {
		return nil, fmt.Errorf("%w: the '%s' claim is not the issuer", ErrIssuerMismatch, claimIssuer)
	}

	// JARM has no 'azp' claim, so other audiences need none.
	if err = checkAudienceContains(claims, c.config.ClientID); err != nil {
		return nil, err
	}

	now := c.config.Clock()

	if err = checkExpiry(claims, now, c.config.Leeway); err != nil {
		return nil, err
	}

	if err = checkNotBefore(claims, now, c.config.Leeway); err != nil {
		return nil, err
	}

	return claims, nil
}

func responseParameters(claims Claims) (url.Values, error) {
	parameters := url.Values{}

	for _, name := range singleParameters {
		// A response cannot contain another.
		if name == paramResponse || claims[name] == nil {
			continue
		}

		value, ok := claims[name].(string)
		if !ok {
			return nil, fmt.Errorf("%w: the '%s' claim is not a string", ErrResponseInvalid, name)
		}

		parameters.Set(name, value)
	}

	if value, ok := claims[paramSessionState].(string); ok {
		parameters.Set(paramSessionState, value)
	}

	for _, name := range answerParameters {
		switch value := claims[name].(type) {
		case nil:
		case string:
			parameters.Set(name, value)
		case float64:
			if parameters[name] = nil; name == paramExpiresIn {
				parameters.Set(name, strconv.FormatFloat(value, 'f', -1, 64))
			}
		default:
			parameters[name] = nil
		}
	}

	return parameters, nil
}
