// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"encoding/json/v2"
	"fmt"
	"maps"
	"math"
	"slices"
	"time"
)

// Claims are the claims of a JSON Web Token or a UserInfo response, with numbers as float64. They are not redacted when
// they are formatted or logged. Every method is safe to call on nil Claims.
type Claims map[string]any

func cloneValue(value any) any {
	switch v := value.(type) {
	case map[string]any:
		cloned := maps.Clone(v)

		for name, item := range cloned {
			cloned[name] = cloneValue(item)
		}

		return cloned
	case []any:
		cloned := slices.Clone(v)

		for i, item := range cloned {
			cloned[i] = cloneValue(item)
		}

		return cloned
	case []string:
		return slices.Clone(v)
	default:
		return value
	}
}

// Issuer returns the 'iss' claim, which is empty when it is absent or not a string.
func (c Claims) Issuer() string {
	return c.String(claimIssuer)
}

// Subject returns the 'sub' claim, which is empty when it is absent or not a string.
func (c Claims) Subject() string {
	return c.String(ClaimSubject)
}

// Audience returns a copy of the values of the 'aud' claim, which is a string or an array of strings. It is false when
// the claim is absent or has a value which is not a string.
func (c Claims) Audience() (audience []string, ok bool) {
	switch v := c[claimAudience].(type) {
	case string:
		return []string{v}, true
	case []string:
		return slices.Clone(v), true
	case []any:
		audience = make([]string, len(v))

		for i, item := range v {
			if audience[i], ok = item.(string); !ok {
				return nil, false
			}
		}

		return audience, true
	default:
		return nil, false
	}
}

// String returns a claim which is a string. It is empty when the claim is absent or not a string.
func (c Claims) String(name string) string {
	value, _ := c[name].(string)

	return value
}

// Strings returns a copy of the values of a claim which is a string or an array. The items of an array which are not
// strings are left out. It is nil when the claim is absent or is neither.
func (c Claims) Strings(name string) []string {
	switch v := c[name].(type) {
	case string:
		return []string{v}
	case []string:
		return slices.Clone(v)
	case []any:
		values := make([]string, 0, len(v))

		for _, item := range v {
			if value, ok := item.(string); ok {
				values = append(values, value)
			}
		}

		return values
	default:
		return nil
	}
}

// Time returns a claim which is a NumericDate, the seconds since the Unix epoch, which may have a fraction. It is false
// when the claim is absent, is not a number or cannot be represented.
func (c Claims) Time(name string) (time.Time, bool) {
	value, ok := c[name].(float64)

	// This is written so that a value which is not a number is refused.
	if !ok || !(math.Abs(value) < maxNumericDate) {
		return time.Time{}, false
	}

	seconds, fraction := math.Modf(value)

	return time.Unix(int64(seconds), int64(fraction*float64(time.Second))), true
}

// ACR returns the 'acr' claim, the authentication context class reference.
func (c Claims) ACR() string {
	return c.String(ClaimACR)
}

// AMR returns a copy of the 'amr' claim, the authentication methods references. It is nil when the claim is absent, and when
// it is not an array of only strings, as OpenID Connect Core 1.0 Section 2 requires, so that no part of a malformed claim is
// taken for the whole. [Claims.Strings] returns what can be read of one.
func (c Claims) AMR() []string {
	values := c.Strings(ClaimAMR)

	switch claim := c[ClaimAMR].(type) {
	case []string:
		return values
	case []any:
		if len(values) == len(claim) {
			return values
		}
	}

	return nil
}

// Decode stores the claims in the value pointed to by dest, following the rules of [json.Unmarshal] of
// encoding/json/v2, which match member names exactly. A failure is [ErrResponseInvalid].
func (c Claims) Decode(dest any) error {
	data, err := json.Marshal(c)
	if err == nil {
		err = json.Unmarshal(data, dest)
	}

	// The reason is not included as it may quote a claim.
	if err != nil {
		return fmt.Errorf("%w: the claims cannot be decoded into the destination", ErrResponseInvalid)
	}

	return nil
}
