// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"encoding/json/v2"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestClaimsStringHelpers(t *testing.T) {
	testCases := []struct {
		name     string
		claim    string
		expected string
		get      func(Claims) string
	}{
		{name: "ShouldReturnID", claim: claimID, expected: "value", get: Claims.ID},
		{name: "ShouldReturnAuthorizedParty", claim: claimAuthorizedParty, expected: "value", get: Claims.AuthorizedParty},
		{name: "ShouldReturnNonce", claim: claimNonce, expected: "value", get: Claims.Nonce},
		{name: "ShouldReturnSessionID", claim: claimSessionID, expected: "value", get: Claims.SessionID},
		{name: "ShouldReturnAccessTokenHash", claim: claimAccessTokenHash, expected: "value", get: Claims.AccessTokenHash},
		{name: "ShouldReturnCodeHash", claim: claimCodeHash, expected: "value", get: Claims.CodeHash},
		{name: "ShouldReturnStateHash", claim: claimStateHash, expected: "value", get: Claims.StateHash},
		{name: "ShouldReturnIssuer", claim: claimIssuer, expected: "value", get: Claims.Issuer},
		{name: "ShouldReturnSubject", claim: ClaimSubject, expected: "value", get: Claims.Subject},
		{name: "ShouldReturnACR", claim: ClaimACR, expected: "value", get: Claims.ACR},
		{name: "ShouldReturnName", claim: ClaimName, expected: "Jane Doe", get: Claims.Name},
		{name: "ShouldReturnGivenName", claim: ClaimGivenName, expected: "Jane", get: Claims.GivenName},
		{name: "ShouldReturnFamilyName", claim: ClaimFamilyName, expected: "Doe", get: Claims.FamilyName},
		{name: "ShouldReturnMiddleName", claim: ClaimMiddleName, expected: "Q", get: Claims.MiddleName},
		{name: "ShouldReturnNickname", claim: ClaimNickname, expected: "Janie", get: Claims.Nickname},
		{name: "ShouldReturnPreferredUsername", claim: ClaimPreferredUsername, expected: "j.doe", get: Claims.PreferredUsername},
		{name: "ShouldReturnProfile", claim: ClaimProfile, expected: "https://example.com/jane", get: Claims.Profile},
		{name: "ShouldReturnPicture", claim: ClaimPicture, expected: "https://example.com/janedoe/me.jpg", get: Claims.Picture},
		{name: "ShouldReturnWebsite", claim: ClaimWebsite, expected: "https://example.com", get: Claims.Website},
		{name: "ShouldReturnEmail", claim: ClaimEmail, expected: "janedoe@example.com", get: Claims.Email},
		{name: "ShouldReturnGender", claim: ClaimGender, expected: "female", get: Claims.Gender},
		{name: "ShouldReturnBirthdate", claim: ClaimBirthdate, expected: "0000-10-31", get: Claims.Birthdate},
		{name: "ShouldReturnZoneInfo", claim: ClaimZoneInfo, expected: "America/Los_Angeles", get: Claims.ZoneInfo},
		{name: "ShouldReturnLocale", claim: ClaimLocale, expected: "en-US", get: Claims.Locale},
		{name: "ShouldReturnPhoneNumber", claim: ClaimPhoneNumber, expected: "+1 (425) 555-1212", get: Claims.PhoneNumber},
		{name: "ShouldReturnBirthFamilyName", claim: ClaimBirthFamilyName, expected: "Elba", get: Claims.BirthFamilyName},
		{name: "ShouldReturnBirthGivenName", claim: ClaimBirthGivenName, expected: "Idrissa", get: Claims.BirthGivenName},
		{name: "ShouldReturnBirthMiddleName", claim: ClaimBirthMiddleName, expected: "Akuna", get: Claims.BirthMiddleName},
		{name: "ShouldReturnSalutation", claim: ClaimSalutation, expected: "Mr", get: Claims.Salutation},
		{name: "ShouldReturnTitle", claim: ClaimTitle, expected: "Dr", get: Claims.Title},
		{name: "ShouldReturnMSISDN", claim: ClaimMSISDN, expected: "1999550123", get: Claims.MSISDN},
		{name: "ShouldReturnAlsoKnownAs", claim: ClaimAlsoKnownAs, expected: "DJ Big Driis", get: Claims.AlsoKnownAs},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.expected, tc.get(Claims{tc.claim: tc.expected}))
			assert.Empty(t, tc.get(Claims{tc.claim: []any{tc.expected}}))
			assert.Empty(t, tc.get(nil))
		})
	}
}

func TestClaimsTimeHelpers(t *testing.T) {
	testCases := []struct {
		name  string
		claim string
		get   func(Claims) (time.Time, bool)
	}{
		{name: "ShouldReturnExpiry", claim: claimExpiry, get: Claims.Expiry},
		{name: "ShouldReturnNotBefore", claim: claimNotBefore, get: Claims.NotBefore},
		{name: "ShouldReturnIssuedAt", claim: claimIssuedAt, get: Claims.IssuedAt},
		{name: "ShouldReturnAuthTime", claim: ClaimAuthTime, get: Claims.AuthTime},
		{name: "ShouldReturnUpdatedAt", claim: ClaimUpdatedAt, get: Claims.UpdatedAt},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			actual, ok := tc.get(Claims{tc.claim: float64(1311280970)})
			assert.True(t, ok)
			assert.True(t, actual.Equal(time.Unix(1311280970, 0)))

			for _, claims := range []Claims{nil, {tc.claim: "1311280970"}} {
				actual, ok = tc.get(claims)
				assert.False(t, ok)
				assert.True(t, actual.IsZero())
			}
		})
	}
}

func TestClaimsVerifiedHelpers(t *testing.T) {
	testCases := []struct {
		name     string
		have     any
		expected bool
	}{
		{name: "ShouldBeTrue", have: true, expected: true},
		{name: "ShouldBeFalse", have: false},
		{name: "ShouldBeFalseForAString", have: "true"},
		{name: "ShouldBeFalseForANumber", have: float64(1)},
		{name: "ShouldBeFalseForNull"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.expected, Claims{ClaimEmailVerified: tc.have}.EmailVerified())
			assert.Equal(t, tc.expected, Claims{ClaimPhoneNumberVerified: tc.have}.PhoneNumberVerified())
			assert.False(t, Claims{ClaimPhoneNumberVerified: tc.have}.EmailVerified())
			assert.False(t, Claims{ClaimEmailVerified: tc.have}.PhoneNumberVerified())
		})
	}

	assert.False(t, Claims(nil).EmailVerified())
	assert.False(t, Claims(nil).PhoneNumberVerified())
}

func TestClaimsAddress(t *testing.T) {
	testCases := []struct {
		name     string
		have     string
		expected Address
		ok       bool
	}{
		// OpenID Connect Core 1.0 Section 5.6.2.1.
		{
			name:     "ShouldReturnTheMembers",
			have:     `{"address":{"street_address":"1234 Hollywood Blvd.","locality":"Los Angeles","region":"CA","postal_code":"90210","country":"United States of America"}}`,
			expected: Address{StreetAddress: "1234 Hollywood Blvd.", Locality: "Los Angeles", Region: "CA", PostalCode: "90210", Country: "United States of America"},
			ok:       true,
		},
		// OpenID Connect for Identity Assurance Claims Registration 1.0 Section 4.3.
		{
			name:     "ShouldReturnTheCountryCode",
			have:     `{"address":{"locality":"Leavesden","postal_code":"WD25 7LR","country":"United Kingdom","street_address":"4 Privet Drive","country_code":"GBR"}}`,
			expected: Address{StreetAddress: "4 Privet Drive", Locality: "Leavesden", PostalCode: "WD25 7LR", Country: "United Kingdom", CountryCode: "GBR"},
			ok:       true,
		},
		{name: "ShouldReturnOnlyFormatted", have: `{"address":{"formatted":"1 High St\nLondon"}}`, expected: Address{Formatted: "1 High St\nLondon"}, ok: true},
		{name: "ShouldLeaveOutAMemberWhichIsNotAString", have: `{"address":{"locality":"London","postal_code":90210}}`, expected: Address{Locality: "London"}, ok: true},
		{name: "ShouldReturnAnEmptyObject", have: `{"address":{}}`, ok: true},
		{name: "ShouldRefuseAString", have: `{"address":"1 High St"}`},
		{name: "ShouldRefuseNull", have: `{"address":null}`},
		{name: "ShouldRefuseAnAbsentClaim", have: `{}`},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			actual, ok := unmarshalClaims(t, tc.have).Address()
			assert.Equal(t, tc.ok, ok)
			assert.Equal(t, tc.expected, actual)
		})
	}
}

func TestClaimsPlaceOfBirth(t *testing.T) {
	testCases := []struct {
		name     string
		have     string
		expected PlaceOfBirth
		ok       bool
	}{
		// OpenID Connect for Identity Assurance Claims Registration 1.0 Section 4.3.
		{name: "ShouldReturnTheMembers", have: `{"place_of_birth":{"country":"GB","locality":"London"}}`, expected: PlaceOfBirth{Country: "GB", Locality: "London"}, ok: true},
		{name: "ShouldReturnTheRegion", have: `{"place_of_birth":{"region":"CA"}}`, expected: PlaceOfBirth{Region: "CA"}, ok: true},
		{name: "ShouldRefuseAString", have: `{"place_of_birth":"London"}`},
		{name: "ShouldRefuseAnAbsentClaim", have: `{}`},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			actual, ok := unmarshalClaims(t, tc.have).PlaceOfBirth()
			assert.Equal(t, tc.ok, ok)
			assert.Equal(t, tc.expected, actual)
		})
	}
}

func TestClaimsNationalities(t *testing.T) {
	testCases := []struct {
		name     string
		have     string
		expected []string
	}{
		// OpenID Connect for Identity Assurance Claims Registration 1.0 Section 4.3.
		{name: "ShouldReturnTheCodes", have: `{"nationalities":["GB","SL"]}`, expected: []string{"GB", "SL"}},
		{name: "ShouldReturnNothingForAnotherItem", have: `{"nationalities":["GB",1]}`},
		{name: "ShouldReturnNothingForAString", have: `{"nationalities":"GB"}`},
		{name: "ShouldReturnNothingWithoutTheClaim", have: `{}`},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.expected, unmarshalClaims(t, tc.have).Nationalities())
		})
	}
}

func unmarshalClaims(t *testing.T, data string) (claims Claims) {
	t.Helper()

	require.NoError(t, json.Unmarshal([]byte(data), &claims))

	return claims
}
