// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"encoding/json/v2"
	"fmt"
	"math"
	"reflect"
	"slices"
	"time"
)

// Claims are the claims of a JSON Web Token or a UserInfo response, with numbers as float64. They are not redacted when
// they are formatted or logged. Every method is safe to call on nil Claims.
//
// There is a method for each claim with a plain value which OpenID Connect Core 1.0, OpenID Connect Front-Channel Logout
// 1.0, FAPI 1.0 Part 2: Advanced or OpenID Connect for Identity Assurance Claims Registration 1.0 defines for an ID Token.
// One which returns a string is empty when the claim is absent or not a string. Any other claim, such as one with a language
// as 'name#ja-Kana-JP', is read by its name with [Claims.String], [Claims.Strings], [Claims.Bool] and [Claims.Time], or with
// [Claims.Decode].
type Claims map[string]any

// Address is a postal address, OpenID Connect Core 1.0 Section 5.1.1. A server may send any of its members, or only
// Formatted. It is personal data, and is not redacted when it is formatted or logged.
type Address struct {
	// Formatted is the full address for display or a label, which may have several lines.
	Formatted string `json:"formatted,omitempty"`

	// StreetAddress is the street, house number or post office box, which may have several lines.
	StreetAddress string `json:"street_address,omitempty"`

	// Locality is the city.
	Locality string `json:"locality,omitempty"`

	// Region is the state, province or prefecture.
	Region string `json:"region,omitempty"`

	// PostalCode is the postal or zip code.
	PostalCode string `json:"postal_code,omitempty"`

	// Country is the name of the country.
	Country string `json:"country,omitempty"`

	// CountryCode is the ISO 3166 code of the country, which OpenID Connect for Identity Assurance Claims Registration 1.0
	// Section 4.2 adds.
	CountryCode string `json:"country_code,omitempty"`
}

// PlaceOfBirth is where the end user was born, OpenID Connect for Identity Assurance Claims Registration 1.0 Section 4.1. It
// is personal data, and is not redacted when it is formatted or logged.
type PlaceOfBirth struct {
	// Country is the ISO 3166 code of the country.
	Country string `json:"country,omitempty"`

	// Region is the state, province or prefecture.
	Region string `json:"region,omitempty"`

	// Locality is the city.
	Locality string `json:"locality,omitempty"`
}

func cloneValue(value any) any {
	if value == nil {
		return nil
	}

	return cloneReflected(reflect.ValueOf(value)).Interface()
}

func cloneReflected(value reflect.Value) reflect.Value {
	switch kind := value.Kind(); {
	case kind == reflect.Interface && !value.IsNil():
		return cloneReflected(value.Elem())
	case kind == reflect.Map && !value.IsNil():
		cloned := reflect.MakeMapWithSize(value.Type(), value.Len())

		for name, item := range value.Seq2() {
			cloned.SetMapIndex(name, cloneReflected(item))
		}

		return cloned
	case kind == reflect.Slice && !value.IsNil():
		cloned := reflect.MakeSlice(value.Type(), value.Len(), value.Len())

		for i := range value.Len() {
			cloned.Index(i).Set(cloneReflected(value.Index(i)))
		}

		return cloned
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

// Expiry returns the 'exp' claim, when the token expires. It is false as [Claims.Time] is.
func (c Claims) Expiry() (time.Time, bool) {
	return c.Time(claimExpiry)
}

// NotBefore returns the 'nbf' claim, before which the token must not be accepted. It is false as [Claims.Time] is.
func (c Claims) NotBefore() (time.Time, bool) {
	return c.Time(claimNotBefore)
}

// IssuedAt returns the 'iat' claim, when the token was issued. It is false as [Claims.Time] is.
func (c Claims) IssuedAt() (time.Time, bool) {
	return c.Time(claimIssuedAt)
}

// ID returns the 'jti' claim, the identifier of the token.
func (c Claims) ID() string {
	return c.String(claimID)
}

// AuthorizedParty returns the 'azp' claim, the client which the ID Token was issued to.
func (c Claims) AuthorizedParty() string {
	return c.String(claimAuthorizedParty)
}

// Nonce returns the 'nonce' claim, which is that of the authorization request.
func (c Claims) Nonce() string {
	return c.String(claimNonce)
}

// AuthTime returns the 'auth_time' claim, when the end user was authenticated. It is false as [Claims.Time] is.
func (c Claims) AuthTime() (time.Time, bool) {
	return c.Time(ClaimAuthTime)
}

// SessionID returns the 'sid' claim, the session of the end user at the server, which a Logout Token can name.
func (c Claims) SessionID() string {
	return c.String(claimSessionID)
}

// AccessTokenHash returns the 'at_hash' claim, the hash of the access token.
func (c Claims) AccessTokenHash() string {
	return c.String(claimAccessTokenHash)
}

// CodeHash returns the 'c_hash' claim, the hash of the authorization code.
func (c Claims) CodeHash() string {
	return c.String(claimCodeHash)
}

// StateHash returns the 's_hash' claim, the hash of the state of the authorization request.
func (c Claims) StateHash() string {
	return c.String(claimStateHash)
}

// Name returns the 'name' claim, the full name.
func (c Claims) Name() string {
	return c.String(ClaimName)
}

// GivenName returns the 'given_name' claim, the given or first names.
func (c Claims) GivenName() string {
	return c.String(ClaimGivenName)
}

// FamilyName returns the 'family_name' claim, the surnames or last names.
func (c Claims) FamilyName() string {
	return c.String(ClaimFamilyName)
}

// MiddleName returns the 'middle_name' claim, the middle names.
func (c Claims) MiddleName() string {
	return c.String(ClaimMiddleName)
}

// Nickname returns the 'nickname' claim, the casual name.
func (c Claims) Nickname() string {
	return c.String(ClaimNickname)
}

// PreferredUsername returns the 'preferred_username' claim. It is not unique and may change, so it must not identify the
// end user, which [Claims.Issuer] with [Claims.Subject] does.
func (c Claims) PreferredUsername() string {
	return c.String(ClaimPreferredUsername)
}

// Profile returns the 'profile' claim, the URL of the profile page. It is not checked, so it may have any scheme.
func (c Claims) Profile() string {
	return c.String(ClaimProfile)
}

// Picture returns the 'picture' claim, the URL of the profile picture. It is not checked, so it may have any scheme.
func (c Claims) Picture() string {
	return c.String(ClaimPicture)
}

// Website returns the 'website' claim, the URL of the web page or blog. It is not checked, so it may have any scheme.
func (c Claims) Website() string {
	return c.String(ClaimWebsite)
}

// Email returns the 'email' claim. It is not unique and may change, so it must not identify the end user, and
// [Claims.EmailVerified] says whether it is theirs.
func (c Claims) Email() string {
	return c.String(ClaimEmail)
}

// EmailVerified returns whether the 'email_verified' claim is true. It is false for the string "true", which some servers
// send although OpenID Connect Core 1.0 Section 5.1 requires a boolean.
func (c Claims) EmailVerified() bool {
	return c.Bool(ClaimEmailVerified)
}

// Gender returns the 'gender' claim, which is 'female', 'male' or another value.
func (c Claims) Gender() string {
	return c.String(ClaimGender)
}

// Birthdate returns the 'birthdate' claim, as YYYY-MM-DD, with the year 0000 when it is omitted, or as only YYYY.
func (c Claims) Birthdate() string {
	return c.String(ClaimBirthdate)
}

// ZoneInfo returns the 'zoneinfo' claim, a name of the IANA time zone database such as 'Europe/Paris'.
func (c Claims) ZoneInfo() string {
	return c.String(ClaimZoneInfo)
}

// Locale returns the 'locale' claim, a BCP 47 language tag such as 'en-US'. Some servers separate it with an underscore.
func (c Claims) Locale() string {
	return c.String(ClaimLocale)
}

// PhoneNumber returns the 'phone_number' claim. [Claims.PhoneNumberVerified] says whether it is that of the end user.
func (c Claims) PhoneNumber() string {
	return c.String(ClaimPhoneNumber)
}

// PhoneNumberVerified returns whether the 'phone_number_verified' claim is true. It is false for the string "true", as
// [Claims.EmailVerified] is.
func (c Claims) PhoneNumberVerified() bool {
	return c.Bool(ClaimPhoneNumberVerified)
}

// Address returns the 'address' claim. It is false when the claim is absent or not an object. A member which is not a string
// is empty.
func (c Claims) Address() (Address, bool) {
	object, ok := c[ClaimAddress].(map[string]any)
	members := Claims(object)

	return Address{
		Formatted:     members.String("formatted"),
		StreetAddress: members.String("street_address"),
		Locality:      members.String("locality"),
		Region:        members.String("region"),
		PostalCode:    members.String("postal_code"),
		Country:       members.String("country"),
		CountryCode:   members.String("country_code"),
	}, ok
}

// UpdatedAt returns the 'updated_at' claim, when the claims about the end user were last updated. It is false as
// [Claims.Time] is.
func (c Claims) UpdatedAt() (time.Time, bool) {
	return c.Time(ClaimUpdatedAt)
}

// PlaceOfBirth returns the 'place_of_birth' claim. It is false when the claim is absent or not an object. A member which is
// not a string is empty.
func (c Claims) PlaceOfBirth() (PlaceOfBirth, bool) {
	object, ok := c[ClaimPlaceOfBirth].(map[string]any)
	members := Claims(object)

	return PlaceOfBirth{
		Country:  members.String("country"),
		Region:   members.String("region"),
		Locality: members.String("locality"),
	}, ok
}

// Nationalities returns a copy of the 'nationalities' claim, which are ICAO country codes. It is nil when the claim is absent
// or is not an array of only strings, as [Claims.AMR] is.
func (c Claims) Nationalities() []string {
	return c.onlyStrings(ClaimNationalities)
}

// BirthFamilyName returns the 'birth_family_name' claim, the family names at birth.
func (c Claims) BirthFamilyName() string {
	return c.String(ClaimBirthFamilyName)
}

// BirthGivenName returns the 'birth_given_name' claim, the given names at birth.
func (c Claims) BirthGivenName() string {
	return c.String(ClaimBirthGivenName)
}

// BirthMiddleName returns the 'birth_middle_name' claim, the middle names at birth.
func (c Claims) BirthMiddleName() string {
	return c.String(ClaimBirthMiddleName)
}

// Salutation returns the 'salutation' claim, such as 'Mr'.
func (c Claims) Salutation() string {
	return c.String(ClaimSalutation)
}

// Title returns the 'title' claim, such as 'Dr'.
func (c Claims) Title() string {
	return c.String(ClaimTitle)
}

// MSISDN returns the 'msisdn' claim, the mobile phone number in the format of ITU-T E.164.
func (c Claims) MSISDN() string {
	return c.String(ClaimMSISDN)
}

// AlsoKnownAs returns the 'also_known_as' claim, a stage name, religious name or other alias.
func (c Claims) AlsoKnownAs() string {
	return c.String(ClaimAlsoKnownAs)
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

// Bool returns whether a claim is true. It is false when the claim is absent or not a boolean.
func (c Claims) Bool(name string) bool {
	value, _ := c[name].(bool)

	return value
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
	return c.onlyStrings(ClaimAMR)
}

func (c Claims) onlyStrings(name string) []string {
	values := c.Strings(name)

	switch claim := c[name].(type) {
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
