// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2_test

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json/v2"
	"encoding/pem"
	"errors"
	"fmt"
	"html/template"
	"io"
	"log"
	"maps"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"authelia.com/client/oauth2"
)

// An OpenID Connect login of a web application with one issuer. The state of each flow is bound to the browser, and is
// deleted before the response is handled.
func Example_login() {
	const redirectURI = "https://app.example.com/callback"

	client, err := oauth2.NewClient(oauth2.Config{
		Issuer:   "https://idp.example.com",
		ClientID: "example-client",
		Auth:     oauth2.ClientSecretBasic("replace-with-the-client-secret"),
		Scopes:   []string{oauth2.ScopeOpenID, oauth2.ScopeProfile, oauth2.ScopeEmail},
	})
	if err != nil {
		log.Fatal(err)
	}

	states := &browserStates{}
	sessions := &appSessions{}

	http.HandleFunc("GET /login", func(w http.ResponseWriter, r *http.Request) {
		request, err := client.Authorize(r.Context(), redirectURI)
		if err != nil {
			log.Printf("failed to start the login: %v", err)
			http.Error(w, "login is unavailable", http.StatusBadGateway)

			return
		}

		states.bind(w, request.State)
		http.Redirect(w, r, request.URL, http.StatusFound)
	})

	http.HandleFunc("GET /callback", func(w http.ResponseWriter, r *http.Request) {
		response, err := client.ReadCallback(r)
		if err != nil {
			log.Printf("the response could not be read: %v", err)
			http.Error(w, "the response is invalid", http.StatusBadRequest)

			return
		}

		state, ok := states.take(w, r, response.State())
		if !ok {
			http.Error(w, "there is no login in progress", http.StatusBadRequest)

			return
		}

		result, err := response.Exchange(r.Context(), state)
		if err != nil {
			log.Printf("the login failed: %v", err)
			http.Error(w, "the login failed", http.StatusUnauthorized)

			return
		}

		info, err := client.UserInfo(r.Context(), result)
		if err != nil {
			log.Printf("failed to get the user information: %v", err)
			http.Error(w, "the login failed", http.StatusBadGateway)

			return
		}

		// The end user is identified by the issuer and subject together, never by a claim such as the email address.
		log.Printf("signed in %q of %q as %q", result.IDToken.Claims.Subject(), result.Issuer,
			info.Claims.PreferredUsername())

		// The application creates its own session for the end user, with a new identifier, and redirects the browser.
		// Example_logout ends it again.
		//
		// A logout which the server has sent since it answered the login found no session to end. "Finding the sessions" in
		// the documentation of the package says how an application notices it here, after the session has begun.
		sessions.begin(w, result)
		http.Redirect(w, r, "/", http.StatusSeeOther)
	})

	http.HandleFunc("GET /{$}", home(sessions))

	server := &http.Server{Addr: ":8443", ReadHeaderTimeout: 10 * time.Second}

	log.Fatal(server.ListenAndServeTLS("cert.pem", "key.pem"))
}

// A login which the server or another site starts, by sending the browser to an endpoint of the application. This is
// registered at the server as the 'initiate_login_uri', https://app.example.com/initiate.
func Example_initiatedLogin() {
	const redirectURI = "https://app.example.com/callback"

	client, err := oauth2.NewClient(oauth2.Config{
		Issuer:   "https://idp.example.com",
		ClientID: "example-client",
		Auth:     oauth2.ClientSecretBasic("replace-with-the-client-secret"),
		Scopes:   []string{oauth2.ScopeOpenID},
	})
	if err != nil {
		log.Fatal(err)
	}

	clients := map[string]*oauth2.Client{"https://idp.example.com": client}
	states := &browserStates{}
	sessions := &appSessions{}

	// targets has the target of each login by its state. It needs a store like that of the states.
	targets := &sync.Map{}

	initiate := func(w http.ResponseWriter, r *http.Request) {
		// A page of another site must not start the login in a frame. Old browsers do not send the header.
		if destination := r.Header.Get("Sec-Fetch-Dest"); destination != "" && destination != "document" {
			http.Error(w, "the login cannot be started in a frame", http.StatusForbidden)

			return
		}

		initiation, err := oauth2.LoginInitiationFromRequest(r)
		if err != nil {
			log.Printf("the login could not be started: %v", err)
			http.Error(w, "the request is invalid", http.StatusBadRequest)

			return
		}

		client, ok := clients[initiation.Issuer]
		if !ok {
			http.Error(w, "the issuer is unknown", http.StatusBadRequest)

			return
		}

		request, err := client.Authorize(r.Context(), redirectURI, oauth2.WithLoginHint(initiation.LoginHint))
		if err != nil {
			log.Printf("failed to start the login: %v", err)
			http.Error(w, "login is unavailable", http.StatusBadGateway)

			return
		}

		targets.Store(request.State.State, ownTarget("app.example.com", initiation.TargetLinkURI))
		states.bind(w, request.State)
		http.Redirect(w, r, request.URL, http.StatusSeeOther)
	}

	http.HandleFunc("GET /initiate", initiate)
	http.HandleFunc("POST /initiate", initiate)

	http.HandleFunc("GET /callback", func(w http.ResponseWriter, r *http.Request) {
		response, err := client.ReadCallback(r)
		if err != nil {
			log.Printf("the response could not be read: %v", err)
			http.Error(w, "the response is invalid", http.StatusBadRequest)

			return
		}

		state, ok := states.take(w, r, response.State())
		if !ok {
			http.Error(w, "there is no login in progress", http.StatusBadRequest)

			return
		}

		target, ok := targets.LoadAndDelete(state.State)
		if !ok {
			target = "/"
		}

		result, err := response.Exchange(r.Context(), state)
		if err != nil {
			log.Printf("the login failed: %v", err)
			http.Error(w, "the login failed", http.StatusUnauthorized)

			return
		}

		// The end user may not have asked for this login, so it does not replace the session of another.
		session, ok := sessions.find(r)
		if ok && (session.issuer != result.Issuer || session.subject != result.IDToken.Claims.Subject()) {
			http.Error(w, "someone else is signed in, sign out first", http.StatusConflict)

			return
		}

		sessions.begin(w, result)
		http.Redirect(w, r, target.(string), http.StatusSeeOther)
	})

	http.HandleFunc("GET /{$}", home(sessions))

	server := &http.Server{Addr: ":8443", ReadHeaderTimeout: 10 * time.Second}

	log.Fatal(server.ListenAndServeTLS("cert.pem", "key.pem"))
}

// A server which has no ID Token, such as GitHub, with static metadata in place of discovery. The states are bound to
// the browser as in Example_login.
func Example_registration() {
	// The application registers once, and stores the registration as it would a password.
	register := func(ctx context.Context, store func(data []byte) error) error {
		registration, err := oauth2.Register(ctx, oauth2.RegistrationConfig{Issuer: "https://auth.example.com"}, oauth2.ClientMetadata{
			ClientName:               "My App",
			RedirectURIs:             []string{"https://app.example.com/callback"},
			GrantTypes:               []string{"authorization_code", "refresh_token"},
			TokenEndpointAuthMethod:  "client_secret_basic",
			IDTokenSignedResponseAlg: oauth2.SigningAlgES256,
		}, oauth2.WithInitialAccessToken(os.Getenv("INITIAL_ACCESS_TOKEN")))
		if err != nil {
			return err
		}

		// The server may have registered something else, which matters for these.
		for _, name := range registration.Replaced {
			if name == "redirect_uris" || name == "grant_types" {
				return fmt.Errorf("the server changed the %s", name)
			}
		}

		data, err := json.Marshal(registration)
		if err != nil {
			return err
		}

		return store(data)
	}

	// Each start of the application uses what was stored.
	newClient := func(data []byte) (*oauth2.Client, error) {
		var registration oauth2.Registration

		if err := json.Unmarshal(data, &registration); err != nil {
			return nil, err
		}

		config, err := registration.Apply(oauth2.Config{Scopes: []string{oauth2.ScopeOpenID, "email"}})
		if err != nil {
			return nil, err
		}

		return oauth2.NewClient(config)
	}

	_, _ = register, newClient
}

func Example_oauth2() {
	const redirectURI = "https://app.example.com/callback"

	httpClient := &http.Client{Timeout: 10 * time.Second}

	client, err := oauth2.NewClient(oauth2.Config{
		// GitHub names this issuer in the 'iss' parameter of its responses, which must equal it.
		Issuer:     "https://github.com/login/oauth",
		ClientID:   "replace-with-the-client-id",
		Auth:       oauth2.ClientSecretPost("replace-with-the-client-secret"),
		Scopes:     []string{"read:user"},
		HTTPClient: httpClient,
		Discovery:  oauth2.DiscoveryDisabled,
		Metadata: oauth2.Metadata{
			AuthorizationEndpoint: "https://github.com/login/oauth/authorize",
			TokenEndpoint:         "https://github.com/login/oauth/access_token",

			// GitHub says both in the metadata which it publishes.
			CodeChallengeMethodsSupported:              []string{"S256"},
			AuthorizationResponseIssParameterSupported: new(true),
		},
	})
	if err != nil {
		log.Fatal(err)
	}

	states := &browserStates{}

	http.HandleFunc("GET /login", func(w http.ResponseWriter, r *http.Request) {
		request, err := client.Authorize(r.Context(), redirectURI)
		if err != nil {
			log.Printf("failed to start the login: %v", err)
			http.Error(w, "login is unavailable", http.StatusBadGateway)

			return
		}

		states.bind(w, request.State)
		http.Redirect(w, r, request.URL, http.StatusFound)
	})

	http.HandleFunc("GET /callback", func(w http.ResponseWriter, r *http.Request) {
		response, err := client.ReadCallback(r)
		if err != nil {
			log.Printf("the response could not be read: %v", err)
			http.Error(w, "the response is invalid", http.StatusBadRequest)

			return
		}

		state, ok := states.take(w, r, response.State())
		if !ok {
			http.Error(w, "there is no login in progress", http.StatusBadRequest)

			return
		}

		result, err := response.Exchange(r.Context(), state)
		if err != nil {
			log.Printf("the login failed: %v", err)
			http.Error(w, "the login failed", http.StatusUnauthorized)

			return
		}

		// GitHub separates the scopes by commas, so Token.Scopes has one element, such as "read:user,user:email".
		log.Printf("granted: %q", result.Token.Scopes)

		// There is no ID Token, so the end user is whoever the API says the access token belongs to.
		api := oauth2.NewHTTPClient(oauth2.StaticTokenSource(&result.Token), oauth2.WithBaseHTTPClient(httpClient))

		id, err := githubUserID(r.Context(), api)
		if err != nil {
			log.Printf("failed to get the user: %v", err)
			http.Error(w, "the login failed", http.StatusBadGateway)

			return
		}

		log.Printf("signed in user %d", id)

		// Here the application creates its own session for the end user, with a new identifier, and redirects the
		// browser.
	})

	server := &http.Server{Addr: ":8443", ReadHeaderTimeout: 10 * time.Second}

	log.Fatal(server.ListenAndServeTLS("cert.pem", "key.pem"))
}

// A login with Telegram, an OpenID Connect server which has no UserInfo endpoint, so every claim is in the ID Token. The
// client ID and secret are those which BotFather shows for the bot, where the redirect URI must be registered too. The states
// are bound to the browser as in Example_login.
func Example_telegram() {
	const redirectURI = "https://app.example.com/callback/telegram"

	client, err := oauth2.NewClient(oauth2.Config{
		Issuer:   "https://oauth.telegram.org",
		ClientID: "replace-with-the-client-id",
		Auth:     oauth2.ClientSecretBasic("replace-with-the-client-secret"),
		Scopes:   []string{oauth2.ScopeOpenID, oauth2.ScopeProfile},

		// The metadata of Telegram does not say that a response has the 'iss' parameter. So no client of another issuer may
		// use this redirect URI.
		AllowMissingIssuerParameter: true,

		// Telegram documents the nonce only for its own JavaScript library. If a login fails because the ID Token has none,
		// and only then, set DisableNonce. PKCE, which Telegram supports, then protects the login.
	})
	if err != nil {
		log.Fatal(err)
	}

	states := &browserStates{}
	sessions := &appSessions{}

	http.HandleFunc("GET /login/telegram", func(w http.ResponseWriter, r *http.Request) {
		request, err := client.Authorize(r.Context(), redirectURI)
		if err != nil {
			log.Printf("failed to start the login: %v", err)
			http.Error(w, "login is unavailable", http.StatusBadGateway)

			return
		}

		states.bind(w, request.State)
		http.Redirect(w, r, request.URL, http.StatusFound)
	})

	http.HandleFunc("GET /callback/telegram", func(w http.ResponseWriter, r *http.Request) {
		response, err := client.ReadCallback(r)
		if err != nil {
			log.Printf("the response could not be read: %v", err)
			http.Error(w, "the response is invalid", http.StatusBadRequest)

			return
		}

		state, ok := states.take(w, r, response.State())
		if !ok {
			http.Error(w, "there is no login in progress", http.StatusBadRequest)

			return
		}

		result, err := response.Exchange(r.Context(), state)
		if err != nil {
			log.Printf("the login failed: %v", err)
			http.Error(w, "the login failed", http.StatusUnauthorized)

			return
		}

		// The end user is identified by the issuer and the 'sub' claim. The 'id' claim is another value.
		claims := result.IDToken.Claims
		log.Printf("signed in %q of %q as %q", claims.Subject(), result.Issuer, claims.String(oauth2.ClaimPreferredUsername))

		sessions.begin(w, result)
		http.Redirect(w, r, "/", http.StatusSeeOther)
	})

	http.HandleFunc("GET /{$}", home(sessions))

	server := &http.Server{Addr: ":8443", ReadHeaderTimeout: 10 * time.Second}

	log.Fatal(server.ListenAndServeTLS("cert.pem", "key.pem"))
}

// An API client which refreshes its access token, and saves each new result so that a rotated refresh token is not lost.
func Example_tokenSource() {
	const path = "result.json"

	httpClient := &http.Client{Timeout: 10 * time.Second}

	client, err := oauth2.NewClient(oauth2.Config{
		Issuer:     "https://idp.example.com",
		ClientID:   "example-client",
		Auth:       oauth2.NoClientSecret(),
		Scopes:     []string{oauth2.ScopeOpenID, oauth2.ScopeOfflineAccess},
		HTTPClient: httpClient,
	})
	if err != nil {
		log.Fatal(err)
	}

	data, err := os.ReadFile(path)
	if err != nil {
		log.Fatal(err)
	}

	result := &oauth2.Result{}
	if err = json.Unmarshal(data, result); err != nil {
		log.Fatal(err)
	}

	save := func(_ context.Context, result *oauth2.Result) error {
		return saveResult(path, result)
	}

	// Use one source for a result, as two would each send the same refresh token.
	source := client.TokenSource(result, oauth2.OnRefresh(save))
	api := oauth2.NewHTTPClient(source, oauth2.WithBaseHTTPClient(httpClient))

	ctx := context.Background()

	for range time.Tick(time.Minute) {
		request, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://api.example.com/things", nil)
		if err != nil {
			log.Fatal(err)
		}

		// A failure of save is always returned here. The program must not end on it, as only the source has the new
		// result, which it saves on the next call. A failure of a refresh is returned only once the access token has
		// expired.
		response, err := api.Do(request)
		if err != nil {
			log.Print(err)

			var serverError *oauth2.ServerError
			if errors.As(err, &serverError) && serverError.Code == "invalid_grant" {
				return
			}

			continue
		}

		_ = response.Body.Close()

		log.Print(response.Status)
	}
}

// Before something sensitive, the end user who is signed in has to authenticate again, and nobody else can do it for them. The
// request also asks for an email address, which the server may leave out. The rest is as in the login example.
func ExampleWithClaims() {
	again := func(ctx context.Context, client *oauth2.Client, signedIn *oauth2.Result) (*oauth2.AuthorizationRequest, error) {
		return client.Authorize(ctx, "https://app.example.com/callback", oauth2.WithMaxAge(0), oauth2.WithClaims(oauth2.ClaimsRequest{
			UserInfo: map[string]oauth2.ClaimRequest{oauth2.ClaimEmail: {Essential: true}, oauth2.ClaimEmailVerified: {}},
			IDToken:  map[string]oauth2.ClaimRequest{oauth2.ClaimSubject: {Value: signedIn.IDToken.Claims.Subject()}},
		}))
	}

	// The exchange fails for another end user, but not for a claim which is absent.
	email := func(ctx context.Context, client *oauth2.Client, result *oauth2.Result) (string, error) {
		info, err := client.UserInfo(ctx, result)
		if err != nil {
			return "", err
		}

		address := info.Claims.Email()
		if address == "" {
			return "", errors.New("the server did not return an email address")
		}

		return address, nil
	}

	_, _ = again, email
}

// Where the claims of a login should be. Those of a scope are in the UserInfo response, and the 'claims' parameter has also
// requested the email address of the ID Token.
func ExampleResult_ClaimLocations() {
	result := &oauth2.Result{
		Scopes:          []string{oauth2.ScopeOpenID, oauth2.ScopeProfile, oauth2.ScopeEmail},
		Token:           oauth2.Token{AccessToken: "example"},
		RequestedClaims: oauth2.RequestedClaims{IDToken: []string{oauth2.ClaimEmail}},
	}

	for _, claim := range []string{oauth2.ClaimAuthTime, oauth2.ClaimName, oauth2.ClaimEmail, "groups"} {
		locations := result.ClaimLocations(claim)

		fmt.Printf("%s: id token %t, userinfo %t\n", claim, locations.IDToken, locations.UserInfo)
	}

	// Output:
	// auth_time: id token true, userinfo false
	// name: id token false, userinfo true
	// email: id token true, userinfo true
	// groups: id token false, userinfo false
}

// The end user is known before the code is exchanged, as the server returns an ID Token beside it. The response is a form
// post from the site of the server, so the cookie which finds the state is one which the browser sends with it. The rest is
// as in the login example.
func ExampleWithHybridFlow() {
	begin := func(w http.ResponseWriter, r *http.Request, client *oauth2.Client, save func(oauth2.State) (key string, err error)) {
		request, err := client.Authorize(r.Context(), "https://app.example.com/callback", oauth2.WithHybridFlow(oauth2.HybridCodeIDToken))
		if err != nil {
			http.Error(w, "the login could not be started", http.StatusBadGateway)

			return
		}

		key, err := save(request.State)
		if err != nil {
			http.Error(w, "the login could not be started", http.StatusInternalServerError)

			return
		}

		http.SetCookie(w, &http.Cookie{
			Name: "__Host-login", Value: key, Path: "/", MaxAge: 600, Secure: true, HttpOnly: true, SameSite: http.SameSiteNoneMode,
		})
		http.Redirect(w, r, request.URL, http.StatusFound)
	}

	_ = begin
}

// The endpoint to which the page at the redirect URI posts the fragment of its URL, 'location.hash', when the login was started
// with ResponseModeFragment. "Responses in the fragment" in the documentation of the package has the script of the page. The
// rest is as in the login example.
func ExampleCallbackFragment() {
	finish := func(w http.ResponseWriter, r *http.Request, client *oauth2.Client, states *browserStates, sessions *appSessions) {
		fragment, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 64<<10))
		if err != nil {
			http.Error(w, "the response could not be read", http.StatusBadRequest)

			return
		}

		mode, parameters, err := oauth2.CallbackFragment(string(fragment))
		if err != nil {
			http.Error(w, "the response is invalid", http.StatusBadRequest)

			return
		}

		response, err := client.ReadCallbackValues(r.Context(), mode, parameters)
		if err != nil {
			http.Error(w, "the response is invalid", http.StatusBadRequest)

			return
		}

		state, ok := states.take(w, r, response.State())
		if !ok {
			http.Error(w, "there is no login in progress", http.StatusBadRequest)

			return
		}

		result, err := response.Exchange(r.Context(), state)
		if err != nil {
			log.Printf("the login failed: %v", err)
			http.Error(w, "the login failed", http.StatusUnauthorized)

			return
		}

		// The page goes on to the application when it sees this status.
		sessions.begin(w, result)
		w.WriteHeader(http.StatusNoContent)
	}

	_ = finish
}

// The details of one payment, RFC 9396. They are pushed to the server, so that the end user cannot change the amount in the
// URL, and compared with what was granted, as the end user may have granted less. The rest is as in the login example.
func ExampleWithAuthorizationDetails() {
	type payment struct {
		oauth2.AuthorizationDetailFields

		Amount   string `json:"amount"`
		Currency string `json:"currency"`
		Creditor string `json:"creditor"`
	}

	requested := payment{
		Type: "payment_initiation", Actions: []string{"initiate"},
		Amount:   "123.50",
		Currency: "EUR",
		Creditor: "Example Shop",
	}

	begin := func(ctx context.Context, client *oauth2.Client) (*oauth2.AuthorizationRequest, error) {
		return client.Authorize(ctx, "https://shop.example.com/callback", oauth2.WithPAR(), oauth2.WithAuthorizationDetails(requested))
	}

	granted := func(result *oauth2.Result) bool {
		return slices.ContainsFunc(result.Token.AuthorizationDetails, func(detail oauth2.AuthorizationDetail) bool {
			var answer payment

			return detail.Type() == requested.Type && detail.Decode(&answer) == nil && slices.Contains(answer.Actions, "initiate") &&
				answer.Amount == requested.Amount && answer.Currency == requested.Currency && answer.Creditor == requested.Creditor
		})
	}

	_, _ = begin, granted
}

// A command line tool which signs its user in with the device authorization grant.
func ExampleWithRequestReference() {
	newRequestObjects := func(key crypto.Signer, store func(ctx context.Context, id, object string, expires time.Time) error) (*oauth2.RequestObjects, error) {
		publish := func(ctx context.Context, object string, expires time.Time) (string, error) {
			// The path cannot be guessed, as whoever knows it can read the request.
			id := rand.Text()

			return "https://app.example.com/requests/" + id, store(ctx, id, object, expires)
		}

		return oauth2.NewRequestObjects(key, oauth2.SigningAlgES256, "signing-key", oauth2.WithRequestReference(publish))
	}

	// This answers GET /requests/{id}. The server may ask more than once until the object expires.
	serve := func(load func(ctx context.Context, id string) (object string, ok bool)) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			object, ok := load(r.Context(), r.PathValue("id"))
			if !ok {
				http.NotFound(w, r)

				return
			}

			w.Header().Set("Content-Type", "application/oauth-authz-req+jwt")
			w.Header().Set("Cache-Control", "no-store")

			_, _ = io.WriteString(w, object)
		}
	}

	_, _ = newRequestObjects, serve
}

func Example_deviceFlow() {
	client, err := oauth2.NewClient(oauth2.Config{
		Issuer:   "https://idp.example.com",
		ClientID: "example-cli",
		Auth:     oauth2.NoClientSecret(),
		Scopes:   []string{oauth2.ScopeOpenID, oauth2.ScopeOfflineAccess},
	})
	if err != nil {
		log.Fatal(err)
	}

	ctx := context.Background()

	device, err := client.DeviceAuthorize(ctx)
	if err != nil {
		log.Fatal(err)
	}

	// The code is always shown. A program which also opens the URL must do so without a shell.
	log.Printf("visit %s and enter the code %s", device.VerificationURI, device.UserCode)

	// This waits until the end user has answered or the code has expired.
	result, err := client.DeviceWait(ctx, device)

	switch {
	case errors.Is(err, oauth2.ErrDeviceDenied):
		log.Fatal("the request was denied")
	case errors.Is(err, oauth2.ErrDeviceExpired):
		log.Fatal("the code has expired")
	case err != nil:
		log.Fatal(err)
	}

	// The device flow requires an ID Token when the scopes include 'openid'.
	log.Printf("signed in %q of %q", result.IDToken.Claims.Subject(), result.Issuer)

	// Example_tokenSource shows how to use such a file, with a client of the same issuer and client ID.
	if err = saveResult("result.json", result); err != nil {
		log.Fatal(err)
	}
}

// A service which calls an API for itself. It has no end user, and normally gets no refresh token, so the source repeats
// the grant when the access token is about to expire.
func Example_clientCredentials() {
	httpClient := &http.Client{Timeout: 10 * time.Second}

	client, err := oauth2.NewClient(oauth2.Config{
		Issuer:     "https://idp.example.com",
		ClientID:   "example-service",
		Auth:       oauth2.ClientSecretBasic("replace-with-the-client-secret"),
		Scopes:     []string{"things.read"},
		HTTPClient: httpClient,
	})
	if err != nil {
		log.Fatal(err)
	}

	source := client.GrantTokenSource(func(ctx context.Context) (*oauth2.Result, error) {
		return client.ClientCredentials(ctx, oauth2.WithResources("https://api.example.com"))
	})

	api := oauth2.NewHTTPClient(source, oauth2.WithBaseHTTPClient(httpClient))

	request, err := http.NewRequestWithContext(context.Background(), http.MethodGet, "https://api.example.com/things", nil)
	if err != nil {
		log.Fatal(err)
	}

	response, err := api.Do(request)
	if err != nil {
		log.Fatal(err)
	}

	_ = response.Body.Close()

	log.Print(response.Status)
}

// A resource server, which asks the authorization server about the access token of each request. An active token is not
// permission, so its expiry, audience and scopes are checked too.
func Example_resourceServer() {
	client, err := oauth2.NewClient(oauth2.Config{
		Issuer:   "https://idp.example.com",
		ClientID: "example-resource-server",
		Auth:     oauth2.ClientSecretBasic("replace-with-the-client-secret"),
		// There is no 'openid' scope, so this is needed for a server without the metadata of RFC 8414.
		Discovery: oauth2.DiscoveryOpenID,
	})
	if err != nil {
		log.Fatal(err)
	}

	http.HandleFunc("GET /things", func(w http.ResponseWriter, r *http.Request) {
		scheme, token, _ := strings.Cut(r.Header.Get("Authorization"), " ")
		if !strings.EqualFold(scheme, "Bearer") || token == "" {
			w.Header().Set("WWW-Authenticate", "Bearer")
			http.Error(w, "an access token is required", http.StatusUnauthorized)

			return
		}

		answer, err := client.Introspect(r.Context(), token, oauth2.TokenTypeHintAccessToken)
		if err != nil {
			// Nothing is known about the token, so this is neither permission nor a reason to discard the token.
			log.Printf("failed to introspect the token: %v", err)
			http.Error(w, "the token cannot be checked", http.StatusServiceUnavailable)

			return
		}

		if !usable(answer, "https://api.example.com", time.Now()) {
			w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
			http.Error(w, "the access token is not accepted", http.StatusUnauthorized)

			return
		}

		if !slices.Contains(answer.Scopes(), "things.read") {
			w.Header().Set("WWW-Authenticate", `Bearer error="insufficient_scope", scope="things.read"`)
			http.Error(w, "the access token does not have the scope", http.StatusForbidden)

			return
		}

		// The subject may be the client itself, or absent, when the token was issued without an end user.
		log.Printf("a request of %q", answer.Claims.Subject())

		w.WriteHeader(http.StatusNoContent)
	})

	server := &http.Server{Addr: ":8443", ReadHeaderTimeout: 10 * time.Second}

	log.Fatal(server.ListenAndServeTLS("cert.pem", "key.pem"))
}

// A command line tool whose tokens are bound to a key, DPoP. It stores two things: the key, which it generates once,
// and the Result, which names the key by its thumbprint. A later run loads both, and signs in again only when the
// stored login has ended.
//
// Two runs must not overlap, for which a real tool needs a lock. Both could refresh with the same refresh token, which a
// server that rotates them accepts once: it may end the login, and the run which it refuses removes what the other saved.
func Example_dpop() {
	const path = "cli-result.json"

	key, err := dpopKey("dpop-key.pem")
	if err != nil {
		log.Fatal(err)
	}

	keys := oauth2.StaticDPoPKey(key)
	httpClient := &http.Client{Timeout: 10 * time.Second}

	client, err := oauth2.NewClient(oauth2.Config{
		Issuer:     "https://idp.example.com",
		ClientID:   "example-cli",
		Auth:       oauth2.NoClientSecret(),
		Scopes:     []string{oauth2.ScopeOpenID, oauth2.ScopeOfflineAccess},
		HTTPClient: httpClient,
		DPoP:       keys,
	})
	if err != nil {
		log.Fatal(err)
	}

	ctx := context.Background()
	result := &oauth2.Result{}

	switch data, err := os.ReadFile(path); {
	case errors.Is(err, os.ErrNotExist):
		device, err := client.DeviceAuthorize(ctx)
		if err != nil {
			log.Fatal(err)
		}

		log.Printf("visit %s and enter the code %s", device.VerificationURI, device.UserCode)

		if result, err = client.DeviceWait(ctx, device); err != nil {
			log.Fatal(err)
		}

		if err = saveResult(path, result); err != nil {
			log.Fatal(err)
		}
	case err != nil:
		log.Fatal(err)
	default:
		if err = json.Unmarshal(data, result); err != nil {
			log.Fatal(err)
		}
	}

	// The source refreshes when the access token is about to expire, with a proof of the key. A server may rotate the
	// refresh token, so the source saves each new result.
	save := func(_ context.Context, result *oauth2.Result) error {
		return saveResult(path, result)
	}

	// The API client needs the keys too, as it sends a proof with each request.
	api := oauth2.NewHTTPClient(client.TokenSource(result, oauth2.OnRefresh(save)),
		oauth2.WithDPoPKeys(keys), oauth2.WithBaseHTTPClient(httpClient))

	request, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://api.example.com/things", nil)
	if err != nil {
		log.Fatal(err)
	}

	response, err := api.Do(request)

	// A login which has ended can no longer be refreshed, so it is removed, and the next run signs in again.
	if ended(err) {
		if err = os.Remove(path); err != nil {
			log.Fatal(err)
		}

		log.Fatal("the login has ended, run again to sign in")
	}

	if err != nil {
		log.Fatal(err)
	}

	_ = response.Body.Close()

	log.Print(response.Status)
}

// A service which authenticates with a certificate, and calls an API which only accepts its token with that
// certificate.
func Example_mutualTLS() {
	certificate, err := tls.LoadX509KeyPair("client.crt", "client.key")
	if err != nil {
		log.Fatal(err)
	}

	httpClient, err := oauth2.HTTPClientWithCertificate(nil, certificate)
	if err != nil {
		log.Fatal(err)
	}

	client, err := oauth2.NewClient(oauth2.Config{
		Issuer:     "https://idp.example.com",
		ClientID:   "example-service",
		Auth:       oauth2.TLSClientAuth(),
		Scopes:     []string{"things.read"},
		HTTPClient: httpClient,
	})
	if err != nil {
		log.Fatal(err)
	}

	source := client.GrantTokenSource(func(ctx context.Context) (*oauth2.Result, error) {
		return client.ClientCredentials(ctx)
	})

	// Without this the API would not get the certificate to which the token is bound.
	api := oauth2.NewHTTPClient(source, oauth2.WithBaseHTTPClient(httpClient))

	request, err := http.NewRequestWithContext(context.Background(), http.MethodGet, "https://api.example.com/things", nil)
	if err != nil {
		log.Fatal(err)
	}

	response, err := api.Do(request)
	if err != nil {
		log.Fatal(err)
	}

	_ = response.Body.Close()

	log.Print(response.Status)
}

// A logout which the end user starts in the application, OpenID Connect RP-Initiated Logout. The sessions are those
// which the handler of the callback of Example_login begins.
func Example_logout() {
	const returnURI = "https://app.example.com/logged-out"

	const issuer = "https://idp.example.com"

	client, err := oauth2.NewClient(oauth2.Config{
		Issuer:   issuer,
		ClientID: "example-client",
		Auth:     oauth2.ClientSecretBasic("replace-with-the-client-secret"),
		Scopes:   []string{oauth2.ScopeOpenID},
	})
	if err != nil {
		log.Fatal(err)
	}

	sessions := &appSessions{}
	clients := map[string]*oauth2.Client{issuer: client}

	// The button which logs out is a form of the application which is posted.
	http.Handle("POST /logout", signOut(clients, sessions, returnURI))
	http.HandleFunc("GET /logged-out", loggedOut(clients))

	server := &http.Server{Addr: ":8443", ReadHeaderTimeout: 10 * time.Second}

	log.Fatal(server.ListenAndServeTLS("cert.pem", "key.pem"))
}

// A logout which the server sends, OpenID Connect Back-Channel Logout. The URL of the handler is registered at the
// server as the back-channel logout URI of the client, and the sessions are those of Example_login. An application whose
// processes share their sessions also gives Config.LogoutReplay a store which they share.
func Example_backChannelLogout() {
	client, err := oauth2.NewClient(oauth2.Config{
		Issuer:   "https://idp.example.com",
		ClientID: "example-client",
		Auth:     oauth2.ClientSecretBasic("replace-with-the-client-secret"),
		Scopes:   []string{oauth2.ScopeOpenID},
	})
	if err != nil {
		log.Fatal(err)
	}

	sessions := &appSessions{}

	http.HandleFunc("POST /backchannel-logout", backChannelLogout(client, sessions.End))

	server := &http.Server{Addr: ":8443", ReadHeaderTimeout: 10 * time.Second}

	log.Fatal(server.ListenAndServeTLS("cert.pem", "key.pem"))
}

// A logout which the server sends through the browser, OpenID Connect Front-Channel Logout. The URL of the handler is
// registered at the server as the 'frontchannel_logout_uri' of the client, with 'frontchannel_logout_session_required', and
// the sessions are those of Example_login. Prefer Example_backChannelLogout where the server supports it.
func Example_frontChannelLogout() {
	sessions := &appSessions{}

	// The server loads this in a frame, so no header of the application, or of a proxy before it, may forbid that:
	// 'X-Frame-Options' is not sent, and the 'frame-ancestors' of a Content-Security-Policy have the origin of the server.
	http.HandleFunc("GET /frontchannel-logout", frontChannelLogout(sessions.End))

	server := &http.Server{Addr: ":8443", ReadHeaderTimeout: 10 * time.Second}

	log.Fatal(server.ListenAndServeTLS("cert.pem", "key.pem"))
}

// A page which notices that the end user has logged out of the server, OpenID Connect Session Management. The sessions are
// those of Example_login. Most browsers now keep the server from seeing its own cookie in the frame, and it then answers
// that something has changed although nothing has: prefer Example_backChannelLogout where the server supports it.
func Example_sessionManagement() {
	const redirectURI = "https://app.example.com/recheck/callback"

	client, err := oauth2.NewClient(oauth2.Config{
		Issuer:   "https://idp.example.com",
		ClientID: "example-client",
		Auth:     oauth2.ClientSecretBasic("replace-with-the-client-secret"),
		Scopes:   []string{oauth2.ScopeOpenID},
	})
	if err != nil {
		log.Fatal(err)
	}

	states := &browserStates{}
	sessions := &appSessions{}

	http.HandleFunc("GET /{$}", watchedPage(client, sessions))

	// This asks the server, without showing anything, whether the same end user is still signed in.
	http.HandleFunc("GET /recheck", func(w http.ResponseWriter, r *http.Request) {
		session, ok := sessions.find(r)
		if !ok {
			http.Redirect(w, r, "/login", http.StatusSeeOther)

			return
		}

		request, err := client.Authorize(r.Context(), redirectURI, oauth2.WithPrompt(oauth2.PromptNone),
			oauth2.WithIDTokenHint(session.result.IDToken.Raw))
		if err != nil {
			log.Printf("failed to ask the server again: %v", err)
			http.Error(w, "the server is unavailable", http.StatusBadGateway)

			return
		}

		states.bind(w, request.State)
		http.Redirect(w, r, request.URL, http.StatusSeeOther)
	})

	http.HandleFunc("GET /recheck/callback", func(w http.ResponseWriter, r *http.Request) {
		response, err := client.ReadCallback(r)
		if err != nil {
			log.Printf("the response could not be read: %v", err)
			http.Error(w, "the response is invalid", http.StatusBadRequest)

			return
		}

		state, ok := states.take(w, r, response.State())
		if !ok {
			http.Error(w, "there is no login in progress", http.StatusBadRequest)

			return
		}

		// Whatever the outcome the old session ends. A new one, which has the new session state, only begins for the same end
		// user, as the hint is compared with the new ID Token. An error such as 'login_required' is a logout.
		result, err := response.Exchange(r.Context(), state)

		sessions.take(w, r)

		if err != nil {
			log.Printf("the end user is no longer signed in at the server: %v", err)
			signedOut(w)

			return
		}

		sessions.begin(w, result)
		http.Redirect(w, r, "/", http.StatusSeeOther)
	})

	server := &http.Server{Addr: ":8443", ReadHeaderTimeout: 10 * time.Second}

	log.Fatal(server.ListenAndServeTLS("cert.pem", "key.pem"))
}

type browserStates struct {
	mu     sync.Mutex
	states map[string]oauth2.State
}

func (s *browserStates) bind(w http.ResponseWriter, state oauth2.State) {
	secret := rand.Text()

	s.mu.Lock()
	defer s.mu.Unlock()

	if s.states == nil {
		s.states = map[string]oauth2.State{}
	}

	s.states[secret] = state

	// A Lax cookie is not sent with the cross-site POST of the form post response mode, which needs SameSite=None.
	http.SetCookie(w, &http.Cookie{
		Name: stateCookie + state.State, Value: secret, Path: "/", Expires: state.ExpiresAt,
		Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode,
	})
}

func (s *browserStates) take(w http.ResponseWriter, r *http.Request, value string) (oauth2.State, bool) {
	cookie, err := r.Cookie(stateCookie + value)
	if err != nil {
		return oauth2.State{}, false
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	state, ok := s.states[cookie.Value]
	if !ok || state.State != value {
		return oauth2.State{}, false
	}

	delete(s.states, cookie.Value)

	http.SetCookie(w, &http.Cookie{Name: cookie.Name, Path: "/", MaxAge: -1, Secure: true, HttpOnly: true})

	return state, true
}

func ownTarget(host, uri string) string {
	target, err := url.Parse(uri)
	if err != nil || target.Scheme != "https" || target.Host != host || target.User != nil {
		return "/"
	}

	return target.String()
}

func githubUserID(ctx context.Context, api *http.Client) (int64, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://api.github.com/user", nil)
	if err != nil {
		return 0, err
	}

	response, err := api.Do(request)
	if err != nil {
		return 0, err
	}

	defer response.Body.Close()

	if response.StatusCode != http.StatusOK {
		return 0, errors.New("the user could not be read: " + response.Status)
	}

	var user struct {
		ID int64 `json:"id"`
	}

	if err = json.UnmarshalRead(io.LimitReader(response.Body, 1<<20), &user); err != nil {
		return 0, err
	}

	// A response without the member must not sign in a user 0.
	if user.ID == 0 {
		return 0, errors.New("the response has no user id")
	}

	return user.ID, nil
}

func ended(err error) bool {
	if refused, ok := errors.AsType[*oauth2.ServerError](err); ok && refused.Code == "invalid_grant" {
		return true
	}

	return errors.Is(err, oauth2.ErrRefreshTokenMissing) || errors.Is(err, oauth2.ErrDPoPKeyMissing)
}

func dpopKey(path string) (*oauth2.DPoPKey, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		if err = createKey(path); err == nil {
			data, err = os.ReadFile(path)
		}
	}

	if err != nil {
		return nil, err
	}

	block, _ := pem.Decode(data)
	if block == nil {
		return nil, errors.New("the key file is not pem")
	}

	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, err
	}

	return oauth2.NewDPoPKey(key, "ES256")
}

func createKey(path string) error {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}

	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return err
	}

	// CreateTemp makes a new file with mode 0600.
	file, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".*")
	if err != nil {
		return err
	}

	defer os.Remove(file.Name())

	_, err = file.Write(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	if err == nil {
		err = file.Sync()
	}

	if err = errors.Join(err, file.Close()); err != nil {
		return err
	}

	// Unlike a rename, a link fails when there is a file at path already.
	if err = os.Link(file.Name(), path); errors.Is(err, os.ErrExist) {
		return nil
	}

	return err
}

func usable(answer *oauth2.Introspection, audience string, now time.Time) bool {
	if !answer.Active || answer.Claims["cnf"] != nil {
		return false
	}

	expiry, ok := answer.Claims.Expiry()
	if !ok || !now.Before(expiry) {
		return false
	}

	audiences, _ := answer.Claims.Audience()

	return slices.Contains(audiences, audience)
}

func saveResult(path string, result *oauth2.Result) error {
	data, err := json.Marshal(result)
	if err != nil {
		return err
	}

	// CreateTemp makes a new file with mode 0600, so the mode of an earlier file is never kept.
	file, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".*")
	if err != nil {
		return err
	}

	// This finds nothing to remove once the file has been renamed.
	defer os.Remove(file.Name())

	_, err = file.Write(data)
	if err == nil {
		err = file.Sync()
	}

	if err = errors.Join(err, file.Close()); err != nil {
		return err
	}

	return os.Rename(file.Name(), path)
}

type appSession struct {
	result *oauth2.Result

	issuer, subject, sid string
}

type appSessions struct {
	mu       sync.Mutex
	sessions map[string]appSession
}

func (s *appSessions) begin(w http.ResponseWriter, result *oauth2.Result) {
	session := appSession{result: result, issuer: result.Issuer}

	if result.IDToken != nil {
		session.subject = result.IDToken.Claims.Subject()
		session.sid = result.IDToken.Claims.SessionID()
	}

	id := rand.Text()

	s.mu.Lock()
	defer s.mu.Unlock()

	if s.sessions == nil {
		s.sessions = map[string]appSession{}
	}

	s.sessions[id] = session

	http.SetCookie(w, &http.Cookie{
		Name: sessionCookie, Value: id, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode,
	})
}

func (s *appSessions) find(r *http.Request) (appSession, bool) {
	cookie, err := r.Cookie(sessionCookie)
	if err != nil {
		return appSession{}, false
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	session, ok := s.sessions[cookie.Value]

	return session, ok
}

func home(sessions *appSessions) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		// The browser must not show the page again after a logout.
		w.Header().Set("Cache-Control", "no-store")

		session, ok := sessions.find(r)
		if !ok {
			_, _ = io.WriteString(w, "You are not signed in.\n")

			return
		}

		_, _ = io.WriteString(w, "You are signed in as "+session.subject+" of "+session.issuer+".\n")
	}
}

// take ends the session of the browser which made the request, and returns it. What else the application keeps for the
// login ends here too: a DPoP key of its own is deleted, and a refresh token which was issued without 'offline_access'
// is revoked (Back-Channel Logout Section 2.7).
func (s *appSessions) take(w http.ResponseWriter, r *http.Request) (appSession, bool) {
	cookie, err := r.Cookie(sessionCookie)
	if err != nil {
		return appSession{}, false
	}

	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Path: "/", MaxAge: -1, Secure: true, HttpOnly: true})

	s.mu.Lock()
	defer s.mu.Unlock()

	session, ok := s.sessions[cookie.Value]
	delete(s.sessions, cookie.Value)

	return session, ok
}

// End ends the sessions which a Logout Token is about, as the comment of Client.BackChannelLogout says. Finding none is
// success, as the end user may have logged out already. What else the application keeps for a login which ends here is
// deleted too, as in take: its DPoP key, and a refresh token which was issued without 'offline_access' is revoked
// (Back-Channel Logout Section 2.7).
func (s *appSessions) End(_ context.Context, token oauth2.LogoutToken) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	maps.DeleteFunc(s.sessions, func(_ string, session appSession) bool {
		// A sid and a subject are unique only within one issuer.
		if session.issuer != token.Issuer {
			return false
		}

		// An empty value is never searched for, as it would match every session which was stored without one.
		bySubject := token.Subject != "" && session.subject == token.Subject

		if token.SessionID == "" {
			return bySubject
		}

		// A session which was stored without a sid may be the one which is meant, so it is ended by its subject.
		return session.sid == token.SessionID || (session.sid == "" && bySubject)
	})

	return nil
}

func signOut(clients map[string]*oauth2.Client, sessions *appSessions, returnURI string) http.Handler {
	logout := func(w http.ResponseWriter, r *http.Request) {
		// The session of the application ends first, whatever happens next.
		session, ok := sessions.take(w, r)
		if !ok {
			// With no session, such as one which has expired, there is no ID Token, and the end user stays signed in at
			// the server. An application which knows the issuer can still call EndSession without a hint: the server
			// then asks the end user, and may not send them back.
			signedOut(w)

			return
		}

		// The ID Token of a session is only ever sent to the server which issued it.
		client, ok := clients[session.issuer]
		if !ok {
			log.Printf("there is no client of the issuer %q to log out with", session.issuer)
			signedOut(w)

			return
		}

		opts := []oauth2.EndSessionOption{oauth2.WithPostLogoutRedirect(returnURI)}

		if session.result.IDToken != nil {
			opts = append(opts, oauth2.WithIDTokenHint(session.result.IDToken.Raw))
		}

		request, err := client.EndSession(r.Context(), opts...)
		if err != nil {
			log.Printf("failed to log out of the provider: %v", err)
			signedOut(w)

			return
		}

		state, err := json.Marshal(request.State)
		if err != nil {
			log.Printf("failed to store the state of the logout: %v", err)
			signedOut(w)

			return
		}

		// A Strict cookie would not be sent when the server redirects the browser back.
		http.SetCookie(w, &http.Cookie{
			Name: logoutCookie, Value: base64.RawURLEncoding.EncodeToString(state), Path: "/",
			Expires: request.State.ExpiresAt, Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode,
		})
		// Some browsers apply the 'form-action' of a Content-Security-Policy to this redirect too, so the policy of the page
		// with the button must then allow the server.
		http.Redirect(w, r, request.URL, http.StatusSeeOther)
	}

	// This refuses a POST of another site, which could otherwise log the end user out.
	return http.NewCrossOriginProtection().Handler(http.HandlerFunc(logout))
}

func loggedOut(clients map[string]*oauth2.Client) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if cookie, err := r.Cookie(logoutCookie); err == nil {
			http.SetCookie(w, &http.Cookie{Name: logoutCookie, Path: "/", MaxAge: -1, Secure: true, HttpOnly: true})

			if err = checkReturn(clients, cookie.Value, r.URL.Query()); err != nil {
				log.Printf("the return from the logout is not as expected: %v", err)
			}
		}

		// The page is the same after an error, as the session of the application has ended either way.
		signedOut(w)
	}
}

func checkReturn(clients map[string]*oauth2.Client, cookie string, parameters url.Values) error {
	data, err := base64.RawURLEncoding.DecodeString(cookie)
	if err != nil {
		return err
	}

	var state oauth2.LogoutState

	if err = json.Unmarshal(data, &state); err != nil {
		return err
	}

	client, ok := clients[state.Issuer]
	if !ok {
		return errors.New("there is no client of the issuer of the state")
	}

	return client.EndSessionCallback(state, parameters)
}

func signedOut(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = io.WriteString(w, "You are signed out of this application.\n")
}

func backChannelLogout(client *oauth2.Client, end func(context.Context, oauth2.LogoutToken) error) http.HandlerFunc {
	// The server has no session, so this needs none and is exempt from protection against cross-site requests. Anyone
	// can reach it, and a forged token can cause a 503: give it a rate limit, and do not let a proxy take the instance
	// out of service for its answers.
	return func(w http.ResponseWriter, r *http.Request) {
		raw, err := oauth2.LogoutTokenFromRequest(r)
		if err == nil {
			// Finding no session is success, so end returns nil then.
			err = client.BackChannelLogout(r.Context(), raw, end)
		}

		w.Header().Set("Cache-Control", "no-store")

		switch {
		case err == nil:
			w.WriteHeader(http.StatusOK)
		case errors.Is(err, oauth2.ErrLogoutTokenInvalid):
			log.Printf("a logout token was refused: %v", err)
			w.WriteHeader(http.StatusBadRequest)
		default:
			// This may pass, and the server sends the token again after a 503.
			log.Printf("a logout failed: %v", err)
			w.WriteHeader(http.StatusServiceUnavailable)
		}
	}
}

func watchedPage(client *oauth2.Client, sessions *appSessions) http.HandlerFunc {
	// The template writes both values so that they are safe where they are used.
	page := template.Must(template.New("page").Parse(`<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><title>Signed in</title></head>
<body>
<p>You are signed in.</p>
{{ with . }}<iframe id="op" src="{{ .IframeURL }}" title="Session" hidden></iframe>
<script>
const check = {{ . }};
const op = document.getElementById("op");
const origin = new URL(check.iframe_url).origin;

function ask() {
	op.contentWindow.postMessage(check.message, origin);
}

const timer = setInterval(ask, 5000);

op.addEventListener("load", ask);
window.addEventListener("message", (event) => {
	if (event.origin !== origin || event.source !== op.contentWindow || event.data === "unchanged") {
		return;
	}

	clearInterval(timer);

	// After an "error" nothing more is asked, as another login would not help and could repeat for ever.
	if (event.data === "changed") {
		location.assign("/recheck");
	}
});
</script>{{ end }}
</body>
</html>
`))

	return func(w http.ResponseWriter, r *http.Request) {
		session, ok := sessions.find(r)
		if !ok {
			http.Redirect(w, r, "/login", http.StatusSeeOther)

			return
		}

		// Without a check the page is the same, and does not watch.
		check, err := client.SessionCheck(r.Context(), session.result.SessionState)
		if err != nil {
			log.Printf("the session at the server cannot be watched: %v", err)
		}

		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")

		if err = page.Execute(w, check); err != nil {
			log.Printf("the page could not be written: %v", err)
		}
	}
}

func frontChannelLogout(end func(context.Context, oauth2.LogoutToken) error) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")

		logout, err := oauth2.FrontChannelLogoutFromRequest(r)

		switch {
		case err != nil:
			log.Printf("a front-channel logout was refused: %v", err)
			http.Error(w, "the request is invalid", http.StatusBadRequest)

			return
		case logout.SessionID == "":
			// It would only say which session is meant by the cookie, which most browsers do not send from a frame, and
			// any site could log the end user out with it. The client is registered to be sent both parameters.
			http.Error(w, "the session is missing", http.StatusBadRequest)

			return
		}

		// Finding no session is success, as the end user may have logged out already.
		if err = end(r.Context(), oauth2.LogoutToken{Issuer: logout.Issuer, SessionID: logout.SessionID}); err != nil {
			log.Printf("a front-channel logout failed: %v", err)
			http.Error(w, "the logout failed", http.StatusServiceUnavailable)

			return
		}

		w.WriteHeader(http.StatusOK)
	}
}
