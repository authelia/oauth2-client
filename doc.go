// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

// Package oauth2 is an OAuth 2.0 client and OpenID Connect 1.0 relying party library.
//
// A [Client] is the client of one authorization server. [NewClient] makes no request, and the metadata of the server is
// obtained on first use. [Client.Authorize] starts an authorization code flow with PKCE, which is an OpenID Connect
// authentication when the scopes include 'openid'. [Client.ReadCallback] and [AuthorizationResponse.Exchange] finish it,
// or [Client.Callback] alone when the [State] is found without the response. The [Result] can then be used with
// [Client.UserInfo], or with [Client.TokenSource] and [NewHTTPClient] to call an API. The other grants are described
// below, as are [Client.Revoke], [Client.Introspect] and the two logouts. The examples show the common uses.
//
// Timeouts, TLS trust and retries are those of Config.HTTPClient, and of [Config.FetchClient], when it is set, for
// the metadata and the keys. [NewHTTPClient] does not use them unless it is given one with [WithBaseHTTPClient].
//
// The next section says where to begin with a web application. The rest of this documentation is what the library cannot
// do for its caller.
//
// # A login and a logout
//
// A web application which signs end users in and out is made of three of the examples, in this order:
//
//   - Example_login sends the browser to the server, begins a session when it comes back, and has a page which reads
//     the session.
//   - Example_logout ends that session, and then logs the end user out of the server.
//   - Example_backChannelLogout ends the sessions of an end user who has logged out elsewhere.
//
// Each is a program of its own only so that it can be read alone. In an application one [Client], with one Config, and
// one store of sessions serve all three: the logouts end the sessions which the login began.
//
// Read "The state of a flow" next, which every login depends on, then the sections from "Signing out" to "After a
// logout", and "Secrets and logging". With clients of several issuers, read "More than one issuer", and with a
// Config.HTTPClient which retries, "Transports which follow redirects or retry". The others can wait until what they
// are about is used.
//
// # Logins which a third party starts
//
// A server, such as one with a page of its applications, or another site can ask the application to start a login, OpenID
// Connect Core Section 4. It sends the browser to an endpoint of the application, whose URL uses https and is registered
// at the server as the 'initiate_login_uri'. [LoginInitiationFromRequest] reads the request, and Example_initiatedLogin
// shows such an endpoint. The application must:
//
//   - accept both a GET and a POST. The POST comes from another site, so it is exempt from protection against cross-site
//     request forgery;
//   - find the client by the Issuer among those which it has, by an exact comparison, and refuse any other. It must not
//     make a client for it, as that would send a request to a URL which anyone can choose. With clients of several
//     issuers, read "More than one issuer" too;
//   - call [Client.Authorize] with [WithLoginHint], which is only a hint: it does not require that end user;
//   - verify the TargetLinkURI, as the application would otherwise be an open redirector, and store it next to the
//     [State] for the redirect after the login. The [State] does not have it.
//
// Anyone can send such a request, so the login may be one which the end user did not ask for. It must not replace the
// session of another end user who is signed in, which only shows once the login has completed. The endpoint should also
// refuse a request from a frame, against clickjacking. It only redirects, and a browser does not apply the headers which
// forbid framing to a redirect, but the 'Sec-Fetch-Dest' header of a request says where the browser will show the
// response. Limit the rate of the endpoint, as each request stores a [State].
//
// A framework which has already read the body, or which is not net/http, uses [LoginInitiationFromValues]. It checks the
// method, the content type and the size itself, and must not merge the parameters of the query with those of the body.
//
// # Choosing a grant
//
//   - [Client.Authorize] and [Client.Callback], the authorization code flow, sign in an end user who has a browser which
//     can be redirected back to the application.
//     This is the flow to use. [WithImplicitFlow] and [WithHybridFlow] are for a server or an application which needs
//     tokens in the authorization response.
//   - [Client.DeviceAuthorize] and [Client.DeviceWait], the device authorization grant, are for a program which cannot
//     receive that redirect, such as a command line tool. The end user approves it in a browser, on any device.
//   - [Client.ClientCredentials] is for a program which acts for itself, with no end user.
//   - [Client.JWTBearer] is for a program which has a signed assertion that the server trusts, which
//     [Client.SignAssertion] can make.
//   - [Client.Password] sends the password of the end user through the program. RFC 9700 Section 2.4 says that this grant
//     MUST NOT be used.
//
// Each gives a [Result]. The grants other than the authorization code flow take a [GrantOption]. An [AccessOption], such as
// [WithScopes], is one for each of them, for [Client.Authorize] and for [Client.Refresh]. The two flows with an end user to
// authenticate also take an [AuthenticationOption], see the next section.
//
// A password or JWT bearer grant validates an ID Token when the scopes include 'openid' and the server returns one, but
// requires none, as no specification promises one. A caller must check Result.IDToken for nil before it uses it, and
// before it calls [Client.UserInfo], which returns [ErrIDTokenMissing] for a result without one. A later refresh may
// return one, which then has no earlier one to be compared with.
//
// A result with a refresh token is renewed with [Client.TokenSource]. [Client.GrantTokenSource] is for the grants without
// a refresh token, such as client credentials: it repeats the grant, and never uses a refresh token.
//
// Some servers say when a refresh token expires, or when the authorization ends and the end user must sign in again. These
// are Token.RefreshTokenExpiry and Token.AuthorizationExpiry, by which a program can ask for a login in time.
//
// Without 'openid' in Config.Scopes the metadata is obtained from the location of RFC 8414. Set Config.Discovery to
// [DiscoveryOpenID] for a server which only has '/.well-known/openid-configuration', also when 'openid' is only given with
// [WithScopes].
//
// # How the end user was authenticated
//
// An ID Token may say how the end user was authenticated, in Result.ACR, Result.AMR and Result.AuthTime:
//
//   - 'acr' is the class of the authentication, a name for the rules which it satisfied. What the names mean is agreed
//     with the server. This is what an application should depend on. [WithRequiredACR] requires one of several, and
//     [WithACRValues] only states a preference, which nothing checks.
//   - 'auth_time' is when it was. [WithMaxAge] requires it to be recent. With [PromptLogin] it must not be from before the
//     request, but may be absent. When it is absent Result.AuthTime is nil, and the time is unknown and not recent: an
//     application which passes the time on, or compares it with a limit of its own, uses [WithMaxAge] to require it, or
//     decides what to do without it.
//   - 'amr' is the methods which were used, such as 'pwd' and 'otp' of RFC 8176. OpenID Connect has no parameter of its own
//     to ask for them, and RFC 8176 Section 3 warns that depending on them is brittle, as suitable methods change over time.
//     The library has no option which requires one. An application with a policy of its own reads Result.AMR,
//     which is nil when the claim is absent or malformed, and must refuse what it does not find there.
//
// An authentication which does not meet a requirement is [ErrAuthenticationUnmet], whether the ID Token shows it or the
// server says so. The application may send the end user to sign in again, and must limit how often.
//
// These are facts about the original authentication, so a refresh does not change them. A refresh whose ID Token has an
// 'acr' which breaks the requirement is refused with [ErrAuthenticationChanged], as is one of another end user, and the end
// user has to sign in again. Result.IDToken has the claims of the newest token.
//
// An API may refuse an access token because the end user was not authenticated well or recently enough for it, RFC 9470.
// [ReadStepUpChallenge] reads what it requires from the response, and [WithStepUp] requests that in a new authorization.
// When [Client.UserInfo] is refused for this, ServerError.StepUp has it.
//
// Someone who can change the URL of an authorization request can remove what it asks for. An 'acr' or 'max_age' which is
// required is still checked in the ID Token, but a preference is lost. Use Config.RequestObjects or [WithPAR] against that.
//
// # Requesting claims
//
// The scopes 'profile', 'email', 'address' and 'phone' each request several claims about the end user. [WithClaims] requests
// individual ones instead, or others which no scope has, of the ID Token or the UserInfo endpoint. It can also require that
// the end user is one who is already known, by the value of 'sub'. [WithIDTokenHint] requires that too, by the ID Token of an
// earlier sign-in.
//
// A server may leave out a claim which it was asked for, also an Essential one, so the application checks for those which it
// needs. Metadata.ClaimsParameterSupported says whether the server supports this.
//
// [Result.ClaimLocations] says where a claim should be by the rules of OpenID Connect. The claims of a scope are in the
// UserInfo response, unless the login gives no access token, and [WithClaims] adds claims to where it requests them. The
// library does not merge the two, as which one is preferred is for the application to say. Take what identifies the end
// user and how they signed in from the ID Token only.
//
// # Fine-grained authorization
//
// A scope is a name. An authorization detail, RFC 9396, is a JSON object which says what is to be authorized, such as one
// payment with its amount. The API defines the types of them and what their members mean. [WithAuthorizationDetails]
// requests them, of the authorization code flow, the device flow and the other grants, beside or instead of scopes.
//
//   - Token.AuthorizationDetails is what the access token has. Read it, as the end user may have granted less than was
//     requested, and the server may have added what the end user chose, such as an account. The library does not compare it
//     with the request, as only the API knows what more or less is.
//   - Result.GrantedAuthorizationDetails is what the original grant had. With [WithAuthorizationDetails] a refresh
//     requests a token with only some of that, for example for one API of several.
//   - Introspection.AuthorizationDetails is what a resource server must enforce.
//
// Send them with [WithPAR] when they matter. The end user can otherwise change them in the URL, which Config.RequestObjects
// also prevents, and they are personal data which the URL shows to whoever sees it.
//
// # Checks of the metadata
//
// The metadata is checked against the whole configuration when it is obtained, whatever it is needed for. An operation can
// therefore fail for something which it does not use. [Client.ClientCredentials], [Client.Introspect] and [Client.Revoke],
// among others, fail before they send a credential or token when the metadata:
//
//   - lists authentication methods for the token endpoint without that of Config.Auth, which is [ErrMetadataUnsupported].
//     [Client.Revoke] and [Client.Introspect] use the list of their own endpoint instead when the metadata has one, see
//     [Metadata.RevocationEndpointAuthMethodsSupported];
//   - lists code challenge methods without 'S256', which is [ErrMetadataUnsupported];
//   - requires pushed authorization requests and has no endpoint for them, which is [ErrEndpointMissing].
//
// A list in Config.Metadata which is empty but not nil turns off the check of that list, such as
// TokenEndpointAuthMethodsSupported or CodeChallengeMethodsSupported. The last requirement cannot be turned off, but any
// secure URL in Config.Metadata.PushedAuthorizationRequestEndpoint meets it. Do not change the last two in a [Client]
// which calls [Client.Authorize]: it always sends an 'S256' challenge, and would use the URL.
//
// # The verification URL of the device flow
//
// Always show the end user DeviceAuthorization.UserCode, as RFC 8628 Section 3.3.1 requires, also with a QR code or a
// browser which opens VerificationURIComplete. They compare it with the code which the server should show them.
//
// The server chose the URLs. [Client.DeviceAuthorize] refuses one which is not secure or which has user information or
// control or formatting characters, but does not compare its host with that of the issuer. A program which opens one must
// do so without a shell, as it may have spaces, quotes, ';' and '&'. On Windows 'cmd /c start' is a shell.
//
// # Signing out
//
// Someone who signs in to an application through a server has a session in each: that of the application, which only
// the application can end, and that of the server, which signs them in again without asking while it lasts. The tokens
// which the application holds are a third thing. The library ends no session. It helps with the rest:
//
//   - [Client.EndSession] is for the application which the end user logs out of, and should log them out of the server
//     too, OpenID Connect RP-Initiated Logout. The browser of the end user goes to the server with a request, and the
//     server may bring it back, which [Client.EndSessionCallback] checks. An application needs this when its logout
//     button should not leave the end user signed in at the server.
//   - [Client.BackChannelLogout] is for the application which the server tells that someone has logged out, OpenID
//     Connect Back-Channel Logout. An application needs this when a logout which was not started in it, at the server
//     or in another application, should end its sessions too. See the next section.
//   - [FrontChannelLogoutFromRequest] is for the application which the server tells the same through the browser, OpenID
//     Connect Front-Channel Logout. It is less reliable, so an application needs this only when the server has no
//     back-channel logout. See "Being signed out in the browser" below.
//   - [Client.Revoke] takes one token. It ends no session.
//
// Revoke the refresh token when there is one, and otherwise the access token. RFC 7009 Section 2.1 says that a server
// SHOULD, not that it must, invalidate the access tokens of a refresh token too, and a resource server may accept an
// access token until it expires. After an error, assume that the token still works.
//
// However a session ends, delete the stored [Result] too, see "After a logout" below for this and what goes with it.
//
// Each logout needs the server to support it. The server also has to know a URL of the application: a back-channel
// logout URI for BackChannelLogout, a front-channel logout URI for that one, and, when the browser is to come back, a post logout redirect URI for EndSession. An
// application can use both, and a logout which it started then also comes back to it from the server. See
// "Watching the session at the server" below for the last way which OpenID Connect has, session management.
//
// For EndSession, keep the [Result] with the session: its ID Token tells the server whose session to end, see
// [WithIDTokenHint], which also says what the token shows to those who see URLs. The newest one is the best. A Result
// may have none, and the request is then made without a hint. When the end user logs out, end the session of the
// application first, then call EndSession. What comes back from the server does not say whether anyone was logged out,
// see [Client.EndSessionCallback]. The request can also be posted as a form, see [LogoutRequest].
//
// # Being signed out by the server
//
// The server sends the application a signed Logout Token, in a request of its own which does not pass through the
// browser. [LogoutTokenFromRequest] reads it, and [Client.BackChannelLogout] validates it and calls a function of the
// application which ends the sessions. The comment of BackChannelLogout says which sessions those are, what the
// function must do, and which status to answer with. In short:
//
//   - The function can run twice for one token, also at the same moment, and succeeds when there is no session.
//   - The answer is 200, or 400 for a token which is refused, or 503 for what may succeed later, so that the server
//     sends the token again. A server may take a 400 to be final.
//   - A function which queues the work returns nil once the queue has stored it. A [LogoutToken] can be marshaled to
//     JSON for that, and what takes it from the queue checks its Version.
//   - Without a Config.LogoutReplay a [Client] remembers the used tokens in memory, until the process ends. A token
//     which is used again can only end sessions, never begin one. An application gives it a store, see [LogoutReplay],
//     so that they are remembered after a restart and by its other processes.
//   - Share the store only between processes which share their sessions, or whose function reaches the sessions of all
//     of them. A process which ends only its own sessions, and is given each token itself, keeps a store of its own:
//     with a shared one, the first process records the token and the others leave their sessions open.
//
// A framework which has already read the body, or which is not net/http, uses [LogoutTokenFromValues]. It checks the method,
// the content type and the size itself, and must not pass the parameters of the query.
//
// Anyone can send a token. One with a wrong signature or an unknown key asks for fresh keys, at most once in 10 seconds
// with the key source of the library; a Config.Keys of the caller must limit this itself. While there is no cached
// metadata or key set because the server fails, a token can start a request for it each time. So limit the rate of the
// endpoint.
//
// The back-channel logout URI is absolute, has no fragment and uses 'https'. Register it with
// 'backchannel_logout_session_required' when the application ends sessions by their session ID, so that each token has one.
//
// An application with several clients can give each a back-channel logout URI of its own, which a client with
// Config.IDTokenEncryption needs. When they share one, [Clients.BackChannelLogout] chooses the client by what the token
// claims, and that client verifies it. [UnverifiedLogoutTokenTarget] is for an application which chooses by itself.
//
// # Being signed out in the browser
//
// With front-channel logout the server shows the browser a page which has the front-channel logout URI of each application
// in a frame. [FrontChannelLogoutFromRequest] reads the request which the frame sends, and [FrontChannelLogoutFromValues]
// does so for a server such as fasthttp. The application then ends the session itself. It must:
//
//   - be registered with 'frontchannel_logout_session_required', and refuse a request without a SessionID. Without one only
//     the cookie says which session is meant. Browsers do not send a cookie from a frame of another site, unless it is
//     'SameSite=None' and they do not block those of third parties, and any site could then log the end user out;
//   - end the sessions which have both the Issuer and the SessionID, and no others, as the next section says. The request is
//     not signed, so the 'sid' is all that shows that it is from someone who knows the session: do not log it. The other
//     applications of the end user may know it too, so whoever has it can end the session, and nothing else;
//   - answer 200 when there is no such session, and send 'Cache-Control: no-store' with every answer, as an answer from a
//     cache would end nothing;
//   - let the server show the answer in a frame, for this URL only: without 'X-Frame-Options', and with the origin of the
//     server in the 'frame-ancestors' of a Content-Security-Policy.
//
// The answer may have any body, as nobody sees it. An application which is itself a server for others answers with a page
// which has their front-channel logout URIs in frames of its own
// (OpenID Connect Front-Channel Logout 1.0 Section 2).
//
// The URI is absolute, has no fragment, uses 'https', and has the scheme, host and port of a redirect URI of the client. An end user who closes the page too early, or whose
// browser blocks the frame, stays signed in, and nobody is told. Prefer [Client.BackChannelLogout], and register both when
// the server may only support one.
//
// # Watching the session at the server
//
// With OpenID Connect Session Management a page of the application asks the server every few seconds, without a request over
// the network, whether the end user is still signed in there. It has the page of the server in a hidden frame, and sends it
// messages. [Client.SessionCheck] returns the URL of the frame and the message, for the SessionState of a [Result], which the
// server sent with the login. The script is that of the application, and the example of session management has one. It must:
//
//   - send the message only to the origin of the frame, which also has to be allowed by the 'frame-src' of a
//     Content-Security-Policy, and ignore every message which is not from that frame and origin;
//   - give the frame an 'id' attribute, by which the script finds it;
//   - run in a page with the origin of the redirect URI of the login, as the session state only fits that origin;
//   - after 'changed', stop asking and send the end user to the server again with [PromptNone] and [WithIDTokenHint]. The
//     same end user gives a new Result, whose SessionState the page then uses. Any failure of that login is a logout, and the
//     session of the application ends;
//   - after 'error', only stop asking. Signing in again could repeat without end.
//
// A page for someone who is not signed in can watch in the same way for a login at the server: [WithPrompt] with
// [PromptNone] fails with a [ServerError], which has a SessionState too when the server sends one.
//
// The page of the server needs its own cookie in the frame, which many browsers block or keep apart. It may then answer
// 'changed' each time, or not at all, so a page limits how often it signs in again, and an application does not rely on this
// to end sessions. Prefer [Client.BackChannelLogout].
//
// # Finding the sessions
//
// The request of the server has no cookie of the end user, so the application finds the sessions in its own store. When
// a session begins, store beside it:
//
//   - the issuer, Result.Issuer, which a [LogoutToken] has as its Issuer;
//   - the subject, Result.IDToken.Claims.Subject();
//   - the session ID of the server, Result.IDToken.Claims.SessionID(), which is empty when the server sends none.
//
// Keep the 'sid' of the login: the ID Token of a later refresh may have none. A server which sends a 'sid' in a Logout
// Token may not put one in its ID Tokens, so a session without one is ended by its subject when the token has a
// subject. The example of a back-channel logout has a store which does this.
//
// A logout can arrive during a login, after the server has answered it and before the application has stored the
// session. The function then finds no session and succeeds, the token is recorded, and the session begins although the
// end user has logged out. The library cannot close this gap. An application closes it so:
//
//   - The function first stores the issuer, 'sid' and subject of the Logout Token and the time at which it arrived, for
//     a few minutes, and then ends the sessions.
//   - The login first stores its session, and then looks for a logout which is about it, by the same rules. When there
//     is one, it ends the session again.
//   - A logout which fits the session only by its subject counts when the login began before it arrived: when
//     State.CreatedAt is not later than the time of arrival, with a few seconds for the clocks of two processes.
//     Otherwise someone who signs in again soon after a logout would be refused.
//
// # After a logout
//
// However a session ends, delete the stored [Result] and stop using any source of its tokens. With one DPoP key for
// each login, delete the key too: the library cannot know when it is no longer needed. A [RefreshingTokenSource] which
// is still in use can refresh and save its Result again, so the function of [OnRefresh] must only update a session
// which still exists. When the session has gone, it returns an error, which stops the source, and revokes the refresh
// token of the Result which it was given, as the server may have just issued it. With nil the source would go on giving
// out and refreshing tokens. Refresh tokens which were issued without 'offline_access' should be revoked with
// [Client.Revoke]. One which was issued with it should normally not be (OpenID Connect Back-Channel Logout 1.0 Section 2.7): an
// application which needs it after a logout keeps that Result apart from the session, and neither deletes
// nor revokes it for a logout which the server sent.
//
// # Introspection
//
// [Client.Introspect] reports what the server says. An Introspection which is Active is not permission: the library
// does not check the 'exp', 'aud' or 'scope' of the token, so a resource server must check that the token has not
// expired, is meant for it and has the scopes which the request needs, as the example of a resource server does. The
// hint does not limit the answer, as RFC 7662 Section 2.1 makes a server search its other kinds of token, so a refresh
// token may be reported as active. These checks do not tell the kinds of token apart: the resource server must use what
// its server reports about the kind, where it reports it.
//
// A signed response, see Config.IntrospectionSigningAlg, does not name the token which was asked about, so a replay of one
// which is no older than the leeway cannot be detected. Responses are not cached.
//
// # Responses in the fragment
//
// With [WithImplicitFlow] and [WithHybridFlow] the library asks for a form post. A server which has none, or an application
// which cannot use the 'SameSite=None' cookie which that needs, can use [ResponseModeFragment], the default of servers for
// these flows. The browser then has the response in the URL and does not send it, so the page at the redirect URI must:
//
//   - take the fragment as it is, and remove it from the address and history before anything else. Take 'location.hash' of the
//     browser: a router, such as TanStack Router, may decode part of its own, and a value could then be read wrongly;
//   - post it to an endpoint of the application, on the same origin so that the cookie which finds the [State] is sent;
//   - load nothing from elsewhere until then, as every script in the page can read the fragment.
//
// This is all of it:
//
//	const fragment = location.hash;
//	history.replaceState(null, "", location.pathname + location.search);
//	const response = await fetch("/api/callback", { method: "POST", body: fragment });
//
// The endpoint reads the body, with a limit, and gives it to [CallbackFragment], and the result of that to
// [Client.ReadCallbackValues]. The rest is as for any other response, errors included. The page must not take the
// parameters apart itself, as the checks need every one of them as it was sent. An application without a page of its own there
// cannot use this. A response in the fragment is never a signed one.
//
// The endpoint does not see at which redirect URI the response arrived. When there is one for each issuer, the page posts to
// an endpoint for that issuer, or sends its own path too, and the application compares it as "More than one issuer" says.
//
// # The state of a flow
//
// The caller stores the [State] of [Client.Authorize] until the response arrives. It must:
//
//   - bind it to the browser which it redirects, for example with a cookie or a server side session, so that the response
//     of one browser cannot be completed by another. The 'state' parameter of the response, which
//     [AuthorizationResponse.State] returns, tells apart the flows of one browser, and does not bind them to it;
//   - delete it before it calls [Client.Callback] or [AuthorizationResponse.Exchange], whatever the outcome, as the
//     library keeps no storage and so cannot enforce that a State is used only once.
//
// Anyone can send a response to the redirect URI. [Client.ReadCallback] and [Client.ReadCallbackValues] open one which
// has a 'response' parameter before the State is known, also when no request asked for a signed one. That can obtain the
// decryption keys, and ask for the metadata and for fresh keys, the latter at most once in 10 seconds with the key source
// of the library; a Config.Keys of the caller must limit this itself. While there is no cached metadata or key set
// because the server fails, each response can start a request for it. So limit the rate of the endpoint.
//
// # Secrets and logging
//
// A [State], a [Token], a [Result], a [DeviceAuthorization] and a [Registration] hold secrets, and marshal them as JSON so that they can
// be stored. A State also has a compact MessagePack form, [State.MarshalMsg]. An [AuthorizationResponse] also holds secrets, and cannot be stored. A [LogoutState] marshals its state,
// and a [LogoutRequest] has a URL which may have an ID Token. An [IDToken], a Result, an [Introspection] and a
// [LogoutToken] also marshal the claims of the end user, or of a logout. Store them as you would a password.
//
// These types are redacted when they are formatted, or are themselves the value which is logged with [log/slog]. A
// struct, slice or map which has one must not be logged with a JSON handler, as it marshals the fields. Nor does fmt
// redact one which it reaches through an unexported field of the caller's struct. [Claims] are never redacted.
//
// # Client authentication
//
// The method is always explicit: Config.Auth is required, and a public client uses [NoClientSecret]. The metadata never
// selects a method, and nothing is detected, except with [ClientSecretTryBoth]. It remembers the method which worked until
// the server rejects it, and the request after that tries both again. The revocation and introspection endpoints each have
// their own remembered method, and all other endpoints share one.
//
// [ClientSecretTryBoth] is for a server whose method is not known, and only the caller can choose it. The first attempt
// may spend a single-use authorization code or refresh token even though it fails, in which case the second fails too,
// and the server may revoke the tokens which it has already issued. Prefer [ClientSecretBasic] or [ClientSecretPost].
//
// ID Tokens which are signed with the client secret are also refused until Config.IDTokenMAC has it. The secret of
// Config.Auth is not used for them. Nor is it for encryption, which uses the client secret only when
// [NewClientSecretEncryption] has it.
//
// # Choosing a protection
//
// Each of these is off until it is configured, except that a request is pushed when the metadata of the server requires
// it, and most need the server to have the client registered for them. Every login in a browser already has PKCE and
// 'state'.
//
// Someone who has the browser of the end user, or what records its URLs, can change the authorization request and can
// read it and its response:
//
//   - A pushed request, [WithPAR] or Config.RequirePAR (RFC 9126), goes to the server directly, so the browser only has
//     a reference to it. It needs the endpoint for it. The server must also require pushed requests of the client, else
//     another can be sent through the browser in the plain form. A public client does not authenticate when it pushes,
//     so others can push requests in its name, and put the reference to one in the place of yours in the browser.
//   - A signed request, Config.RequestObjects (RFC 9101), cannot be changed. It needs the public key of the client at
//     the server, and the server must require request objects of the client. Without that requirement the request can
//     be replaced by a plain one, and for an OpenID Connect request a server may also take parameters which are added
//     beside the request object, as OpenID Connect Core Section 6.1 describes. [WithRequestEncryption] also hides the
//     parameters in the object, and needs a key for encryption in the key set of the server. A request which is not
//     pushed still shows 'client_id', and with the 'openid' scope 'response_type' and 'scope', beside the object.
//     [WithRequestReference] sends a URL of the object instead, for a server without pushed requests. An object of
//     [NewUnsignedRequestObjects] has none of this protection.
//   - A signed response mode, Config.ResponseMode (JARM), stops a response from being forged or changed, such as a
//     response of another server in a mix-up attack. It needs the server to support the mode. The library refuses a
//     response which is not signed, so this does not depend on a requirement at the server.
//   - Config.AuthorizationEncryption, which needs such a mode, also hides the code and the other parameters of the
//     response from someone who reads URLs. Someone who can also change the request can remove the response mode from
//     it, and the server then answers with the code in the open: the library refuses that response, but the code has
//     been in the URL. Hiding holds against them only when the server requires the mode of the client, or requires
//     request objects of it, or pushed requests of a client which authenticates.
//
// Someone between the client and the server, such as a proxy which ends TLS, or what logs its traffic, can read the
// claims of the end user. Config.IDTokenEncryption, Config.UserInfoEncryption and Config.IntrospectionEncryption
// (RFC 7516) hide them. What is stored, such as IDToken.Raw, is not encrypted.
//
// Each encryption to the client, that of authorization responses included, needs its private key in
// Config.DecryptionKeys, its public key at the server and the same algorithms there. Config.UserInfoEncryption also
// needs Config.UserInfoSigningAlg, and Config.IntrospectionEncryption needs Config.IntrospectionSigningAlg. An encryption
// of [NewClientSecretEncryption] needs no such key, and is as secret as the client secret.
//
// Someone who steals an access token can use it, unless it is bound to a key which they do not have. Both ways below
// need the server to bind the tokens, and the resource server to check the binding. The refresh token of a public
// client is then normally bound too: a server must do so with DPoP (RFC 9449 Section 5), and should with mutual TLS
// (RFC 8705 Section 4). That of a confidential client is protected by the authentication of the client
// (RFC 9449 Section 5, RFC 8705 Section 7.1), unless the server binds it as well: someone who has it and the credentials of the
// client can use it with another key, or with none.
//
//   - Mutual TLS (RFC 8705) binds them to a client certificate. It suits a client which can have a certificate, and
//     whose TLS connection reaches the server and the API, or a proxy which they trust to tell them the certificate.
//   - DPoP (RFC 9449) binds them to a key which signs a proof in each request. It needs no certificate and passes
//     through a proxy which ends TLS, but the key has to be stored, see below.
//
// [PrivateKeyJWT], [TLSClientAuth] and [SelfSignedTLSClientAuth] send no secret which someone who reads a request could
// use again.
//
// # Mutual TLS
//
// With mutual TLS the client presents a certificate in the TLS connection, to authenticate with [TLSClientAuth] or
// [SelfSignedTLSClientAuth], or, with Config.MutualTLS and another method, to have the tokens bound to the certificate.
// [HTTPClientWithCertificate] makes a Config.HTTPClient which presents one, and it then does so for every request,
// discovery and the keys included unless [Config.FetchClient] is set. The server must ask for the certificate, at the
// endpoints of Metadata.MTLSEndpointAliases when it has them, know the certificate or its issuer for the client, and,
// for bound tokens, be told to bind those of the client.
//
// # API clients with a certificate
//
// A token which is bound to a certificate is refused without it, and [NewHTTPClient] does not use Config.HTTPClient, so
// it must be given a client which presents the same certificate, and the API must ask for one:
//
//	httpClient, err := oauth2.HTTPClientWithCertificate(nil, certificate)
//	// Then config.HTTPClient = httpClient, and:
//	api := oauth2.NewHTTPClient(source, oauth2.WithBaseHTTPClient(httpClient))
//
// The aliases of the metadata are only those of the authorization server, so the URL of the API is the one at which it
// asks for a certificate. A new certificate does not have the tokens which were bound to the old one.
//
// # DPoP
//
// With Config.DPoP the tokens are requested with a proof of a private key, so that a server can bind them to it. The
// server must support it, with an algorithm of the key, and the resource server must check the proofs. A [State],
// [DeviceAuthorization] and [Token] then have the thumbprint of the key, never the key itself. What is stored decides
// whether there is a proof, see Config.DPoP for what turning it on or off, or changing the key, does to stored logins.
//
// [Client.UserInfo] and [NewHTTPClient] send a token of type 'DPoP' with the 'DPoP' scheme and a proof of each request,
// which has the hash of the token. The first takes the key from Config.DPoP, and the second, which has no Config, from
// [WithDPoPKeys]. Such a token is never sent as a Bearer one: without its key the request is refused. When the server
// asks for a proof with a nonce of its own, the request is repeated once, if its body can be sent again. The nonces of
// the token endpoint, of UserInfo and of each of these clients are kept apart.
//
//	api := oauth2.NewHTTPClient(source, oauth2.WithDPoPKeys(keys))
//
// # Keeping DPoP keys
//
// The library stores no key, and a token which is bound cannot be used or refreshed without its key. So the caller
// keeps it at least as long as the refresh token, across restarts, and every instance of an application which shares
// stored logins must have it. When it is lost, those end users have to sign in again. Keep it as you would a password,
// or in a device which signs with it, see [NewDPoPKey].
//
// [StaticDPoPKey] is one key for the client: load the same one at each start, as a key which is generated at each start
// loses every stored login. One key for each login limits what one stolen key is worth: [DPoPKeys] then makes and
// stores a key when a login begins, NewKey, and finds it again by the thumbprint of what was stored, Key. The library
// says nothing when a key is no longer needed, so the caller removes it with the [Result], and those of logins which
// were never completed. [Client.GrantTokenSource] repeats its grant, which asks for a new key each time, so use
// [StaticDPoPKey] with it.
//
// An application which stores a token by its parts, and not as the [Result], must store Token.DPoPThumbprint too. A
// token of type 'DPoP' without it is refused, and a refresh token without it is sent with no proof, which the server
// refuses when it has bound it. See [WithResultDPoPThumbprint].
//
// # What is not checked
//
//   - Whether a token is bound to the certificate. The library cannot see it, and does not read what the server says
//     about binding, so with a server which does not bind them everything works and a stolen token can be used.
//   - Whether a token of type 'DPoP' is bound to the key. The type is what the server says.
//   - Whether the refresh token of a confidential client is bound. Unless the server binds it, it is protected by the
//     authentication of the client only.
//   - A server which ignores DPoP answers with a Bearer token, which is refused, so every login fails, after the code
//     has been used, unless Config.AllowUnboundTokens is set. With it such a token is accepted, and can be used by
//     whoever has it.
//   - What the server requires of the client, such as request objects or pushed requests. Those are settings of the
//     registration of the client which a caller has to check there.
//   - Whether whoever calls an API of the caller holds the key of the token which they send. That is the work of a
//     resource server, which the library is not: [Client.Introspect] checks neither a proof nor a certificate. A token
//     whose answer has a 'cnf' member is bound, and an API must not accept it without that check (RFC 9449 Section 6,
//     RFC 8705 Section 3).
//
// # Transports which follow redirects or retry
//
// The requests of a [Client] which have a credential or a token, such as those to the token and UserInfo endpoints, do
// not follow redirects, and its discovery and key requests follow them only to a secure URL. These rules are applied to
// a copy of Config.HTTPClient, and of [Config.FetchClient] when it is an [http.Client]. Another FetchClient follows
// redirects by its own rules, and only the last URL is checked. A Transport which follows redirects itself bypasses
// them: a response for another URL to a request with a credential or a token is refused if the Transport sets
// Response.Request, but by then it may have been sent again. The redirects of such a transport must be disabled. One
// which retries also sends an authorization code or a refresh token again, which a server can treat as theft.
//
// The client of [NewHTTPClient] does follow a redirect to the same scheme, host and port, unless the CheckRedirect of
// its base client says otherwise, and sends the access token again, a DPoP token with a new proof. It refuses a
// redirect to another, but does not check Response.Request, so the redirects of its Transport must be disabled too.
// For what a Transport which repeats requests does to DPoP proofs, see [NewHTTPClient].
//
// With retryablehttp, these are settings of its client:
//
//	client := retryablehttp.NewClient()
//	client.RetryMax = 0
//	client.ErrorHandler = retryablehttp.PassthroughErrorHandler
//	client.HTTPClient.CheckRedirect = func(*http.Request, []*http.Request) error {
//		return http.ErrUseLastResponse
//	}
//
//	httpClient := client.StandardClient()
//	httpClient.Timeout = 10 * time.Second
//
//	config.HTTPClient = httpClient
//
// RetryMax stops a request from being sent again, discovery and key requests included. Without the ErrorHandler a
// response such as a 503 is replaced by an error which only says that retryablehttp gave up, rather than a
// [ServerError]. CheckRedirect leaves a redirect to the rules above. The Timeout is needed because the client has none,
// and the default of 10 seconds only applies when Config.HTTPClient is nil.
//
// # FAPI 1.0
//
// FAPI 1.0 has two profiles, and each has its own setting. A client which must follow Part 1: Baseline needs these. With
// [Config.RequireFAPI1Baseline], which [WithRequireFAPI1Baseline] sets, one which is missing is refused.
//
//   - Config.Auth is [PrivateKeyJWT], [ClientSecretJWT], [TLSClientAuth] or [SelfSignedTLSClientAuth], or [NoClientSecret]
//     for a public client (Part 1 Section 5.2.2). [Client.Password] is not used.
//   - The flow has a code, so [WithImplicitFlow] is not used. PKCE with 'S256' is always used with a code (Part 1 Section
//     5.2.2).
//   - The redirect URI uses 'https' (Part 1 Section 5.2.2), and is not that of another server, so Config.SharedRedirectURI
//     is not set (Part 1 Section 5.2.3). Config.AllowInsecureLoopback also permits a loopback host with 'http', for tests.
//   - The metadata is that of the discovery document, and Config.DisableNonce is not set (Part 1 Section 5.2.3). Both are
//     required without the 'openid' scope too.
//
// A client which must follow Part 2: Advanced needs all of that, and these, some of which are stricter. With
// [Config.RequireFAPI1Advanced], which [WithRequireFAPI1Advanced] sets, one which is missing is refused, so
// Config.RequireFAPI1Baseline is not needed too.
//
//   - Config.Auth is [PrivateKeyJWT], [TLSClientAuth] or [SelfSignedTLSClientAuth] (Part 2 Section 5.2.2).
//   - The tokens are bound to a certificate, with Config.MutualTLS. DPoP does not replace it (Part 2 Section 5.2.3).
//   - Config.RequestObjects signs the requests (Part 2 Section 5.2.3).
//   - The flow is [WithHybridFlow] with [HybridCodeIDToken], or the authorization code flow with [ResponseModeJWT] (Part 2
//     Section 5.2.2). With the first Config.RequireStateHash is set, so that the ID Token of the response must have an
//     's_hash' (Part 2 Section 5.2.3.1).
//   - Every signature is of 'PS256' or 'ES256' (Part 2 Section 8.6), which are the default of Config.PermittedSigningAlgs.
//
// Neither setting can check these:
//
//   - That the response arrived at the redirect URI of the State (Part 1 Section 5.2.3), which the caller must.
//   - Without the 'openid' scope, that the granted scopes are no more than those requested (Part 1 Section 5.2.3). The
//     caller compares Result.GrantedScopes with Result.Scopes.
//   - The size of a key which only a [jose.OpaqueSigner] has (Part 1 Section 5.2.4).
//   - That the end user was authenticated well enough (Part 2 Section 5.2.3), which [WithRequiredACR] asks for.
//   - The TLS versions and cipher suites of Config.HTTPClient (Part 2 Section 8.5), Config.Keys and a [NewHTTPClient].
//
// # FAPI 2.0
//
// A client which must follow the FAPI 2.0 Security Profile needs these settings. With [Config.RequireFAPI2],
// which [WithRequireFAPI2] sets, one which is missing is refused, and without it nothing reports that.
//
//   - Config.Auth is [PrivateKeyJWT], without [WithTokenEndpointAudience], [TLSClientAuth] or [SelfSignedTLSClientAuth]
//     (Section 5.3.3.1). [Client.Password] is not used.
//   - The tokens are bound: Config.DPoP without Config.AllowUnboundTokens, or a certificate and Config.MutualTLS
//     (Section 5.3.3.1).
//   - The flow is the authorization code flow, so neither [WithImplicitFlow] nor [WithHybridFlow] is used (Section
//     5.3.2.2).
//   - Config.RequirePAR is set (Section 5.3.3.2). PKCE with 'S256' is always used.
//   - Config.AllowMissingIssuerParameter is not set, or Config.ResponseMode is a signed one (Section 5.3.3.2).
//   - Every signature is of 'PS256', 'ES256' or 'EdDSA' (Section 5.4.1). By default 'RS256' is allowed and preferred, so
//     Config.PermittedSigningAlgs must have only those three, which are its default with Config.RequireFAPI2. It is for
//     what is selected from the metadata: an algorithm which is given is not checked against it, which are those of
//     [PrivateKeyJWT], [NewDPoPKey] and [NewRequestObjects] and the fields of the Config such as IDTokenSigningAlg,
//     UserInfoSigningAlg and IntrospectionSigningAlg. Config.IDTokenMAC is not used.
//   - The metadata is that of the discovery document, so Config.Metadata is not used to replace an endpoint (Section
//     5.3.3.1).
//
// Config.RequireFAPI2 cannot check these:
//
//   - Config.Keys, which must provide the keys of the discovered 'jwks_uri', and the [ClientAuth] of a caller, of which only
//     the method and algorithm are known.
//   - A [NewHTTPClient] and its [WithDPoPKeys], as it has no Config.
//   - Config.AllowInsecureLoopback, which is for tests, must not be set in production, as each URL must use TLS.
//   - What the application does: it starts a login only when the end user wants one, and is no open redirector (Section
//     5.3.3.1).
//
// FAPI 2.0 Message Signing adds these, each for a client which needs that part of it:
//
//   - Signed requests: Config.RequestObjects with Config.RequirePAR (Section 5.3.2).
//   - Signed responses: Config.ResponseMode is [ResponseModeJWT] (Section 5.4.2).
//   - Signed introspection: Config.IntrospectionSigningAlg (Section 5.5.2).
//
// A client whose clock may be wrong may take the time from the Date header of the server (Section 5.3.3.1 of the
// Security Profile). The library does not, but Config.Clock can.
//
// # More than one issuer
//
// An application which has clients of more than one issuer must prevent a response of one from being taken for that of
// another, the mix-up attack of RFC 9700 Section 4.4. The library cannot see which URI received a response, so the caller
// must do one of these:
//
//   - set Config.SharedRedirectURI and leave Config.AllowMissingIssuerParameter unset, so that each response must name its
//     issuer as RFC 9207 describes, which each server must support;
//   - use a signed response mode, Config.ResponseMode, whose response always names its issuer, which is checked. It only
//     protects when every client which shares the redirect URI uses one. Set Config.SharedRedirectURI too; or
//   - use a redirect URI for each issuer, and check that the response arrived at the one in State.RedirectURI before it
//     calls [Client.Callback], as RFC 9700 Section 4.4.2 describes. With [Client.ReadCallback], choose the client by the
//     URI at which the response arrived: Exchange then refuses a State of another client or issuer.
//
// Each issuer is that of one server only (RFC 9207 Section 4). An application which lets someone configure a server must not
// accept an issuer which another server already has. [NewClients] refuses this for the endpoints of [Config.Metadata].
//
// [Clients] can choose the client, and is optional. [NewClients] takes the ones which the application has made.
// [Clients.ForState] returns the client which began a login, by the [State] which the application bound to the browser,
// [Clients.Get] the one of a stored [Result] or [LogoutState], and [Clients.BackChannelLogout] validates a Logout Token at
// a URI which they share.
//
// # Refreshing tokens
//
// A server which rotates refresh tokens accepts each one once, and may revoke the grant when one is sent again. A
// [RefreshingTokenSource] shares one refresh among its callers, and [OnRefresh] saves each new [Result]. Nothing
// coordinates refreshes between processes, or between two sources or calls of [Client.Refresh] which have the same
// refresh token. That is the responsibility of the caller.
//
// When a refresh fails and the access token has not expired, a source returns that token and does not try again until
// it expires, also when the refresh sent nothing, as when a key could not be obtained. The failure is not visible until
// then. The exceptions are [ErrAuthenticationChanged] and [ErrAuthenticationUnmet], which the source returns at once and
// from then on. Delete the stored Result, end the session and have the end user sign in again.
//
// A refresh of a source has 30 seconds, with the discovery and the keys which it needs. [ClientSecretTryBoth] with a
// server which asks for DPoP nonces can send up to four requests for it, and each may take the 10 seconds of the default
// Config.HTTPClient. So with a slow server the time can end after the refresh token was used, and the new one is lost.
// Choose the method when it is known.
//
// A caller which keeps only a refresh token makes a Result of it with [Client.ResultFromRefreshToken]. There is then no
// earlier ID Token, so the caller must compare the subject of the first one which a refresh returns with the one it
// expects. [WithResultRequiredACR] says which 'acr' it must have.
//
// # The metadata of the server
//
// The discovery document is obtained by the first operation which needs it, and again after 24 hours or when its
// Cache-Control or Expires header says, whichever is first, see [Config.MetadataLifetime]. No operation waits for it
// then: the first one starts it in the background, without the values of its context, and uses the metadata which is
// known. When the server cannot be reached, or its new document is refused, the client keeps the metadata which it has.
// An application which wants to wait for it, or to know that it failed, calls [Client.RefreshMetadata].
//
// [Config.FetchClient] can be a client with a cache, so that a document which has not changed is not sent again. This is
// github.com/go-resilient/resilient, which adds retries too:
//
//	config.FetchClient = resilient.New(resilient.WithETagCache(resilient.NewMemoryCache(16)))
//
// A member of the wrong JSON type in the document only matters when the client needs it, see [Client.Resolve].
//
// A member which this package does not use is in Metadata.Extra. [Metadata.Decode] reads what [Client.Resolve] returns into a
// type of the application, which must check such a member itself before it relies on it:
//
//	var document struct {
//		ServiceDocumentation string `json:"service_documentation"`
//	}
//
//	err := metadata.Decode(&document)
//
// # Finding the issuer of an end user
//
// [DiscoverIssuer] asks the host of an identifier which the end user typed for the issuer. Most applications have a fixed
// list of issuers and do not need it. One which uses it must:
//
//   - only accept the issuers which it knows, or treat each one as a stranger: whoever runs the host chooses the issuer,
//     which can then name any end user. An account is that of the issuer and the 'sub' claim together, and never that of
//     the identifier or of an email address.
//   - give it a client which refuses private addresses, see "Private addresses", as the end user chooses the host. The
//     client of the login needs that too when the issuer is not one which it knows.
//   - protect the form against cross-site request forgery, and limit how often it can be sent.
//
// The application then needs a client at that issuer, which it has or gets with [Register].
//
// # Registering a client
//
// [Register] registers a client with a server which supports RFC 7591 or OpenID Connect Dynamic Client Registration 1.0, and
// [Registration.Apply] adds the result to a [Config]. It does this once for each server: store the [Registration], which
// has the secrets of the client, and use it again when the application starts.
//
// A server may register something else than what was requested. Registration.Replaced has the names of these members. Apply
// refuses those which would make the client weaker without notice, also when the server left the authentication method, a
// signing algorithm or an encryption out of its response, and the application must look at the others which it relies on,
// such as 'redirect_uris' and 'grant_types'. A setting which Apply does not know, such as the scopes of the Config, stays
// that of the application.
//
// A secret may expire, see Registration.ClientSecretExpiresAt. The client must then be registered again, or be changed with
// RFC 7592, which this package does not implement.
//
// A member which this package does not know is in ClientMetadata.Extra, and [ClientMetadata.Decode] reads the metadata into
// a type of the application.
//
// # Contexts
//
// Concurrent calls share the discovery, the fetch of the keys, the refresh of a [RefreshingTokenSource] and the grant of a
// [Client.GrantTokenSource]. The shared work is not cancelled with the context of the call which started it, but it does
// use the values of that context, as may net/http, Config.HTTPClient and the grant function. The values must therefore stay
// readable after a call has returned. They are those of one caller, though the outcome is given to all of them.
//
// The RequestCtx of fasthttp is used again for another request once its handler has returned. Do not derive a context
// with a shorter deadline, or one which is cancelled, from a RequestCtx: a call which it ends can return while the work
// still reads the values. Derive it from another context instead, such as [context.Background].
//
// # Private addresses
//
// Requests to private, loopback and link-local addresses are not refused, as identity providers on private networks are
// normal. The URLs of the endpoints come from the configuration or the metadata of the issuer, and need only use 'https'.
// A caller which does not trust them must supply a Config.HTTPClient which refuses the addresses, and a
// [Config.FetchClient] which does too when it sets one, as the URL of the keys comes from the metadata.
//
// # Servers which lack a protection
//
// What the library checks is required by default, also where a specification lets a server leave it out. Each of these
// settings of the [Config] is for a server which lacks the support, and says what is lost:
//
//   - AllowUndeclaredPKCE, when the metadata does not say that the server supports PKCE.
//   - DisableNonce, when the server does not support the 'nonce' parameter. PKCE must then be supported.
//   - AllowMissingIssuerParameter, when the authorization response has no 'iss' parameter.
//   - AllowUntypedLogoutTokens, when a Logout Token does not have the type 'logout+jwt'.
//   - AllowIgnoredLoginPrompt, when the server sends an 'auth_time' from before a login which [PromptLogin] asked for.
//   - AllowInvalidAuthTime, when the 'auth_time' of an ID Token is not a number or is in the future.
//   - TokenAgeLimit, longer than its default, when the server sends an ID Token or Logout Token long after it was issued.
//   - AllowIncompleteUserInfo, when a signed UserInfo response has no 'iss' or 'aud' claim.
//   - AllowMissingTokenType, when a token response has no 'token_type'.
//   - AllowUngrantedScopes, when a token response names fewer scopes than were granted, as that of Microsoft Entra ID can.
//   - AllowUnboundTokens, when the server does not bind the tokens to the DPoP key.
//
// AllowInsecureRedirectURI is for an application which cannot be reached with 'https', and not for a server.
//
// # Finding where a requirement is met
//
// To assist an audit, the code has a comment at the lines which meet a requirement of the OWASP Application Security
// Verification Standard (ASVS) 5.0.0, or of the OAuth 2.0, OAuth 2.1, and OpenID Connect specifications. Each has the full
// identifier of the requirement, or the full name of the specification and the exact section, so in a clone of the
// repository one search finds every such comment:
//
//	grep -rnwF --include='*.go' 'ASVS v5.0.0-10.2.1' .
//	grep -rnwF --include='*.go' 'OpenID Connect Core 1.0 Section 3.1.3.7' .
//	grep -rnwF --include='*.go' 'OAuth 2.1 Section 4.1.3' .
//
// The next two sections have the findings of these reviews, and what is left for the application to do. The reviews were by
// the project, and are not a certification.
//
// # OWASP ASVS
//
// The OWASP Application Security Verification Standard is for applications, so it is usually the application which is
// verified, and not a library. This is here to assist the audit of an application which uses the library: it says which
// requirements the library takes care of, where the code does so, and what is left for the application to show.
//
// The code has been compared with version 5.0.0. This was a review by the project, and is not a certification. A
// comment such as the following is where the code meets a requirement, or says why it does not by default:
//
//	// ASVS v5.0.0-10.2.1: the 'state' is always checked, before the code is sent.
//
// The individual lines are annotated so that it is simple to find every one which is about a requirement. Each comment has
// the full identifier of the requirement, with the version of the standard, so one search for it finds them all:
//
//	grep -rnwF --include='*.go' 'v5.0.0-10.2.1' .
//
// The requirements of OAuth and OpenID Connect clients, Sections 10.1, 10.2 and 10.5, are met by default as far as a library
// can. The settings of "Servers which lack a protection" give some of that up. Those of Sections 10.4 and 10.6 are for the
// server, and a comment with one is where the client does its part.
//
// Defaults to change. These requirements are not met until the application sets or avoids something:
//
//   - 11.6.1: 'RS256', 'RS384' and 'RS512' are accepted, as OpenID Connect servers must support 'RS256'. Set
//     Config.PermittedSigningAlgs without them, and have the server sign with another algorithm.
//   - 11.2.3: RSA keys of 2048 bits are accepted, and 3072 are asked for. Permit only algorithms of elliptic curves, or have
//     the server use a larger key.
//   - 10.3.5 and 10.4.16: tokens which are bound to a key, and authentication without a shared secret, need keys and the
//     support of the server. Set [Config.DPoP] or [Config.MutualTLS], and use [PrivateKeyJWT] or [TLSClientAuth].
//   - 10.4.13: a request is only pushed when the server requires it. Set [Config.RequirePAR].
//   - 10.4.4: do not use [WithImplicitFlow] with [ImplicitIDTokenToken], a Hybrid Flow which returns an access token, or
//     [Client.Password].
//
// Controls which the application owns. The library cannot see these, so no setting of it meets them alone:
//
//   - 10.1.2: keep the [State] in the session of the browser which began the login, and use it once, see "The state of a
//     flow".
//   - 6.8.1 and 10.5.2: identify the end user by the issuer and the subject together, never by an email address or a name.
//   - 10.2.2: set [Config.SharedRedirectURI] when clients of several issuers share a redirect URI, see "More than one issuer".
//   - 10.2.3: request only the scopes which are needed.
//   - 10.3.1 and 10.3.2: an API checks the audience and the scopes of the access token which it is given, see
//     "Introspection".
//   - 11.5.1 and 12.3.2: a Config.Rand must be cryptographically secure, and a Config.HTTPClient must verify certificates.
//   - 16.2.5: do not log what has a secret, see "Secrets and logging".
//
// # Specifications
//
// The code has been compared with the parts of these which are for a client or relying party: OAuth 2.0 (RFC 6749 and RFC
// 6750), OAuth 2.1 (draft-ietf-oauth-v2-1-18) with RFC 7636, RFC 9207 and RFC 9700, and OpenID Connect Core, Discovery,
// RP-Initiated Logout, Back-Channel Logout, Front-Channel Logout and Session Management. This was a review by the project,
// and is not a certification. A comment such as the following is where the code meets a requirement:
//
//	// OpenID Connect Core 1.0 Section 3.1.3.7: the 'aud' claim must contain the client ID.
//
// Each has the full name of the specification and the exact section, so one search finds what is about a section:
//
//	grep -rnwF --include='*.go' 'OpenID Connect Core 1.0 Section 3.1.3.7' .
//
// A requirement which OAuth 2.0 and OAuth 2.1 share has one comment with the section of each. OAuth 2.1 leaves out the
// password grant and access tokens in the authorization response, so do not use [Client.Password], [ImplicitIDTokenToken],
// [HybridCodeToken] or [HybridCodeIDTokenToken] where it applies. The code is exchanged with the 'redirect_uri', which OAuth
// 2.1 no longer has and OAuth 2.0 requires.
//
// The specifications also ask for what only the application can do. Besides what the other sections say, it must:
//
//   - load no scripts or other resources of a third party in a page at the redirect URI, and redirect from it to a URL
//     without the code (OAuth 2.0 Section 3.1.2.5).
//   - redirect only to a URL of its own after a login, also when the end user began it (OAuth 2.1 Section 7.13.1).
//   - discard the password of the end user once [Client.Password] has returned (OAuth 2.0 Section 4.3.1).
//   - send an access token only to the API which it is for. An [http.Client] of the library adds it to a request for any
//     host, and never puts it in the URL (OAuth 2.0 Bearer Section 5.3).
//   - as a native app, open the browser of the end user and not a view of its own (RFC 8252 Section 8.12), and listen on
//     the loopback address only while a login is open (OAuth 2.1 Section 8.5.4).
//   - give each key a key ID when the server has several of the client (OpenID Connect Core 1.0 Section 10.1).
//
// # Departures from OpenID Connect
//
// The audience of a client assertion is the issuer, as RFC 10070 says, and not the token endpoint, which
// OpenID Connect Core 1.0 Section 9 recommends. [WithTokenEndpointAudience] is for a server which needs that.
//
// A Logout Token must have the 'typ' header 'logout+jwt', which OpenID Connect Back-Channel Logout only recommends, unless
// [Config.AllowUntypedLogoutTokens] is set.
//
// One part of OpenID Connect Back-Channel Logout is not followed: an application is told to answer a logout which failed,
// but may succeed later, with 503, although Sections 2.6 and 2.8 say 400. A server which takes a 400 to be final would otherwise
// never send the token again, and the sessions would stay, see [Client.BackChannelLogout].
package oauth2
