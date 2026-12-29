// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

module authelia.com/client/oauth2

go 1.27.0

toolchain go1.27.5

require (
	authelia.com/provider/jose v0.4.0
	github.com/stretchr/testify v1.12.1
	github.com/tinylib/msgp v1.6.5
)

require (
	github.com/philhofer/fwd v1.2.0 // indirect
	go.yaml.in/yaml/v3 v3.0.6 // indirect
)
