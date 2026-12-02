/*
Copyright © The ESO Authors

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    https://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

// Package common holds the code shared by the Selectel providers: Keystone tokens, HTTP client
// and store validation.
package common

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/gophercloud/gophercloud/v2"
	"github.com/gophercloud/gophercloud/v2/openstack"
	"github.com/gophercloud/gophercloud/v2/openstack/identity/v3/tokens"
	"golang.org/x/sync/singleflight"
)

// tokenRefreshMargin is how long before expires_at a cached token stops being reused.
const tokenRefreshMargin = 5 * time.Minute

// Credentials identifies a project-scoped Keystone token request.
type Credentials struct {
	AuthURL   string
	AccountID string
	ProjectID string
	Username  string
	Password  string
}

// cacheKey never contains the plain password: only its hash takes part in the key,
// so a changed password invalidates the cached token.
func (c Credentials) cacheKey() string {
	sum := sha256.Sum256([]byte(c.Password))
	return strings.Join([]string{c.AuthURL, c.AccountID, c.ProjectID, c.Username, hex.EncodeToString(sum[:])}, "\x00")
}

// TokenSource returns project-scoped Keystone tokens.
type TokenSource interface {
	// Token returns a cached token or requests a new one through httpClient.
	Token(ctx context.Context, creds Credentials, httpClient *http.Client) (string, error)
	// Invalidate drops the cached token of creds if it is still the rejected one,
	// e.g. after Keystone revoked it before expires_at.
	Invalidate(creds Credentials, rejected string)
}

type cachedToken struct {
	id        string
	expiresAt time.Time
}

// keystoneTokenCache issues Keystone tokens with the password grant and reuses them until
// they are about to expire.
//
// Concurrent requests for the same Credentials are coalesced by singleflight into one Keystone
// call that shares its result or error, so a failing or hanging Keystone is asked once rather than
// once per waiting caller, and the call of one key never blocks the ones for other stores. The call
// runs with the ctx of the caller that started it: if that ctx is canceled, every caller waiting
// for the same key gets the error and retries on its next reconcile. The Keystone call is bounded by
// the timeout of the http client.
type keystoneTokenCache struct {
	mu     sync.Mutex // guards tokens; never held during a network call
	tokens map[string]cachedToken
	issues singleflight.Group
	now    func() time.Time
}

func newKeystoneTokenCache() *keystoneTokenCache {
	return &keystoneTokenCache{
		tokens: map[string]cachedToken{},
		now:    time.Now,
	}
}

// NewTokenCache returns an empty Keystone token cache.
func NewTokenCache() TokenSource {
	return newKeystoneTokenCache()
}

// SharedTokens is shared by all clients so that a token is reused across reconciliations.
var SharedTokens = NewTokenCache()

// fresh returns the cached token of key if it is not about to expire.
func (k *keystoneTokenCache) fresh(key string) (string, bool) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if cached, ok := k.tokens[key]; ok && k.now().Add(tokenRefreshMargin).Before(cached.expiresAt) {
		return cached.id, true
	}
	return "", false
}

// Token returns a cached token or requests a new one from Keystone.
func (k *keystoneTokenCache) Token(ctx context.Context, creds Credentials, httpClient *http.Client) (string, error) {
	key := creds.cacheKey()
	if id, ok := k.fresh(key); ok {
		return id, nil
	}

	token, err, _ := k.issues.Do(key, func() (any, error) {
		// A previous call may have cached the token between the fresh check above and this call.
		if id, ok := k.fresh(key); ok {
			return id, nil
		}
		// Drop an expired entry so a failed refresh does not leave a stale token behind.
		k.mu.Lock()
		delete(k.tokens, key)
		k.mu.Unlock()

		issued, err := k.issue(ctx, creds, httpClient)
		if err != nil {
			return "", err
		}
		k.mu.Lock()
		k.tokens[key] = issued
		k.mu.Unlock()
		return issued.id, nil
	})
	if err != nil {
		return "", err
	}
	return token.(string), nil
}

// Invalidate drops the cached token of creds if it is the rejected one, so the next Token call goes
// to Keystone. A newer token cached meanwhile by another caller is kept.
func (k *keystoneTokenCache) Invalidate(creds Credentials, rejected string) {
	key := creds.cacheKey()
	k.mu.Lock()
	defer k.mu.Unlock()
	if cached, ok := k.tokens[key]; ok && cached.id == rejected {
		delete(k.tokens, key)
	}
}

func (k *keystoneTokenCache) issue(ctx context.Context, creds Credentials, httpClient *http.Client) (cachedToken, error) {
	providerClient, err := openstack.NewClient(creds.AuthURL)
	if err != nil {
		return cachedToken{}, fmt.Errorf("selectel keystone client: %w", err)
	}
	if httpClient != nil {
		providerClient.HTTPClient = *httpClient
	}
	identity, err := openstack.NewIdentityV3(providerClient, gophercloud.EndpointOpts{})
	if err != nil {
		return cachedToken{}, fmt.Errorf("selectel keystone client: %w", err)
	}

	result := tokens.Create(ctx, identity, &gophercloud.AuthOptions{
		IdentityEndpoint: creds.AuthURL,
		Username:         creds.Username,
		Password:         creds.Password,
		DomainName:       creds.AccountID,
		TenantID:         creds.ProjectID,
	})
	token, err := result.Extract()
	if err != nil {
		return cachedToken{}, fmt.Errorf("selectel keystone authentication failed: %w", err)
	}
	return cachedToken{id: token.ID, expiresAt: token.ExpiresAt}, nil
}
