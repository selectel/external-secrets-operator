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

package selectel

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
)

// tokenRefreshMargin is how long before expires_at a cached token stops being reused.
const tokenRefreshMargin = 5 * time.Minute

// credentials identifies a project-scoped Keystone token request.
type credentials struct {
	authURL   string
	accountID string
	projectID string
	username  string
	password  string
}

// cacheKey never contains the plain password: only its hash takes part in the key,
// so a changed password invalidates the cached token.
func (c credentials) cacheKey() string {
	sum := sha256.Sum256([]byte(c.password))
	return strings.Join([]string{c.authURL, c.accountID, c.projectID, c.username, hex.EncodeToString(sum[:])}, "\x00")
}

// tokenSource returns project-scoped Keystone tokens.
type tokenSource interface {
	// Token returns a cached token or requests a new one through httpClient.
	Token(ctx context.Context, creds credentials, httpClient *http.Client) (string, error)
	// Invalidate drops the cached token of creds if it is still the rejected one,
	// e.g. after Keystone revoked it before expires_at.
	Invalidate(creds credentials, rejected string)
}

type cachedToken struct {
	id        string
	expiresAt time.Time
}

// keystoneTokenCache issues Keystone tokens with the password grant and reuses them until
// they are about to expire.
//
// The network call is made under a per-key lock only, so a hanging Keystone blocks
// requests for the same credentials and never the ones for other stores.
type keystoneTokenCache struct {
	mu       sync.Mutex // guards tokens and issueLks; never held during a network call
	tokens   map[string]cachedToken
	issueLks map[string]*sync.Mutex
	now      func() time.Time
}

func newKeystoneTokenCache() *keystoneTokenCache {
	return &keystoneTokenCache{
		tokens:   map[string]cachedToken{},
		issueLks: map[string]*sync.Mutex{},
		now:      time.Now,
	}
}

// fresh returns the cached token of key if it is not about to expire.
func (k *keystoneTokenCache) fresh(key string) (string, bool) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if cached, ok := k.tokens[key]; ok && k.now().Add(tokenRefreshMargin).Before(cached.expiresAt) {
		return cached.id, true
	}
	return "", false
}

func (k *keystoneTokenCache) issueLock(key string) *sync.Mutex {
	k.mu.Lock()
	defer k.mu.Unlock()
	lk, ok := k.issueLks[key]
	if !ok {
		lk = &sync.Mutex{}
		k.issueLks[key] = lk
	}
	return lk
}

// Token returns a cached token or requests a new one from Keystone.
func (k *keystoneTokenCache) Token(ctx context.Context, creds credentials, httpClient *http.Client) (string, error) {
	key := creds.cacheKey()
	if id, ok := k.fresh(key); ok {
		return id, nil
	}

	lk := k.issueLock(key)
	lk.Lock()
	defer lk.Unlock()

	// Another caller may have refreshed the token while this one waited for the lock.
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
}

// Invalidate drops the cached token of creds if it is the rejected one, so the next Token call goes
// to Keystone. A newer token cached meanwhile by another caller is kept.
func (k *keystoneTokenCache) Invalidate(creds credentials, rejected string) {
	key := creds.cacheKey()
	k.mu.Lock()
	defer k.mu.Unlock()
	if cached, ok := k.tokens[key]; ok && cached.id == rejected {
		delete(k.tokens, key)
	}
}

func (k *keystoneTokenCache) issue(ctx context.Context, creds credentials, httpClient *http.Client) (cachedToken, error) {
	providerClient, err := openstack.NewClient(creds.authURL)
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
		IdentityEndpoint: creds.authURL,
		Username:         creds.username,
		Password:         creds.password,
		DomainName:       creds.accountID,
		TenantID:         creds.projectID,
	})
	token, err := result.Extract()
	if err != nil {
		return cachedToken{}, fmt.Errorf("selectel keystone authentication failed: %w", err)
	}
	return cachedToken{id: token.ID, expiresAt: token.ExpiresAt}, nil
}
