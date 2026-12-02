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
	"golang.org/x/sync/singleflight"
)

// tokenRefreshMargin is how long before expires_at a cached token stops being reused.
const tokenRefreshMargin = 5 * time.Minute

// defaultIssueTimeout bounds a Keystone call made with an http client that has no timeout of its
// own, because the call is detached from the ctx of the callers.
const defaultIssueTimeout = 30 * time.Second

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
// Concurrent requests for the same credentials are coalesced by singleflight into one Keystone
// call that shares its result or error, so a failing or hanging Keystone is asked once rather than
// once per waiting caller. Waiters leave on their own ctx cancellation without aborting the shared
// call, and the call of one key never blocks the ones for other stores.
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
func (k *keystoneTokenCache) Token(ctx context.Context, creds credentials, httpClient *http.Client) (string, error) {
	key := creds.cacheKey()
	if id, ok := k.fresh(key); ok {
		return id, nil
	}

	// The shared call must outlive the cancellation of the caller that happened to start it:
	// the other waiters still need its result.
	issueCtx := context.WithoutCancel(ctx)
	ch := k.issues.DoChan(key, func() (any, error) {
		// A previous call may have cached the token between the fresh check above and this call.
		if id, ok := k.fresh(key); ok {
			return id, nil
		}
		// Drop an expired entry so a failed refresh does not leave a stale token behind.
		k.mu.Lock()
		delete(k.tokens, key)
		k.mu.Unlock()

		if httpClient == nil || httpClient.Timeout == 0 {
			var cancel context.CancelFunc
			issueCtx, cancel = context.WithTimeout(issueCtx, defaultIssueTimeout)
			defer cancel()
		}
		issued, err := k.issue(issueCtx, creds, httpClient)
		if err != nil {
			return "", err
		}
		k.mu.Lock()
		k.tokens[key] = issued
		k.mu.Unlock()
		return issued.id, nil
	})

	select {
	case res := <-ch:
		if res.Err != nil {
			return "", res.Err
		}
		return res.Val.(string), nil
	case <-ctx.Done():
		return "", ctx.Err()
	}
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
