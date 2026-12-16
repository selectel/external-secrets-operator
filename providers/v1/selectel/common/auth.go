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
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"net/http"
	"sync"
	"time"

	"github.com/gophercloud/gophercloud/v2"
	"github.com/gophercloud/gophercloud/v2/openstack"
	"github.com/gophercloud/gophercloud/v2/openstack/identity/v3/tokens"
	"golang.org/x/sync/singleflight"

	"github.com/external-secrets/external-secrets/runtime/cache"
	"github.com/external-secrets/external-secrets/runtime/metrics"
)

// Metrics constants identify the Selectel Secrets Manager provider and the Keystone token call.
const (
	ProviderLabel  = "Selectel/SecretsManager"
	CallIssueToken = "IssueToken"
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

// TokenSource returns project-scoped Keystone tokens.
type TokenSource interface {
	// Token returns the cached token of the store or requests a new one through httpClient. A token issued
	// for other credentials than creds is never returned.
	Token(ctx context.Context, store StoreRef, creds Credentials, httpClient *http.Client) (string, error)
	// Invalidate drops the cached token of the store if it is still the rejected one,
	// e.g. after Keystone revoked it before expires_at.
	Invalidate(store StoreRef, rejected string)
}

// cachedToken is a token as Keystone issued it.
type cachedToken struct {
	id        string
	expiresAt time.Time
}

// storeToken is the token cached for one store. It lives in the runtime cache, which keeps it only
// while the ResourceVersion of the store is the same.
type storeToken struct {
	mu          sync.Mutex // guards the fields below
	fingerprint [sha256.Size]byte
	id          string
	expiresAt   time.Time
}

// fresh returns the token if it was issued for the credentials with the fingerprint and is not
// about to expire.
func (s *storeToken) fresh(fingerprint [sha256.Size]byte, now time.Time) (string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.id != "" && s.fingerprint == fingerprint && now.Add(tokenRefreshMargin).Before(s.expiresAt) {
		return s.id, true
	}
	return "", false
}

func (s *storeToken) set(fingerprint [sha256.Size]byte, id string, expiresAt time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.fingerprint, s.id, s.expiresAt = fingerprint, id, expiresAt
}

// drop forgets the token if it is the rejected one and reports whether it did.
func (s *storeToken) drop(rejected string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.id != rejected {
		return false
	}
	s.id, s.expiresAt = "", time.Time{}
	return true
}

// keystoneTokenCache issues Keystone tokens with the password grant and reuses them until
// they are about to expire.
//
// A token is cached per store (runtime/cache: name, namespace and kind, versioned by the
// ResourceVersion of the store), so a changed store spec drops it. Changing the password in the Secret
// does not change the ResourceVersion of the store, so every token remembers a keyed hash of the
// credentials it was issued for: NewClient reads the credentials on each call, and credentials
// that differ from the remembered ones get a new token at once. A token that Keystone revoked is
// dropped by Invalidate when the API answers 401.
//
// Concurrent requests of one store with the same credentials are coalesced into one Keystone call that
// shares its result or error, so a failing or hanging Keystone is asked once rather than
// once per waiting caller, and the call of one store never blocks the ones for other stores. The call
// runs with the ctx of the caller that started it: if that ctx is canceled, every caller waiting
// for the same call gets the error and retries on its next reconcile. The Keystone call is bounded by
// the timeout of the http client.
type keystoneTokenCache struct {
	stores  *cache.Cache[*storeToken]
	flights singleflight.Group
	// secret keys the fingerprints of the credentials, so the cache never holds a password.
	secret []byte
	now    func() time.Time
}

func newKeystoneTokenCache() *keystoneTokenCache {
	return &keystoneTokenCache{
		stores: cache.Must[*storeToken](cacheSize, nil),
		secret: []byte(rand.Text()),
		now:    time.Now,
	}
}

// sharedTokens is shared by all clients so that a token is reused across reconciliations.
var sharedTokens = newKeystoneTokenCache()

// Tokens returns the token source shared by all clients.
func Tokens() TokenSource {
	return sharedTokens
}

// fingerprint identifies the credentials without keeping them: the same fields give the same value.
func (k *keystoneTokenCache) fingerprint(creds Credentials) [sha256.Size]byte {
	mac := hmac.New(sha256.New, k.secret)
	for _, field := range []string{creds.AuthURL, creds.AccountID, creds.ProjectID, creds.Username, creds.Password} {
		mac.Write(binary.BigEndian.AppendUint64(nil, uint64(len(field))))
		mac.Write([]byte(field))
	}
	return [sha256.Size]byte(mac.Sum(nil))
}

// entry returns the token holder of the store, adding one if there is none.
func (k *keystoneTokenCache) entry(store StoreRef) *storeToken {
	if entry, ok := k.stores.Get(store.Version, store.Key); ok {
		return entry
	}
	entry := &storeToken{}
	if k.stores.ContainsOrAdd(store.Version, store.Key, entry) {
		// Another caller added it first: share its entry, or use ours alone if the version differs.
		if existing, ok := k.stores.Get(store.Version, store.Key); ok {
			return existing
		}
	}
	return entry
}

// Token returns a cached token or requests a new one from Keystone.
func (k *keystoneTokenCache) Token(
	ctx context.Context, store StoreRef, creds Credentials, httpClient *http.Client,
) (string, error) {
	fingerprint := k.fingerprint(creds)
	entry := k.entry(store)
	if id, ok := entry.fresh(fingerprint, k.now()); ok {
		log.V(1).Info("Re-using cached Keystone token", credentialsLog(creds)...)
		return id, nil
	}

	// The key holds the identity of the http client too: a store keeps its client only while its CA
	// bundle is the same, so a call with a rotated CA never joins the request that trusts the old one.
	flightKey := fmt.Sprintf("%s/%s/%s/%s/%x/%p",
		store.Key.Kind, store.Key.Namespace, store.Key.Name, store.Version, fingerprint, httpClient)
	flight := k.flights.DoChan(flightKey, func() (any, error) {
		// A call that finished after the check above has already stored the token.
		if id, ok := entry.fresh(fingerprint, k.now()); ok {
			return id, nil
		}
		issued, err := k.issue(ctx, creds, httpClient)
		if err != nil {
			return nil, err
		}
		entry.set(fingerprint, issued.id, issued.expiresAt)
		log.V(1).Info("Issued a new Keystone token", append(credentialsLog(creds), "expiresAt", issued.expiresAt)...)
		return issued.id, nil
	})
	select {
	case result := <-flight:
		if result.Err != nil {
			return "", result.Err
		}
		return result.Val.(string), nil
	case <-ctx.Done():
		return "", ctx.Err()
	}
}

// Invalidate drops the cached token of the store if it is the rejected one, so the next Token call goes
// to Keystone. A newer token cached meanwhile by another caller is kept.
func (k *keystoneTokenCache) Invalidate(store StoreRef, rejected string) {
	entry, ok := k.stores.Get(store.Version, store.Key)
	if ok && entry.drop(rejected) {
		log.V(1).Info("Dropped the cached Keystone token rejected by the API",
			"store", store.Key.Name, "namespace", store.Key.Namespace, "kind", store.Key.Kind)
	}
}

// credentialsLog lists the fields of creds that are safe to log: never the password or a token.
func credentialsLog(creds Credentials) []any {
	return []any{"account", creds.AccountID, "project", creds.ProjectID, "username", creds.Username}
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
	metrics.ObserveAPICall(ProviderLabel, CallIssueToken, err)
	if err != nil {
		return cachedToken{}, fmt.Errorf("selectel keystone authentication failed: %w", err)
	}
	return cachedToken{id: token.ID, expiresAt: token.ExpiresAt}, nil
}
