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

package secretsmanager

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"

	"github.com/selectel/secretsmanager-go/secretsmanagererrors"
	"github.com/selectel/secretsmanager-go/service/secrets"
	"github.com/tidwall/gjson"
	"golang.org/x/sync/singleflight"
	corev1 "k8s.io/api/core/v1"
	ctrl "sigs.k8s.io/controller-runtime"

	esv1 "github.com/external-secrets/external-secrets/apis/externalsecrets/v1"
	"github.com/external-secrets/external-secrets/providers/v1/selectel/common"
	"github.com/external-secrets/external-secrets/runtime/find"
	"github.com/external-secrets/external-secrets/runtime/metrics"
)

// Metrics constants identify the Selectel provider and its API calls.
const (
	ProviderSelectel        = common.ProviderLabel
	CallSelectelGet         = "GetSecret"
	CallSelectelGetVer      = "GetSecretVersion"
	CallSelectelListSecrets = "ListSecrets"

	latestVersion = "latest"
)

var (
	errNotImplemented = errors.New("not implemented")
	errInvalidVersion = errors.New("invalid secret version")

	errMetadataFetchNotSupported = errors.New("selectel: metadataPolicy Fetch is not supported")
	errFindTagsNotSupported      = errors.New("selectel: find.tags is not supported: Selectel Secrets Manager has no tags")
	errFindPathNotSupported      = errors.New("selectel: find.path is not supported: Selectel Secrets Manager has no paths")
	errFindNameRequired          = errors.New("selectel: find.name is required")
)

var log = ctrl.Log.WithName("provider").WithName("selectel")

var _ esv1.SecretsClient = &Client{}

// secretsAPI is the subset of the Selectel Secrets Manager SDK used by the provider.
type secretsAPI interface {
	Get(ctx context.Context, key string) (secrets.Secret, error)
	GetVersion(ctx context.Context, key string, version uint64) (secrets.SecretVersion, error)
	List(ctx context.Context) (secrets.Secrets, error)
}

// Client is a read-only Selectel Secrets Manager client.
type Client struct {
	api secretsAPI
	// onUnauthorized drops the cached token when the API rejects it; may be nil.
	onUnauthorized func()
	// retrier repeats API calls that failed with a transient error.
	retrier common.Retrier

	// cache keeps the values read by this client, so several references to one secret version cost one
	// API call. Like the in-client cache of the aws provider it lives for one reconcile (a client is
	// built per reconcile), so it never outlives a secret rotation by more than that and is not the
	// per-secret TTL cache of the store spec. Only successful reads are cached.
	mu    sync.Mutex
	cache map[cacheKey][]byte
	loads singleflight.Group
}

// cacheKey identifies a secret version; the latest version is "latest" whether it was requested
// by an empty version or by "latest".
type cacheKey struct {
	key     string
	version string
}

// checkAuth drops the cached token if the API rejected it, either with HTTP 401 or with status_text
// UNAUTHORIZED under another code: the token may have been revoked before its expiry, and reusing it
// would fail every sync until it expires.
func (c *Client) checkAuth(err error) {
	if c.onUnauthorized == nil {
		return
	}
	if errors.Is(err, secretsmanagererrors.ErrAuthTokenUnathorized) || errors.Is(err, secretsmanagererrors.ErrUnauthorizedStatusText) {
		c.onUnauthorized()
	}
}

// GetSecret returns the secret value, or one JSON property of it.
func (c *Client) GetSecret(ctx context.Context, ref esv1.ExternalSecretDataRemoteRef) ([]byte, error) {
	value, err := c.fetch(ctx, ref)
	if err != nil {
		return nil, err
	}
	if ref.Property == "" {
		return value, nil
	}
	// An exact top-level key wins over the gjson path, so that a key with a dot in its name,
	// like {"db.password": "x"}, stays reachable.
	var object map[string]json.RawMessage
	if json.Unmarshal(value, &object) == nil {
		if raw, ok := object[ref.Property]; ok {
			return []byte(gjson.ParseBytes(raw).String()), nil
		}
	}
	result := gjson.GetBytes(value, ref.Property)
	if !result.Exists() {
		return nil, fmt.Errorf("selectel: property %q not found in secret %q", ref.Property, ref.Key)
	}
	return []byte(result.String()), nil
}

// GetSecretMap returns the secret value, a JSON object, as key-value pairs.
func (c *Client) GetSecretMap(ctx context.Context, ref esv1.ExternalSecretDataRemoteRef) (map[string][]byte, error) {
	value, err := c.GetSecret(ctx, ref)
	if err != nil {
		return nil, err
	}
	var object map[string]json.RawMessage
	if err := json.Unmarshal(value, &object); err != nil {
		return nil, fmt.Errorf("selectel: secret %q is not a JSON object: %w", ref.Key, err)
	}
	out := make(map[string][]byte, len(object))
	for key, raw := range object {
		var str string
		if json.Unmarshal(raw, &str) == nil {
			out[key] = []byte(str)
			continue
		}
		out[key] = raw
	}
	return out, nil
}

func (c *Client) fetch(ctx context.Context, ref esv1.ExternalSecretDataRemoteRef) ([]byte, error) {
	// The API has no metadata of a secret to return instead of its value: refuse, not return the value.
	if ref.MetadataPolicy == esv1.ExternalSecretMetadataPolicyFetch {
		return nil, errMetadataFetchNotSupported
	}
	latest := ref.Version == "" || strings.EqualFold(ref.Version, latestVersion)
	var number uint64
	version := latestVersion
	if !latest {
		var err error
		number, err = strconv.ParseUint(ref.Version, 10, 64)
		if err != nil {
			return nil, fmt.Errorf("%w %q: expected a number or %q", errInvalidVersion, ref.Version, latestVersion)
		}
		version = strconv.FormatUint(number, 10)
	}
	id := cacheKey{key: ref.Key, version: version}
	if value, ok := c.cached(id); ok {
		log.V(1).Info("Re-using the secret read earlier by this client", "key", ref.Key, "version", version)
		return value, nil
	}
	loaded, err, _ := c.loads.Do(id.key+"\x00"+id.version, func() (any, error) {
		if value, ok := c.cached(id); ok {
			return value, nil
		}
		value, err := c.load(ctx, ref.Key, latest, number)
		if err != nil {
			return nil, err
		}
		c.mu.Lock()
		if c.cache == nil {
			c.cache = map[cacheKey][]byte{}
		}
		c.cache[id] = value
		c.mu.Unlock()
		return bytes.Clone(value), nil
	})
	if err != nil {
		return nil, err
	}
	return bytes.Clone(loaded.([]byte)), nil
}

// cached returns a copy of the cached value, so a caller cannot change what the next one reads.
func (c *Client) cached(id cacheKey) ([]byte, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	value, ok := c.cache[id]
	return bytes.Clone(value), ok
}

// load reads and decodes one secret version from the API, repeating the call on transient errors.
func (c *Client) load(ctx context.Context, key string, latest bool, number uint64) ([]byte, error) {
	var (
		version secrets.SecretVersion
		err     error
	)
	if latest {
		err = c.retrier.Do(ctx, CallSelectelGet, func() error {
			var secret secrets.Secret
			var callErr error
			secret, callErr = c.api.Get(ctx, key)
			metrics.ObserveAPICall(ProviderSelectel, CallSelectelGet, callErr)
			version = secret.Version
			return callErr
		})
	} else {
		err = c.retrier.Do(ctx, CallSelectelGetVer, func() error {
			var callErr error
			version, callErr = c.api.GetVersion(ctx, key, number)
			metrics.ObserveAPICall(ProviderSelectel, CallSelectelGetVer, callErr)
			return callErr
		})
	}
	if err != nil {
		c.checkAuth(err)
		if errors.Is(err, secretsmanagererrors.ErrNotFoundStatusText) {
			return nil, esv1.NoSecretErr
		}
		return nil, fmt.Errorf("selectel: failed to get secret %q: %w", key, err)
	}
	value, err := version.DecodedValue()
	if err != nil {
		return nil, fmt.Errorf("selectel: secret %q: %w", key, err)
	}
	return value, nil
}

// Validate checks the credentials and access by listing the secrets.
func (c *Client) Validate() (esv1.ValidationResult, error) {
	if _, err := c.list(context.Background()); err != nil {
		return esv1.ValidationResultError, err
	}
	return esv1.ValidationResultReady, nil
}

// list returns the keys of the project secrets, repeating the call on transient errors.
func (c *Client) list(ctx context.Context) (secrets.Secrets, error) {
	var list secrets.Secrets
	err := c.retrier.Do(ctx, CallSelectelListSecrets, func() error {
		var callErr error
		list, callErr = c.api.List(ctx)
		metrics.ObserveAPICall(ProviderSelectel, CallSelectelListSecrets, callErr)
		return callErr
	})
	if err != nil {
		c.checkAuth(err)
		return secrets.Secrets{}, fmt.Errorf("selectel: failed to list secrets: %w", err)
	}
	return list, nil
}

// PushSecret is not supported: the provider is read-only.
func (c *Client) PushSecret(_ context.Context, _ *corev1.Secret, _ esv1.PushSecretData) error {
	return errNotImplemented
}

// DeleteSecret is not supported: the provider is read-only.
func (c *Client) DeleteSecret(_ context.Context, _ esv1.PushSecretRemoteRef) error {
	return errNotImplemented
}

// SecretExists is not supported: the provider is read-only.
func (c *Client) SecretExists(_ context.Context, _ esv1.PushSecretRemoteRef) (bool, error) {
	return false, errNotImplemented
}

// GetAllSecrets returns the latest values of the secrets whose key matches find.name. The API has
// neither tags nor paths, so find.tags and find.path are refused.
func (c *Client) GetAllSecrets(ctx context.Context, ref esv1.ExternalSecretFind) (map[string][]byte, error) {
	if len(ref.Tags) > 0 {
		return nil, errFindTagsNotSupported
	}
	if ref.Path != nil {
		return nil, errFindPathNotSupported
	}
	if ref.Name == nil {
		return nil, errFindNameRequired
	}
	matcher, err := find.New(*ref.Name)
	if err != nil {
		return nil, err
	}
	list, err := c.list(ctx)
	if err != nil {
		return nil, err
	}
	data := make(map[string][]byte)
	for _, key := range list.Keys {
		if !matcher.MatchName(key.Name) {
			continue
		}
		value, err := c.fetch(ctx, esv1.ExternalSecretDataRemoteRef{Key: key.Name})
		if errors.Is(err, esv1.NoSecretErr) {
			// The secret was deleted between the listing and the read: skip it instead of failing the whole find.
			log.V(1).Info("Skipping secret deleted after listing", "key", key.Name)
			continue
		}
		if err != nil {
			return nil, err
		}
		data[key.Name] = value
	}
	log.V(1).Info("Found secrets by name", "matched", len(data), "listed", len(list.Keys))
	return data, nil
}

// Close is a no-op: the HTTP client is shared between clients and keeps its idle connections
// for reuse.
func (c *Client) Close(_ context.Context) error {
	return nil
}
