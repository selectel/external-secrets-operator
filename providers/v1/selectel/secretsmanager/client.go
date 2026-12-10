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
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/selectel/secretsmanager-go/secretsmanagererrors"
	"github.com/selectel/secretsmanager-go/service/secrets"
	"github.com/tidwall/gjson"
	corev1 "k8s.io/api/core/v1"

	esv1 "github.com/external-secrets/external-secrets/apis/externalsecrets/v1"
	"github.com/external-secrets/external-secrets/runtime/metrics"
)

// Metrics constants identify the Selectel provider and its API calls.
const (
	ProviderSelectel     = "Selectel"
	CallSelectelGet      = "GetSecret"
	CallSelectelGetVer   = "GetSecretVersion"
	CallSelectelListKeys = "ListSecrets"

	latestVersion = "latest"
)

var (
	errNotImplemented = errors.New("not implemented")
	errInvalidVersion = errors.New("invalid secret version")
)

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
	var (
		version secrets.SecretVersion
		err     error
	)
	if ref.Version == "" || strings.EqualFold(ref.Version, latestVersion) {
		var secret secrets.Secret
		secret, err = c.api.Get(ctx, ref.Key)
		metrics.ObserveAPICall(ProviderSelectel, CallSelectelGet, err)
		version = secret.Version
	} else {
		number, parseErr := strconv.ParseUint(ref.Version, 10, 64)
		if parseErr != nil {
			return nil, fmt.Errorf("%w %q: expected a number or %q", errInvalidVersion, ref.Version, latestVersion)
		}
		version, err = c.api.GetVersion(ctx, ref.Key, number)
		metrics.ObserveAPICall(ProviderSelectel, CallSelectelGetVer, err)
	}
	if err != nil {
		c.checkAuth(err)
		if errors.Is(err, secretsmanagererrors.ErrNotFoundStatusText) {
			return nil, esv1.NoSecretErr
		}
		return nil, fmt.Errorf("selectel: failed to get secret %q: %w", ref.Key, err)
	}
	value, err := version.DecodedValue()
	if err != nil {
		return nil, fmt.Errorf("selectel: secret %q: %w", ref.Key, err)
	}
	return value, nil
}

// Validate checks the credentials and access by listing the secrets.
func (c *Client) Validate() (esv1.ValidationResult, error) {
	_, err := c.api.List(context.Background())
	metrics.ObserveAPICall(ProviderSelectel, CallSelectelListKeys, err)
	if err != nil {
		c.checkAuth(err)
		return esv1.ValidationResultError, fmt.Errorf("selectel: failed to list secrets: %w", err)
	}
	return esv1.ValidationResultReady, nil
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

// GetAllSecrets is not supported.
func (c *Client) GetAllSecrets(_ context.Context, _ esv1.ExternalSecretFind) (map[string][]byte, error) {
	return nil, errNotImplemented
}

// Close is a no-op.
func (c *Client) Close(_ context.Context) error {
	return nil
}
