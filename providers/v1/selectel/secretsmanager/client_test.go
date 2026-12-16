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
	"encoding/base64"
	"errors"
	"testing"

	"github.com/selectel/secretsmanager-go/secretsmanagererrors"
	"github.com/selectel/secretsmanager-go/service/secrets"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	esv1 "github.com/external-secrets/external-secrets/apis/externalsecrets/v1"
)

type fakeAPI struct {
	secrets    map[string]string
	versions   map[string]map[uint64]string
	getCalls   int
	verCalls   int
	listKeys   []string
	listErr    error
	getErr     error
	getVersion uint64
}

func (f *fakeAPI) Get(_ context.Context, key string) (secrets.Secret, error) {
	f.getCalls++
	if f.getErr != nil {
		return secrets.Secret{}, f.getErr
	}
	value, ok := f.secrets[key]
	if !ok {
		return secrets.Secret{}, secretsmanagererrors.Error{Err: secretsmanagererrors.ErrNotFoundStatusText, Desc: key}
	}
	return secrets.Secret{Name: key, Version: secrets.SecretVersion{Value: value, IsCurrent: true}}, nil
}

func (f *fakeAPI) GetVersion(_ context.Context, key string, version uint64) (secrets.SecretVersion, error) {
	f.verCalls++
	f.getVersion = version
	value, ok := f.versions[key][version]
	if !ok {
		return secrets.SecretVersion{}, secretsmanagererrors.Error{Err: secretsmanagererrors.ErrNotFoundStatusText}
	}
	return secrets.SecretVersion{Value: value, VersionID: uint(version)}, nil
}

func (f *fakeAPI) List(_ context.Context) (secrets.Secrets, error) {
	list := secrets.Secrets{}
	for _, name := range f.listKeys {
		list.Keys = append(list.Keys, secrets.Key{Name: name})
	}
	return list, f.listErr
}

func remoteRef(key, version, property string) esv1.ExternalSecretDataRemoteRef {
	return esv1.ExternalSecretDataRemoteRef{Key: key, Version: version, Property: property}
}

func b64(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }

func newTestClient() (*Client, *fakeAPI) {
	api := &fakeAPI{
		secrets: map[string]string{
			"plain":  b64("plain-value"),
			"json":   b64(`{"user":"admin","port":5432,"nested":{"a":1},"ok":true}`),
			"dotted": b64(`{"db.password":"exact","db":{"password":"nested","host":"h"},"a.b":{"c":1},"n.um":5}`),
			"bad":    b64(`not json`),
			"broken": "!!!not-base64!!!",
		},
		versions: map[string]map[uint64]string{
			"plain": {1: b64("old-value"), 2: b64("plain-value")},
			"json":  {1: b64(`{"user":"first"}`), 2: b64(`{"nested":{"a":"x","b":2},"list":[1,2]}`)},
		},
	}
	return &Client{api: api}, api
}

func TestGetSecret(t *testing.T) {
	ctx := context.Background()
	tests := []struct {
		name    string
		ref     esv1.ExternalSecretDataRemoteRef
		want    string
		wantErr error
		errText string
	}{
		{name: "current version", ref: remoteRef("plain", "", ""), want: "plain-value"},
		{name: "explicit latest", ref: remoteRef("plain", "latest", ""), want: "plain-value"},
		{name: "version by number", ref: remoteRef("plain", "1", ""), want: "old-value"},
		{name: "property", ref: remoteRef("json", "", "user"), want: "admin"},
		{name: "nested property", ref: remoteRef("json", "", "nested.a"), want: "1"},
		{name: "property of a version", ref: remoteRef("json", "1", "user"), want: "first"},
		{name: "key with a dot", ref: remoteRef("dotted", "", "db.password"), want: "exact"},
		{name: "key with a dot holding an object", ref: remoteRef("dotted", "", "a.b"), want: `{"c":1}`},
		{name: "key with a dot holding a number", ref: remoteRef("dotted", "", "n.um"), want: "5"},
		{name: "gjson path next to dotted keys", ref: remoteRef("dotted", "", "db.host"), want: "h"},
		{name: "gjson path under a top-level key", ref: remoteRef("dotted", "", "a.b.c"), errText: "not found"},
		{name: "top-level key of a version", ref: remoteRef("json", "2", "list"), want: "[1,2]"},
		{name: "property of a non-object", ref: remoteRef("plain", "", "x"), errText: "not found"},
		{name: "missing property", ref: remoteRef("json", "", "nope"), errText: "not found"},
		{name: "missing key", ref: remoteRef("absent", "", ""), wantErr: esv1.NoSecretErr},
		{name: "missing version", ref: remoteRef("plain", "9", ""), wantErr: esv1.NoSecretErr},
		{name: "invalid version", ref: remoteRef("plain", "abc", ""), wantErr: errInvalidVersion},
		{name: "invalid base64", ref: remoteRef("broken", "", ""), errText: "base64"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			client, _ := newTestClient()
			got, err := client.GetSecret(ctx, tt.ref)
			switch {
			case tt.wantErr != nil:
				require.ErrorIs(t, err, tt.wantErr)
			case tt.errText != "":
				require.ErrorContains(t, err, tt.errText)
			default:
				require.NoError(t, err)
				assert.Equal(t, tt.want, string(got))
			}
		})
	}
}

func TestMetadataPolicyFetchIsNotSupported(t *testing.T) {
	ctx := context.Background()
	client, api := newTestClient()
	ref := remoteRef("plain", "", "")
	ref.MetadataPolicy = esv1.ExternalSecretMetadataPolicyFetch

	_, err := client.GetSecret(ctx, ref)
	require.ErrorIs(t, err, errMetadataFetchNotSupported)
	assert.ErrorContains(t, err, "metadataPolicy Fetch is not supported")
	_, err = client.GetSecretMap(ctx, ref)
	require.ErrorIs(t, err, errMetadataFetchNotSupported)
	assert.Zero(t, api.getCalls, "the API is not called")

	ref.MetadataPolicy = esv1.ExternalSecretMetadataPolicyNone
	got, err := client.GetSecret(ctx, ref)
	require.NoError(t, err)
	assert.Equal(t, "plain-value", string(got))
}

func TestGetSecretUsesVersionEndpoint(t *testing.T) {
	client, api := newTestClient()
	_, err := client.GetSecret(context.Background(), esv1.ExternalSecretDataRemoteRef{Key: "plain", Version: "2"})
	require.NoError(t, err)
	assert.Equal(t, 0, api.getCalls)
	assert.Equal(t, 1, api.verCalls)
	assert.Equal(t, uint64(2), api.getVersion)
}

func TestGetSecretMap(t *testing.T) {
	ctx := context.Background()
	client, _ := newTestClient()

	got, err := client.GetSecretMap(ctx, esv1.ExternalSecretDataRemoteRef{Key: "json"})
	require.NoError(t, err)
	assert.Equal(t, map[string][]byte{
		"user":   []byte("admin"),
		"port":   []byte("5432"),
		"nested": []byte(`{"a":1}`),
		"ok":     []byte("true"),
	}, got)

	_, err = client.GetSecretMap(ctx, esv1.ExternalSecretDataRemoteRef{Key: "bad"})
	require.ErrorContains(t, err, "not a JSON object")

	_, err = client.GetSecretMap(ctx, esv1.ExternalSecretDataRemoteRef{Key: "absent"})
	require.ErrorIs(t, err, esv1.NoSecretErr)
}

func TestValidate(t *testing.T) {
	client, api := newTestClient()
	result, err := client.Validate()
	require.NoError(t, err)
	assert.Equal(t, esv1.ValidationResultReady, result)

	api.listErr = errors.New("forbidden")
	result, err = client.Validate()
	require.ErrorContains(t, err, "forbidden")
	assert.Equal(t, esv1.ValidationResultError, result)
}

func TestReadOnlyMethodsReturnSentinelError(t *testing.T) {
	client, _ := newTestClient()
	ctx := context.Background()

	require.ErrorIs(t, client.PushSecret(ctx, nil, nil), errNotImplemented)
	require.ErrorIs(t, client.DeleteSecret(ctx, nil), errNotImplemented)
	exists, err := client.SecretExists(ctx, nil)
	require.ErrorIs(t, err, errNotImplemented)
	assert.False(t, exists)
	require.NoError(t, client.Close(ctx))
}

func TestGetAllSecrets(t *testing.T) {
	ctx := context.Background()
	findName := func(re string) esv1.ExternalSecretFind {
		return esv1.ExternalSecretFind{Name: &esv1.FindName{RegExp: re}}
	}
	path := "dir"
	tests := []struct {
		name    string
		find    esv1.ExternalSecretFind
		listErr error
		want    map[string]string
		wantErr error
		errText string
	}{
		{name: "matching names", find: findName("^app-"), want: map[string]string{"app-one": "one-value", "app-two": "two-value"}},
		{name: "all names", find: findName(".+"), want: map[string]string{"app-one": "one-value", "app-two": "two-value", "other": "other-value"}},
		{name: "no match", find: findName("^nothing"), want: map[string]string{}},
		{name: "invalid regexp", find: findName("("), errText: "find.name.regexp"},
		{name: "tags", find: esv1.ExternalSecretFind{Tags: map[string]string{"a": "b"}}, wantErr: errFindTagsNotSupported},
		{name: "path", find: esv1.ExternalSecretFind{Path: &path, Name: &esv1.FindName{RegExp: ".+"}}, wantErr: errFindPathNotSupported},
		{name: "name and tags", find: esv1.ExternalSecretFind{Name: &esv1.FindName{RegExp: ".+"}, Tags: map[string]string{"a": "b"}}, wantErr: errFindTagsNotSupported},
		{name: "no operator", find: esv1.ExternalSecretFind{}, wantErr: errFindNameRequired},
		{name: "list error", find: findName(".+"), listErr: errors.New("forbidden"), errText: "forbidden"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			client, api := newTestClient()
			api.secrets = map[string]string{
				"app-one": b64("one-value"),
				"app-two": b64("two-value"),
				"other":   b64("other-value"),
			}
			api.listKeys = []string{"app-one", "app-two", "other"}
			api.listErr = tt.listErr

			got, err := client.GetAllSecrets(ctx, tt.find)
			switch {
			case tt.wantErr != nil:
				require.ErrorIs(t, err, tt.wantErr)
				assert.Nil(t, got)
			case tt.errText != "":
				require.ErrorContains(t, err, tt.errText)
				assert.Nil(t, got)
			default:
				require.NoError(t, err)
				want := map[string][]byte{}
				for key, value := range tt.want {
					want[key] = []byte(value)
				}
				assert.Equal(t, want, got)
			}
		})
	}
}

func TestGetAllSecretsSkipsSecretDeletedAfterListing(t *testing.T) {
	client, api := newTestClient()
	api.listKeys = []string{"plain", "gone", "json"}

	got, err := client.GetAllSecrets(context.Background(), esv1.ExternalSecretFind{Name: &esv1.FindName{RegExp: ".+"}})
	require.NoError(t, err)
	assert.Equal(t, map[string][]byte{
		"plain": []byte("plain-value"),
		"json":  []byte(`{"user":"admin","port":5432,"nested":{"a":1},"ok":true}`),
	}, got)
}

func TestGetAllSecretsGetError(t *testing.T) {
	client, api := newTestClient()
	api.listKeys = []string{"plain"}
	api.getErr = secretsmanagererrors.Error{Err: secretsmanagererrors.ErrForbiddenStatusText}

	got, err := client.GetAllSecrets(context.Background(), esv1.ExternalSecretFind{Name: &esv1.FindName{RegExp: ".+"}})
	require.Error(t, err)
	assert.NotErrorIs(t, err, esv1.NoSecretErr)
	assert.Nil(t, got)
}

func TestGetSecretUnauthorizedInvalidatesToken(t *testing.T) {
	invalidated := 0
	client := &Client{
		api:            &fakeAPI{getErr: secretsmanagererrors.Error{Err: secretsmanagererrors.ErrAuthTokenUnathorized}},
		onUnauthorized: func() { invalidated++ },
	}

	_, err := client.GetSecret(context.Background(), remoteRef("plain", "", ""))

	require.Error(t, err)
	assert.Equal(t, 1, invalidated)
}

func TestGetSecretUnauthorizedStatusTextInvalidatesToken(t *testing.T) {
	invalidated := 0
	client := &Client{
		api:            &fakeAPI{getErr: secretsmanagererrors.Error{Err: secretsmanagererrors.ErrUnauthorizedStatusText}},
		onUnauthorized: func() { invalidated++ },
	}

	_, err := client.GetSecret(context.Background(), remoteRef("plain", "", ""))

	require.Error(t, err)
	assert.Equal(t, 1, invalidated)
}

func TestGetSecretMapWithPropertyAndVersion(t *testing.T) {
	ctx := context.Background()
	client, _ := newTestClient()

	t.Run("property selects a nested object", func(t *testing.T) {
		got, err := client.GetSecretMap(ctx, remoteRef("json", "", "nested"))
		require.NoError(t, err)
		assert.Equal(t, map[string][]byte{"a": []byte("1")}, got)
	})
	t.Run("property of a version", func(t *testing.T) {
		got, err := client.GetSecretMap(ctx, remoteRef("json", "2", "nested"))
		require.NoError(t, err)
		assert.Equal(t, map[string][]byte{"a": []byte("x"), "b": []byte("2")}, got)
	})
	t.Run("version without property", func(t *testing.T) {
		got, err := client.GetSecretMap(ctx, remoteRef("json", "1", ""))
		require.NoError(t, err)
		assert.Equal(t, map[string][]byte{"user": []byte("first")}, got)
	})
	t.Run("property is a scalar", func(t *testing.T) {
		_, err := client.GetSecretMap(ctx, remoteRef("json", "", "user"))
		require.ErrorContains(t, err, "not a JSON object")
	})
	t.Run("property is an array", func(t *testing.T) {
		_, err := client.GetSecretMap(ctx, remoteRef("json", "2", "list"))
		require.ErrorContains(t, err, "not a JSON object")
	})
	t.Run("missing property", func(t *testing.T) {
		_, err := client.GetSecretMap(ctx, remoteRef("json", "", "nope"))
		require.ErrorContains(t, err, "not found")
	})
	t.Run("missing version", func(t *testing.T) {
		_, err := client.GetSecretMap(ctx, remoteRef("json", "9", ""))
		require.ErrorIs(t, err, esv1.NoSecretErr)
	})
}

func TestGetSecretBackendErrorsAreNotNoSecret(t *testing.T) {
	for name, cause := range map[string]error{
		"forbidden": secretsmanagererrors.Error{Err: secretsmanagererrors.ErrForbiddenStatusText},
		"internal":  secretsmanagererrors.Error{Err: secretsmanagererrors.ErrInternalErrorStatusText},
	} {
		t.Run(name, func(t *testing.T) {
			invalidated := 0
			client := &Client{api: &fakeAPI{getErr: cause}, onUnauthorized: func() { invalidated++ }}

			_, err := client.GetSecret(context.Background(), remoteRef("plain", "", ""))

			require.ErrorIs(t, err, cause)
			assert.NotErrorIs(t, err, esv1.NoSecretErr)
			assert.Zero(t, invalidated)
		})
	}
}
