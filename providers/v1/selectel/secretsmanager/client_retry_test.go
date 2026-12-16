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
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/selectel/secretsmanager-go/secretsmanagererrors"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	clientfake "sigs.k8s.io/controller-runtime/pkg/client/fake"

	esv1 "github.com/external-secrets/external-secrets/apis/externalsecrets/v1"
	"github.com/external-secrets/external-secrets/providers/v1/selectel/common"
)

func fastRetrier(retries int) common.Retrier {
	return common.Retrier{MaxRetries: retries, Interval: time.Millisecond}
}

func TestGetSecretRetriesTransientErrors(t *testing.T) {
	tests := []struct {
		name      string
		errs      []error
		retries   int
		wantCalls int32
		wantErr   bool
	}{
		{name: "429 then success", errs: []error{smError(secretsmanagererrors.ErrTooManyRequestsText)}, retries: 2, wantCalls: 2},
		{name: "5xx twice then success", errs: []error{
			smError(secretsmanagererrors.ErrInternalErrorStatusText), smError(secretsmanagererrors.ErrInternalErrorStatusText),
		}, retries: 2, wantCalls: 3},
		{name: "network error", errs: []error{smError(secretsmanagererrors.ErrInternalAppError)}, retries: 1, wantCalls: 2},
		{name: "gives up after max retries", errs: []error{
			smError(secretsmanagererrors.ErrTooManyRequestsText), smError(secretsmanagererrors.ErrTooManyRequestsText),
			smError(secretsmanagererrors.ErrTooManyRequestsText),
		}, retries: 1, wantCalls: 2, wantErr: true},
		{name: "no retries configured", errs: []error{smError(secretsmanagererrors.ErrTooManyRequestsText)}, retries: 0, wantCalls: 1, wantErr: true},
		{name: "not found is final", errs: []error{smError(secretsmanagererrors.ErrNotFoundStatusText)}, retries: 3, wantCalls: 1, wantErr: true},
		{name: "forbidden is final", errs: []error{smError(secretsmanagererrors.ErrForbiddenStatusText)}, retries: 3, wantCalls: 1, wantErr: true},
		{name: "bad request is final", errs: []error{smError(secretsmanagererrors.ErrBadRequestStatusText)}, retries: 3, wantCalls: 1, wantErr: true},
		{name: "unauthorized is final", errs: []error{smError(secretsmanagererrors.ErrAuthTokenUnathorized)}, retries: 3, wantCalls: 1, wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			api := &scriptedAPI{value: b64("v"), errs: tt.errs}
			client := &Client{api: api, retrier: fastRetrier(tt.retries)}

			got, err := client.GetSecret(context.Background(), remoteRef("k", "", ""))

			assert.Equal(t, tt.wantCalls, api.getCalls.Load())
			if tt.wantErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, "v", string(got))
		})
	}
}

func TestGetSecretVersionRetriesTransientErrors(t *testing.T) {
	api := &scriptedAPI{value: b64("v"), errs: []error{smError(secretsmanagererrors.ErrTooManyRequestsText)}}
	client := &Client{api: api, retrier: fastRetrier(2)}

	got, err := client.GetSecret(context.Background(), remoteRef("k", "5", ""))

	require.NoError(t, err)
	assert.Equal(t, "v", string(got))
	assert.Equal(t, int32(2), api.verCalls.Load())
}

func TestValidateRetriesTransientErrors(t *testing.T) {
	api := &scriptedAPI{errs: []error{smError(secretsmanagererrors.ErrInternalErrorStatusText)}}
	client := &Client{api: api, retrier: fastRetrier(2)}

	result, err := client.Validate()

	require.NoError(t, err)
	assert.Equal(t, esv1.ValidationResultReady, result)
	assert.Equal(t, int32(2), api.listCall.Load())

	api = &scriptedAPI{errs: []error{smError(secretsmanagererrors.ErrForbiddenStatusText)}}
	client = &Client{api: api, retrier: fastRetrier(2)}
	_, err = client.Validate()
	require.Error(t, err)
	assert.Equal(t, int32(1), api.listCall.Load(), "a 4xx is not retried")
}

func TestRetryStopsWhenContextIsDone(t *testing.T) {
	api := &scriptedAPI{value: b64("v"), errs: []error{
		smError(secretsmanagererrors.ErrTooManyRequestsText), smError(secretsmanagererrors.ErrTooManyRequestsText),
	}}
	client := &Client{api: api, retrier: common.Retrier{MaxRetries: 5, Interval: time.Hour}}
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(20*time.Millisecond, cancel)

	start := time.Now()
	_, err := client.GetSecret(ctx, remoteRef("k", "", ""))

	require.ErrorIs(t, err, context.Canceled)
	assert.Less(t, time.Since(start), 5*time.Second)
	assert.Equal(t, int32(1), api.getCalls.Load())
}

// flakyTokens fails the first failures calls of Token with err.
type flakyTokens struct {
	err      error
	failures int
	calls    int
}

func (f *flakyTokens) Token(context.Context, common.StoreRef, common.Credentials, *http.Client) (string, error) {
	f.calls++
	if f.calls <= f.failures {
		return "", f.err
	}
	return "tok", nil
}

func (f *flakyTokens) Invalidate(common.StoreRef, string) {}

func newRetryTestProvider(tokens common.TokenSource) *Provider {
	return &Provider{
		tokens:    tokens,
		newAPI:    func(string, string, *http.Client) (secretsAPI, error) { return &fakeAPI{}, nil },
		newHTTPFn: func(common.StoreRef, []byte) (*http.Client, error) { return &http.Client{}, nil },
	}
}

func retryStore(maxRetries int32, interval string) *esv1.SecretStore {
	store := secretStore(validSpec())
	store.Spec.RetrySettings = &esv1.SecretStoreRetrySettings{MaxRetries: &maxRetries, RetryInterval: &interval}
	return store
}

func TestNewClientRetriesTokenIssue(t *testing.T) {
	kube := clientfake.NewClientBuilder().WithObjects(credsSecret()).Build()
	transient := &secretsmanagererrors.Error{Err: secretsmanagererrors.ErrInternalAppError}

	t.Run("transient failure is retried", func(t *testing.T) {
		tokens := &flakyTokens{err: transient, failures: 2}
		client, err := newRetryTestProvider(tokens).NewClient(context.Background(), retryStore(2, "1ms"), kube, testNamespace)
		require.NoError(t, err)
		assert.NotNil(t, client)
		assert.Equal(t, 3, tokens.calls)
	})
	t.Run("gives up after max retries", func(t *testing.T) {
		tokens := &flakyTokens{err: transient, failures: 10}
		_, err := newRetryTestProvider(tokens).NewClient(context.Background(), retryStore(1, "1ms"), kube, testNamespace)
		require.Error(t, err)
		assert.Equal(t, 2, tokens.calls)
	})
	t.Run("authentication failure is final", func(t *testing.T) {
		tokens := &flakyTokens{err: errors.New("keystone authentication failed"), failures: 10}
		_, err := newRetryTestProvider(tokens).NewClient(context.Background(), retryStore(3, "1ms"), kube, testNamespace)
		require.Error(t, err)
		assert.Equal(t, 1, tokens.calls)
	})
}

func TestNewClientPassesRetrySettingsToClient(t *testing.T) {
	kube := clientfake.NewClientBuilder().WithObjects(credsSecret()).Build()
	provider := newRetryTestProvider(&flakyTokens{})

	client, err := provider.NewClient(context.Background(), retryStore(5, "250ms"), kube, testNamespace)
	require.NoError(t, err)
	assert.Equal(t, common.Retrier{MaxRetries: 5, Interval: 250 * time.Millisecond}, client.(*Client).retrier)

	client, err = provider.NewClient(context.Background(), secretStore(validSpec()), kube, testNamespace)
	require.NoError(t, err)
	assert.Equal(t, common.Retrier{MaxRetries: common.DefaultMaxRetries, Interval: common.DefaultRetryInterval}, client.(*Client).retrier)
}

func TestValidateStoreRejectsInvalidRetrySettings(t *testing.T) {
	bad, negative := "soon", int32(-1)
	for name, settings := range map[string]*esv1.SecretStoreRetrySettings{
		"bad interval":     {RetryInterval: &bad},
		"negative retries": {MaxRetries: &negative},
	} {
		t.Run(name, func(t *testing.T) {
			store := secretStore(validSpec())
			store.Spec.RetrySettings = settings
			_, err := (&Provider{}).ValidateStore(store)
			require.ErrorContains(t, err, "retrySettings")
		})
	}
}
