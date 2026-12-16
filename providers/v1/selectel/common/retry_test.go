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

package common

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/gophercloud/gophercloud/v2"
	"github.com/selectel/secretsmanager-go/secretsmanagererrors"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	esv1 "github.com/external-secrets/external-secrets/apis/externalsecrets/v1"
)

func TestNewRetrier(t *testing.T) {
	retries, zero, negative := int32(5), int32(0), int32(-1)
	interval, bad, negativeInterval := "250ms", "later", "-1s"
	tests := []struct {
		name     string
		settings *esv1.SecretStoreRetrySettings
		want     Retrier
		errText  string
	}{
		{name: "no settings", want: Retrier{MaxRetries: DefaultMaxRetries, Interval: DefaultRetryInterval}},
		{name: "empty settings", settings: &esv1.SecretStoreRetrySettings{}, want: Retrier{MaxRetries: DefaultMaxRetries, Interval: DefaultRetryInterval}},
		{name: "both set", settings: &esv1.SecretStoreRetrySettings{MaxRetries: &retries, RetryInterval: &interval}, want: Retrier{MaxRetries: 5, Interval: 250 * time.Millisecond}},
		{name: "retries only", settings: &esv1.SecretStoreRetrySettings{MaxRetries: &retries}, want: Retrier{MaxRetries: 5, Interval: DefaultRetryInterval}},
		{name: "zero retries disables retrying", settings: &esv1.SecretStoreRetrySettings{MaxRetries: &zero}, want: Retrier{MaxRetries: 0, Interval: DefaultRetryInterval}},
		{name: "negative retries", settings: &esv1.SecretStoreRetrySettings{MaxRetries: &negative}, errText: "maxRetries"},
		{name: "bad interval", settings: &esv1.SecretStoreRetrySettings{RetryInterval: &bad}, errText: "retryInterval"},
		{name: "negative interval", settings: &esv1.SecretStoreRetrySettings{RetryInterval: &negativeInterval}, errText: "retryInterval"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := NewRetrier(tt.settings)
			if tt.errText != "" {
				require.ErrorContains(t, err, tt.errText)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestIsTransient(t *testing.T) {
	sm := func(err error) error { return fmt.Errorf("wrapped: %w", secretsmanagererrors.Error{Err: err}) }
	smDesc := func(err error, desc string) error {
		return fmt.Errorf("wrapped: %w", secretsmanagererrors.Error{Err: err, Desc: desc})
	}
	keystone := func(code int) error {
		return fmt.Errorf("auth: %w", gophercloud.ErrUnexpectedResponseCode{Actual: code})
	}
	tests := []struct {
		name string
		err  error
		want bool
	}{
		{name: "nil", err: nil},
		{name: "sm 429", err: sm(secretsmanagererrors.ErrTooManyRequestsText), want: true},
		{name: "sm 5xx", err: sm(secretsmanagererrors.ErrInternalErrorStatusText), want: true},
		{name: "sm network error", err: sm(secretsmanagererrors.ErrInternalAppError), want: true},
		{name: "sm broken body", err: sm(secretsmanagererrors.ErrCannotReadBody), want: true},
		{name: "sm not found", err: sm(secretsmanagererrors.ErrNotFoundStatusText)},
		{name: "sm forbidden", err: sm(secretsmanagererrors.ErrForbiddenStatusText)},
		{name: "sm bad request", err: sm(secretsmanagererrors.ErrBadRequestStatusText)},
		{name: "sm unauthorized", err: sm(secretsmanagererrors.ErrAuthTokenUnathorized)},
		{name: "sm conflict", err: sm(secretsmanagererrors.ErrConflictStatusText)},
		{name: "keystone 429", err: keystone(http.StatusTooManyRequests), want: true},
		{name: "keystone 503", err: keystone(http.StatusServiceUnavailable), want: true},
		{name: "keystone 401", err: keystone(http.StatusUnauthorized)},
		{name: "keystone 404", err: keystone(http.StatusNotFound)},
		{
			name: "sm network error text",
			err:  smDesc(secretsmanagererrors.ErrInternalAppError, `Get "https://x/v1/secrets": read tcp 10.0.0.1:1->10.0.0.2:443: read: connection reset by peer`),
			want: true,
		},
		{
			name: "sm timeout text",
			err:  smDesc(secretsmanagererrors.ErrInternalAppError, `Get "https://x/v1/secrets": context deadline exceeded (Client.Timeout exceeded while awaiting headers)`),
			want: true,
		},
		{name: "sm eof text", err: smDesc(secretsmanagererrors.ErrInternalAppError, `Get "https://x/v1/secrets": EOF`), want: true},
		{
			name: "sm unknown authority text",
			err:  smDesc(secretsmanagererrors.ErrInternalAppError, `Get "https://x/v1/secrets": tls: failed to verify certificate: x509: certificate signed by unknown authority`),
		},
		{name: "sm hostname mismatch text", err: smDesc(secretsmanagererrors.ErrInternalAppError, `Get "https://x/v1/secrets": x509: certificate is valid for a.example, not x`)},
		{
			name: "sm expired certificate text",
			err:  smDesc(secretsmanagererrors.ErrInternalAppError, `Get "https://x/v1/secrets": tls: failed to verify certificate: x509: certificate has expired or is not yet valid`),
		},
		{name: "sm bad certificate alert text", err: smDesc(secretsmanagererrors.ErrInternalAppError, `Get "https://x/v1/secrets": remote error: tls: bad certificate`)},
		{name: "sm unknown status text is final", err: smDesc(secretsmanagererrors.ErrUnknown, "SOMETHING -- boom")},
		{name: "sm certificate text outside a round trip", err: smDesc(secretsmanagererrors.ErrBadRequestStatusText, "x509: in a user value")},
		{name: "network timeout", err: &net.OpError{Op: "dial", Err: context.DeadlineExceeded}, want: true},
		{name: "unknown certificate authority", err: &net.OpError{Op: "dial", Err: x509.UnknownAuthorityError{}}},
		{name: "plain error", err: errors.New("boom")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, IsTransient(tt.err))
		})
	}
}

func TestRetrierDo(t *testing.T) {
	transient := secretsmanagererrors.Error{Err: secretsmanagererrors.ErrTooManyRequestsText}
	final := secretsmanagererrors.Error{Err: secretsmanagererrors.ErrNotFoundStatusText}

	t.Run("succeeds after retries", func(t *testing.T) {
		calls := 0
		err := Retrier{MaxRetries: 3, Interval: time.Millisecond}.Do(context.Background(), "test", func() error {
			calls++
			if calls < 3 {
				return transient
			}
			return nil
		})
		require.NoError(t, err)
		assert.Equal(t, 3, calls)
	})
	t.Run("returns the last error when attempts run out", func(t *testing.T) {
		calls := 0
		err := Retrier{MaxRetries: 2, Interval: time.Millisecond}.Do(context.Background(), "test", func() error {
			calls++
			return transient
		})
		require.ErrorIs(t, err, secretsmanagererrors.ErrTooManyRequestsText)
		assert.Equal(t, 3, calls)
	})
	t.Run("does not retry a final error", func(t *testing.T) {
		calls := 0
		err := Retrier{MaxRetries: 3, Interval: time.Millisecond}.Do(context.Background(), "test", func() error {
			calls++
			return final
		})
		require.ErrorIs(t, err, secretsmanagererrors.ErrNotFoundStatusText)
		assert.Equal(t, 1, calls)
	})
	t.Run("does not retry an SDK certificate error but retries an SDK network error", func(t *testing.T) {
		sdk := func(desc string) error {
			return secretsmanagererrors.Error{Err: secretsmanagererrors.ErrInternalAppError, Desc: desc}
		}
		calls := 0
		err := Retrier{MaxRetries: 3, Interval: time.Millisecond}.Do(context.Background(), "test", func() error {
			calls++
			return sdk("tls: failed to verify certificate: x509: certificate signed by unknown authority")
		})
		require.Error(t, err)
		assert.Equal(t, 1, calls)

		calls = 0
		err = Retrier{MaxRetries: 3, Interval: time.Millisecond}.Do(context.Background(), "test", func() error {
			calls++
			return sdk("read: connection reset by peer")
		})
		require.Error(t, err)
		assert.Equal(t, 4, calls)
	})
	t.Run("does not start a retry with a done context", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		calls := 0
		err := Retrier{MaxRetries: 3, Interval: time.Millisecond}.Do(ctx, "test", func() error {
			calls++
			cancel()
			return transient
		})
		require.Error(t, err)
		assert.Equal(t, 1, calls)
	})
	t.Run("a canceled wait ends the retries", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
		defer cancel()
		err := Retrier{MaxRetries: 3, Interval: time.Hour}.Do(ctx, "test", func() error { return transient })
		require.ErrorIs(t, err, context.DeadlineExceeded)
		require.ErrorIs(t, err, secretsmanagererrors.ErrTooManyRequestsText)
	})
}
