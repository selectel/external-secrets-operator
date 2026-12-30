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
	"testing"
	"time"

	"github.com/selectel/secretsmanager-go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	esv1 "github.com/external-secrets/external-secrets/apis/externalsecrets/v1"
)

func TestNewRetryPolicy(t *testing.T) {
	retries, zero, negative := int32(5), int32(0), int32(-1)
	interval, bad, negativeInterval := "250ms", "later", "-1s"
	defaults := secretsmanager.RetryPolicy{MaxRetries: DefaultMaxRetries, Interval: DefaultRetryInterval}
	tests := []struct {
		name     string
		settings *esv1.SecretStoreRetrySettings
		want     secretsmanager.RetryPolicy
		errText  string
	}{
		{name: "no settings", want: defaults},
		{name: "empty settings", settings: &esv1.SecretStoreRetrySettings{}, want: defaults},
		{name: "both set", settings: &esv1.SecretStoreRetrySettings{MaxRetries: &retries, RetryInterval: &interval}, want: secretsmanager.RetryPolicy{MaxRetries: 5, Interval: 250 * time.Millisecond}},
		{name: "retries only", settings: &esv1.SecretStoreRetrySettings{MaxRetries: &retries}, want: secretsmanager.RetryPolicy{MaxRetries: 5, Interval: DefaultRetryInterval}},
		{name: "zero retries disables retrying", settings: &esv1.SecretStoreRetrySettings{MaxRetries: &zero}, want: secretsmanager.RetryPolicy{Interval: DefaultRetryInterval}},
		{name: "negative retries", settings: &esv1.SecretStoreRetrySettings{MaxRetries: &negative}, errText: "maxRetries"},
		{name: "bad interval", settings: &esv1.SecretStoreRetrySettings{RetryInterval: &bad}, errText: "retryInterval"},
		{name: "negative interval", settings: &esv1.SecretStoreRetrySettings{RetryInterval: &negativeInterval}, errText: "retryInterval"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := NewRetryPolicy(tt.settings)
			if tt.errText != "" {
				require.ErrorContains(t, err, tt.errText)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.want, got)
		})
	}
}
