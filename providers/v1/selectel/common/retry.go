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
	"errors"
	"fmt"
	"time"

	"github.com/selectel/secretsmanager-go"

	esv1 "github.com/external-secrets/external-secrets/apis/externalsecrets/v1"
)

const (
	// DefaultMaxRetries is the number of retries after the first attempt when the store does not set
	// retrySettings.maxRetries: three attempts in total, as the default retryer of the AWS SDK and the
	// default of the Vault client. It keeps a reconcile short; a longer outage is left to the next one.
	DefaultMaxRetries = 2
	// DefaultRetryInterval is the pause between attempts when retrySettings.retryInterval is not set.
	DefaultRetryInterval = time.Second
)

// NewRetryPolicy builds the retry policy of the SDK from the retrySettings of the store; nil settings
// and unset fields fall back to the defaults.
func NewRetryPolicy(settings *esv1.SecretStoreRetrySettings) (secretsmanager.RetryPolicy, error) {
	var none secretsmanager.RetryPolicy
	policy := secretsmanager.RetryPolicy{MaxRetries: DefaultMaxRetries, Interval: DefaultRetryInterval}
	if settings == nil {
		return policy, nil
	}
	if settings.MaxRetries != nil {
		if *settings.MaxRetries < 0 {
			return none, errors.New("retrySettings.maxRetries must not be negative")
		}
		policy.MaxRetries = int(*settings.MaxRetries)
	}
	if settings.RetryInterval != nil {
		interval, err := time.ParseDuration(*settings.RetryInterval)
		if err != nil {
			return none, fmt.Errorf("retrySettings.retryInterval: %w", err)
		}
		if interval < 0 {
			return none, errors.New("retrySettings.retryInterval must not be negative")
		}
		policy.Interval = interval
	}
	return policy, nil
}
