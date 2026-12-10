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
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/selectel/secretsmanager-go/secretsmanagererrors"
)

// retryPolicy bounds the retries of the setup calls to the Secrets Manager API.
type retryPolicy struct {
	maxAttempts    int
	initialBackoff time.Duration
	maxBackoff     time.Duration
}

var defaultRetryPolicy = retryPolicy{maxAttempts: 5, initialBackoff: 500 * time.Millisecond, maxBackoff: 4 * time.Second}

// isRetryable reports whether err is a server-side or transport failure of the API.
// 4xx statuses (NOT_FOUND, CONFLICT, FORBIDDEN, TOO_MANY_REQUESTS, ...) are never retried.
// The SDK maps a 5xx with a JSON body to INTERNAL_SERVER_ERROR, and a failed round trip
// or a non-JSON error body (typically a 502/503/504 from a gateway) to INTERNAL_APP_ERROR.
func isRetryable(err error) bool {
	return errors.Is(err, secretsmanagererrors.ErrInternalErrorStatusText) ||
		errors.Is(err, secretsmanagererrors.ErrInternalAppError) ||
		errors.Is(err, secretsmanagererrors.ErrCannotReadBody)
}

// retryAPI calls fn until it succeeds, fails with a non-retryable error, exhausts
// the attempts or ctx is done. Each failed attempt is logged as one line to log;
// the key is a secret name, never a value.
func retryAPI(ctx context.Context, log io.Writer, p retryPolicy, op, key string, fn func(ctx context.Context) error) error {
	backoff := p.initialBackoff
	var err error
	for attempt := 1; attempt <= p.maxAttempts; attempt++ {
		err = fn(ctx)
		if err == nil {
			if attempt > 1 {
				logRetryf(log, op, key, "recovered after %d attempts", attempt)
			}
			return nil
		}
		if !isRetryable(err) {
			return err
		}
		logRetryf(log, op, key, "attempt %d/%d failed: %v", attempt, p.maxAttempts, err)
		if attempt == p.maxAttempts {
			break
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("%w (retry aborted: %w)", err, ctx.Err())
		case <-time.After(backoff):
		}
		backoff = min(backoff*2, p.maxBackoff)
	}
	return fmt.Errorf("%s %q failed after %d attempts: %w", op, key, p.maxAttempts, err)
}

func logRetryf(log io.Writer, op, key, format string, args ...any) {
	_, _ = fmt.Fprintf(log, "%s selectel e2e: %s %q: %s\n", time.Now().UTC().Format(time.RFC3339Nano), op, key, fmt.Sprintf(format, args...))
}
