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
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/selectel/secretsmanager-go/secretsmanagererrors"
)

func TestRetryAPI(t *testing.T) {
	serverErr := secretsmanagererrors.Error{Err: secretsmanagererrors.ErrInternalErrorStatusText}
	conflict := secretsmanagererrors.Error{Err: secretsmanagererrors.ErrConflictStatusText, Desc: "exists"}
	policy := retryPolicy{maxAttempts: 5, initialBackoff: time.Millisecond, maxBackoff: 2 * time.Millisecond}

	tests := []struct {
		name      string
		results   []error // result per call; the last one repeats
		wantCalls int
		wantErr   error
		wantLog   []string
	}{
		{"5xx, 5xx, ok", []error{serverErr, serverErr, nil}, 3, nil, []string{"attempt 1/5 failed", "attempt 2/5 failed", "recovered after 3 attempts"}},
		{"ok at once", []error{nil}, 1, nil, nil},
		{"4xx is not retried", []error{conflict}, 1, secretsmanagererrors.ErrConflictStatusText, nil},
		{"always 5xx", []error{serverErr}, 5, secretsmanagererrors.ErrInternalErrorStatusText, []string{"attempt 5/5 failed"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			calls := 0
			var log bytes.Buffer
			err := retryAPI(context.Background(), &log, policy, "create", "key", func(context.Context) error {
				res := tt.results[min(calls, len(tt.results)-1)]
				calls++
				return res
			})
			if calls != tt.wantCalls {
				t.Fatalf("calls = %d, want %d", calls, tt.wantCalls)
			}
			if !errors.Is(err, tt.wantErr) || (tt.wantErr == nil) != (err == nil) {
				t.Fatalf("err = %v, want %v", err, tt.wantErr)
			}
			for _, want := range tt.wantLog {
				if !strings.Contains(log.String(), want) {
					t.Errorf("log %q misses %q", log.String(), want)
				}
			}
			if tt.wantLog == nil && log.Len() != 0 {
				t.Errorf("unexpected log %q", log.String())
			}
		})
	}
}

func TestRetryAPIStopsOnDoneContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	calls := 0
	err := retryAPI(ctx, &bytes.Buffer{}, retryPolicy{maxAttempts: 5, initialBackoff: time.Hour, maxBackoff: time.Hour}, "create", "key", func(context.Context) error {
		calls++
		return secretsmanagererrors.Error{Err: secretsmanagererrors.ErrInternalErrorStatusText}
	})
	if calls != 1 || err == nil {
		t.Fatalf("calls = %d, err = %v", calls, err)
	}
}
