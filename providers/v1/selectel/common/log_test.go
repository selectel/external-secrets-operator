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
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-logr/logr/funcr"
	"github.com/selectel/secretsmanager-go/secretsmanagererrors"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	ctrl "sigs.k8s.io/controller-runtime"
)

// logBuffer is a goroutine-safe sink for the controller logger.
type logBuffer struct {
	mu  sync.Mutex
	buf strings.Builder
}

func (l *logBuffer) add(line string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.buf.WriteString(line + "\n")
}

func (l *logBuffer) reset() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.buf.Reset()
}

func (l *logBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.String()
}

var (
	testLogs    = &logBuffer{}
	setLoggerFn sync.Once
)

// captureLogs routes the controller logger, V(1) included, to a buffer emptied by every call:
// the controller logger can be set only once per process.
func captureLogs(t *testing.T) *logBuffer {
	t.Helper()
	setLoggerFn.Do(func() {
		ctrl.SetLogger(funcr.New(func(prefix, args string) { testLogs.add(prefix + " " + args) }, funcr.Options{Verbosity: 1}))
	})
	testLogs.reset()
	return testLogs
}

func TestTokenLifecycleIsLoggedWithoutSecrets(t *testing.T) {
	logs := captureLogs(t)
	ks := newFakeKeystone(t, func() time.Time { return time.Now().Add(time.Hour) })
	cache := newKeystoneTokenCache()
	creds := ks.creds("s3cret-password")

	token, err := cache.Token(context.Background(), testStore, creds, nil)
	require.NoError(t, err)
	assert.Contains(t, logs.String(), "Issued a new Keystone token")

	_, err = cache.Token(context.Background(), testStore, creds, nil)
	require.NoError(t, err)
	assert.Contains(t, logs.String(), "Re-using cached Keystone token")

	cache.Invalidate(testStore, token)
	assert.Contains(t, logs.String(), "Dropped the cached Keystone token")

	out := logs.String()
	assert.Contains(t, out, creds.AccountID)
	assert.Contains(t, out, creds.ProjectID)
	assert.Contains(t, out, creds.Username)
	assert.NotContains(t, out, "s3cret-password")
	assert.NotContains(t, out, token)
}

func TestRetryIsLogged(t *testing.T) {
	logs := captureLogs(t)
	calls := 0

	err := Retrier{MaxRetries: 2, Interval: time.Millisecond}.Do(context.Background(), "GetSecret", func() error {
		calls++
		if calls == 1 {
			return secretsmanagererrors.Error{Err: secretsmanagererrors.ErrTooManyRequestsText}
		}
		return nil
	})

	require.NoError(t, err)
	assert.Contains(t, logs.String(), "retrying after a transient error")
	assert.Contains(t, logs.String(), "GetSecret")
	assert.Contains(t, logs.String(), "TOO_MANY_REQUESTS")
}
