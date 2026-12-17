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
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-logr/logr/funcr"
	"github.com/selectel/secretsmanager-go/secretsmanagererrors"
	"github.com/selectel/secretsmanager-go/service/secrets"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	ctrl "sigs.k8s.io/controller-runtime"

	esv1 "github.com/external-secrets/external-secrets/apis/externalsecrets/v1"
)

// scriptedAPI is a goroutine-safe secretsAPI: calls fail with the errors of errs in order, then succeed.
type scriptedAPI struct {
	errs     []error
	value    string
	gate     chan struct{} // when set, Get waits until it is closed
	getCalls atomic.Int32
	verCalls atomic.Int32
	listCall atomic.Int32
}

func (s *scriptedAPI) next(counter *atomic.Int32) error {
	n := int(counter.Add(1)) - 1
	if n < len(s.errs) {
		return s.errs[n]
	}
	return nil
}

func (s *scriptedAPI) Get(_ context.Context, key string) (secrets.Secret, error) {
	if s.gate != nil {
		<-s.gate
	}
	if err := s.next(&s.getCalls); err != nil {
		return secrets.Secret{}, err
	}
	return secrets.Secret{Name: key, Version: secrets.SecretVersion{Value: s.value}}, nil
}

func (s *scriptedAPI) GetVersion(_ context.Context, _ string, version uint64) (secrets.SecretVersion, error) {
	if err := s.next(&s.verCalls); err != nil {
		return secrets.SecretVersion{}, err
	}
	return secrets.SecretVersion{Value: s.value, VersionID: uint(version)}, nil
}

func (s *scriptedAPI) List(_ context.Context) (secrets.Secrets, error) {
	return secrets.Secrets{}, s.next(&s.listCall)
}

func smError(err error) error { return secretsmanagererrors.Error{Err: err, Desc: "test"} }

func TestGetSecretIsCachedPerKeyAndVersion(t *testing.T) {
	ctx := context.Background()
	api := &scriptedAPI{value: b64("v")}
	client := &Client{api: api}

	for _, ref := range []esv1.ExternalSecretDataRemoteRef{
		remoteRef("k", "", ""), remoteRef("k", "latest", ""), remoteRef("k", "LATEST", "p"),
	} {
		_, _ = client.GetSecret(ctx, ref)
	}
	assert.Equal(t, int32(1), api.getCalls.Load(), "empty version, latest and property share one request")

	for _, version := range []string{"2", "2", "02"} {
		_, err := client.GetSecret(ctx, remoteRef("k", version, ""))
		require.NoError(t, err)
	}
	assert.Equal(t, int32(1), api.verCalls.Load(), "equal version numbers share one request")

	_, err := client.GetSecret(ctx, remoteRef("k", "3", ""))
	require.NoError(t, err)
	_, err = client.GetSecret(ctx, remoteRef("other", "", ""))
	require.NoError(t, err)
	assert.Equal(t, int32(2), api.verCalls.Load(), "another version is another request")
	assert.Equal(t, int32(2), api.getCalls.Load(), "another key is another request")
}

func TestGetSecretMapUsesCache(t *testing.T) {
	api := &scriptedAPI{value: b64(`{"a":"1","b":"2"}`)}
	client := &Client{api: api}
	ctx := context.Background()

	_, err := client.GetSecretMap(ctx, remoteRef("k", "", ""))
	require.NoError(t, err)
	got, err := client.GetSecret(ctx, remoteRef("k", "", "b"))
	require.NoError(t, err)

	assert.Equal(t, "2", string(got))
	assert.Equal(t, int32(1), api.getCalls.Load())
}

func TestCacheDoesNotKeepFailures(t *testing.T) {
	api := &scriptedAPI{value: b64("v"), errs: []error{smError(secretsmanagererrors.ErrNotFoundStatusText)}}
	client := &Client{api: api}
	ctx := context.Background()

	_, err := client.GetSecret(ctx, remoteRef("k", "", ""))
	require.ErrorIs(t, err, esv1.NoSecretErr)
	got, err := client.GetSecret(ctx, remoteRef("k", "", ""))

	require.NoError(t, err)
	assert.Equal(t, "v", string(got))
	assert.Equal(t, int32(2), api.getCalls.Load())
}

func TestCachedValueIsNotChangedByCaller(t *testing.T) {
	client := &Client{api: &scriptedAPI{value: b64("value")}}
	ctx := context.Background()

	first, err := client.GetSecret(ctx, remoteRef("k", "", ""))
	require.NoError(t, err)
	first[0] = 'X'
	second, err := client.GetSecret(ctx, remoteRef("k", "", ""))

	require.NoError(t, err)
	assert.Equal(t, "value", string(second))
}

func TestConcurrentGetsShareOneRequest(t *testing.T) {
	api := &scriptedAPI{value: b64("v"), gate: make(chan struct{})}
	client := &Client{api: api}
	const readers = 8

	var wg sync.WaitGroup
	for range readers {
		wg.Go(func() {
			got, err := client.GetSecret(context.Background(), remoteRef("k", "", ""))
			assert.NoError(t, err)
			assert.Equal(t, "v", string(got))
		})
	}
	time.Sleep(20 * time.Millisecond)
	close(api.gate)
	wg.Wait()

	assert.Equal(t, int32(1), api.getCalls.Load())
}

func TestCacheHitIsLogged(t *testing.T) {
	// The controller logger can be set only once per process.
	setLoggerFn.Do(func() {
		ctrl.SetLogger(funcr.New(func(prefix, args string) { testLogs.add(prefix + " " + args) }, funcr.Options{Verbosity: 1}))
	})
	sink := testLogs
	sink.reset()
	client := &Client{api: &scriptedAPI{value: b64("v")}}
	ctx := context.Background()

	_, err := client.GetSecret(ctx, remoteRef("k", "", ""))
	require.NoError(t, err)
	assert.NotContains(t, sink.String(), "Re-using the secret")
	_, err = client.GetSecret(ctx, remoteRef("k", "", ""))
	require.NoError(t, err)

	assert.Contains(t, sink.String(), "Re-using the secret read earlier by this client")
	assert.NotContains(t, sink.String(), b64("v"))
}

var (
	testLogs    = &logBuffer{}
	setLoggerFn sync.Once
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
