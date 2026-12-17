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
	"encoding/pem"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	clientfake "sigs.k8s.io/controller-runtime/pkg/client/fake"

	esv1 "github.com/external-secrets/external-secrets/apis/externalsecrets/v1"
	runtimecache "github.com/external-secrets/external-secrets/runtime/cache"
)

func TestHTTPClientHasTimeout(t *testing.T) {
	httpClient, err := NewHTTPClient(testStore, nil)
	require.NoError(t, err)
	assert.Equal(t, httpTimeout, httpClient.Timeout)
}

func TestHTTPClientIsSharedPerStoreAndCABundle(t *testing.T) {
	first, err := NewHTTPClient(testStore, nil)
	require.NoError(t, err)
	second, err := NewHTTPClient(testStore, nil)
	require.NoError(t, err)
	assert.Same(t, first, second, "reconciliations of a store reuse its connections")

	other := StoreRef{Key: runtimecache.Key{Name: "other", Namespace: "ns", Kind: esv1.SecretStoreKind}, Version: "1"}
	otherClient, err := NewHTTPClient(other, nil)
	require.NoError(t, err)
	assert.NotSame(t, first, otherClient)

	updated, err := NewHTTPClient(StoreRef{Key: testStore.Key, Version: "2"}, nil)
	require.NoError(t, err)
	assert.NotSame(t, first, updated, "an updated store gets a new client")
}

// closeTrackingServer is a TLS server that counts the connections it has seen closed.
func closeTrackingServer(t *testing.T) (server *httptest.Server, caPEM []byte, closed *atomic.Int32) {
	t.Helper()
	closed = &atomic.Int32{}
	server = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	server.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateClosed {
			closed.Add(1)
		}
	}
	server.StartTLS()
	t.Cleanup(server.Close)
	caPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
	return server, caPEM, closed
}

func TestHTTPClientOfRotatedCAIsReplacedAndItsConnectionsClosed(t *testing.T) {
	server, caPEM, closed := closeTrackingServer(t)
	store := StoreRef{Key: runtimecache.Key{Name: "rotated-ca", Namespace: "ns", Kind: esv1.SecretStoreKind}, Version: "1"}

	old, err := NewHTTPClient(store, caPEM)
	require.NoError(t, err)
	resp, err := old.Get(server.URL)
	require.NoError(t, err)
	_ = resp.Body.Close()
	require.Zero(t, closed.Load(), "the connection stays open for the next request")

	// The CA changed in its Secret: the store has the same ResourceVersion, the bundle differs.
	rotated := append(append([]byte{}, caPEM...), caPEM...)
	replaced, err := NewHTTPClient(store, rotated)
	require.NoError(t, err)

	assert.NotSame(t, old, replaced)
	assert.Eventually(t, func() bool { return closed.Load() == 1 }, 5*time.Second, 10*time.Millisecond,
		"the idle connection of the replaced client is closed")
	again, err := NewHTTPClient(store, rotated)
	require.NoError(t, err)
	assert.Same(t, replaced, again)
}

func TestHTTPClientsAreBounded(t *testing.T) {
	server, caPEM, closed := closeTrackingServer(t)
	httpClientsMu.Lock()
	saved := httpClients
	httpClients = runtimecache.Must(2, func(httpClient *http.Client) { httpClient.CloseIdleConnections() })
	httpClientsMu.Unlock()
	t.Cleanup(func() {
		httpClientsMu.Lock()
		httpClients = saved
		httpClientsMu.Unlock()
	})
	storeNamed := func(name string) StoreRef {
		return StoreRef{Key: runtimecache.Key{Name: name, Namespace: "ns", Kind: esv1.SecretStoreKind}, Version: "1"}
	}

	first, err := NewHTTPClient(storeNamed("a"), caPEM)
	require.NoError(t, err)
	resp, err := first.Get(server.URL)
	require.NoError(t, err)
	_ = resp.Body.Close()
	for _, name := range []string{"b", "c"} {
		_, err = NewHTTPClient(storeNamed(name), caPEM)
		require.NoError(t, err)
	}

	assert.Eventually(t, func() bool { return closed.Load() == 1 }, 5*time.Second, 10*time.Millisecond,
		"the evicted client closes its idle connection")
	assert.False(t, httpClients.Contains(storeNamed("a").Key))
	assert.True(t, httpClients.Contains(storeNamed("b").Key))
	assert.True(t, httpClients.Contains(storeNamed("c").Key))
}

func TestHTTPClientDoesNotAdvertiseH2(t *testing.T) {
	httpClient, err := NewHTTPClient(testStore, nil)
	require.NoError(t, err)
	transport, ok := httpClient.Transport.(*http.Transport)
	require.True(t, ok)
	if transport.TLSClientConfig != nil {
		assert.NotContains(t, transport.TLSClientConfig.NextProtos, "h2")
	}
}

func TestHTTPClientTalksHTTP1ToH2Server(t *testing.T) {
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	server.EnableHTTP2 = true
	server.StartTLS()
	t.Cleanup(server.Close)
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})

	t.Run("system roots path with test-only trust of the server", func(t *testing.T) {
		// Built directly: the test changes the transport, which NewHTTPClient shares.
		httpClient, err := buildHTTPClient(nil)
		require.NoError(t, err)
		transport, ok := httpClient.Transport.(*http.Transport)
		require.True(t, ok)
		if transport.TLSClientConfig == nil {
			t.Skip("no cloned TLS config, nothing to advertise h2")
		}
		pool := x509.NewCertPool()
		pool.AddCert(server.Certificate())
		transport.TLSClientConfig.RootCAs = pool

		resp, err := httpClient.Get(server.URL)
		require.NoError(t, err)
		_ = resp.Body.Close()
		assert.Equal(t, http.StatusNoContent, resp.StatusCode)
		assert.Equal(t, 1, resp.ProtoMajor)
	})

	t.Run("ca bundle path", func(t *testing.T) {
		httpClient, err := NewHTTPClient(testStore, caPEM)
		require.NoError(t, err)
		resp, err := httpClient.Get(server.URL)
		require.NoError(t, err)
		_ = resp.Body.Close()
		assert.Equal(t, http.StatusNoContent, resp.StatusCode)
	})
}

func TestHTTPClientTrustsCustomCA(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(server.Close)
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})

	withoutCA, err := NewHTTPClient(testStore, nil)
	require.NoError(t, err)
	resp, err := withoutCA.Get(server.URL) //nolint:bodyclose // the request fails, there is no body
	require.ErrorContains(t, err, "certificate")
	require.Nil(t, resp)

	withCA, err := NewHTTPClient(testStore, caPEM)
	require.NoError(t, err)
	resp, err = withCA.Get(server.URL)
	require.NoError(t, err)
	_ = resp.Body.Close()
	assert.Equal(t, http.StatusNoContent, resp.StatusCode)

	_, err = NewHTTPClient(testStore, []byte("not a certificate"))
	require.ErrorContains(t, err, "failed to append ca bundle")
}

func TestFetchCABundle(t *testing.T) {
	ctx := context.Background()
	server := httptest.NewTLSServer(http.NotFoundHandler())
	t.Cleanup(server.Close)
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
	caSecret := &corev1.Secret{Data: map[string][]byte{"ca.crt": caPEM}}
	caSecret.Name = "ca"
	caSecret.Namespace = "ns"
	kube := clientfake.NewClientBuilder().WithObjects(caSecret).Build()

	t.Run("none", func(t *testing.T) {
		got, err := FetchCABundle(ctx, &esv1.SelectelProvider{}, esv1.SecretStoreKind, "ns", kube)
		require.NoError(t, err)
		assert.Nil(t, got)
	})
	t.Run("inline bundle", func(t *testing.T) {
		got, err := FetchCABundle(ctx, &esv1.SelectelProvider{CABundle: caPEM}, esv1.SecretStoreKind, "ns", kube)
		require.NoError(t, err)
		assert.Equal(t, caPEM, got)
	})
	t.Run("secret provider", func(t *testing.T) {
		spec := &esv1.SelectelProvider{CAProvider: &esv1.CAProvider{Type: esv1.CAProviderTypeSecret, Name: "ca", Key: "ca.crt"}}
		got, err := FetchCABundle(ctx, spec, esv1.SecretStoreKind, "ns", kube)
		require.NoError(t, err)
		assert.Equal(t, caPEM, got)
	})
	t.Run("missing secret", func(t *testing.T) {
		spec := &esv1.SelectelProvider{CAProvider: &esv1.CAProvider{Type: esv1.CAProviderTypeSecret, Name: "absent", Key: "ca.crt"}}
		_, err := FetchCABundle(ctx, spec, esv1.SecretStoreKind, "ns", kube)
		require.ErrorContains(t, err, "failed to read ca bundle")
	})
}
