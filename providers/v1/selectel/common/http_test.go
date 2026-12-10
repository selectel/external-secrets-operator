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
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	clientfake "sigs.k8s.io/controller-runtime/pkg/client/fake"

	esv1 "github.com/external-secrets/external-secrets/apis/externalsecrets/v1"
)

func TestHTTPClientHasTimeout(t *testing.T) {
	httpClient, err := NewHTTPClient(nil)
	require.NoError(t, err)
	assert.Equal(t, httpTimeout, httpClient.Timeout)
}

// The transport does not configure HTTP/2, so advertising h2 via ALPN makes an h2-capable
// server answer in HTTP/2 to an HTTP/1.1 request ("malformed HTTP response").
func TestHTTPClientDoesNotAdvertiseH2(t *testing.T) {
	httpClient, err := NewHTTPClient(nil)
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
		httpClient, err := NewHTTPClient(nil)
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
		httpClient, err := NewHTTPClient(caPEM)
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

	withoutCA, err := NewHTTPClient(nil)
	require.NoError(t, err)
	resp, err := withoutCA.Get(server.URL) //nolint:bodyclose // the request fails, there is no body
	require.ErrorContains(t, err, "certificate")
	require.Nil(t, resp)

	withCA, err := NewHTTPClient(caPEM)
	require.NoError(t, err)
	resp, err = withCA.Get(server.URL)
	require.NoError(t, err)
	_ = resp.Body.Close()
	assert.Equal(t, http.StatusNoContent, resp.StatusCode)

	_, err = NewHTTPClient([]byte("not a certificate"))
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
