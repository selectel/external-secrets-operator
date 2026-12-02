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
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestHTTPClientHasTimeout(t *testing.T) {
	httpClient, err := NewHTTPClient(nil)
	require.NoError(t, err)
	assert.Equal(t, httpTimeout, httpClient.Timeout)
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
