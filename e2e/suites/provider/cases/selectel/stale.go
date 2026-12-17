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
	"strings"
	"time"
)

// namePrefix is the prefix of the test namespaces: framework.New("eso-selectel") creates them with
// GenerateName "e2e-tests-<baseName>-", and the remote secret keys start with the namespace name.
const namePrefix = "e2e-tests-eso-selectel-"

// findPrefixes are the prefixes the common find cases put before the namespace name in the secret key.
var findPrefixes = []string{"e2e_find_name_", "e2e_find_and_rewrite_"}

// staleAge is the minimal age of a secret to be removed by the startup cleanup. Ginkgo runs
// several processes in parallel (-p), each of them cleans up on its own, so a young secret may
// belong to a sibling process or a concurrent run.
const staleAge = time.Hour

// isStale reports whether a remote secret is a leftover of an aborted run: it has the test
// namespace prefix, possibly after the prefix of a find case, and was created (RFC 3339) more than staleAge ago. A secret with an unparsable
// creation time is kept.
func isStale(name, createdAt string, now time.Time) bool {
	if !isTestKey(name) {
		return false
	}
	created, err := time.Parse(time.RFC3339, createdAt)
	if err != nil {
		return false
	}
	return now.Sub(created) > staleAge
}

func isTestKey(name string) bool {
	if strings.HasPrefix(name, namePrefix) {
		return true
	}
	for _, prefix := range findPrefixes {
		if strings.HasPrefix(name, prefix+namePrefix) {
			return true
		}
	}
	return false
}
