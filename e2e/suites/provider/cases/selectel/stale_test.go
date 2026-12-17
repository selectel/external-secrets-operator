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
	"testing"
	"time"
)

func TestIsStale(t *testing.T) {
	now := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	tests := []struct {
		name, key, createdAt string
		want                 bool
	}{
		{"old with prefix", "e2e-tests-eso-selectel-abcde-one", "2026-12-05T10:00:00Z", true},
		{"young with prefix", "e2e-tests-eso-selectel-abcde-one", "2026-12-05T11:30:00Z", false},
		{"old find case", "e2e_find_name_e2e-tests-eso-selectel-abcde_one", "2026-12-05T10:00:00Z", true},
		{"old find and rewrite case", "e2e_find_and_rewrite_e2e-tests-eso-selectel-abcde_one", "2026-12-05T10:00:00Z", true},
		{"young find case", "e2e_find_name_e2e-tests-eso-selectel-abcde_one", "2026-12-05T11:30:00Z", false},
		{"old find prefix of another namespace", "e2e_find_name_other-abcde_one", "2020-01-01T00:00:00Z", false},
		{"old other prefix", "prod-secret", "2020-01-01T00:00:00Z", false},
		{"bare baseName prefix", "eso-selectel-abcde-one", "2020-01-01T00:00:00Z", false},
		{"unparsable time", "e2e-tests-eso-selectel-abcde-one", "", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := isStale(tt.key, tt.createdAt, now); got != tt.want {
				t.Fatalf("isStale() = %v, want %v", got, tt.want)
			}
		})
	}
}
