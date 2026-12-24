/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright 2021 The LibreGraph Authors.
 */

package passwd

import (
	"bytes"
	"testing"
)

func TestPasswdPrintsCleartextSecretUnchanged(t *testing.T) {
	scheme := DefaultPasswordScheme
	t.Cleanup(func() { DefaultPasswordScheme = scheme })

	const cleartext = "100%safe-%d-correct%%horse%"

	var out bytes.Buffer
	cmd := CommandPasswd()
	cmd.SetOut(&out)
	cmd.SetArgs([]string{"--password-scheme", "{CLEARTEXT}", "--secret", cleartext})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("passwd failed: %v", err)
	}

	if got, want := out.String(), cleartext+"\n"; got != want {
		t.Errorf("Expected output %q but got %q", want, got)
	}
}
