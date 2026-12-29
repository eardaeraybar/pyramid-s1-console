package main

import (
	"errors"
	"fmt"
	"os"
	"runtime"
	"strings"
	"sync"

	"github.com/zalando/go-keyring"
	"golang.org/x/term"

	"pyramid/sources"
)

// Tokens live in Windows Credential Manager, macOS Keychain or the Linux Secret Service under the "pyramid" service.
const krService = "pyramid"

// krLegacyService is the name used before the rename; getToken moves its tokens to krService.
const krLegacyService = "soc-console"

// getToken reads a token, moving it from the pre-rename service if it is still there.
func getToken(name string) (string, error) {
	t, err := keyring.Get(krService, name)
	if !errors.Is(err, keyring.ErrNotFound) {
		return t, err
	}
	old, oldErr := keyring.Get(krLegacyService, name)
	if oldErr != nil {
		return "", err
	}
	// The old entry goes only once the new one is stored; the token is usable either way.
	if keyring.Set(krService, name, old) == nil {
		_ = keyring.Delete(krLegacyService, name)
	}
	return old, nil
}

func storeName() string {
	if runtime.GOOS == "windows" {
		return "Windows Credential Manager"
	}
	if runtime.GOOS == "darwin" {
		return "Keychain"
	}
	return "Secret Service"
}

// tokenFunc resolves the token on first use and caches it.
func tokenFunc(c sources.Config) func() (string, error) {
	var once sync.Once
	var tok string
	var err error
	return func() (string, error) {
		once.Do(func() { tok, err = resolveToken(c) })
		return tok, err
	}
}

func resolveToken(c sources.Config) (string, error) {
	switch {
	case c.Token != "":
		return c.Token, nil
	case c.TokenEnv != "":
		if t := os.Getenv(c.TokenEnv); t != "" {
			return t, nil
		}
		return "", fmt.Errorf("environment variable is empty: %s", c.TokenEnv)
	case c.TokenStore != "":
		t, err := getToken(c.TokenStore)
		if err != nil {
			return "", fmt.Errorf("token '%s' not found in %s (%v) → run: pyramid -set-token %s", c.TokenStore, storeName(), err, c.TokenStore)
		}
		return t, nil
	}
	return "", fmt.Errorf("no token configured (token_store / token_env / token)")
}

func setToken(name string) error {
	fmt.Printf("Paste the API token for '%s' (input is hidden): ", name)
	b, err := term.ReadPassword(int(os.Stdin.Fd()))
	fmt.Println()
	if err != nil {
		return fmt.Errorf("read failed: %w", err)
	}
	t := strings.TrimSpace(string(b))
	if t == "" {
		return fmt.Errorf("empty token")
	}
	if err := keyring.Set(krService, name, t); err != nil {
		return fmt.Errorf("could not save: %w", err)
	}
	_ = keyring.Delete(krLegacyService, name)
	fmt.Printf("OK: '%s' saved to %s. Use \"token_store\": \"%s\" in config.json.\n", name, storeName(), name)
	return nil
}

func deleteToken(name string) error {
	err := keyring.Delete(krService, name)
	if oldErr := keyring.Delete(krLegacyService, name); errors.Is(err, keyring.ErrNotFound) {
		err = oldErr
	}
	if err != nil {
		return err
	}
	fmt.Printf("OK: '%s' deleted\n", name)
	return nil
}
