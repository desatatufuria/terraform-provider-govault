package client

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
)

const (
	valueKindSecret    = "secret"
	valueKindParameter = "parameter"
)

// ErrValueWithheld reports a sensitive secret that GoVault will not give to
// this session: it answered with metadata and no value.
var ErrValueWithheld = errors.New("GoVault withheld the value")

// Value is the current secret or parameter that holds one name.
type Value struct {
	Kind    string
	Value   string
	Version int64
}

// ReadValue reads the current value of a name through the value bridge, which
// answers a secret or a parameter. The response body never reaches an error.
func (c *Client) ReadValue(ctx context.Context, name string) (Value, error) {
	c.mu.RLock()
	token, namespace := c.token, c.namespace
	c.mu.RUnlock()
	if namespace == "" || strings.TrimSpace(name) == "" {
		return Value{}, ErrInvalidConfiguration
	}
	requestURL := c.baseURL + "/ns/" + url.PathEscape(namespace) + "/values/item?" + url.Values{"name": []string{name}}.Encode()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, requestURL, nil)
	if err != nil {
		return Value{}, ErrRequestFailed
	}
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Accept", "application/json")
	response, err := c.httpClient.Do(request)
	if err != nil {
		return Value{}, sanitizedRequestError(err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return Value{}, parameterStatusError(response.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, maxSecretBody+1))
	if err != nil || len(body) > maxSecretBody {
		return Value{}, ErrInvalidResponse
	}
	var payload struct {
		Name     string  `json:"name"`
		Kind     string  `json:"kind"`
		Value    *string `json:"value"`
		Version  int64   `json:"version"`
		Withheld bool    `json:"value_withheld"`
	}
	if decodeOneJSON(body, &payload) != nil || payload.Name != name || payload.Version <= 0 ||
		(payload.Kind != valueKindSecret && payload.Kind != valueKindParameter) {
		return Value{}, ErrInvalidResponse
	}
	if payload.Withheld {
		return Value{}, ErrValueWithheld
	}
	// A parameter may be set to nothing; a secret may not.
	if payload.Value == nil || (payload.Kind == valueKindSecret && *payload.Value == "") {
		return Value{}, ErrInvalidResponse
	}
	return Value{Kind: payload.Kind, Value: *payload.Value, Version: payload.Version}, nil
}
