//go:build darwin

package main

import (
	"encoding/json/jsontext"
	json "encoding/json/v2"
	"errors"
)

// Protocol fields may be omitted, but a JSON null is not an empty string,
// argument, or collection. Leave all other type checks to the standard decoder.
var wireOptions = json.JoinOptions(json.RejectUnknownMembers(true),
	json.WithUnmarshalers(json.UnmarshalFromFunc(func(d *jsontext.Decoder, _ any) error {
		if d.PeekKind() == 'n' {
			return errors.New("unexpected null")
		}
		return errors.ErrUnsupported
	})))

func decodeWire[T any](data []byte, dst *T) error {
	return json.Unmarshal(data, dst, wireOptions)
}

// The zero value means omitted. An explicit blank must never select a default.
type scopeText string

func (v *scopeText) UnmarshalText(data []byte) error {
	text := string(data)
	if !validScopeText(text) {
		return errors.New("provide a non-empty UTF-8 value")
	}
	*v = scopeText(text)
	return nil
}

// Never replace malformed command bytes in an approval or return encoder
// diagnostics containing arguments or project names.
func (req request) encode() ([]byte, error) {
	payload, err := json.Marshal(req)
	if err != nil {
		return nil, errors.New("failed to encode authorization request; verify arguments and project config are valid UTF-8")
	}
	return payload, nil
}
