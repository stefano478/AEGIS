package config

import (
	"io"
	"testing"
)

func TestLoadGatewayURL(t *testing.T) {
	tests := []struct {
		name string
		env  string
		args []string
		want string
	}{
		{name: "predefinito", want: DefaultGatewayURL},
		{name: "ambiente", env: "https://gateway.example/", want: "https://gateway.example"},
		{name: "flag", env: "https://gateway.example", args: []string{"-gateway", "http://[::1]:8080"}, want: "http://[::1]:8080"},
		{name: "endpoint", env: "http://localhost:8080/mcp"},
		{name: "schema non HTTP", env: "file:///gateway"},
		{name: "credenziali", env: "https://utente:password@gateway.example"},
		{name: "porta non valida", env: "http://localhost:65536"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			cfg, err := Load(test.args, func(string) string { return test.env }, io.Discard)
			if test.want == "" {
				if err == nil {
					t.Fatal("atteso un errore di validazione")
				}
				return
			}
			if err != nil || cfg.GatewayURL.String() != test.want {
				t.Fatalf("ottenuto %q (%v), atteso %q", cfg.GatewayURL.String(), err, test.want)
			}
		})
	}
}
