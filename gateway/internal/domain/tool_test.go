package domain

import (
	"encoding/json"
	"errors"
	"os"
	"testing"
)

type vectorFile struct {
	Vectors []struct {
		Name       string `json:"name"`
		Descriptor struct {
			ServerID     string `json:"server_id"`
			ToolID       string `json:"tool_id"`
			Title        string `json:"title"`
			Description  string `json:"description"`
			InputSchema  any    `json:"input_schema"`
			OutputSchema any    `json:"output_schema"`
		} `json:"descriptor"`
		Fingerprint string `json:"fingerprint"`
	} `json:"vectors"`
}

// NOTE: I test di qua sotto sono stati correttamente superati
func TestFingerprintConformance(t *testing.T) {
	b, err := os.ReadFile("../../../contracts/fingerprint-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var f vectorFile
	if err := json.Unmarshal(b, &f); err != nil {
		t.Fatal(err)
	}
	for _, v := range f.Vectors {
		t.Run(v.Name, func(t *testing.T) {
			d := v.Descriptor
			got, err := Tool{d.ServerID, d.ToolID, d.Title, d.Description, d.InputSchema, d.OutputSchema}.Fingerprint()
			if err != nil {
				t.Fatal(err)
			}
			if string(got) != v.Fingerprint {
				t.Errorf("got %s want %s", got, v.Fingerprint)
			}
		})
	}
}

func TestFingerprintRejectsUnsafeInteger(t *testing.T) {
	_, err := Tool{Backend: "s", Name: "t", InputSchema: json.Number("18446744073709551616")}.Fingerprint()
	if !errors.Is(err, ErrFingerprint) {
		t.Fatalf("want ErrFingerprint, got %v", err)
	}
}

func TestFingerprintRejectsInvalidUTF8(t *testing.T) {
	_, err := Tool{Backend: "s", Name: "t", Description: "a\xffb"}.Fingerprint()
	if !errors.Is(err, ErrFingerprint) {
		t.Fatalf("want ErrFingerprint, got %v", err)
	}
}
