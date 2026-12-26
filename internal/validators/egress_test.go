package validators

import (
	"testing"

	"embyproxy/internal/storage"
)

func TestValidateNodeInputEgressProxy(t *testing.T) {
	res := ValidateNodeInput(map[string]any{
		"name":        "paul",
		"target":      "https://cf.imetyou.top",
		"egressProxy": true,
	})
	if res.Error != "" {
		t.Fatalf("ValidateNodeInput() error = %q", res.Error)
	}
	if !res.Node.EgressProxy {
		t.Fatalf("EgressProxy = false, want true")
	}
	packed, err := storage.PackNode(res.Node)
	if err != nil {
		t.Fatal(err)
	}
	if packed == "" {
		t.Fatal("PackNode() returned empty")
	}
	unpacked, ok := storage.UnpackNode(res.Node.Name, packed)
	if !ok || !unpacked.EgressProxy {
		t.Fatalf("UnpackNode() = %+v ok=%v, want EgressProxy true", unpacked, ok)
	}
	plain := ValidateNodeInput(map[string]any{"name": "rose", "target": "https://example.com"})
	if plain.Error != "" || plain.Node.EgressProxy {
		t.Fatalf("plain node EgressProxy = %v error=%q, want false", plain.Node.EgressProxy, plain.Error)
	}
}
