package bpfobj

import (
	"bytes"
	"debug/elf"
	"testing"
)

func TestEmbeddedObjectsAreBPFELF(t *testing.T) {
	for name, b := range map[string][]byte{"receptord": Receptord(), "gate": Gate()} {
		f, err := elf.NewFile(bytes.NewReader(b))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if f.Machine != elf.EM_BPF {
			t.Fatalf("%s: machine %v, want EM_BPF", name, f.Machine)
		}
		if f.Section(".BTF") == nil {
			t.Fatalf("%s: missing .BTF section", name)
		}
	}
}
