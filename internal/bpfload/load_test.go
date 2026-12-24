package bpfload

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/ardikabs/projectautonoma/internal/abi"
	"github.com/ardikabs/projectautonoma/internal/bpfobj"
)

func TestWrapPermError(t *testing.T) {
	err := wrapPermError(fmt.Errorf("load collection: %w", unix.EPERM))
	if !errors.Is(err, ErrMissingCaps) {
		t.Fatalf("errors.Is(%v, ErrMissingCaps) = false", err)
	}
	if !errors.Is(err, unix.EPERM) {
		t.Errorf("wrapping lost the EPERM cause: %v", err)
	}
	if !strings.Contains(err.Error(), "CAP_BPF and CAP_PERFMON required") {
		t.Errorf("error %q does not name the required capabilities", err)
	}
}

func TestWrapPermErrorLeavesOtherErrors(t *testing.T) {
	in := fmt.Errorf("load collection: %w", unix.EINVAL)
	if err := wrapPermError(in); err != in {
		t.Errorf("wrapPermError(%v) = %v, want it unchanged", in, err)
	}
	if wrapPermError(nil) != nil {
		t.Error("wrapPermError(nil) != nil")
	}
}

func TestParseSpecAcceptsEmbedded(t *testing.T) {
	for name, obj := range map[string][]byte{"receptord": bpfobj.Receptord(), "gate": bpfobj.Gate()} {
		if _, err := ParseSpec(obj); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestParseSpecRejectsNonELF(t *testing.T) {
	if _, err := ParseSpec([]byte("not an ELF object")); err == nil {
		t.Fatal("ParseSpec accepted garbage")
	}
}

// The .rodata path: RECEPTOR_CONFIG is visible as a constant variable of
// exactly sizeof(ReceptorConfig), and injectConfig writes cfg's bytes into it.
func TestInjectConfigWritesRodataVariable(t *testing.T) {
	for name, obj := range map[string][]byte{"receptord": bpfobj.Receptord(), "gate": bpfobj.Gate()} {
		spec, err := ParseSpec(obj)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		v, ok := spec.Variables[configVar]
		if !ok {
			t.Fatalf("%s: no %s variable; variables: %v", name, configVar, spec.Variables)
		}
		if !v.Constant() {
			t.Errorf("%s: %s is not in .rodata", name, configVar)
		}

		var cfg abi.ReceptorConfig
		cfg.Layout.SkDport = abi.FieldLoc{Offset: 12, Size: 2, Present: 1}
		cfg.Layout.SkbSk = abi.FieldLoc{Offset: 24, Size: 8, Present: 1}
		if err := injectConfig(spec, cfg); err != nil {
			t.Fatalf("%s: injectConfig: %v", name, err)
		}

		var got abi.ReceptorConfig
		if err := spec.Variables[configVar].Get(&got); err != nil {
			t.Fatalf("%s: read back: %v", name, err)
		}
		if got != cfg {
			t.Errorf("%s: read back %+v, want %+v", name, got, cfg)
		}
	}
}
