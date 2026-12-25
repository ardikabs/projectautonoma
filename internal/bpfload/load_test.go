package bpfload

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"syscall"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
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
		cfg.RatelimitRatePerSec = 1500
		cfg.RatelimitBurst = 128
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

// InstantiateWith re-runs the ParseSpec checks on the spec it is handed, so a
// spec edited after ParseSpec cannot reach the kernel. No privileges are
// needed: the checks must reject before any kernel call, so the error is the
// check's, not a permission failure from loading.
func TestInstantiateRevalidates(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*ebpf.CollectionSpec)
		want   string
	}{
		{
			name: "forbidden helper",
			mutate: func(spec *ebpf.CollectionSpec) {
				name := slices.Sorted(maps.Keys(spec.Programs))[0]
				prog := spec.Programs[name]
				prog.Instructions = append(slices.Clone(prog.Instructions), asm.FnOverrideReturn.Call())
			},
			want: "bpf_override_return",
		},
		{
			name: "map size drift",
			mutate: func(spec *ebpf.CollectionSpec) {
				spec.Maps["FLOW_EPOCH"].ValueSize++
			},
			want: "FLOW_EPOCH",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			spec, err := ParseSpec(bpfobj.Gate())
			if err != nil {
				t.Fatal(err)
			}
			tt.mutate(spec)

			for name, inst := range map[string]func() (*Objects, error){
				"Instantiate":     func() (*Objects, error) { return Instantiate(spec, abi.ReceptorConfig{}) },
				"InstantiateWith": func() (*Objects, error) { return InstantiateWith(spec, abi.ReceptorConfig{}, Options{}) },
			} {
				objs, err := inst()
				if err == nil {
					objs.Close()
					t.Fatalf("%s accepted a spec edited after ParseSpec", name)
				}
				if !strings.Contains(err.Error(), tt.want) {
					t.Errorf("%s: error %q does not name %q", name, err, tt.want)
				}
				if errors.Is(err, ErrMissingCaps) {
					t.Errorf("%s: error %q came from the kernel, not from the checks", name, err)
				}
			}
		})
	}
}

func TestIsUnsupported(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want bool
	}{
		{"ebpf.ErrNotSupported", ebpf.ErrNotSupported, true},
		{"wrapped ErrNotSupported", fmt.Errorf("create raw tracepoint: %w", ebpf.ErrNotSupported), true},
		{"EOPNOTSUPP", unix.EOPNOTSUPP, true},
		{"wrapped EOPNOTSUPP", fmt.Errorf("attach: %w", unix.EOPNOTSUPP), true},
		{"kernel ENOTSUPP (524)", fmt.Errorf("attach: %w", syscall.Errno(524)), true},
		{"EPERM", unix.EPERM, false},
		{"EINVAL", fmt.Errorf("attach: %w", unix.EINVAL), false},
		{"plain error", errors.New("boom"), false},
		{"nil", nil, false},
	}
	for _, tt := range tests {
		if got := isUnsupported(tt.err); got != tt.want {
			t.Errorf("%s: isUnsupported(%v) = %v, want %v", tt.name, tt.err, got, tt.want)
		}
	}
}

func TestOptional(t *testing.T) {
	opts := Options{OptionalPrefixes: []string{"udp_", ""}}
	for name, want := range map[string]bool{
		"udp_sendmsg":   true,
		"udp_":          true,
		"tcp_set_state": false,
		"xudp_sendmsg":  false,
		"":              false,
	} {
		if got := opts.optional(name); got != want {
			t.Errorf("optional(%q) = %v, want %v", name, got, want)
		}
	}
	if (Options{}).optional("udp_sendmsg") {
		t.Error("zero Options marks a program optional")
	}
}
