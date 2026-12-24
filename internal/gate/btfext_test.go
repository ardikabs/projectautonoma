package gate

import (
	"bytes"
	"encoding/binary"
	"slices"
	"strings"
	"testing"

	"github.com/ardikabs/projectautonoma/internal/bpfobj"
)

// buildELF returns a minimal little-endian ELF64 relocatable (machine BPF)
// holding the given sections, enough for debug/elf to parse.
func buildELF(sections map[string][]byte) []byte {
	names := make([]string, 0, len(sections))
	for name := range sections {
		names = append(names, name)
	}
	slices.Sort(names)

	const ehdrSize, shdrSize = 64, 64
	le := binary.LittleEndian

	// Section data follows the ELF header; the name table comes last.
	var body, strtab []byte
	strtab = append(strtab, 0)
	type shdr struct {
		name, typ    uint32
		offset, size uint64
	}
	shdrs := []shdr{{}} // index 0 is the null section
	for _, name := range names {
		shdrs = append(shdrs, shdr{
			name:   uint32(len(strtab)),
			typ:    1, // SHT_PROGBITS
			offset: uint64(ehdrSize + len(body)),
			size:   uint64(len(sections[name])),
		})
		strtab = append(strtab, name...)
		strtab = append(strtab, 0)
		body = append(body, sections[name]...)
	}
	shstrName := uint32(len(strtab))
	strtab = append(strtab, ".shstrtab\x00"...)
	shdrs = append(shdrs, shdr{name: shstrName, typ: 3 /* SHT_STRTAB */, offset: uint64(ehdrSize + len(body)), size: uint64(len(strtab))})
	body = append(body, strtab...)

	shoff := uint64(ehdrSize + len(body))
	out := make([]byte, ehdrSize, ehdrSize+len(body)+len(shdrs)*shdrSize)
	copy(out, "\x7fELF")
	out[4], out[5], out[6] = 2, 1, 1 // ELFCLASS64, ELFDATA2LSB, EV_CURRENT
	le.PutUint16(out[16:], 1)        // ET_REL
	le.PutUint16(out[18:], 247)      // EM_BPF
	le.PutUint32(out[20:], 1)        // e_version
	le.PutUint64(out[40:], shoff)
	le.PutUint16(out[52:], ehdrSize)
	le.PutUint16(out[58:], shdrSize)
	le.PutUint16(out[60:], uint16(len(shdrs)))
	le.PutUint16(out[62:], uint16(len(shdrs)-1)) // e_shstrndx
	out = append(out, body...)
	for _, s := range shdrs {
		var h [shdrSize]byte
		le.PutUint32(h[0:], s.name)
		le.PutUint32(h[4:], s.typ)
		le.PutUint64(h[24:], s.offset)
		le.PutUint64(h[32:], s.size)
		le.PutUint64(h[48:], 1) // sh_addralign
		out = append(out, h[:]...)
	}
	return out
}

// buildBTFExt returns a .BTF.ext with an empty func_info and line_info and
// one core_relo subsection per entry of relosPerSec, each holding that many
// records of recSize bytes. hdrLen is 32 for the current header and 24 for the
// one that predates core_relo.
func buildBTFExt(hdrLen uint32, recSize uint32, relosPerSec ...uint32) []byte {
	le := binary.LittleEndian
	var relo []byte
	if len(relosPerSec) > 0 {
		relo = le.AppendUint32(relo, recSize)
		for i, n := range relosPerSec {
			relo = le.AppendUint32(relo, uint32(100+i)) // sec_name_off
			relo = le.AppendUint32(relo, n)             // num_info
			relo = append(relo, make([]byte, n*recSize)...)
		}
	}

	hdr := make([]byte, hdrLen)
	le.PutUint16(hdr[0:], 0xeB9F)
	hdr[2] = 1 // version
	le.PutUint32(hdr[4:], hdrLen)
	if hdrLen >= 32 {
		le.PutUint32(hdr[24:], 0) // core_relo_off, relative to the end of the header
		le.PutUint32(hdr[28:], uint32(len(relo)))
	}
	return append(hdr, relo...)
}

func TestCoreRelocCountOnEmbedded(t *testing.T) {
	for name, obj := range map[string][]byte{"receptord": bpfobj.Receptord(), "gate": bpfobj.Gate()} {
		n, err := CoreRelocCount(obj)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if n < 0 {
			t.Errorf("%s: negative count %d", name, n)
		}
		t.Logf("%s: %d CO-RE relocation records", name, n)
	}
}

func TestCoreRelocCountNoBTFExt(t *testing.T) {
	obj := buildELF(map[string][]byte{".text": {1, 2, 3, 4}})

	n, err := CoreRelocCount(obj)
	if err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Errorf("count = %d, want 0", n)
	}
}

// The count is the number of records, not core_relo_len/16: the length also
// covers the 4-byte record size and an 8-byte header per subsection.
func TestCoreRelocCountSumsRecordsAcrossSubsections(t *testing.T) {
	ext := buildBTFExt(32, 16, 1, 2)
	obj := buildELF(map[string][]byte{".BTF.ext": ext, ".text": {0}})

	n, err := CoreRelocCount(obj)
	if err != nil {
		t.Fatal(err)
	}
	if n != 3 {
		t.Errorf("count = %d, want 3", n)
	}
}

func TestCoreRelocCountEmptyCoreReloSection(t *testing.T) {
	obj := buildELF(map[string][]byte{".BTF.ext": buildBTFExt(32, 16)})

	n, err := CoreRelocCount(obj)
	if err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Errorf("count = %d, want 0", n)
	}
}

func TestCoreRelocCountHeaderWithoutCoreRelo(t *testing.T) {
	obj := buildELF(map[string][]byte{".BTF.ext": buildBTFExt(24, 16)})

	n, err := CoreRelocCount(obj)
	if err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Errorf("count = %d, want 0", n)
	}
}

func TestCoreRelocCountToleratesLargerRecords(t *testing.T) {
	obj := buildELF(map[string][]byte{".BTF.ext": buildBTFExt(32, 24, 2)})

	n, err := CoreRelocCount(obj)
	if err != nil {
		t.Fatal(err)
	}
	if n != 2 {
		t.Errorf("count = %d, want 2", n)
	}
}

func TestCoreRelocCountRejectsMalformed(t *testing.T) {
	good := buildBTFExt(32, 16, 2)
	bad := func(mutate func([]byte) []byte) []byte { return mutate(slices.Clone(good)) }

	for name, ext := range map[string][]byte{
		"truncated header": good[:20],
		"bad magic":        bad(func(b []byte) []byte { b[0] = 0; return b }),
		"hdr_len past end": bad(func(b []byte) []byte { binary.LittleEndian.PutUint32(b[4:], 4096); return b }),
		"hdr_len too small": bad(func(b []byte) []byte {
			binary.LittleEndian.PutUint32(b[4:], 8)
			return b
		}),
		"core_relo_len past end": bad(func(b []byte) []byte { binary.LittleEndian.PutUint32(b[28:], 4096); return b }),
		"records cut short":      good[:len(good)-1],
		"record size too small": bad(func(b []byte) []byte {
			binary.LittleEndian.PutUint32(b[32:], 8)
			return b
		}),
		"num_info overruns": bad(func(b []byte) []byte {
			binary.LittleEndian.PutUint32(b[32+4+4:], 1<<30)
			return b
		}),
	} {
		t.Run(name, func(t *testing.T) {
			// core_relo_len of "records cut short" still claims the full size.
			obj := buildELF(map[string][]byte{".BTF.ext": ext})
			if _, err := CoreRelocCount(obj); err == nil {
				t.Error("accepted a malformed .BTF.ext")
			} else if !strings.Contains(err.Error(), ".BTF.ext") {
				t.Errorf("error %q does not name .BTF.ext", err)
			}
		})
	}
}

func TestCoreRelocCountRejectsNonELF(t *testing.T) {
	if _, err := CoreRelocCount(bytes.Repeat([]byte("x"), 128)); err == nil {
		t.Fatal("accepted a non-ELF input")
	}
}
