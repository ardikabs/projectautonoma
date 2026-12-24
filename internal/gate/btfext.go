// Package gate holds the Phase-0 toolchain gate of docs/SRS.md §5.4.
package gate

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"errors"
	"fmt"
)

const (
	btfExtSection = ".BTF.ext"
	btfExtMagic   = 0xeB9F

	// btf_ext_header up to and including line_info_len: magic(2) version(1)
	// flags(1) hdr_len(4) func_info_off/len(8) line_info_off/len(8).
	btfExtHdrBase = 24
	// The header grows core_relo_off and core_relo_len after those, which
	// older headers (hdr_len 24) lack.
	btfExtHdrCoreRelo = 32

	// struct bpf_core_relo: insn_off, type_id, access_str_off, kind.
	coreReloRecSize = 16
)

// CoreRelocCount returns the number of CO-RE relocation records in the BPF
// object obj, an ELF image. An object without a .BTF.ext section, or with a
// .BTF.ext that carries no CO-RE section, has none.
//
// A count of zero means the toolchain emitted no field relocations, so the
// kernel struct reads in the object cannot adapt to the target kernel by CO-RE
// and need the userspace offset injection of docs/SRS.md §5.4.
//
// The count is the sum of the records of every subsection. It is not
// core_relo_len / 16: that length also covers the 4-byte record size at the
// start of the section and an 8-byte header on each subsection.
func CoreRelocCount(obj []byte) (int, error) {
	f, err := elf.NewFile(bytes.NewReader(obj))
	if err != nil {
		return 0, fmt.Errorf("parse ELF: %w", err)
	}
	defer f.Close()

	sec := f.Section(btfExtSection)
	if sec == nil {
		return 0, nil
	}
	data, err := sec.Data()
	if err != nil {
		return 0, fmt.Errorf("read %s: %w", btfExtSection, err)
	}
	n, err := countCoreRelos(data, f.ByteOrder)
	if err != nil {
		return 0, fmt.Errorf("%s: %w", btfExtSection, err)
	}
	return n, nil
}

// countCoreRelos walks the core_relo part of a .BTF.ext image: a u32 record
// size, then subsections of { sec_name_off u32, num_info u32, records }.
func countCoreRelos(data []byte, order binary.ByteOrder) (int, error) {
	if len(data) < btfExtHdrBase {
		return 0, fmt.Errorf("header truncated: %d bytes", len(data))
	}
	if magic := order.Uint16(data[0:]); magic != btfExtMagic {
		return 0, fmt.Errorf("bad magic %#x", magic)
	}
	hdrLen := order.Uint32(data[4:])
	if hdrLen < btfExtHdrBase || uint64(hdrLen) > uint64(len(data)) {
		return 0, fmt.Errorf("header length %d invalid for a %d byte section", hdrLen, len(data))
	}
	if hdrLen < btfExtHdrCoreRelo {
		return 0, nil // a header from before CO-RE
	}

	// Offsets are relative to the end of the header.
	off, length := uint64(order.Uint32(data[24:])), uint64(order.Uint32(data[28:]))
	if length == 0 {
		return 0, nil
	}
	start := uint64(hdrLen) + off
	if end := start + length; end > uint64(len(data)) {
		return 0, fmt.Errorf("core_relo section [%d, %d) outside the %d byte section", start, end, len(data))
	}
	body := data[start : start+length]

	if len(body) < 4 {
		return 0, errors.New("core_relo section truncated before the record size")
	}
	recSize := uint64(order.Uint32(body))
	if recSize < coreReloRecSize {
		return 0, fmt.Errorf("core_relo record size %d, want at least %d", recSize, coreReloRecSize)
	}
	body = body[4:]

	var count uint64
	for len(body) > 0 {
		if len(body) < 8 {
			return 0, errors.New("core_relo subsection header truncated")
		}
		num := uint64(order.Uint32(body[4:]))
		body = body[8:]
		if num*recSize > uint64(len(body)) {
			return 0, fmt.Errorf("core_relo subsection claims %d records of %d bytes, %d bytes left", num, recSize, len(body))
		}
		body = body[num*recSize:]
		count += num
	}
	return int(count), nil
}
