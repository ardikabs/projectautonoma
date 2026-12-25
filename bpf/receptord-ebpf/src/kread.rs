//! Reads of kernel struct fields at offsets injected by userspace.
//!
//! The Rust toolchain emits no CO-RE field relocations, so userspace resolves
//! each field's location from `/sys/kernel/btf/vmlinux` (`internal/kernlayout`)
//! and writes it into `RECEPTOR_CONFIG` as a [`FieldLoc`]. A program reads a
//! field with `bpf_probe_read_kernel(base + loc.offset)`, where `base` is the
//! pointer to the struct the location was resolved against (docs/SRS.md §5.4).
//!
//! Every reader fails with a negative errno instead of reading something
//! else:
//!
//! * [`ENOENT`] when `loc.present == 0`, the field does not exist on this
//!   kernel;
//! * [`EINVAL`] when the location does not describe the width the reader
//!   returns. A field's form is a property of the kernel, not of this code:
//!   on every kernel the gate measured (5.15, 6.1, 6.8) `sk_protocol` is a
//!   plain `u16` and `sk_userlocks` a 4-bit bitfield. Reading a field with the
//!   wrong reader would return neighbouring bytes, so it is an error and the
//!   caller picks the reader that matches `loc`;
//! * the helper's own error, for a pointer the kernel cannot read.
//!
//! Locations are `.rodata` constants, so after the load the verifier sees
//! `present` and the offsets as known values and prunes the failing branches.

use core::mem::size_of;

use aya_ebpf::helpers::{bpf_probe_read_kernel, generated};

use crate::layout::FieldLoc;

/// Negative errno: the field is not present on this kernel.
pub const ENOENT: i64 = -2;
/// Negative errno: the location does not match the reader used on it.
pub const EINVAL: i64 = -22;

/// Reads a `T` at `base + loc.offset` directly into `dst`; `loc` must be
/// present, not a bitfield, and `size_of::<T>()` bytes wide. Avoids an
/// intermediate `Result<T, i64>` copy on the 512-byte BPF stack for large
/// members (such as `[u8; 16]`, `[u8; 24]`, `[u8; 40]`).
#[inline(always)]
pub fn read_into<T>(base: *const u8, loc: FieldLoc, dst: &mut T) -> Result<(), i64> {
    if loc.present == 0 {
        return Err(ENOENT);
    }
    if loc.bit_size != 0 || usize::from(loc.size) != size_of::<T>() {
        return Err(EINVAL);
    }
    // SAFETY: `dst` is valid and writable for `size_of::<T>()` bytes; the
    // helper validates `src` and returns a negative errno on fault.
    let ret = unsafe {
        generated::bpf_probe_read_kernel(
            core::ptr::from_mut(dst).cast(),
            size_of::<T>() as u32,
            base.wrapping_add(loc.offset as usize).cast(),
        )
    };
    if ret < 0 {
        Err(ret)
    } else {
        Ok(())
    }
}

/// Reads a `T` at `base + loc.offset`; `loc` must be present, not a bitfield,
/// and `size_of::<T>()` bytes wide.
#[inline(always)]
fn read_exact<T>(base: *const u8, loc: FieldLoc) -> Result<T, i64> {
    if loc.present == 0 {
        return Err(ENOENT);
    }
    if loc.bit_size != 0 || usize::from(loc.size) != size_of::<T>() {
        return Err(EINVAL);
    }
    // SAFETY: the helper never dereferences `src` in this program; an address
    // that is not readable kernel memory makes it return an error, and the
    // wrapping add cannot be undefined behaviour for any `base`.
    unsafe { bpf_probe_read_kernel(base.wrapping_add(loc.offset as usize).cast::<T>()) }
        .map_err(i64::from)
}

/// Reads a 1-byte member.
#[inline(always)]
pub fn read_u8(base: *const u8, loc: FieldLoc) -> Result<u8, i64> {
    read_exact(base, loc)
}

/// Reads a 2-byte member.
#[inline(always)]
pub fn read_u16(base: *const u8, loc: FieldLoc) -> Result<u16, i64> {
    read_exact(base, loc)
}

/// Reads a 4-byte member.
#[inline(always)]
pub fn read_u32(base: *const u8, loc: FieldLoc) -> Result<u32, i64> {
    read_exact(base, loc)
}

/// Reads an 8-byte member.
#[inline(always)]
pub fn read_u64(base: *const u8, loc: FieldLoc) -> Result<u64, i64> {
    read_exact(base, loc)
}

/// Reads a pointer member. The result is a kernel address that can be used as
/// the `base` of the next read; a null pointer is returned as is, and reading
/// through it fails in the helper.
#[inline(always)]
pub fn read_ptr(base: *const u8, loc: FieldLoc) -> Result<*const u8, i64> {
    read_exact(base, loc)
}

/// Reads `N` bytes at a fixed position, such as a socket address or the start
/// of a packet header, for the parsers of `receptord_logic`.
#[inline(always)]
pub fn read_array<const N: usize>(base: *const u8, loc: FieldLoc) -> Result<[u8; N], i64> {
    read_exact(base, loc)
}

/// Reads a 16-byte member, such as `struct in6_addr`.
#[inline(always)]
pub fn read_bytes16(base: *const u8, loc: FieldLoc) -> Result<[u8; 16], i64> {
    read_exact(base, loc)
}

/// Reads a bitfield: the byte at `base + loc.offset`, shifted right by
/// `loc.bit_shift` and masked to `loc.bit_size` bits.
///
/// A member that userspace found to be a whole `u8` rather than a bitfield
/// (`bit_size == 0`, `size == 1`) is read as the whole byte, so a field such
/// as `sk_userlocks`, which is a 4-bit bitfield on some kernels and a `u8` on
/// others, needs only this reader.
#[inline(always)]
pub fn read_bits(base: *const u8, loc: FieldLoc) -> Result<u8, i64> {
    if loc.present == 0 {
        return Err(ENOENT);
    }
    let (shift, width) = if loc.bit_size == 0 {
        if loc.size != 1 {
            return Err(EINVAL);
        }
        (0u32, 8u32)
    } else {
        (u32::from(loc.bit_shift), u32::from(loc.bit_size))
    };
    if shift + width > 8 {
        return Err(EINVAL);
    }
    // SAFETY: as in `read_exact`.
    let byte = unsafe { bpf_probe_read_kernel(base.wrapping_add(loc.offset as usize)) }
        .map_err(i64::from)?;
    Ok(((u32::from(byte) >> shift) & ((1u32 << width) - 1)) as u8)
}
