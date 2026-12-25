#![no_std]
#![no_main]

// Binary contract with userspace. Neither object uses every constant and type
// (the gate object has no sensors; some belong to later sensors), so the
// modules are exempt from dead-code warnings. The layout assertions run
// regardless of use.
#[allow(dead_code)]
mod abi;
#[allow(dead_code)]
mod layout;
mod maps;

// Field readers for the programs; not every object uses every reader.
#[allow(dead_code)]
mod kread;

// The production object carries only the sensors, the gate object only the
// Phase-0 gate probes (one per attach type), so the two never interfere.
#[cfg(not(feature = "gate"))]
mod sensors;
#[cfg(feature = "gate")]
mod gate;
// The gate probes use none of the sensor logic.
#[cfg(feature = "gate")]
use receptord_logic as _;

// Every loaded BPF object carries a license string; the kernel gates GPL-only
// helpers on it. Besides being required by later tasks, this exported static
// is what makes bpf-linker emit a .BTF section: an object with no exported
// symbols is stripped down to nothing and gets no BTF.
#[no_mangle]
#[link_section = "license"]
pub static LICENSE: [u8; 4] = *b"GPL\0";

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    // The verifier rejects unbounded loops and panics must never occur in a
    // loaded program, so this is unreachable by construction.
    unsafe { core::hint::unreachable_unchecked() }
}
