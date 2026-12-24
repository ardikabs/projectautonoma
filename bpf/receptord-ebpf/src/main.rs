#![no_std]
#![no_main]

// Binary contract with userspace. The maps use the key/value types, but the
// constants and some types wait for the sensor programs, so the modules are
// exempt from dead-code warnings. The layout assertions run regardless of use.
#[allow(dead_code)]
mod abi;
#[allow(dead_code)]
mod layout;
mod maps;

// Field readers for the probe programs. Only the gate probes use them until
// the sensors land, and not every reader is used yet.
#[allow(dead_code)]
mod kread;

// Phase-0 gate probes, one per attach type; the non-gate object has maps only.
#[cfg(feature = "gate")]
mod gate;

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
