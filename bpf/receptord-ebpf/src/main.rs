#![no_std]
#![no_main]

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
