//! Production sensor programs (docs/SRS.md §7). Built only without the `gate`
//! feature, so the gate object never carries them.

mod common;
mod listen;
mod skb;
mod tcp;
mod udp;
