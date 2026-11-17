//! One module per SPEC section 6 test; each exposes `pub fn run() -> crate::Result<()>`.
pub mod t1;
pub mod t10;
pub mod t11;
pub mod t12;
pub mod t2;
pub mod t3;
pub mod t4;
pub mod t5;
pub mod t6;
pub mod t7;
pub mod t8;
pub mod t9;
pub mod window;

pub struct TestDef {
    /// `T1` .. `T12`
    pub id: &'static str,
    pub name: &'static str,
    pub run: fn() -> crate::Result<()>,
}

pub fn all() -> Vec<TestDef> {
    vec![
        TestDef { id: "T1", name: "tunnel up", run: t1::run },
        TestDef { id: "T2", name: "tunnel killed mid-transfer", run: t2::run },
        TestDef { id: "T3", name: "tunnel restored", run: t3::run },
        TestDef { id: "T4", name: "sidecar process killed", run: t4::run },
        TestDef { id: "T5", name: "sidecar container removed", run: t5::run },
        TestDef { id: "T6", name: "DNS and IPv6", run: t6::run },
        TestDef { id: "T7", name: "web UI", run: t7::run },
        TestDef { id: "T8", name: "no-VPN profile", run: t8::run },
        TestDef { id: "T9", name: "no kernel WireGuard", run: t9::run },
        TestDef { id: "T10", name: "footprint", run: t10::run },
        TestDef { id: "T11", name: "Rust boundary", run: t11::run },
        TestDef { id: "T12", name: "Web UI from another subnet", run: t12::run },
    ]
}
