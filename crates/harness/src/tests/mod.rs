//! One module per SPEC section 6 test; each exposes `pub fn run() -> crate::Result<()>`.
pub mod t1;
pub mod t10;
pub mod t11;
pub mod t12;
pub mod t13;
pub mod t14;
pub mod t15;
pub mod t16;
pub mod t17;
pub mod t18;
pub mod t19;
pub mod t2;
pub mod t20;
pub mod t21;
pub mod t22;
pub mod t3;
pub mod t4;
pub mod t5;
pub mod t6;
pub mod t7;
pub mod t8;
pub mod t9;
pub mod window;

pub struct TestDef {
    /// `T1` .. `T22`
    pub id: &'static str,
    pub name: &'static str,
    pub run: fn() -> crate::Result<()>,
}

pub fn all() -> Vec<TestDef> {
    vec![
        TestDef {
            id: "T1",
            name: "tunnel up",
            run: t1::run,
        },
        TestDef {
            id: "T2",
            name: "tunnel killed mid-transfer",
            run: t2::run,
        },
        TestDef {
            id: "T3",
            name: "tunnel restored",
            run: t3::run,
        },
        TestDef {
            id: "T4",
            name: "sidecar process killed",
            run: t4::run,
        },
        TestDef {
            id: "T5",
            name: "sidecar container removed",
            run: t5::run,
        },
        TestDef {
            id: "T6",
            name: "DNS and IPv6",
            run: t6::run,
        },
        TestDef {
            id: "T7",
            name: "web UI",
            run: t7::run,
        },
        TestDef {
            id: "T8",
            name: "no-VPN profile",
            run: t8::run,
        },
        TestDef {
            id: "T9",
            name: "no kernel WireGuard",
            run: t9::run,
        },
        TestDef {
            id: "T10",
            name: "footprint",
            run: t10::run,
        },
        TestDef {
            id: "T11",
            name: "Rust boundary",
            run: t11::run,
        },
        TestDef {
            id: "T12",
            name: "Web UI from another subnet",
            run: t12::run,
        },
        TestDef {
            id: "T13",
            name: "wg0 -> 9091 blocked",
            run: t13::run,
        },
        TestDef {
            id: "T14",
            name: "disallowed source -> 9091 blocked",
            run: t14::run,
        },
        TestDef {
            id: "T15",
            name: "non-WG UDP to endpoint blocked",
            run: t15::run,
        },
        TestDef {
            id: "T16",
            name: "IPv6, forward, and invalid-state blocked",
            run: t16::run,
        },
        TestDef {
            id: "T17",
            name: "partial-startup error keeps drop_all",
            run: t17::run,
        },
        TestDef {
            id: "T18",
            name: "Fake-PIA TLS bootstrap and port forwarding",
            run: t18::run,
        },
        TestDef {
            id: "T19",
            name: "containerized missing WireGuard check",
            run: t19::run,
        },
        TestDef {
            id: "T20",
            name: "container hardening verification",
            run: t20::run,
        },
        TestDef {
            id: "T21",
            name: "PIA_REGION signed server list and pre-tunnel DNS",
            run: t21::run,
        },
        TestDef {
            id: "T22",
            name: "writable rootfs without resolv.conf bind (SEC-04)",
            run: t22::run,
        },
    ]
}
