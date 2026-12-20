//! The package ships as `maskd` and installs a binary named `mask` (PLAN.md section 2).

use std::process::Command;

fn mask() -> Command {
    Command::new(env!("CARGO_BIN_EXE_mask"))
}

#[test]
fn version_flag_prints_binary_name_and_version() {
    let out = mask().arg("--version").output().expect("run mask");
    assert!(out.status.success());
    assert_eq!(
        String::from_utf8(out.stdout).expect("utf-8 stdout"),
        format!("mask {}\n", env!("CARGO_PKG_VERSION"))
    );
}

#[test]
fn unknown_invocation_exits_nonzero_and_keeps_stdout_empty() {
    let out = mask().output().expect("run mask");
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
}
