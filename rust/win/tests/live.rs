#![cfg(feature = "live-tests")]
use superdpi_win::*;
#[test]
fn live_manifest() {
    let d = tempfile::tempdir().unwrap();
    repair(d.path()).unwrap();
    check(d.path()).unwrap();
    let path = d.path().join("engines/zapret/winws.exe");
    std::fs::write(path, b"invalid").unwrap();
    assert!(check(d.path()).is_err());
}
