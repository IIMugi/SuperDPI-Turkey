#![forbid(unsafe_code)]
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]
use anyhow::{Result, ensure};
use std::{
    io::{self, Write},
    path::PathBuf,
    sync::Arc,
    time::Duration,
};
use superdpi_core::Store;
use superdpi_net::Proxy;
use superdpi_win as win;
#[cfg(test)]
mod tests;
mod ui;
mod worker;
#[derive(PartialEq, Debug)]
enum Mode {
    Gui,
    Test,
    Dry,
    Measure,
}
fn parse(v: &[&str]) -> Result<Mode> {
    ensure!(
        v.iter().all(|a| matches!(
            *a,
            "--self-test"
                | "--dry-run"
                | "--benchmark"
                | "--minimized"
                | "--autostart-connect"
                | "--handover"
        )),
        "Geçersiz anahtar"
    );
    Ok(if v.contains(&"--self-test") {
        Mode::Test
    } else if v.contains(&"--dry-run") {
        Mode::Dry
    } else if v.contains(&"--benchmark") {
        Mode::Measure
    } else {
        Mode::Gui
    })
}
fn dry() -> Result<Vec<win::Action>> {
    use win::*;
    let mut m = DryRun::default();
    let mut pac = Pac::default();
    pac.start(&mut m, 8881)?;
    pac.stop(&mut m)?;
    shield(&mut m, true)?;
    restore(&mut m)?;
    autostart(&mut m, true, false, false)?;
    autostart(&mut m, true, true, true)?;
    for p in superdpi_core::profiles() {
        if p.requires_admin {
            engines(&mut m, &p.id)?;
            m.perform(Action::Stop)?;
        }
    }
    m.perform(Action::Repair)?;
    m.perform(Action::Cleanup)?;
    Ok(m.plan)
}
fn runtime() -> Result<tokio::runtime::Runtime> {
    Ok(tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .max_blocking_threads(64)
        .enable_all()
        .build()?)
}
fn isolated(dir: PathBuf, test: bool) -> Result<()> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    if test {
        ui::check_layout()?;
    }
    let rt = runtime()?;
    let scratch;
    let store = Arc::new(if test {
        Store::memory()
    } else {
        scratch = tempfile::tempdir_in(dir)?;
        Store::open(scratch.path())
    });
    let log: superdpi_net::Log = Arc::new(move |s| {
        if !test && s.contains(" tcp_ready ") {
            println!("TCP {s}");
        }
    });
    let proxy = rt.block_on(Proxy::start(0, store.clone(), true, log))?;
    let addr = proxy.addr;
    let result = if test {
        rt.block_on(async {
            let mut s = tokio::net::TcpStream::connect(addr).await?;
            s.write_all(format!("GET /proxy.pac HTTP/1.1\r\nHost: {addr}\r\n\r\n").as_bytes())
                .await?;
            let mut txt = String::new();
            tokio::time::timeout(Duration::from_secs(3), s.read_to_string(&mut txt)).await??;
            ensure!(txt.contains(&format!("PROXY {addr}; DIRECT")));
            ensure!(superdpi_core::profiles().len() == 6 && store.snapshot().is_empty());
            ensure!(!dry()?.is_empty());
            Ok::<_, anyhow::Error>(())
        })
    } else {
        println!("READY {}", addr.port());
        io::stdout().flush()?;
        for line in io::stdin().lines() {
            if line?.trim() == "routes" {
                println!("{}", serde_json::to_string(&store.snapshot())?);
                io::stdout().flush()?
            } else {
                break;
            }
        }
        Ok(())
    };
    rt.block_on(proxy.stop());
    store.flush()?;
    let _socket = std::net::TcpListener::bind(addr)?;
    result?;
    println!("OK {} released", addr.port());
    Ok(())
}
fn main() -> Result<()> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let v = args.iter().map(String::as_str).collect::<Vec<_>>();
    let root = std::env::current_exe()?
        .parent()
        .ok_or_else(|| anyhow::anyhow!("Dizin bulunamadı"))?
        .to_owned();
    match parse(&v)? {
        Mode::Test => isolated(root, true),
        Mode::Measure => isolated(root, false),
        Mode::Dry => {
            for action in dry()? {
                println!("{}", action.explain());
            }
            Ok(())
        }
        Mode::Gui => {
            let mut lock = win::instance();
            if v.contains(&"--handover") {
                for _ in 0..100 {
                    if lock.is_ok() {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(100));
                    lock = win::instance()
                }
            }
            let _lock = lock?;
            ui::run(
                root,
                v.contains(&"--minimized"),
                v.contains(&"--autostart-connect"),
            )
        }
    }
}
