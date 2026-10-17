// SPDX-License-Identifier: LGPL-2.1-or-later
fn prevent_core_dumps() -> std::io::Result<()> {
    // RLIMIT_CORE alone cannot suppress a piped kernel core collector. This
    // applies before any SDCP secret is loaded or created and survives restart.
    if unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) } == -1 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(())
    }
}
#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = std::env::args().skip(1).collect::<Vec<_>>();
    let mut shutdown = None;
    let mut watchdog = None;
    let connection = match args.as_slice() {
        [mode] if mode == "--offline-session" => {
            let device = egis_daemon::Device::new(egis_daemon::local_accounts()?);
            egis_daemon::serve_session(device).await?
        }
        [mode] if mode == "--system" => {
            if !rustix::process::geteuid().is_root() {
                return Err("system daemon requires root".into());
            }
            prevent_core_dumps()?;
            let policy = egis_offline_core::policy::RuntimePolicy::load(std::path::Path::new(
                "/etc/egis-fingerprint/policy.json",
            ))
            .map_err(|e| format!("SDCP policy rejected: {e:?}"))?;
            if let Some(reason) = policy.nonce_fallback_reason() {
                eprintln!(
                    "SECURITY POLICY: zero identify nonce enabled; a fresh attested session is required for every identify; reason: {reason}"
                );
            }
            if let Some(reason) = policy.model_expiry_reason() {
                eprintln!("SDCP model certificate expiry exception: {reason}");
            }
            let store = egis_store::Store::open(std::path::Path::new("/var/lib/egis-fingerprint"))?;
            let backend = egis_daemon::runtime::Backend::start(policy, store);
            let device = egis_daemon::Device::system(backend.clone());
            shutdown = Some((device.state.clone(), backend));
            watchdog = egis_daemon::watchdog::start_from_environment()?;
            egis_daemon::serve_system(device).await?
        }
        _ => return Err("usage: egis-daemon --system | --offline-session".into()),
    };
    // SIGTERM is the systemd stop path: cancel claims, settle USB, then exit.
    let mut termination =
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    let actor_failed = async {
        if let Some((_, backend)) = &shutdown {
            backend.failed().await;
        } else {
            std::future::pending::<()>().await;
        }
    };
    tokio::select! {
        _=termination.recv()=>{},
        _=tokio::signal::ctrl_c()=>{},
        _=actor_failed=>return Err("device or lifecycle supervision failed; systemd must restart the daemon".into()),
    }
    if let Some(watchdog) = watchdog {
        watchdog.abort();
    }
    if let Some((state, backend)) = shutdown {
        state.lock().unwrap().suspend();
        backend.suspend_pending();
        let _ = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            backend.call(
                egis_daemon::runtime::Operation::Suspend,
                egis_driver::Cancellation::new(),
            ),
        )
        .await;
    }
    connection.close().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn secret_process_disables_kernel_core_dumping() {
        if std::env::var_os("EGIS_DUMPABLE_TEST_CHILD").is_some() {
            super::prevent_core_dumps().unwrap();
            assert_eq!(unsafe { libc::prctl(libc::PR_GET_DUMPABLE, 0, 0, 0, 0) }, 0);
        } else {
            // Change only the isolated child, never Cargo's test harness.
            assert!(
                std::process::Command::new(std::env::current_exe().unwrap())
                    .args([
                        "--exact",
                        "tests::secret_process_disables_kernel_core_dumping"
                    ])
                    .env("EGIS_DUMPABLE_TEST_CHILD", "1")
                    .status()
                    .unwrap()
                    .success()
            );
        }
    }
}
