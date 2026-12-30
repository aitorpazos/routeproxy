use std::{future::Future, path::Path, time::Duration};
use tokio::{fs, runtime, time};
use windows_service::{
    define_windows_service,
    service::{
        ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus,
        ServiceType,
    },
    service_control_handler::{self, ServiceControlHandlerResult, ServiceStatusHandle},
    service_dispatcher,
};
use winservice::{Control, Paths, Receiver, controls};

const NAME: &str = "RouteProxy";
const RELOAD_CONTROL: u32 = 128;
const START_LIMIT: Duration = Duration::from_secs(60);
const STOP_LIMIT: Duration = Duration::from_secs(20);
const PENDING_TICK: Duration = Duration::from_secs(4);
const CHECK_INTERVAL: Duration = Duration::from_secs(5);
const REFRESH_INTERVAL: Duration = Duration::from_secs(900);
const RELOAD_LIMIT: Duration = Duration::from_secs(60);

define_windows_service!(ffi_main, service_main);

pub(crate) fn dispatch() -> windows_service::Result<()> {
    service_dispatcher::start(NAME, ffi_main)
}

fn service_main(_: Vec<std::ffi::OsString>) {
    let (tx, mut rx) = controls();
    let Ok(handle) = service_control_handler::register(NAME, move |event| {
        match event {
            ServiceControl::Stop | ServiceControl::Shutdown => tx.stop(),
            ServiceControl::ParamChange => tx.reload(),
            ServiceControl::UserEvent(event) if event.to_raw() == RELOAD_CONTROL => tx.reload(),
            ServiceControl::Interrogate => (),
            _ => return ServiceControlHandlerResult::NotImplemented,
        }
        ServiceControlHandlerResult::NoError
    }) else {
        return;
    };
    let code = match set_status(&handle, ServiceState::StartPending, 1, 0) {
        Err(_) => 1,
        Ok(()) => match Paths::parse(std::env::args_os().skip(1)) {
            Err(_) => 2,
            Ok(paths) => match runtime::Builder::new_multi_thread().enable_all().build() {
                Err(_) => 3,
                Ok(rt) => {
                    let code = rt.block_on(serve(&handle, &paths, &mut rx));
                    rt.shutdown_timeout(Duration::from_secs(2));
                    code
                }
            },
        },
    };
    let _ = set_status(&handle, ServiceState::Stopped, 0, code);
}

fn set_status(
    handle: &ServiceStatusHandle,
    state: ServiceState,
    checkpoint: u32,
    code: u32,
) -> windows_service::Result<()> {
    let (accepted, wait_hint) = match state {
        ServiceState::Running => (
            ServiceControlAccept::STOP
                | ServiceControlAccept::SHUTDOWN
                | ServiceControlAccept::PARAM_CHANGE,
            Duration::ZERO,
        ),
        ServiceState::StartPending | ServiceState::StopPending => {
            (ServiceControlAccept::empty(), PENDING_TICK * 3)
        }
        _ => (ServiceControlAccept::empty(), Duration::ZERO),
    };
    handle.set_service_status(ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: state,
        controls_accepted: accepted,
        exit_code: if code == 0 {
            ServiceExitCode::Win32(0)
        } else {
            ServiceExitCode::ServiceSpecific(code)
        },
        checkpoint,
        wait_hint,
        process_id: None,
    })
}

// Keep SCM informed on slow operations, but never extend pending indefinitely.
async fn pending<T>(
    handle: &ServiceStatusHandle,
    state: ServiceState,
    limit: Duration,
    task: impl Future<Output = T>,
) -> Option<T> {
    let mut checkpoints = time::interval_at(time::Instant::now() + PENDING_TICK, PENDING_TICK);
    let task = time::timeout(limit, task);
    tokio::pin!(task);
    let mut checkpoint = 1;
    loop {
        tokio::select! {
            output = &mut task => return output.ok(),
            _ = checkpoints.tick() => {
                checkpoint += 1;
                let _ = set_status(handle, state, checkpoint, 0);
            }
        }
    }
}

async fn serve(handle: &ServiceStatusHandle, paths: &Paths, rx: &mut Receiver) -> u32 {
    let startup = async {
        // The installer provisions this directory with a service-only write ACL.
        let text = fs::read_to_string(&paths.config).await?;
        let running = engine::start(&text, &paths.data_dir).await?;
        anyhow::Ok((text, running))
    };
    let (mut text, mut running) =
        match pending(handle, ServiceState::StartPending, START_LIMIT, startup).await {
            Some(Ok(value)) => value,
            Some(Err(_)) => {
                stamp(&paths.data_dir, "startup failed").await;
                return 4;
            }
            None => {
                stamp(&paths.data_dir, "startup timed out").await;
                return 5;
            }
        };
    let running_reported = set_status(handle, ServiceState::Running, 0, 0).is_ok();
    if running_reported {
        stamp(&paths.data_dir, "running").await;
        let mut tick = time::interval_at(time::Instant::now() + CHECK_INTERVAL, CHECK_INTERVAL);
        tick.set_missed_tick_behavior(time::MissedTickBehavior::Skip);
        let mut refreshed = time::Instant::now();
        loop {
            let force = tokio::select! {
                biased;
                control = rx.recv() => match control {
                    Control::Stop => break,
                    Control::Reload => true,
                },
                _ = tick.tick() => false,
            };
            let refresh = async {
                let candidate = fs::read_to_string(&paths.config).await?;
                if !force && candidate == text && refreshed.elapsed() < REFRESH_INTERVAL {
                    return anyhow::Ok(None);
                }
                running.reload(&candidate).await?;
                Ok(Some(candidate))
            };
            tokio::select! {
                biased;
                _ = rx.stopped() => break,
                outcome = time::timeout(RELOAD_LIMIT, refresh) => match outcome {
                    Ok(Ok(Some(candidate))) => {
                        text = candidate;
                        refreshed = time::Instant::now();
                        stamp(&paths.data_dir, "profile refreshed").await;
                    }
                    Ok(Ok(None)) => (),
                    _ => stamp(&paths.data_dir, "reload rejected; retaining previous policy").await,
                },
            }
        }
    }
    let _ = set_status(handle, ServiceState::StopPending, 1, 0);
    if pending(
        handle,
        ServiceState::StopPending,
        STOP_LIMIT,
        running.stop(),
    )
    .await
    .is_some()
    {
        if running_reported {
            stamp(&paths.data_dir, "stopped").await;
            0
        } else {
            stamp(&paths.data_dir, "could not report running status").await;
            1
        }
    } else {
        stamp(&paths.data_dir, "shutdown timed out").await;
        6
    }
}

async fn stamp(dir: &Path, message: &'static str) {
    // Never log engine errors, which may contain profile content or endpoints.
    let _ = time::timeout(
        Duration::from_secs(1),
        fs::write(dir.join("service-status.txt"), message),
    )
    .await;
}
