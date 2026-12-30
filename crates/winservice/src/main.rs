#[cfg(windows)]
mod scm;

fn main() -> std::process::ExitCode {
    #[cfg(windows)]
    if scm::dispatch().is_ok() {
        return std::process::ExitCode::SUCCESS;
    } else {
        eprintln!(
            "RouteProxy service could not connect to Windows SCM; use routeproxy run for interactive use"
        );
    }
    #[cfg(not(windows))]
    eprintln!("routeproxy-service only runs under Windows SCM");
    std::process::ExitCode::FAILURE
}
