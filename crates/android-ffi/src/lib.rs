#![cfg(target_os = "android")]

mod dns;
mod mapping;
mod vpn;

use std::{path::{Path, PathBuf}, sync::{LazyLock, OnceLock}};

use anyhow::{Result, anyhow, ensure};
use jni::{JNIEnv, objects::{GlobalRef, JObject, JString}, sys::{jboolean, jint, jstring}};
use policy::Policy;
use tokio::{runtime::Runtime, sync::Mutex};

static VM_CONTEXT: OnceLock<GlobalRef> = OnceLock::new();
static INIT: std::sync::Mutex<()> = std::sync::Mutex::new(());
static RT: LazyLock<Result<Runtime, std::io::Error>> = LazyLock::new(Runtime::new);
static SESSION: Mutex<Option<Session>> = Mutex::const_new(None);

struct Session {
    running: Option<engine::Running>,
    text: String,
    dir: PathBuf,
    endpoints: String,
    tun: Option<vpn::Tunnel>,
}

fn android_policy(text: &str) -> Result<Policy> {
    ensure!(text.len() <= 256 * 1024, "Profile exceeds 256 KiB.");
    let raw: toml::Value = toml::from_str(text).map_err(|error| {
        let line = error.span().map_or(1, |span| text.as_bytes()[..span.start].iter().filter(|&&b| b == b'\n').count() + 1);
        anyhow!("Invalid TOML near line {line}.")
    })?;
    if let Some(peer) = raw.get("peer") {
        let table = peer.as_table().ok_or_else(|| anyhow!("[peer] must be a table."))?;
        if let Some(enabled) = table.get("enabled") {
            ensure!(enabled.as_bool() == Some(false), "Android cannot serve as a peer exit; set peer.enabled = false.");
        }
    }
    let policy = Policy::parse(text).map_err(|_| anyhow!("Policy rejected. Check listener addresses, exit definitions and rule references."))?;
    let mut ports = std::collections::HashSet::new();
    for addr in [policy.listen.socks5, policy.listen.http, policy.listen.dns, policy.listen.pac] {
        ensure!(addr.ip().is_loopback() && addr.port() >= 1024, "Use only unprivileged loopback listeners (127.0.0.1 or ::1)." );
        ensure!(ports.insert(addr), "Each listener needs a unique address and port.");
    }
    Ok(policy)
}

fn endpoints(policy: &Policy) -> String {
    format!("SOCKS5  {}\nHTTP     {}\nDNS       {} (UDP/TCP)\nPAC       http://{}/proxy.pac", policy.listen.socks5, policy.listen.http, policy.listen.dns, policy.listen.pac)
}

fn runtime() -> Result<&'static Runtime> {
    ensure!(VM_CONTEXT.get().is_some(), "Android runtime is not initialized.");
    RT.as_ref().map_err(|_| anyhow!("Cannot initialize native runtime."))
}

fn response(mut env: JNIEnv, f: impl FnOnce(&mut JNIEnv) -> Result<String>) -> jstring {
    // Never pass config, keys, peer addresses, resolver URLs or upstream errors to logcat/UI.
    let value = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| f(&mut env))) {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => format!("!{e}"),
        Err(_) => "!Native operation failed unexpectedly.".to_owned(),
    };
    env.new_string(value).map(JString::into_raw).unwrap_or(std::ptr::null_mut())
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_app_routeproxy_Native_init(env: JNIEnv, _: JObject, context: JObject) -> jstring {
    response(env, |env| {
        let _init = INIT.lock().map_err(|_| anyhow!("Android initialization failed."))?;
        if VM_CONTEXT.get().is_none() {
            let vm = env.get_java_vm().map_err(|_| anyhow!("Missing Android VM."))?;
            let global = env.new_global_ref(&context).map_err(|_| anyhow!("Missing Android application context."))?;
            // SAFETY: JavaVM is process-wide; store the global application ref for the lifetime of the VM.
            unsafe { ndk_context::initialize_android_context(vm.get_java_vm_pointer().cast(), global.as_obj().as_raw().cast()) };
            let _ = VM_CONTEXT.set(global);
        }
        Ok(String::new())
    })
}

fn string(env: &mut JNIEnv, value: &JString) -> Result<String> {
    env.get_string(value).map(Into::into).map_err(|_| anyhow!("Invalid Android string."))
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_app_routeproxy_Native_validate(env: JNIEnv, _: JObject, text: JString) -> jstring {
    response(env, |env| Ok(endpoints(&android_policy(&string(env, &text)?)?)))
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_app_routeproxy_Native_preview(env: JNIEnv, _: JObject, text: JString, host: JString) -> jstring {
    response(env, |env| {
        let text = string(env, &text)?;
        let host = string(env, &host)?;
        let policy = android_policy(&text)?;
        let exits = policy.route(host.trim()).map_err(|_| anyhow!("Denied, invalid destination, or imported rules require a live policy."))?;
        Ok(exits.into_iter().map(|exit| exit.name).collect::<Vec<_>>().join(" → "))
    })
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_app_routeproxy_Native_peerId(env: JNIEnv, _: JObject, dir: JString) -> jstring {
    response(env, |env| {
        let dir = string(env, &dir)?;
        runtime()?.block_on(async {
            let _session = SESSION.lock().await;
            engine::peer_id(Path::new(&dir)).map_err(|_| anyhow!("Cannot read or create this installation’s peer identity."))
        })
    })
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_app_routeproxy_Native_start(env: JNIEnv, _: JObject, text: JString, dir: JString) -> jstring {
    response(env, |env| {
        let text = string(env, &text)?;
        let dir = PathBuf::from(string(env, &dir)?);
        let policy = android_policy(&text)?;
        runtime()?.block_on(async {
            let mut slot = SESSION.lock().await;
            ensure!(slot.is_none(), "Another routing session is already running.");
            // Create the persistent client identity before the first on-demand peer connection.
            engine::peer_id(&dir).map_err(|_| anyhow!("Cannot initialize this installation’s peer identity."))?;
            let running = engine::start(&text, &dir).await.map_err(|_| anyhow!("Engine could not start. Check occupied ports, required PAC feeds and peer settings."))?;
            *slot = Some(Session { running: Some(running), text, dir, endpoints: endpoints(&policy), tun: None });
            Ok(String::new())
        })
    })
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_app_routeproxy_Native_attachTun(env: JNIEnv, _: JObject, fd: jint, synthetic: jboolean) -> jstring {
    response(env, |_| runtime()?.block_on(async {
        let mut slot = SESSION.lock().await;
        let session = slot.as_mut().ok_or_else(|| anyhow!("No routing session."))?;
        ensure!(session.tun.is_none() && session.running.is_some(), "Cannot attach another tunnel.");
        let policy = android_policy(&session.text)?;
        // Kotlin retains its original fd during this call. Rust duplicates, never adopts it.
        session.tun = Some(vpn::Tunnel::start(fd, policy.listen.socks5, policy.listen.dns, &session.dir, synthetic != 0)
            .map_err(|_| anyhow!("Cannot attach VPN packet adapter. Check the TUN descriptor and local mapping state."))?);
        Ok(String::new())
    }))
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_app_routeproxy_Native_reload(env: JNIEnv, _: JObject, text: JString) -> jstring {
    response(env, |env| {
        let text = string(env, &text)?;
        let policy = android_policy(&text)?;
        runtime()?.block_on(async {
            let mut slot = SESSION.lock().await;
            let session = slot.as_mut().ok_or_else(|| anyhow!("No routing session."))?;
            ensure!(session.endpoints == endpoints(&policy), "Stop before changing listener addresses.");
            session.running.as_mut().ok_or_else(|| anyhow!("Engine is offline; stop and restart."))?.reload(&text).await
                .map_err(|_| anyhow!("Reload rejected. The prior policy remains active."))?;
            session.text = text;
            Ok(String::new())
        })
    })
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_app_routeproxy_Native_networkChanged(env: JNIEnv, _: JObject) -> jstring {
    response(env, |_| runtime()?.block_on(async {
        let mut slot = SESSION.lock().await;
        let session = slot.as_mut().ok_or_else(|| anyhow!("No routing session."))?;
        // The shared API exposes no Iroh notification hook. Reinitialize transports on a new
        // default network without tearing down TUN (which would return traffic to the OS).
        if let Some(old) = session.running.take() { old.stop().await; }
        session.running = Some(engine::start(&session.text, &session.dir).await
            .map_err(|_| anyhow!("Network changed; engine could not reconnect. Retry or stop."))?);
        Ok(String::new())
    }))
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_app_routeproxy_Native_status(env: JNIEnv, _: JObject) -> jstring {
    response(env, |_| runtime()?.block_on(async {
        let slot = SESSION.lock().await;
        let session = slot.as_ref().ok_or_else(|| anyhow!("Routing is stopped."))?;
        if let Some(tun) = &session.tun {
            ensure!(!tun.finished(), "VPN packet adapter stopped; traffic may be blocked. Stop to restore normal routing.");
        }
        ensure!(session.running.is_some(), "Proxy engine is unavailable. Retry or stop.");
        let mut status = session.endpoints.clone();
        if let Some(tun) = &session.tun { status.push_str(&tun.summary()); }
        Ok(status)
    }))
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_app_routeproxy_Native_stop(env: JNIEnv, _: JObject) -> jstring {
    response(env, |_| runtime()?.block_on(async {
        let mut slot = SESSION.lock().await;
        if let Some(mut session) = slot.take() {
            if let Some(tun) = session.tun.take() { tun.stop().await; }
            if let Some(running) = session.running.take() { running.stop().await; }
        }
        Ok(String::new())
    }))
}
