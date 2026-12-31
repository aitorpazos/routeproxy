#![cfg(target_os = "android")]

mod dns;
mod mapping;
mod profile;
mod vpn;

use std::{
    path::{Path, PathBuf},
    sync::{LazyLock, OnceLock},
};

use anyhow::{Result, anyhow, ensure};
use jni::{
    JNIEnv,
    objects::{GlobalRef, JObject, JString},
    sys::{jboolean, jint, jstring},
};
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
    resolver: String,
    tun: Option<vpn::Tunnel>,
}

fn endpoints(policy: &Policy) -> String {
    format!(
        "SOCKS5  {}\nHTTP     {}\nDNS       {} (UDP/TCP)\nPAC       http://{}/proxy.pac",
        policy.listen.socks5, policy.listen.http, policy.listen.dns, policy.listen.pac
    )
}

fn runtime() -> Result<&'static Runtime> {
    ensure!(
        VM_CONTEXT.get().is_some(),
        "Android runtime is not initialized."
    );
    RT.as_ref()
        .map_err(|_| anyhow!("Cannot initialize native runtime."))
}

fn response(mut env: JNIEnv, f: impl FnOnce(&mut JNIEnv) -> Result<String>) -> jstring {
    // Native errors exposed here must not contain config or credentials.
    let value = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| f(&mut env))) {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => format!("!{e}"),
        Err(_) => "!Native operation failed unexpectedly.".to_owned(),
    };
    env.new_string(value)
        .map(JString::into_raw)
        .unwrap_or(std::ptr::null_mut())
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_app_routeproxy_Native_init(
    env: JNIEnv,
    _: JObject,
    context: JObject,
) -> jstring {
    response(env, |env| {
        let _init = INIT
            .lock()
            .map_err(|_| anyhow!("Android initialization failed."))?;
        if VM_CONTEXT.get().is_none() {
            let vm = env
                .get_java_vm()
                .map_err(|_| anyhow!("Missing Android VM."))?;
            let global = env
                .new_global_ref(&context)
                .map_err(|_| anyhow!("Missing Android application context."))?;
            // SAFETY: JavaVM is process-wide. The global application ref is held for its lifetime.
            unsafe {
                ndk_context::initialize_android_context(
                    vm.get_java_vm_pointer().cast(),
                    global.as_obj().as_raw().cast(),
                )
            };
            let _ = VM_CONTEXT.set(global);
        }
        Ok(String::new())
    })
}

fn string(env: &mut JNIEnv, value: &JString) -> Result<String> {
    env.get_string(value)
        .map(Into::into)
        .map_err(|_| anyhow!("Invalid Android string."))
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_app_routeproxy_Native_validate(
    env: JNIEnv,
    _: JObject,
    text: JString,
) -> jstring {
    response(env, |env| {
        Ok(endpoints(&profile::validate(&string(env, &text)?)?.policy))
    })
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_app_routeproxy_Native_companionName(
    env: JNIEnv,
    _: JObject,
    text: JString,
) -> jstring {
    response(env, |env| profile::companion_name(&string(env, &text)?))
}
#[unsafe(no_mangle)]
pub extern "system" fn Java_app_routeproxy_Native_externalNetwork(
    _: JNIEnv,
    _: JObject,
    handle: jni::sys::jlong,
) {
    engine::companion::set_network(handle as u64);
}
#[unsafe(no_mangle)]
pub extern "system" fn Java_app_routeproxy_Native_preview(
    env: JNIEnv,
    _: JObject,
    text: JString,
    host: JString,
) -> jstring {
    response(env, |env| {
        let text = string(env, &text)?;
        let host = string(env, &host)?;
        let offline = profile::validate(&text)?;
        ensure!(
            !offline.has_feeds,
            "Offline preview cannot evaluate required HTTPS PAC sources."
        );
        let exits = offline
            .policy
            .route(host.trim())
            .map_err(|_| anyhow!("Denied or invalid destination."))?;
        Ok(exits
            .into_iter()
            .map(|exit| exit.name)
            .collect::<Vec<_>>()
            .join(" → "))
    })
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_app_routeproxy_Native_addIroh(
    env: JNIEnv,
    _: JObject,
    text: JString,
    id: JString,
    suffix: JString,
    address: JString,
) -> jstring {
    response(env, |env| {
        profile::pair(
            &string(env, &text)?,
            &string(env, &id)?,
            &string(env, &suffix)?,
            &string(env, &address)?,
        )
    })
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_app_routeproxy_Native_peerId(
    env: JNIEnv,
    _: JObject,
    dir: JString,
) -> jstring {
    response(env, |env| {
        let dir = string(env, &dir)?;
        runtime()?.block_on(async {
            let _session = SESSION.lock().await;
            engine::peer_id(Path::new(&dir))
                .map_err(|_| anyhow!("Cannot read or create this installation’s peer identity."))
        })
    })
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_app_routeproxy_Native_start(
    env: JNIEnv,
    _: JObject,
    text: JString,
    dir: JString,
    resolver: JString,
    vpn: jboolean,
) -> jstring {
    response(env, |env| {
        let text = string(env, &text)?;
        let dir = PathBuf::from(string(env, &dir)?);
        let resolver = string(env, &resolver)?;
        let offline = profile::validate(&text)?;
        let effective = profile::effective(&text, &resolver, vpn != 0)?;
        runtime()?.block_on(async {
            let mut slot = SESSION.lock().await;
            ensure!(slot.is_none(), "Another routing session is already running.");
            engine::peer_id(&dir).map_err(|_| anyhow!("Cannot initialize this installation’s peer identity."))?;
            let running = engine::start(&effective, &dir).await.map_err(|_| anyhow!("Engine could not start. Check occupied ports, required PAC feeds and peer settings."))?;
            *slot = Some(Session { running: Some(running), text, dir, endpoints: endpoints(&offline.policy), resolver, tun: None });
            Ok(String::new())
        })
    })
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_app_routeproxy_Native_attachTun(
    env: JNIEnv,
    _: JObject,
    fd: jint,
    synthetic: jboolean,
) -> jstring {
    response(env, |_| {
        runtime()?.block_on(async {
        let mut slot = SESSION.lock().await;
        let session = slot.as_mut().ok_or_else(|| anyhow!("No routing session."))?;
        ensure!(session.tun.is_none() && session.running.is_some(), "Cannot attach another tunnel.");
        let offline = profile::validate(&session.text)?;
        // Kotlin retains its original fd. Rust duplicates, never adopts it.
        session.tun = Some(vpn::Tunnel::start(fd, offline.policy.listen.socks5, offline.policy.listen.dns, &session.dir,
            synthetic != 0, offline.auth).map_err(|_| anyhow!("Cannot attach VPN packet adapter. Check the TUN descriptor and local mapping state."))?);
        Ok(String::new())
    })
    })
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_app_routeproxy_Native_reload(
    env: JNIEnv,
    _: JObject,
    text: JString,
) -> jstring {
    response(env, |env| {
        let text = string(env, &text)?;
        let offline = profile::validate(&text)?;
        runtime()?.block_on(async {
            let mut slot = SESSION.lock().await;
            let session = slot
                .as_mut()
                .ok_or_else(|| anyhow!("No routing session."))?;
            ensure!(
                session.endpoints == endpoints(&offline.policy),
                "Stop before changing listener addresses."
            );
            if let Some(tun) = &session.tun {
                ensure!(
                    tun.auth_matches(&offline.auth),
                    "Stop before changing VPN proxy authentication."
                );
            }
            let effective = profile::effective(&text, &session.resolver, session.tun.is_some())?;
            session
                .running
                .as_mut()
                .ok_or_else(|| anyhow!("Engine is offline; stop and restart."))?
                .reload(&effective)
                .await
                .map_err(|_| anyhow!("Reload rejected. The prior policy remains active."))?;
            session.text = text;
            Ok(String::new())
        })
    })
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_app_routeproxy_Native_networkChanged(
    env: JNIEnv,
    _: JObject,
    resolver: JString,
) -> jstring {
    response(env, |env| {
        let resolver = string(env, &resolver)?;
        runtime()?.block_on(async {
            let mut slot = SESSION.lock().await;
            let session = slot
                .as_mut()
                .ok_or_else(|| anyhow!("No routing session."))?;
            // Reset transports without tearing down TUN (which would return traffic to the OS).
            if let Some(tun) = &session.tun {
                tun.set_engine_ready(false).await;
            }
            if let Some(old) = session.running.take() {
                old.stop().await;
            }
            let effective = profile::effective(&session.text, &resolver, session.tun.is_some())?;
            session.running =
                Some(engine::start(&effective, &session.dir).await.map_err(|_| {
                    anyhow!("Network changed; engine could not reconnect. Retry or stop.")
                })?);
            session.resolver = resolver;
            if let Some(tun) = &session.tun {
                tun.set_engine_ready(true).await;
            }
            Ok(String::new())
        })
    })
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_app_routeproxy_Native_status(env: JNIEnv, _: JObject) -> jstring {
    response(env, |_| {
        runtime()?.block_on(async {
        let slot = SESSION.lock().await;
        let session = slot.as_ref().ok_or_else(|| anyhow!("Routing is stopped."))?;
        if let Some(tun) = &session.tun {
            ensure!(!tun.finished(), "VPN packet adapter stopped; traffic may be blocked. Stop to restore normal routing.");
        }
        let running = session.running.as_ref().ok_or_else(|| anyhow!("Proxy engine is unavailable. Retry or stop."))?;
        let mut status = session.endpoints.clone();
        status.push_str("\n\n");
        status.push_str(&running.stats());
        if let Some(tun) = &session.tun { status.push_str(&tun.summary()); }
        Ok(status)
    })
    })
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_app_routeproxy_Native_stop(env: JNIEnv, _: JObject) -> jstring {
    response(env, |_| {
        runtime()?.block_on(async {
            let mut slot = SESSION.lock().await;
            if let Some(mut session) = slot.take() {
                if let Some(tun) = session.tun.take() {
                    tun.stop().await;
                }
                if let Some(running) = session.running.take() {
                    running.stop().await;
                }
            }
            Ok(String::new())
        })
    })
}
