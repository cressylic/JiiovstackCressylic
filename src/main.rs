#![allow(dead_code)]

mod ext;
mod hal;
mod hbm;
mod service;
mod session;
mod touch;
mod types;

#[allow(clippy::all, dead_code, unused_imports, non_snake_case)]
pub mod aidl_gen {
    include!(concat!(env!("OUT_DIR"), "/aidl_gen.rs"));
}

use std::sync::Arc;
use log::{error, info};

fn main() {
    android_logger::init_once(
        android_logger::Config::default()
            .with_tag("cressylic_udfps")
            .with_max_level(log::LevelFilter::Info),
    );

    info!("Starting Cressylic Fingerprint AIDL HAL (X6885, icon={}px)", touch::FOD_ICON_SIZE_PX);

    let hal = match hal::CressylicHal::load() {
        Ok(h) => {
            info!("CressylicHal (Jiiov) loaded");
            Arc::new(h)
        }
        Err(e) => {
            error!("Failed to load CressylicHal: {}", e);
            return;
        }
    };

    let session_state = Arc::new(session::SessionState::new(hal.clone()));

    hbm::set_hbm(false);

    if let Err(e) = rsbinder::ProcessState::init_default() {
        error!("ProcessState::init_default failed: {:?}", e);
        return;
    }

    let service_name = "android.hardware.biometrics.fingerprint.IFingerprint/default";
    let binder = service::build_service(hal, session_state);
    if let Err(e) = rsbinder::hub::add_service(service_name, binder) {
        error!("add_service({}) failed: {:?}", service_name, e);
        return;
    }
    info!("Registered binder service: {}", service_name);

    rsbinder::ProcessState::start_thread_pool();
    if let Err(e) = rsbinder::ProcessState::join_thread_pool() {
        error!("ProcessState::join_thread_pool failed: {:?}", e);
    }
}
