use log::{debug, info, warn};
use std::fs::OpenOptions;
use std::io::Write;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};

const HBM_NODE: &str = "/sys/kernel/tran_display/lcm_hbm_state";
const DSI_HBM_NODE: &str = "/sys/devices/platform/soc/14013000.dsi/lcm_hbm_state";

static HBM_ACTIVE: AtomicBool = AtomicBool::new(false);
static HBM_ZERO_EINVAL: AtomicBool = AtomicBool::new(false);

fn write_path(path: &str, val: &str, log_err: bool) -> bool {
    if !Path::new(path).exists() {
        debug!("hbm: {} missing", path);
        return false;
    }
    match OpenOptions::new().write(true).open(path) {
        Ok(mut f) => {
            if let Err(e) = writeln!(f, "{}", val) {
                if log_err {
                    warn!("hbm: write {}='{}' failed: {}", path, val, e);
                }
                false
            } else {
                true
            }
        }
        Err(e) => {
            if log_err {
                warn!("hbm: open {} failed: {}", path, e);
            }
            false
        }
    }
}

fn write_off_candidates(log_err: bool) -> bool {
    let mut any_ok = false;
    for path in [HBM_NODE, DSI_HBM_NODE] {
        if !Path::new(path).exists() {
            continue;
        }
        let mut path_ok = false;
        for val in ["0x0", "0x00", "0"] {
            if write_path(path, val, false) {
                debug!("hbm: off {}='{}' ok", path, val);
                path_ok = true;
                break;
            }
        }
        if !path_ok && log_err {
            warn!("hbm: off failed on {}", path);
        }
        any_ok |= path_ok;
    }
    HBM_ZERO_EINVAL.store(!any_ok, Ordering::Release);
    any_ok
}

fn write_node(val: &str) -> bool {
    if val == "0" {
        let log_err = !HBM_ZERO_EINVAL.load(Ordering::Acquire);
        return write_off_candidates(log_err);
    }
    let ok = write_path(HBM_NODE, val, true);
    if ok {
        HBM_ZERO_EINVAL.store(false, Ordering::Release);
    }
    ok
}

pub fn set_hbm(enable: bool) {
    if enable {
        if HBM_ACTIVE.swap(true, Ordering::SeqCst) {
            return;
        }
        let ok = write_node("1");
        if !ok {
            HBM_ACTIVE.store(false, Ordering::SeqCst);
        }
        info!("hbm: ON ({}) -> ok={}", HBM_NODE, ok);
    } else {
        if !HBM_ACTIVE.swap(false, Ordering::SeqCst) {
            return;
        }
        let ok = write_node("0");
        info!("hbm: OFF ({}) -> ok={}", HBM_NODE, ok);
    }
}

pub fn force_reset() {
    HBM_ACTIVE.store(false, Ordering::SeqCst);
    HBM_ZERO_EINVAL.store(false, Ordering::Release);
    let mut ok = write_off_candidates(true);
    if !ok { ok = write_path(DSI_HBM_NODE, "0", true); }
    info!("hbm: force_reset -> ok={}", ok);
}
