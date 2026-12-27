#![allow(dead_code)]

use std::ffi::c_char;
use libloading::{Library, Symbol};
use log::{info, warn};
use crate::types::HardwareAuthToken;

#[repr(C)]
pub struct SilfpNotifyMsg {
    pub msg_type: i32,
    pub _pad0: i32,
    pub arg0: i32,
    pub arg1: i32,
    pub arg2: i32,
    pub arg3: i32,
    pub arg4: i32,
    pub arg5: i32,
}

pub type NotifyCallback = unsafe extern "C" fn(msg: *const SilfpNotifyMsg);

pub struct SileadHal {
    _lib: Library,
    _sl_lib: Option<Library>,
    pub init: unsafe extern "C" fn() -> i32,
    pub cust_init: Option<unsafe extern "C" fn() -> i32>,
    pub deinit: unsafe extern "C" fn() -> i32,
    pub set_notify: unsafe extern "C" fn(Option<NotifyCallback>) -> i32,
    pub set_active_group: unsafe extern "C" fn(i32, *const c_char) -> i32,
    pub cancel: unsafe extern "C" fn() -> i32,
    pub gen_challenge: unsafe extern "C" fn() -> u64,
    pub revoke_challenge: unsafe extern "C" fn(u64) -> i32,
    pub enroll: unsafe extern "C" fn(*const HardwareAuthToken, u32, u32) -> i32,
    pub authenticate: unsafe extern "C" fn(u64, u32) -> i32,
    pub enumerate: unsafe extern "C" fn() -> i32,
    pub remove: unsafe extern "C" fn(u32, u32) -> i32, // Stock typo: aldi_hal_remove
    pub get_auth_id: unsafe extern "C" fn() -> u64,
    pub invalid_auth_id: unsafe extern "C" fn() -> i32,
    pub get_sensor_type: unsafe extern "C" fn() -> i32,
    pub on_pointer_down: Option<unsafe extern "C" fn() -> i32>,
    pub on_pointer_up: Option<unsafe extern "C" fn() -> i32>,
    pub on_ui_ready: Option<unsafe extern "C" fn() -> i32>,
    pub cust_notify_ui_ready: Option<unsafe extern "C" fn()>,
    pub cust_set_hbm_mode: Option<unsafe extern "C" fn(i32) -> i32>,
    pub cust_restore_hbm: Option<unsafe extern "C" fn() -> i32>,
}

impl SileadHal {
    pub unsafe fn load() -> Result<Self, String> {
        let lib = Library::new("/odm/lib64/hw/fingerprint.silead.default.so")
            .or_else(|_| Library::new("fingerprint.silead.default.so"))
            .map_err(|e| format!("dlopen fingerprint.silead.default.so failed: {}", e))?;

        let get = |name: &[u8]| -> Result<Symbol<*const ()>, String> {
            lib.get(name).map_err(|e| {
                format!("Missing symbol {}: {}", String::from_utf8_lossy(name), e)
            })
        };

        let init: unsafe extern "C" fn() -> i32 = std::mem::transmute(*get(b"silfp_finger_init\0")?);
        let cust_init = lib.get::<unsafe extern "C" fn() -> i32>(b"silfp_finger_cust_init\0").ok().map(|s| *s);
        let deinit = std::mem::transmute(*get(b"silfp_finger_deinit\0")?);
        let set_notify = std::mem::transmute(*get(b"silfp_finger_set_notify_callback\0")?);
        let set_active_group = std::mem::transmute(*get(b"silfp_finger_set_active_group\0")?);
        let cancel = std::mem::transmute(*get(b"silfp_finger_cancel\0")?);
        let gen_challenge = std::mem::transmute(*get(b"aidl_hal_generate_challenge\0")?);
        let revoke_challenge = std::mem::transmute(*get(b"aidl_hal_revoke_challenge\0")?);
        let enroll = std::mem::transmute(*get(b"aidl_hal_enroll\0")?);
        let authenticate = std::mem::transmute(*get(b"aidl_hal_authenticate\0")?);
        let enumerate = std::mem::transmute(*get(b"aidl_hal_enumerate\0")?);
        let remove = std::mem::transmute(*get(b"aldi_hal_remove\0")?);
        let get_auth_id = std::mem::transmute(*get(b"aidl_hal_get_auth_id\0")?);
        let invalid_auth_id = std::mem::transmute(*get(b"aidl_hal_invalid_auth_id_mtk\0")?);
        let get_sensor_type: unsafe extern "C" fn() -> i32 =
            std::mem::transmute(*get(b"aidl_hal_get_sensor_type\0")?);

        let on_pointer_down = lib
            .get::<unsafe extern "C" fn() -> i32>(b"aidl_hal_on_pointer_down\0")
            .ok()
            .map(|s| *s);
        let on_pointer_up = lib
            .get::<unsafe extern "C" fn() -> i32>(b"aidl_hal_on_pointer_up\0")
            .ok()
            .map(|s| *s);

        let init_ret = init();
        if init_ret != 0 {
            warn!("silfp_finger_init returned {}", init_ret);
        } else {
            info!("silfp_finger_init ok (0)");
        }

        let sensor_type = get_sensor_type();
        info!("aidl_hal_get_sensor_type -> {}", sensor_type);

        let on_ui_ready = lib
            .get::<unsafe extern "C" fn() -> i32>(b"aidl_hal_on_ui_ready\0")
            .ok()
            .map(|s| *s);
        let (sl_lib, cust_notify_ui_ready, cust_set_hbm_mode, cust_restore_hbm) = match Library::new("/vendor/lib64/libsl_fp_impl.so") {
            Ok(sl) => {
                let sym = unsafe {
                    sl.get::<unsafe extern "C" fn()>(b"silfp_cust_notify_ui_ready\0")
                        .ok()
                        .map(|s| *s)
                };
                let set_hbm = unsafe {
                    sl.get::<unsafe extern "C" fn(i32) -> i32>(b"silfp_cust_set_hbm_mode\0")
                        .ok()
                        .map(|s| *s)
                };
                let restore_hbm = unsafe {
                    sl.get::<unsafe extern "C" fn() -> i32>(b"silfp_cust_restore_hbm\0")
                        .ok()
                        .map(|s| *s)
                };
                log::info!(
                    "hal: libsl_fp_impl.so ui_ready={} set_hbm={} restore_hbm={}",
                    sym.is_some(), set_hbm.is_some(), restore_hbm.is_some()
                );
                (Some(sl), sym, set_hbm, restore_hbm)
            }
            Err(_) => (None, None, None, None),
        };

        Ok(Self {
            _lib: lib,
            _sl_lib: sl_lib,
            init,
            cust_init,
            deinit,
            set_notify,
            set_active_group,
            cancel,
            gen_challenge,
            revoke_challenge,
            enroll,
            authenticate,
            enumerate,
            remove,
            get_auth_id,
            invalid_auth_id,
            get_sensor_type,
            on_pointer_down,
            on_pointer_up,
            on_ui_ready,
            cust_notify_ui_ready,
            cust_set_hbm_mode,
            cust_restore_hbm,
        })
    }
}
