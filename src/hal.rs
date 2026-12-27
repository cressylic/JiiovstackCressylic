use libloading::Library;
use log::{info, warn};
use std::ffi::c_void;

pub type CressylicNotifyCb = unsafe extern "C" fn(msg: *const CressylicNotifyMsg);

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct CressylicNotifyMsg {
    pub msg_type: i32,
    pub arg0: i32,
    pub arg1: i32,
    pub arg2: i64,
    pub data: *const c_void,
    pub data_len: usize,
}

pub struct CressylicHal {
    _anc_lib: Library,
    _ext_lib: Option<Library>,
    pub fp_dev: *mut c_void,
    pub init_device: unsafe extern "C" fn(*mut c_void) -> i32,
    pub deinit_device: unsafe extern "C" fn() -> i32,
    pub set_notify_cb: unsafe extern "C" fn(*mut c_void, Option<CressylicNotifyCb>),
    pub generate_challenge: Option<unsafe extern "C" fn(*mut c_void) -> i64>,
    pub revoke_challenge: Option<unsafe extern "C" fn(i64) -> i32>,
    pub set_active_group: unsafe extern "C" fn(i32, *const i8) -> i32,
    pub enroll: unsafe extern "C" fn(*const u8, i32, i32) -> i32,
    pub authenticate: unsafe extern "C" fn(u64, i32) -> i32,
    pub cancel: unsafe extern "C" fn() -> i32,
    pub enumerate: Option<unsafe extern "C" fn() -> i32>,
    pub remove: Option<unsafe extern "C" fn(i32, i32) -> i32>,
    pub get_authenticator_id: Option<unsafe extern "C" fn() -> u64>,
    pub invalidate_authenticator_id: Option<unsafe extern "C" fn() -> i32>,
    pub reset_lockout: Option<unsafe extern "C" fn(*const u8) -> i32>,
    pub on_pointer_down: Option<unsafe extern "C" fn(i32, i32, i32, f32, f32) -> i32>,
    pub on_pointer_up: Option<unsafe extern "C" fn(i32) -> i32>,
    pub on_ui_ready: Option<unsafe extern "C" fn() -> i32>,
    pub enable_detect_hbm_event: Option<unsafe extern "C" fn(i32) -> i32>,
    pub enable_detect_touch_event: Option<unsafe extern "C" fn(i32) -> i32>,
}

pub type JiiovHal = CressylicHal;

impl CressylicHal {
    pub fn load() -> Result<Self, String> {
        let anc_lib = unsafe { Library::new("/vendor/lib64/anc.hal.so") }
            .map_err(|e| format!("dlopen anc.hal.so failed: {e}"))?;

        let ext_lib = match unsafe { Library::new("/vendor/lib64/libanc_extension_service.so") } {
            Ok(lib) => {
                info!("cressylic_hal: dlopen libanc_extension_service.so ok");
                Some(lib)
            }
            Err(e) => {
                warn!("cressylic_hal: dlopen libanc_extension_service.so failed: {e}");
                None
            }
        };

        unsafe {
            let init_device = *anc_lib
                .get::<unsafe extern "C" fn(*mut c_void) -> i32>(b"InitFingerprintDevice\0")
                .map_err(|e| format!("dlsym InitFingerprintDevice: {e}"))?;
            let deinit_device = *anc_lib
                .get::<unsafe extern "C" fn() -> i32>(b"DeinitFingerprintDevice\0")
                .map_err(|e| format!("dlsym DeinitFingerprintDevice: {e}"))?;
            let set_notify_cb = *anc_lib
                .get::<unsafe extern "C" fn(*mut c_void, Option<CressylicNotifyCb>)>(
                    b"AncSetNotifyCallback\0",
                )
                .map_err(|e| format!("dlsym AncSetNotifyCallback: {e}"))?;
            let get_fp_dev = anc_lib
                .get::<unsafe extern "C" fn() -> *mut c_void>(b"GetFingerprintDevice\0")
                .ok()
                .map(|s| *s);
            let mut fp_dev = get_fp_dev
                .map(|f| f())
                .unwrap_or(std::ptr::null_mut());
            info!("cressylic_hal: GetFingerprintDevice (pre-init) -> {:p}", fp_dev);
            let set_active_group = *anc_lib
                .get::<unsafe extern "C" fn(i32, *const i8) -> i32>(b"AncSetActiveGroup\0")
                .map_err(|e| format!("dlsym AncSetActiveGroup: {e}"))?;
            let enroll = *anc_lib
                .get::<unsafe extern "C" fn(*const u8, i32, i32) -> i32>(b"AncEnroll\0")
                .map_err(|e| format!("dlsym AncEnroll: {e}"))?;
            let authenticate = *anc_lib
                .get::<unsafe extern "C" fn(u64, i32) -> i32>(b"AncAuthenticate\0")
                .map_err(|e| format!("dlsym AncAuthenticate: {e}"))?;
            let cancel = *anc_lib
                .get::<unsafe extern "C" fn() -> i32>(b"AncCancel\0")
                .map_err(|e| format!("dlsym AncCancel: {e}"))?;

            let generate_challenge = anc_lib.get(b"AncGenerateChallenge\0").ok().map(|s| *s);
            let revoke_challenge = anc_lib.get(b"AncRevokeChallenge\0").ok().map(|s| *s);
            let enumerate = anc_lib.get(b"AncEnumerate\0").ok().map(|s| *s);
            let remove = anc_lib.get(b"AncRemove\0").ok().map(|s| *s);
            let get_authenticator_id = anc_lib.get(b"AncGetAuthenticatorId\0").ok().map(|s| *s);
            let invalidate_authenticator_id =
                anc_lib.get(b"AncInvalidateAuthenticatorId\0").ok().map(|s| *s);
            let reset_lockout = anc_lib.get(b"AncResetLockout\0").ok().map(|s| *s);
            let on_pointer_down = anc_lib.get(b"AncOnPointerDown\0").ok().map(|s| *s);
            let on_pointer_up = anc_lib.get(b"AncOnPointerUp\0").ok().map(|s| *s);
            let on_ui_ready = anc_lib.get(b"AncOnUiReady\0").ok().map(|s| *s);
            let enable_detect_hbm_event =
                anc_lib.get(b"AncEnableDetectHbmEvent\0").ok().map(|s| *s);
            let enable_detect_touch_event =
                anc_lib.get(b"AncEnableDetectTouchEvent\0").ok().map(|s| *s);

            let skip_init = std::process::Command::new("getprop")
                .arg("persist.vendor.cressylic.fp.skip_init")
                .output()
                .ok()
                .map(|o| String::from_utf8_lossy(&o.stdout).trim() == "1")
                .unwrap_or(false);

            if skip_init {
                warn!("cressylic_hal: skipping InitFingerprintDevice (persist.vendor.cressylic.fp.skip_init=1)");
            } else {
                let rc = (init_device)(fp_dev);
                if rc != 0 {
                    warn!("cressylic_hal: InitFingerprintDevice returned {rc}");
                } else {
                    info!("cressylic_hal: InitFingerprintDevice ok (0)");
                }
                if let Some(f) = get_fp_dev {
                    let post_dev = f();
                    info!(
                        "cressylic_hal: GetFingerprintDevice (post-init) -> {:p} (pre={:p})",
                        post_dev, fp_dev
                    );
                    if !post_dev.is_null() {
                        fp_dev = post_dev;
                    }
                }
            }

            if let Some(ref lib) = ext_lib {
                match lib.get::<unsafe extern "C" fn() -> i32>(b"AncRegisterExtensionService\0") {
                    Ok(reg) => {
                        let rc = reg();
                        info!("cressylic_hal: AncRegisterExtensionService() -> {rc}");
                    }
                    Err(e) => warn!("cressylic_hal: dlsym AncRegisterExtensionService failed: {e}"),
                }
            }

            Ok(Self {
                _anc_lib: anc_lib,
                _ext_lib: ext_lib,
                fp_dev,
                init_device,
                deinit_device,
                set_notify_cb,
                generate_challenge,
                revoke_challenge,
                set_active_group,
                enroll,
                authenticate,
                cancel,
                enumerate,
                remove,
                get_authenticator_id,
                invalidate_authenticator_id,
                reset_lockout,
                on_pointer_down,
                on_pointer_up,
                on_ui_ready,
                enable_detect_hbm_event,
                enable_detect_touch_event,
            })
        }
    }

    pub fn release_hbm(&self) {
        crate::hbm::force_reset();
    }
}

unsafe impl Send for CressylicHal {}
unsafe impl Sync for CressylicHal {}

impl CressylicHal {
    pub fn has_jiiov_hmi() -> bool {
        unsafe {
            match Library::new("/vendor/lib64/hw/jiiov.fingerprint.default.so")
                .or_else(|_| Library::new("/vendor/lib64/jiiov.fingerprint.default.so"))
            {
                Ok(lib) => lib.get::<*mut c_void>(b"HMI\0").is_ok(),
                Err(_) => false,
            }
        }
    }
}
