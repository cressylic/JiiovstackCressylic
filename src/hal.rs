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
    pub set_notify_cb: unsafe extern "C" fn(*mut c_void, *mut c_void),
    pub set_extension_cb: Option<unsafe extern "C" fn(*mut c_void) -> i32>,
    pub generate_challenge: Option<unsafe extern "C" fn(*mut c_void) -> i64>,
    pub revoke_challenge: Option<unsafe extern "C" fn(i64) -> i32>,
    pub set_active_group: unsafe extern "C" fn(*mut c_void, i32, *const i8) -> i32,
    pub enroll: unsafe extern "C" fn(*mut c_void, *const u8, i32, i32) -> i32,
    pub authenticate: unsafe extern "C" fn(*mut c_void, u64, i32) -> i32,
    pub cancel: unsafe extern "C" fn(*mut c_void) -> i32,
    pub enumerate: Option<unsafe extern "C" fn(*mut c_void) -> i32>,
    pub remove: Option<unsafe extern "C" fn(*mut c_void, i32, i32) -> i32>,
    pub get_authenticator_id: Option<unsafe extern "C" fn(*mut c_void) -> u64>,
    pub invalidate_authenticator_id: Option<unsafe extern "C" fn(*mut c_void) -> i32>,
    pub reset_lockout: Option<unsafe extern "C" fn(*mut c_void, *const u8) -> i32>,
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
            let set_extension_cb = ext_lib.as_ref().and_then(|l| {
                unsafe { l.get::<unsafe extern "C" fn(*mut c_void) -> i32>(b"AncSetExtensionCallback\0").ok().map(|s| *s) }
            });
            let set_notify_cb = *anc_lib
                .get::<unsafe extern "C" fn(*mut c_void, *mut c_void)>(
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
            if let Ok(mgr_sym) = anc_lib.get::<*const c_void>(b"g_fp_manager\0") {
                info!("cressylic_hal: g_fp_manager (pre-init) -> {:p}", *mgr_sym);
            }
            let set_active_group = *anc_lib
                .get::<unsafe extern "C" fn(*mut c_void, i32, *const i8) -> i32>(b"AncSetActiveGroup\0")
                .map_err(|e| format!("dlsym AncSetActiveGroup: {e}"))?;
            let enroll = *anc_lib
                .get::<unsafe extern "C" fn(*mut c_void, *const u8, i32, i32) -> i32>(b"AncEnroll\0")
                .map_err(|e| format!("dlsym AncEnroll: {e}"))?;
            let authenticate = *anc_lib
                .get::<unsafe extern "C" fn(*mut c_void, u64, i32) -> i32>(b"AncAuthenticate\0")
                .map_err(|e| format!("dlsym AncAuthenticate: {e}"))?;
            let cancel = *anc_lib
                .get::<unsafe extern "C" fn(*mut c_void) -> i32>(b"AncCancel\0")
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
                unsafe {
                    let cb_ptr = std::ptr::addr_of_mut!(ANC_NOTIFY_OBJ) as *mut c_void;
                    let vt_ptr = std::ptr::addr_of!(ANC_NOTIFY_VTABLE) as *const c_void;
                    info!(
                        "cressylic_hal: pre-init AncSetNotifyCallback dev={:p} obj={:p} vtable={:p}",
                        fp_dev, cb_ptr, vt_ptr
                    );
                    (set_notify_cb)(fp_dev, cb_ptr);
                }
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
                set_extension_cb,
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

#[repr(C)]
pub struct AncNotifyVtable {
    pub on_challenge_generated: unsafe extern "C" fn(*mut c_void, u64),
    pub on_challenge_revoked: unsafe extern "C" fn(*mut c_void, u64),
    pub on_enrolled: unsafe extern "C" fn(*mut c_void, i32, i32),
    pub on_authenticated: unsafe extern "C" fn(*mut c_void, i32, *const c_void),
    pub on_error: unsafe extern "C" fn(*mut c_void, i32, i32),
    pub on_acquired: unsafe extern "C" fn(*mut c_void, i32, i32),
    pub on_removed: unsafe extern "C" fn(*mut c_void, *const i32, usize),
    pub on_enumerate: unsafe extern "C" fn(*mut c_void, *const i32, usize),
    pub on_lockout_timed: unsafe extern "C" fn(*mut c_void, i64),
    pub on_lockout_permanent: unsafe extern "C" fn(*mut c_void),
    pub on_lockout_cleared: unsafe extern "C" fn(*mut c_void),
    pub on_interaction_detected: unsafe extern "C" fn(*mut c_void),
    pub on_authenticator_id_retrieved: unsafe extern "C" fn(*mut c_void, i64),
    pub on_authenticator_id_invalidated: unsafe extern "C" fn(*mut c_void, i64),
    pub on_reserved_1: unsafe extern "C" fn(*mut c_void),
    pub on_reserved_2: unsafe extern "C" fn(*mut c_void),
}

#[repr(C)]
pub struct AncNotifyObject {
    pub vtable: *const AncNotifyVtable,
}

unsafe impl Sync for AncNotifyVtable {}
unsafe impl Sync for AncNotifyObject {}

unsafe extern "C" fn stub_challenge_generated(_this: *mut c_void, ch: u64) {
    info!("anc_notify: on_challenge_generated ch={ch} ({ch:#x})");
    crate::service::notify_challenge_generated(ch);
}
unsafe extern "C" fn stub_challenge_revoked(_this: *mut c_void, ch: u64) {
    info!("anc_notify: on_challenge_revoked ch={ch} ({ch:#x})");
}
unsafe extern "C" fn stub_enrolled(_this: *mut c_void, fid: i32, rem: i32) {
    info!("anc_notify: on_enrolled fid={fid} rem={rem}");
    crate::service::notify_enrolled(fid, rem);
}
unsafe extern "C" fn stub_authenticated(_this: *mut c_void, fid: i32, _hat: *const c_void) {
    info!("anc_notify: on_authenticated fid={fid}");
}
unsafe extern "C" fn stub_error(_this: *mut c_void, err: i32, vendor: i32) {
    warn!("anc_notify: on_error err={err} vendor={vendor}");
    crate::service::notify_error(err, vendor);
}
unsafe extern "C" fn stub_acquired(_this: *mut c_void, info_val: i32, vendor: i32) {
    info!("anc_notify: on_acquired info={info_val} vendor={vendor}");
    crate::service::notify_acquired(info_val, vendor);
}
unsafe extern "C" fn stub_removed(_this: *mut c_void, _fids: *const i32, count: usize) {
    info!("anc_notify: on_removed count={count}");
}
unsafe extern "C" fn stub_enumerate(_this: *mut c_void, _fids: *const i32, count: usize) {
    info!("anc_notify: on_enumerate count={count}");
}
unsafe extern "C" fn stub_lockout_timed(_this: *mut c_void, dur: i64) {
    info!("anc_notify: on_lockout_timed dur={dur}");
}
unsafe extern "C" fn stub_void(_this: *mut c_void) {
    info!("anc_notify: void callback");
}
unsafe extern "C" fn stub_i64(_this: *mut c_void, val: i64) {
    info!("anc_notify: i64 callback val={val}");
}

pub static ANC_NOTIFY_VTABLE: AncNotifyVtable = AncNotifyVtable {
    on_challenge_generated: stub_challenge_generated,
    on_challenge_revoked: stub_challenge_revoked,
    on_enrolled: stub_enrolled,
    on_authenticated: stub_authenticated,
    on_error: stub_error,
    on_acquired: stub_acquired,
    on_removed: stub_removed,
    on_enumerate: stub_enumerate,
    on_lockout_timed: stub_lockout_timed,
    on_lockout_permanent: stub_void,
    on_lockout_cleared: stub_void,
    on_interaction_detected: stub_void,
    on_authenticator_id_retrieved: stub_i64,
    on_authenticator_id_invalidated: stub_i64,
    on_reserved_1: stub_void,
    on_reserved_2: stub_void,
};

pub static mut ANC_NOTIFY_OBJ: AncNotifyObject = AncNotifyObject {
    vtable: &ANC_NOTIFY_VTABLE,
};
