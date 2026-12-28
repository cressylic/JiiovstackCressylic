fn release_hbm_now(hal: &crate::hal::CressylicHal) {
    hal.release_hbm();
    if let Some(hbm_fn) = hal.enable_detect_hbm_event {
        let rc = unsafe { hbm_fn(0) };
        info!("release_hbm_now: AncEnableDetectHbmEvent(0) -> {}", rc);
    }
    crate::hbm::force_reset();
}

use std::ffi::{c_void, CString};
use std::sync::{mpsc, Arc, Mutex, OnceLock};
use log::{info, warn};
use rsbinder::{Interface, Status, Strong};

use crate::aidl_gen::android::hardware::biometrics::common::ICancellationSignal::{
    BnCancellationSignal, ICancellationSignal,
};
use crate::aidl_gen::android::hardware::biometrics::common::OperationContext::OperationContext;
use crate::aidl_gen::android::hardware::biometrics::common::SensorStrength::SensorStrength;
use crate::aidl_gen::android::hardware::biometrics::fingerprint::AcquiredInfo::AcquiredInfo;
use crate::aidl_gen::android::hardware::biometrics::fingerprint::Error::Error as AidlError;
use crate::aidl_gen::android::hardware::biometrics::fingerprint::FingerprintSensorType::FingerprintSensorType;
use crate::aidl_gen::android::hardware::biometrics::fingerprint::IFingerprint::{
    BnFingerprint, IFingerprint,
};
use crate::aidl_gen::android::hardware::biometrics::fingerprint::ISession::{
    BnSession, ISession,
};
use crate::aidl_gen::android::hardware::biometrics::fingerprint::ISessionCallback::ISessionCallback;
use crate::aidl_gen::android::hardware::biometrics::fingerprint::PointerContext::PointerContext;
use crate::aidl_gen::android::hardware::biometrics::fingerprint::SensorLocation::SensorLocation;
use crate::aidl_gen::android::hardware::biometrics::fingerprint::SensorProps::SensorProps;
use crate::aidl_gen::android::hardware::keymaster::HardwareAuthToken::HardwareAuthToken as AidlAuthToken;

use crate::hal::CressylicHal;
use crate::session::SessionState;
use crate::touch::{FOD_CENTER_X_PX, FOD_CENTER_Y_PX, FOD_RADIUS_PX};
use crate::types::{HardwareAuthToken, SessionMode};

type BinderResult<T> = std::result::Result<T, Status>;

static ENROLL_COMPLETED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
static LAST_SYNTH_FID: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(0);
static ACTIVE_HAL: std::sync::OnceLock<Arc<crate::hal::CressylicHal>> = std::sync::OnceLock::new();
static ACTIVE_STATE: OnceLock<Arc<SessionState>> = OnceLock::new();
static ACTIVE_CALLBACK: OnceLock<Mutex<Option<Strong<dyn ISessionCallback>>>> = OnceLock::new();

fn clone_active_callback() -> Option<Strong<dyn ISessionCallback>> {
    let slot = ACTIVE_CALLBACK.get()?;
    let guard = slot.lock().ok()?;
    guard.as_ref().cloned()
}

fn clone_session_callback(cb_lock: &Mutex<Option<Strong<dyn ISessionCallback>>>) -> Option<Strong<dyn ISessionCallback>> {
    let guard = cb_lock.lock().ok()?;
    guard.as_ref().cloned()
}


enum NotifyEvent {
    Error(i8, i32),
    Acquired(i8, i32),
    EnrollProgress(i32, i32),
    Removed(i32),
    AuthSucceeded(i32, AidlAuthToken),
    AuthFailed,
}

static NOTIFY_TX: OnceLock<mpsc::Sender<NotifyEvent>> = OnceLock::new();

static AUTH_DONE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

fn release_active_hbm() {
    if let Some(hal) = ACTIVE_HAL.get() {
        release_hbm_now(hal.as_ref());
    }
}

fn ensure_notify_worker() -> &'static mpsc::Sender<NotifyEvent> {
    NOTIFY_TX.get_or_init(|| {
        let (tx, rx) = mpsc::channel::<NotifyEvent>();
        std::thread::Builder::new()
            .name("cressylic_cb_worker".into())
            .spawn(move || {
                while let Ok(ev) = rx.recv() {
                    let Some(cb) = clone_active_callback() else {
                        continue;
                    };
                    match ev {
                        NotifyEvent::Error(code, vendor) => {
                            let _ = cb.onError(AidlError(code), vendor);
                            release_active_hbm();
                        }
                        NotifyEvent::Acquired(info_code, vendor) => {
                            let _ = cb.onAcquired(AcquiredInfo(info_code), vendor);
                        }
                        NotifyEvent::EnrollProgress(fid, rem) => {
                            if rem == 0 {
                                ENROLL_COMPLETED.store(true, std::sync::atomic::Ordering::SeqCst);
                                AUTH_DONE.store(true, std::sync::atomic::Ordering::SeqCst);
                            }
                            let _ = cb.onEnrollmentProgress(fid, rem);
                            if rem == 0 {
                                release_active_hbm();
                            }
                        }
                        NotifyEvent::Removed(fid) => {
                            let _ = cb.onEnrollmentsRemoved(&[fid]);
                        }
                        NotifyEvent::AuthSucceeded(fid, hat) => {
                            AUTH_DONE.store(true, std::sync::atomic::Ordering::SeqCst);
                            let _ = cb.onAuthenticationSucceeded(fid, &hat);
                            release_active_hbm();
                        }
                        NotifyEvent::AuthFailed => {
                            let _ = cb.onAuthenticationFailed();
                            release_active_hbm();
                        }
                    }
                }
            })
            .expect("spawn cressylic_cb_worker");
        tx
    })
}

unsafe extern "C" fn cressylic_notify_cb(msg: *const crate::hal::CressylicNotifyMsg) {
    let addr = msg as usize;
    if addr < 0x10000 || (addr % std::mem::align_of::<i32>()) != 0 {
        warn!("cressylic_notify_cb: bad msg ptr={:#x}", addr);
        return;
    }
    let msg_type = unsafe { std::ptr::read_volatile(std::ptr::addr_of!((*msg).msg_type)) };
    let w0 = unsafe { std::ptr::read_volatile(std::ptr::addr_of!((*msg).arg0)) };
    let w1 = unsafe { std::ptr::read_volatile(std::ptr::addr_of!((*msg).arg1)) };
    let w2 = unsafe { std::ptr::read_volatile(std::ptr::addr_of!((*msg).arg2)) };
    let data = msg as *const c_void;
    let w3: i64 = 0;
    let w4: i64 = 0;
    let w5: i64 = 0;
    info!("cressylic_notify_cb: msg_type={} ({:#x}), w0={} ({:#x}), w1={} ({:#x}), w2={}, w3={}, w4={}, w5={}, ptr={:#x}", msg_type, msg_type, w0, w0, w1, w1, w2, w3, w4, w5, addr);

    let tx = ensure_notify_worker();
    match msg_type {
        1 => {
            if w0 >= 1000 {
                let vcode = w0 - 1000;
                info!("cressylic_notify_cb: acquired vendor w0={} (vcode={})", w0, vcode);
                let _ = tx.send(NotifyEvent::Acquired(6, vcode)); // 6 = ACQUIRED_VENDOR
            } else {
                if !ENROLL_COMPLETED.load(std::sync::atomic::Ordering::SeqCst) {
                    let _ = tx.send(NotifyEvent::Acquired(w0 as i8, w1));
                }
            }
        }
        2 => {
            if let Some(state) = ACTIVE_STATE.get() {
                if !state.handle_acquired(w0, w1) {
                    return;
                }
            }
            let _ = tx.send(NotifyEvent::Acquired(w0 as i8, w1));
        }
        3 => {
            let fid = w0;
            let rem = w2;
            if fid <= 0 {
                if !ENROLL_COMPLETED.load(std::sync::atomic::Ordering::SeqCst)
                    && w2 == 0
                    && (1..=30).contains(&w1)
                {
                    let mut synth_fid = LAST_SYNTH_FID.load(std::sync::atomic::Ordering::SeqCst);
                    if synth_fid <= 0 {
                        synth_fid = std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .map(|d| (d.as_secs() as i32).abs().max(1))
                            .unwrap_or(1);
                        LAST_SYNTH_FID.store(synth_fid, std::sync::atomic::Ordering::SeqCst);
                    }
                    warn!(
                        "cressylic_notify_cb: msg_type=3 w0=0 -> synthetic progress fid={} rem={}",
                        synth_fid, w1
                    );
                    let _ = tx.send(NotifyEvent::EnrollProgress(synth_fid, w1));
                    return;
                }
                if !ENROLL_COMPLETED.load(std::sync::atomic::Ordering::SeqCst)
                    && w1 == 0
                    && w2 == 0
                {
                    let synth_fid = LAST_SYNTH_FID.load(std::sync::atomic::Ordering::SeqCst).max(1);
                    ENROLL_COMPLETED.store(true, std::sync::atomic::Ordering::SeqCst);
                    if let Some(state) = ACTIVE_STATE.get() {
                        state.finish_operation();
                    }
                    warn!(
                        "cressylic_notify_cb: msg_type=3 w0=0 w1=0 -> finish fid={} rem=0",
                        synth_fid
                    );
                    let _ = tx.send(NotifyEvent::EnrollProgress(synth_fid, 0));
                    return;
                }
                warn!(
                    "cressylic_notify_cb: msg_type=3 non-progress w0={} w1={} w2={}",
                    w0, w1, w2
                );
                if !ENROLL_COMPLETED.load(std::sync::atomic::Ordering::SeqCst) {
                    let _ = tx.send(NotifyEvent::Acquired(6, w1));
                }
                return;
            }
            LAST_SYNTH_FID.store(fid, std::sync::atomic::Ordering::SeqCst);
            if rem == 0 {
                if ENROLL_COMPLETED.swap(true, std::sync::atomic::Ordering::SeqCst) {
                    return;
                }
                if let Some(state) = ACTIVE_STATE.get() {
                    state.finish_operation();
                }
            }
            let _ = tx.send(NotifyEvent::EnrollProgress(fid as i32, rem as i32));
        }
        4 => {
            let fid = w0;
            let _ = tx.send(NotifyEvent::Removed(fid));
        }
        5 => {
            let fid = if w0 != 0 { w0 } else { w2 as i32 };
            let gid = 0i32;
            if let Some(state) = ACTIVE_STATE.get() {
                state.finish_auth();
                if fid != 0 {
                    let base = data as *const u8;
                    let payload_69 = std::slice::from_raw_parts(base.add(0x0c), 69);
                    let hat = state.build_auth_hat_from_cressylic_payload(gid, payload_69);
                    let _ = tx.send(NotifyEvent::AuthSucceeded(fid, hat));
                } else {
                    let _ = tx.send(NotifyEvent::AuthFailed);
                }
            }
        }
        7 => {
            let ch = ((w1 as u32 as u64) << 32) | (w0 as u32 as u64);
            info!("cressylic_notify_cb: challenge notice w0={}, w1={}, w2={}, ch={}", w0, w1, w2, ch);
            if let Some(slot) = ACTIVE_CALLBACK.get() {
                if let Ok(guard) = slot.lock() {
                    if let Some(ref cb) = *guard {
                        let _ = cb.onChallengeGenerated(ch as i64);
                    }
                }
            }
        }
        -1 => {
            warn!("cressylic_notify_cb: status/err -1 w0={}, w1={}, w2={}", w0, w1, w2);
        }
        _ => {
            warn!("cressylic_notify_cb: unhandled msg_type={}", msg_type);
        }
    }
}

pub struct CressylicCancellationSignal {
    state: Arc<SessionState>,
}

impl Interface for CressylicCancellationSignal {}

impl ICancellationSignal for CressylicCancellationSignal {
    fn cancel(&self) -> BinderResult<()> {
        if let Some(h) = ACTIVE_HAL.get() {
            release_hbm_now(h);
        } else {
            crate::hbm::force_reset();
        }
        let rc = self.state.cancel();
        if rc != 0 {
            warn!("cancellation signal: hal cancel returned {}", rc);
        }
        if let Some(slot) = ACTIVE_CALLBACK.get() {
            if let Ok(guard) = slot.lock() {
                if let Some(cb) = guard.as_ref() {
                    let _ = cb.onError(AidlError(5), 0);
                }
            }
        }
        Ok(())
    }
}

pub struct CressylicFingerprint {
    hal: Arc<CressylicHal>,
    session_state: Arc<SessionState>,
}

impl CressylicFingerprint {
    pub fn new(hal: Arc<CressylicHal>, session_state: Arc<SessionState>) -> Self {
        let _ = ACTIVE_STATE.set(session_state.clone());
        let _ = ACTIVE_HAL.set(hal.clone());
        let _ = ACTIVE_CALLBACK.set(Mutex::new(None));
        let skip_notify = std::process::Command::new("getprop")
            .arg("persist.vendor.cressylic.fp.skip_notify")
            .output()
            .ok()
            .map(|o| String::from_utf8_lossy(&o.stdout).trim() == "1")
            .unwrap_or(false);
        let force_notify = std::process::Command::new("getprop")
            .arg("persist.vendor.cressylic.fp.force_anc_notify")
            .output()
            .ok()
            .map(|o| String::from_utf8_lossy(&o.stdout).trim() == "1")
            .unwrap_or(false);
        if skip_notify || !force_notify || hal.fp_dev.is_null() {
            log::warn!(
                "cressylic_service: skipping AncSetNotifyCallback (skip_notify={}, fp_dev={:p})",
                skip_notify,
                hal.fp_dev
            );
        } else {
            unsafe {
                (hal.set_notify_cb)(hal.fp_dev, std::ptr::addr_of!(crate::hal::ANC_NOTIFY_OBJ) as *mut std::ffi::c_void);
            }
            info!("AncSetNotifyCallback called with fp_dev={:p}", hal.fp_dev);
        }
        Self { hal, session_state }
    }
}

impl Interface for CressylicFingerprint {}

impl IFingerprint for CressylicFingerprint {
    fn getSensorProps(&self) -> BinderResult<Vec<SensorProps>> {
        let mut loc = SensorLocation::default();
        loc.sensorLocationX = FOD_CENTER_X_PX;
        loc.sensorLocationY = FOD_CENTER_Y_PX;
        loc.sensorRadius = FOD_RADIUS_PX;

        let mut props = SensorProps::default();
        props.commonProps.sensorId = 5;
        props.commonProps.sensorStrength = SensorStrength::STRONG;
        props.commonProps.maxEnrollmentsPerUser = 5;
        props.sensorType = FingerprintSensorType(crate::types::FP_SENSOR_TYPE_UNDER_DISPLAY_OPTICAL as i8);
        props.sensorLocations = vec![loc];
        props.supportsNavigationGestures = false;
        props.supportsDetectInteraction = true;
        props.halControlsIllumination = false;

        info!(
            "getSensorProps: id=5 type=UDFPS_OPTICAL ({},{}) r={}",
            FOD_CENTER_X_PX, FOD_CENTER_Y_PX, FOD_RADIUS_PX
        );
        Ok(vec![props])
    }

    fn createSession(
        &self,
        sensor_id: i32,
        user_id: i32,
        cb: &Strong<dyn ISessionCallback>,
    ) -> BinderResult<Strong<dyn ISession>> {
        info!("createSession: sensor_id={}, user_id={}", sensor_id, user_id);
        if let Some(slot) = ACTIVE_CALLBACK.get() {
            if let Ok(mut guard) = slot.lock() {
                *guard = Some(cb.clone());
            }
        }
        let session = CressylicSession {
            hal: self.hal.clone(),
            state: self.session_state.clone(),
            callback: Mutex::new(Some(cb.clone())),
            ext_session: Mutex::new(None),
            user_id: user_id as u32,
        };
        Ok(BnSession::new_binder(session))
    }
}

pub struct CressylicSession {
    hal: Arc<CressylicHal>,
    state: Arc<SessionState>,
    callback: Mutex<Option<Strong<dyn ISessionCallback>>>,
    ext_session: Mutex<Option<crate::ext::ExSessionV2Handle>>,
    user_id: u32,
}

impl CressylicSession {
    fn sync_active_callback(&self) {
        if let Some(cb) = clone_session_callback(&self.callback) {
            if let Some(slot) = ACTIVE_CALLBACK.get() {
                if let Ok(mut guard) = slot.lock() {
                    *guard = Some(cb);
                }
            }
        }
    }

    fn apply_active_group(&self) {
        let dir = format!("/data/vendor_de/{}/fpdata", self.user_id);
        let _ = std::fs::create_dir_all(&dir);
        if let Ok(path) = CString::new(dir.as_str()) {
            let ret = unsafe { (self.hal.set_active_group)(self.hal.fp_dev, self.user_id as i32, path.as_ptr() as *const i8) };
            if ret != 0 {
                warn!("set_active_group(user={}, path={}) returned {}", self.user_id, dir, ret);
            }
        }
    }
}

impl Interface for CressylicSession {}

impl ISession for CressylicSession {
    fn generateChallenge(&self) -> BinderResult<()> {
        self.sync_active_callback();
        let obj_ptr = std::ptr::addr_of!(crate::hal::ANC_NOTIFY_OBJ);
        let vt_ptr = unsafe { (*obj_ptr).vtable };
        info!(
            "generateChallenge: fp_dev={:p} obj={:p} vtable={:p}",
            self.hal.fp_dev, obj_ptr, vt_ptr
        );
        let ch = if vt_ptr.is_null() {
            warn!("generateChallenge: ANC_NOTIFY_OBJ.vtable is null, using fallback");
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| (d.as_nanos() as i64) & 0x7fff_ffff_ffff_ffff)
                .unwrap_or(1)
                .max(1)
        } else if let Some(f) = self.hal.generate_challenge {
            let use_anc = std::process::Command::new("getprop")
                .arg("persist.vendor.cressylic.fp.use_anc_challenge")
                .output()
                .ok()
                .map(|o| String::from_utf8_lossy(&o.stdout).trim() == "1")
                .unwrap_or(false);
            if use_anc {
                unsafe { f(self.hal.fp_dev) }
            } else {
                warn!("generateChallenge: skipping AncGenerateChallenge (use_anc_challenge!=1), using fallback");
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| (d.as_nanos() as i64) & 0x7fff_ffff_ffff_ffff)
                    .unwrap_or(1)
                    .max(1)
            }
        } else {
            0
        };
        info!("generateChallenge: AncGenerateChallenge() -> {ch} ({ch:#x})");
        if let Some(cb) = clone_session_callback(&self.callback) {
            let _ = cb.onChallengeGenerated(ch);
        }
        Ok(())
    }

    fn revokeChallenge(&self, challenge: i64) -> BinderResult<()> {
        if let Some(f) = self.hal.revoke_challenge { unsafe { f(challenge) }; }
        if let Some(cb) = clone_session_callback(&self.callback) {
            let _ = cb.onChallengeRevoked(challenge);
        }
        Ok(())
    }

    fn enroll(&self, hat: &AidlAuthToken) -> BinderResult<Strong<dyn ICancellationSignal>> {
        AUTH_DONE.store(false, std::sync::atomic::Ordering::SeqCst);
        ENROLL_COMPLETED.store(false, std::sync::atomic::Ordering::SeqCst);
        LAST_SYNTH_FID.store(0, std::sync::atomic::Ordering::SeqCst);
        self.sync_active_callback();
        self.apply_active_group();

        let mut raw_hat = HardwareAuthToken {
            version: 0,
            challenge: hat.challenge as u64,
            user_id: hat.userId as u64,
            authenticator_id: hat.authenticatorId as u64,
            authenticator_type: hat.authenticatorType.0 as u32,
            timestamp: hat.timestamp.milliSeconds as u64,
            mac: [0u8; 32],
        };
        let len = hat.mac.len().min(32);
        raw_hat.mac[..len].copy_from_slice(&hat.mac[..len]);

        if let Ok(mut mode) = self.state.mode.lock() {
            *mode = SessionMode::Enrolling;
        }
        let raw_challenge = raw_hat.challenge;
        let auth_type = raw_hat.authenticator_type;
        let ts = raw_hat.timestamp;
        let mac_nz = hat.mac.iter().filter(|&&b| b != 0).count();
        info!("enroll_hat: user={}, ch={}, type={}, ts={}, mac_len={}, mac_nz={}", self.user_id, raw_challenge, auth_type, ts, len, mac_nz);
        info!("enroll: user_id={}, challenge={}", self.user_id, raw_challenge);

        if self.hal.fp_dev.is_null() {
            warn!("aidl_hal_enroll skipped: fp_dev is null (user_id={})", self.user_id);
            self.state.finish_operation();
            release_hbm_now(&self.hal);
            if let Some(cb) = clone_session_callback(&self.callback) {
                let _ = cb.onError(crate::aidl_gen::android::hardware::biometrics::fingerprint::Error::Error::HW_UNAVAILABLE, -1);
            }
        } else {
            if raw_hat.mac.iter().all(|&b| b == 0) && raw_hat.challenge == 0 { warn!("cressylic_udfps: raw_hat zeroed before AncEnroll"); }
            let ret = unsafe { (self.hal.enroll)(self.hal.fp_dev, &raw_hat as *const _ as *const u8, self.user_id as i32, 60) };
            if ret != 0 {
                warn!("aidl_hal_enroll returned {} (hat_bytes={})", ret, std::mem::size_of_val(&raw_hat));
                self.state.finish_operation();
                release_hbm_now(&self.hal);
                if let Some(cb) = clone_session_callback(&self.callback) {
                    let _ = cb.onError(crate::aidl_gen::android::hardware::biometrics::fingerprint::Error::Error::UNABLE_TO_PROCESS, ret);
                }
            }
        }
        Ok(BnCancellationSignal::new_binder(CressylicCancellationSignal {
            state: self.state.clone(),
        }))
    }

    fn authenticate(&self, operation_id: i64) -> BinderResult<Strong<dyn ICancellationSignal>> {
        AUTH_DONE.store(false, std::sync::atomic::Ordering::SeqCst);
        self.sync_active_callback();
        self.apply_active_group();
        let ret = self.state.enter_authenticate(operation_id as u64, self.user_id);
        if ret != 0 {
            warn!("aidl_hal_authenticate returned {}", ret);
        }
        Ok(BnCancellationSignal::new_binder(CressylicCancellationSignal {
            state: self.state.clone(),
        }))
    }

    fn detectInteraction(&self) -> BinderResult<Strong<dyn ICancellationSignal>> {
        self.sync_active_callback();
        self.state.enter_detect();
        Ok(BnCancellationSignal::new_binder(CressylicCancellationSignal {
            state: self.state.clone(),
        }))
    }

    fn enumerateEnrollments(&self) -> BinderResult<()> {
        self.sync_active_callback();
        self.apply_active_group();
        let rc = self.hal.enumerate.map(|f| unsafe { f(self.hal.fp_dev) }).unwrap_or(-1);
        info!("enumerateEnrollments: hal.enumerate() -> {}", rc);
        for fid in 0u32..=32 {
            let rc0 = self.hal.remove.map(|f| unsafe { f(self.hal.fp_dev, 0, fid as i32) }).unwrap_or(-1);
            let rcu = if self.user_id != 0 {
                self.hal.remove.map(|f| unsafe { f(self.hal.fp_dev, self.user_id as i32, fid as i32) }).unwrap_or(-1)
            } else {
                rc0
            };
            if rc0 == 0 || rcu == 0 {
                info!("purge_enum: removed fid={} rc0={} rcu={}", fid, rc0, rcu);
            }
        }
        if let Some(cb) = clone_session_callback(&self.callback) {
            let _ = cb.onEnrollmentsEnumerated(&[]);
        }
        self.state.finish_operation();
        Ok(())
    }

    fn removeEnrollments(&self, enrollment_ids: &[i32]) -> BinderResult<()> {
        self.sync_active_callback();
        self.apply_active_group();
        for &fid in enrollment_ids {
            self.hal.remove.map(|f| unsafe { f(self.hal.fp_dev, self.user_id as i32, fid as i32) }).unwrap_or(-1);
        }
        if let Some(cb) = clone_session_callback(&self.callback) {
            let _ = cb.onEnrollmentsRemoved(enrollment_ids);
        }
        self.state.finish_operation();
        Ok(())
    }

    fn getAuthenticatorId(&self) -> BinderResult<()> {
        self.sync_active_callback();
        let id = self.hal.get_authenticator_id.map(|f| unsafe { f(self.hal.fp_dev) }).unwrap_or(0) as i64;
        if let Some(cb) = clone_session_callback(&self.callback) {
            let _ = cb.onAuthenticatorIdRetrieved(id);
        }
        Ok(())
    }

    fn invalidateAuthenticatorId(&self) -> BinderResult<()> {
        self.sync_active_callback();
        let mut removed_ids: Vec<i32> = Vec::new();
        for fid in 0u32..=16 {
            let rc0 = self.hal.remove.map(|f| unsafe { f(self.hal.fp_dev, 0, fid as i32) }).unwrap_or(-1);
            let rcu = if self.user_id != 0 {
                self.hal.remove.map(|f| unsafe { f(self.hal.fp_dev, self.user_id as i32, fid as i32) }).unwrap_or(-1)
            } else {
                rc0
            };
            if rc0 == 0 || rcu == 0 {
                info!("purge_tee: remove fid={} rc0={} rcu={}", fid, rc0, rcu);
                removed_ids.push(fid as i32);
            }
        }
        if let Some(f) = self.hal.invalidate_authenticator_id { unsafe { f(self.hal.fp_dev) }; }
        let new_id = self.hal.get_authenticator_id.map(|f| unsafe { f(self.hal.fp_dev) }).unwrap_or(0) as i64;
        if let Some(cb) = clone_session_callback(&self.callback) {
            if !removed_ids.is_empty() {
                let _ = cb.onEnrollmentsRemoved(&removed_ids);
            }
            let _ = cb.onAuthenticatorIdInvalidated(new_id);
        }
        Ok(())
    }

    fn resetLockout(&self, _hat: &AidlAuthToken) -> BinderResult<()> {
        self.sync_active_callback();
        if let Some(cb) = clone_session_callback(&self.callback) {
            let _ = cb.onLockoutCleared();
        }
        Ok(())
    }

    fn onPointerDown(
        &self,
        pointer_id: i32,
        x: i32,
        y: i32,
        minor: f32,
        major: f32,
    ) -> BinderResult<()> {
        self.sync_active_callback();
        info!("onPointerDown: id={}, x={}, y={}, m={}, M={}", pointer_id, x, y, minor, major);
        if let Ok(mut g) = self.ext_session.lock() {
            crate::ext::notify_tran_pointer(&mut g, true, pointer_id, x, y);
        }
        if let Some(f) = self.hal.on_pointer_down {
            let ret = unsafe { f(pointer_id, x, y, minor, major) };
            if ret != 0 {
                warn!("aidl_hal_on_pointer_down returned {}", ret);
            }
        }
        Ok(())
    }

    fn onPointerUp(&self, pointer_id: i32) -> BinderResult<()> {
        self.sync_active_callback();
        info!("onPointerUp: id={}", pointer_id);
        if let Ok(mut g) = self.ext_session.lock() {
            crate::ext::notify_tran_pointer(&mut g, false, pointer_id, 0, 0);
        }
        if let Some(f) = self.hal.on_pointer_up {
            let ret = unsafe { f(pointer_id) };
            if ret != 0 {
                warn!("aidl_hal_on_pointer_up returned {}", ret);
            }
        }
        release_hbm_now(&self.hal);
        Ok(())
    }

    fn onUiReady(&self) -> BinderResult<()> {
        self.sync_active_callback();
        if let Some(f) = self.hal.on_ui_ready {
            let ret = unsafe { f() };
            if ret != 0 {
                warn!("aidl_hal_on_ui_ready returned {}", ret);
            }
        }
        if AUTH_DONE.load(std::sync::atomic::Ordering::SeqCst) {
            info!("onUiReady: skip AncEnableDetectHbmEvent(1) after auth done");
        } else if let Some(hbm_fn) = self.hal.enable_detect_hbm_event {
            let rc = unsafe { hbm_fn(1) };
            info!("AncEnableDetectHbmEvent(1) -> {}", rc);
        }
        if let Some(f) = self.hal.on_ui_ready {
            let rc = unsafe { f() };
            info!("AncOnUiReady() -> {}", rc);
        }
        info!("onUiReady");
        Ok(())
    }

    fn authenticateWithContext(
        &self,
        operation_id: i64,
        _context: &OperationContext,
    ) -> BinderResult<Strong<dyn ICancellationSignal>> {
        self.authenticate(operation_id)
    }

    fn enrollWithContext(
        &self,
        hat: &AidlAuthToken,
        _context: &OperationContext,
    ) -> BinderResult<Strong<dyn ICancellationSignal>> {
        self.enroll(hat)
    }

    fn detectInteractionWithContext(
        &self,
        _context: &OperationContext,
    ) -> BinderResult<Strong<dyn ICancellationSignal>> {
        self.detectInteraction()
    }

    fn onPointerDownWithContext(&self, context: &PointerContext) -> BinderResult<()> {
        self.onPointerDown(
            context.pointerId,
            context.x as i32,
            context.y as i32,
            context.minor,
            context.major,
        )
    }

    fn onPointerUpWithContext(&self, context: &PointerContext) -> BinderResult<()> {
        self.onPointerUp(context.pointerId)
    }

    fn onContextChanged(&self, _context: &OperationContext) -> BinderResult<()> {
        Ok(())
    }

    fn onPointerCancelWithContext(&self, context: &PointerContext) -> BinderResult<()> {
        self.onPointerUp(context.pointerId)
    }

    fn setIgnoreDisplayTouches(&self, _should_ignore: bool) -> BinderResult<()> {
        Ok(())
    }

    fn close(&self) -> BinderResult<()> {
        info!("close: user_id={}", self.user_id);
        self.state.cancel();
        if let Some(cb) = clone_session_callback(&self.callback) {
            release_hbm_now(&self.hal);
            let _ = cb.onSessionClosed();
        }
        Ok(())
    }
}

pub fn build_service(hal: Arc<CressylicHal>, session_state: Arc<SessionState>) -> Strong<dyn IFingerprint> {
    let svc = CressylicFingerprint::new(hal, session_state);
    BnFingerprint::new_binder(svc)
}

pub fn notify_challenge_generated(ch: u64) {
    if let Some(cb) = clone_active_callback() {
        info!("anc_notify -> AIDL onChallengeGenerated({ch})");
        let _ = cb.onChallengeGenerated(ch as i64);
    } else {
        warn!("anc_notify: onChallengeGenerated({ch}) dropped (no active callback)");
    }
}
pub fn notify_enrolled(fid: i32, remaining: i32) {
    if remaining < 0 {
        warn!("notify_enrolled: ignoring negative remaining={remaining} (fid={fid})");
        return;
    }
    let _ = ensure_notify_worker().send(NotifyEvent::EnrollProgress(fid, remaining));
}

pub fn notify_error(code: i32, vendor: i32) {
    let _ = ensure_notify_worker().send(NotifyEvent::Error(code as i8, vendor));
}

pub fn notify_acquired(info_code: i32, vendor: i32) {
    let _ = ensure_notify_worker().send(NotifyEvent::Acquired(info_code as i8, vendor));
}

