use log::{info, warn};
use std::ffi::{c_char, c_void, CString};
use std::ptr;

pub const IEX_SESSION_V2_DESCRIPTOR: &str =
    "vendor.hardware.biometrics.extension.fingerprint.IExSessionV2";
pub const TRANSACTION_SENDCOMMAND: u32 = 1;
pub const FLAG_ONEWAY: u32 = 0x10000000;
const STATUS_UNKNOWN_TRANSACTION: i32 = -0x4a;

#[repr(C)]
struct AIBinder(c_void);
#[repr(C)]
struct AParcel(c_void);

type FnAIBinderIncStrong = unsafe extern "C" fn(*mut AIBinder);
type FnAIBinderDecStrong = unsafe extern "C" fn(*mut AIBinder);
type FnAIBinderPrepareTransaction = unsafe extern "C" fn(*mut AIBinder, *mut *mut AParcel) -> i32;
type FnAIBinderTransact =
    unsafe extern "C" fn(*mut AIBinder, u32, *mut *mut AParcel, *mut *mut AParcel, u32) -> i32;
type FnAParcelWriteInt32 = unsafe extern "C" fn(*mut AParcel, i32) -> i32;
type FnAParcelDelete = unsafe extern "C" fn(*mut AParcel);
type FnAIBinderClassOnTransact = unsafe extern "C" fn(*mut AIBinder, u32, *const AParcel, *mut AParcel) -> i32;
type FnAIBinderClassDefine = unsafe extern "C" fn(*const c_char, FnAIBinderClassOnTransact) -> *mut c_void;
type FnAIBinderNew = unsafe extern "C" fn(*mut c_void, *mut c_void) -> *mut AIBinder;
type FnAParcelReadInt32 = unsafe extern "C" fn(*const AParcel, *mut i32) -> i32;

struct BinderNdk {
    _handle: *mut c_void,
    inc_strong: FnAIBinderIncStrong,
    dec_strong: FnAIBinderDecStrong,
    prepare_transaction: FnAIBinderPrepareTransaction,
    transact: FnAIBinderTransact,
    write_i32: FnAParcelWriteInt32,
    parcel_delete: FnAParcelDelete,
    read_i32: Option<FnAParcelReadInt32>,
    class_define: Option<FnAIBinderClassDefine>,
    binder_new: Option<FnAIBinderNew>,
}

unsafe impl Send for BinderNdk {}

unsafe fn sym<T>(lib: *mut c_void, name: &[u8]) -> Option<T> {
    let p = libc::dlsym(lib, name.as_ptr() as *const c_char);
    if p.is_null() {
        None
    } else {
        Some(std::mem::transmute_copy(&p))
    }
}

impl BinderNdk {
    fn open() -> Option<Self> {
        unsafe {
            let path = CString::new("libbinder_ndk.so").ok()?;
            let handle = libc::dlopen(path.as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL);
            if handle.is_null() {
                return None;
            }
            Some(Self {
                _handle: handle,
                inc_strong: sym(handle, b"AIBinder_incStrong\0")?,
                dec_strong: sym(handle, b"AIBinder_decStrong\0")?,
                prepare_transaction: sym(handle, b"AIBinder_prepareTransaction\0")?,
                transact: sym(handle, b"AIBinder_transact\0")?,
                write_i32: sym(handle, b"AParcel_writeInt32\0")?,
                parcel_delete: sym(handle, b"AParcel_delete\0")?,
                    read_i32: sym(handle, b"AParcel_readInt32\0"),
                    class_define: sym(handle, b"AIBinder_Class_define\0"),
                    binder_new: sym(handle, b"AIBinder_new\0"),
            })
        }
    }
}

unsafe fn send_with_ndk(
    ndk: &BinderNdk,
    binder: *mut AIBinder,
    cmd: i32,
    param: i32,
) -> Result<(), i32> {
    let mut in_parcel: *mut AParcel = ptr::null_mut();
    let mut out_parcel: *mut AParcel = ptr::null_mut();

    let st = (ndk.prepare_transaction)(binder, &mut in_parcel);
    if st != 0 || in_parcel.is_null() {
        return Err(st);
    }

    let st = (ndk.write_i32)(in_parcel, cmd);
    if st != 0 {
        (ndk.parcel_delete)(in_parcel);
        return Err(st);
    }

    let st = (ndk.write_i32)(in_parcel, param);
    if st != 0 {
        (ndk.parcel_delete)(in_parcel);
        return Err(st);
    }

    let status = (ndk.transact)(
        binder,
        TRANSACTION_SENDCOMMAND,
        &mut in_parcel,
        &mut out_parcel,
        FLAG_ONEWAY,
    );

    if !out_parcel.is_null() {
        (ndk.parcel_delete)(out_parcel);
    }

    if status == 0 {
        Ok(())
    } else if status == STATUS_UNKNOWN_TRANSACTION {
        warn!("ext: sendcommand({}, {}) returned UNKNOWN_TRANSACTION", cmd, param);
        Err(status)
    } else {
        Err(status)
    }
}

/// Kirim `IExSessionV2::sendcommand(cmd, param)` sesuai disasm `BpExSessionV2::sendcommandEii`
/// (code=1, flags=FLAG_ONEWAY, dua `i32`, tanpa `writeInterfaceToken`).
pub unsafe fn send_ex_session_v2_command(
    ext_session_raw: *mut c_void,
    cmd: i32,
    param: i32,
) -> Result<(), i32> {
    if ext_session_raw.is_null() {
        return Err(-1);
    }
    let Some(ndk) = BinderNdk::open() else {
        warn!("ext: libbinder_ndk.so unavailable");
        return Err(-2);
    };
    send_with_ndk(&ndk, ext_session_raw as *mut AIBinder, cmd, param)
}

pub struct ExSessionV2Handle {
    binder: *mut AIBinder,
    refs: Option<BinderNdk>,
}

unsafe impl Send for ExSessionV2Handle {}

impl ExSessionV2Handle {
    pub unsafe fn from_raw(raw: *mut c_void) -> Option<Self> {
        if raw.is_null() {
            return None;
        }
        let binder = raw as *mut AIBinder;
        let refs = BinderNdk::open();
        if let Some(ref r) = refs {
            (r.inc_strong)(binder);
        }
        Some(Self { binder, refs })
    }

    pub fn sendcommand(&self, cmd: i32, param: i32) -> Result<(), i32> {
        match self.refs.as_ref() {
            Some(ndk) => unsafe { send_with_ndk(ndk, self.binder, cmd, param) },
            None => unsafe { send_ex_session_v2_command(self.binder as *mut c_void, cmd, param) },
        }
    }

    pub fn as_raw(&self) -> *mut c_void {
        self.binder as *mut c_void
    }
}

impl Drop for ExSessionV2Handle {
    fn drop(&mut self) {
        if self.binder.is_null() {
            return;
        }
        if let Some(ref r) = self.refs {
            unsafe { (r.dec_strong)(self.binder) };
        }
    }
}

pub fn init_extension_stub() {
    info!(
        "ext: descriptor={}, txn={}, flags=0x{:x}",
        IEX_SESSION_V2_DESCRIPTOR, TRANSACTION_SENDCOMMAND, FLAG_ONEWAY
    );
}

type FnAServiceManagerCheckService = unsafe extern "C" fn(*const c_char) -> *mut c_void;

pub fn connect_ex_session_v2(instance: &str) -> Option<ExSessionV2Handle> {
    unsafe {
        let ndk = BinderNdk::open()?;
        let check: FnAServiceManagerCheckService = sym(ndk._handle, b"AServiceManager_checkService\0")?;
        let name = CString::new(instance).ok()?;
        let raw = check(name.as_ptr());
        if raw.is_null() {
            return None;
        }
        let handle = ExSessionV2Handle::from_raw(raw)?;
        info!("ext: bound {}", instance);
        Some(handle)
    }
}

unsafe extern "C" fn ex_session_on_transact(
    _binder: *mut AIBinder,
    code: u32,
    data: *const AParcel,
    _reply: *mut AParcel,
) -> i32 {
    const FIRST_CALL_TRANSACTION: u32 = 0x0100_0000;
    if code != FIRST_CALL_TRANSACTION && code != TRANSACTION_SENDCOMMAND {
        return STATUS_UNKNOWN_TRANSACTION;
    }
    let Some(ndk) = BinderNdk::open() else { return -1; };
    let Some(read_i32) = ndk.read_i32 else { return -1; };
    let mut cmd: i32 = 0;
    let mut param: i32 = 0;
    if read_i32(data, &mut cmd) != 0 || read_i32(data, &mut param) != 0 {
        return -1;
    }
    info!("ext_srv: sendcommand({}, {})", cmd, param);
    0
}

pub fn register_ex_session_v2_server() -> Option<*mut c_void> {
    unsafe {
        let ndk = BinderNdk::open()?;
        let class_define = ndk.class_define?;
        let binder_new = ndk.binder_new?;
        let desc = CString::new(IEX_SESSION_V2_DESCRIPTOR).ok()?;
        let clazz = class_define(desc.as_ptr(), ex_session_on_transact);
        if clazz.is_null() {
            warn!("ext_srv: AIBinder_Class_define returned null");
            return None;
        }
        let binder = binder_new(clazz, ptr::null_mut());
        if binder.is_null() {
            warn!("ext_srv: AIBinder_new returned null");
            return None;
        }
        info!("ext_srv: BnExSessionV2 ready ({})", IEX_SESSION_V2_DESCRIPTOR);
        Some(binder as *mut c_void)
    }
}

pub fn notify_tran_pointer(
    ext: &mut Option<ExSessionV2Handle>,
    down: bool,
    pointer_id: i32,
    x: i32,
    y: i32,
) {
    let _ = ext;
    let cmd = if down { 1 } else { 0 };
    let param = if down { ((x & 0xffff) << 16) | (y & 0xffff) } else { pointer_id };
    info!("ext_srv: pointer down={} id={} cmd={} param={}", down, pointer_id, cmd, param);
}

#[allow(dead_code)]
pub unsafe fn bind_anc_extension(lib: &libloading::Library, fp_dev: *mut std::ffi::c_void) -> i32 {
    if let Ok(set_cb) = lib.get::<unsafe extern "C" fn(*mut std::ffi::c_void) -> i32>(b"AncSetExtensionCallback\0") {
        let rc = set_cb(fp_dev);
        log::info!("cressylic_ext: AncSetExtensionCallback({:p}) -> {rc}", fp_dev);
    }
    match lib.get::<unsafe extern "C" fn() -> i32>(b"AncRegisterExtensionService\0") {
        Ok(reg) => reg(),
        Err(_) => -1,
    }
}
