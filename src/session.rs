#![allow(dead_code)]

use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};
use log::info;
use crate::aidl_gen::android::hardware::keymaster::HardwareAuthToken::HardwareAuthToken as AidlAuthToken;
use crate::aidl_gen::android::hardware::keymaster::HardwareAuthenticatorType::HardwareAuthenticatorType;
use crate::aidl_gen::android::hardware::keymaster::Timestamp::Timestamp;
use crate::hal::CressylicHal;
use crate::types::{
    ACQUIRED_WAIT_FINGER_DOWN, SessionMode,
};

pub struct SessionState {
    pub mode: Mutex<SessionMode>,
    pub hal: Arc<CressylicHal>,
    pub last_challenge: Mutex<i64>,
}

impl SessionState {
    pub fn new(hal: Arc<CressylicHal>) -> Self {
        Self {
            mode: Mutex::new(SessionMode::Idle),
            hal,
            last_challenge: Mutex::new(0),
        }
    }

    pub fn enter_detect(&self) {
        let mut mode = self.mode.lock().unwrap();
        if *mode == SessionMode::DetectInteraction {
            info!("already in detect mode,dont need set authenticate again.");
            return;
        }
        *mode = SessionMode::DetectInteraction;
        info!("enter detect mode");
    }

    pub fn enter_authenticate(&self, op_id: u64, gid: u32) -> i32 {
        *self.last_challenge.lock().unwrap() = op_id as i64;
        let mut mode = self.mode.lock().unwrap();
        if *mode == SessionMode::DetectInteraction {
            info!("detect mode,enter authenticate...");
        }
        *mode = SessionMode::Authenticating;
        unsafe { (self.hal.authenticate)(self.hal.fp_dev, op_id, gid as i32) }
    }

    pub fn finish_auth(&self) {
        let mut mode = self.mode.lock().unwrap();
        if *mode == SessionMode::Authenticating {
            *mode = SessionMode::Idle;
        }
    }

    pub fn finish_operation(&self) {
        let mut mode = self.mode.lock().unwrap();
        match *mode {
            SessionMode::Authenticating | SessionMode::Enrolling => {
                *mode = SessionMode::Idle;
            }
            _ => {}
        }
    }

    pub fn build_auth_hat(&self, gid: i32) -> AidlAuthToken {
        let challenge = *self.last_challenge.lock().unwrap();
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as i64)
            .unwrap_or(0);

        AidlAuthToken {
            challenge,
            userId: gid as i64,
            authenticatorId: 0,
            authenticatorType: HardwareAuthenticatorType::FINGERPRINT,
            timestamp: Timestamp { milliSeconds: now_ms },
            mac: vec![],
        }
    }

    pub fn build_auth_hat_from_cressylic_payload(&self, gid: i32, payload_69: &[u8]) -> AidlAuthToken {
        let fallback_challenge = *self.last_challenge.lock().unwrap();
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as i64)
            .unwrap_or(0);

        if payload_69.len() >= 69 {
            let rd_u64 = |off: usize| -> i64 {
                let mut b = [0u8; 8];
                b.copy_from_slice(&payload_69[off..off + 8]);
                u64::from_le_bytes(b) as i64
            };
            let rd_u32 = |off: usize| -> i32 {
                let mut b = [0u8; 4];
                b.copy_from_slice(&payload_69[off..off + 4]);
                u32::from_le_bytes(b) as i32
            };

            let _version = payload_69[0];
            let challenge = rd_u64(1);
            let user_id = rd_u64(9);
            let auth_id = rd_u64(17);
            let auth_type = rd_u32(25);
            let ts_val = rd_u64(29);
            let mac = payload_69[37..69].to_vec();
            let has_mac = mac.iter().any(|&b| b != 0);

            return AidlAuthToken {
                challenge: if challenge != 0 { challenge } else { fallback_challenge },
                userId: if user_id != 0 { user_id } else { gid as i64 },
                authenticatorId: auth_id,
                authenticatorType: HardwareAuthenticatorType(auth_type),
                timestamp: Timestamp { milliSeconds: if ts_val != 0 { ts_val } else { now_ms } },
                mac: if has_mac { mac } else { vec![] },
            };
        }

        self.build_auth_hat(gid)
    }

    pub fn cancel(&self) -> i32 {
        let ret = unsafe { (self.hal.cancel)(self.hal.fp_dev) };
        let mut mode = self.mode.lock().unwrap();
        *mode = SessionMode::Idle;
        info!("cancel finish,reset mode.");
        ret
    }

    /// Return false jika callback harus dibuang (contoh: 1001 saat DetectInteraction)
    pub fn handle_acquired(&self, acquired_info: i32, _vendor_code: i32) -> bool {
        let mode = *self.mode.lock().unwrap();
        if mode == SessionMode::DetectInteraction && acquired_info == ACQUIRED_WAIT_FINGER_DOWN {
            return false;
        }
        true
    }
}
