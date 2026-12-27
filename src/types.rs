#![allow(dead_code)]

pub const ACQUIRED_GOOD: i32 = 0;
pub const ACQUIRED_VENDOR: i32 = 6;
pub const VENDOR_CODE_HBM_ON: i32 = 1;       // Start Capture -> framework nyalakan Local HBM
pub const VENDOR_CODE_FINGER_UP: i32 = 3;    // Finger Up
pub const VENDOR_CODE_FINGER_DOWN: i32 = 20; // Finger Down
pub const ACQUIRED_WAIT_FINGER_DOWN: i32 = 1001; // Dibuang saat mode DetectInteraction

#[repr(C, packed)]
#[derive(Clone, Copy, Debug, Default)]
#[repr(C)]
pub struct HardwareAuthToken {
    pub version: u8,
    pub challenge: u64,
    pub user_id: u64,
    pub authenticator_id: u64,
    pub authenticator_type: u32,
    pub timestamp: u64,
    pub mac: [u8; 32],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionMode {
    Idle,
    DetectInteraction,
    Authenticating,
    Enrolling,
}

pub const FOD_ICON_SIZE_PX: i32 = crate::touch::FOD_ICON_SIZE_PX;

pub const FP_SENSOR_TYPE_UNKNOWN: i32 = 0;
pub const FP_SENSOR_TYPE_REAR: i32 = 1;
pub const FP_SENSOR_TYPE_POWER_BUTTON: i32 = 2;
pub const FP_SENSOR_TYPE_UNDER_DISPLAY_OPTICAL: i32 = 3;
pub const FP_SENSOR_TYPE_UNDER_DISPLAY_ULTRASONIC: i32 = 4;
