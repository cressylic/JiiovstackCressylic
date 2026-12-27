#![allow(dead_code)]

pub const INPUT_DEVICE: &str = "/dev/input/event5";
pub const RAW_SCALE: i32 = 16;

// Normalisasi UI 1080x2400
pub const FOD_CENTER_X_PX: i32 = 540;
pub const FOD_CENTER_Y_PX: i32 = 2172;
pub const FOD_RADIUS_PX: i32 = 80;
pub const FOD_ICON_SIZE_PX: i32 = 84;

// Raw coordinate bounds (16x)
pub const FOD_CENTER_X_RAW: i32 = FOD_CENTER_X_PX * RAW_SCALE; // 8640
pub const FOD_CENTER_Y_RAW: i32 = FOD_CENTER_Y_PX * RAW_SCALE; // 34752
pub const FOD_RADIUS_RAW: i32 = FOD_RADIUS_PX * RAW_SCALE;     // 1280
pub const FOD_ICON_SIZE_RAW: i32 = FOD_ICON_SIZE_PX * RAW_SCALE; // 1344

pub fn is_in_fod_raw(raw_x: i32, raw_y: i32) -> bool {
    let dx = (raw_x - FOD_CENTER_X_RAW) as i64;
    let dy = (raw_y - FOD_CENTER_Y_RAW) as i64;
    let r = FOD_RADIUS_RAW as i64;
    dx * dx + dy * dy <= r * r
}
