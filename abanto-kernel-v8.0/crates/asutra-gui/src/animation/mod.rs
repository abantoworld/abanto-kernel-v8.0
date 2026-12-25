//! Compositor Frame Animations (`#![no_std]`)

use crate::widgets::osk_mut;
use crate::window::{chrome_mut, win_mut, WindowKind, WindowManager};

pub fn tick_osk_anim() -> bool {
    let st = osk_mut();
    if st.press_frames > 0 {
        st.press_frames -= 1;
        if st.press_frames == 0 {
            st.pressed_idx = -1;
        }
        return true;
    }
    false
}

pub fn tick_window_animations(wm: &mut WindowManager) -> bool {
    let mut dirty = tick_osk_anim();
    for i in 0..wm.z_count {
        let slot = wm.z_order[i];
        let w_ref = win_mut(slot);
        if w_ref.active && !w_ref.minimized && w_ref.kind == WindowKind::VideoPlayer && w_ref.app_playing {
            w_ref.app_tick = w_ref.app_tick.wrapping_add(1);
            dirty = true;
        }
        if w_ref.active && !w_ref.minimized && w_ref.kind == WindowKind::Chrome {
            let ci = w_ref.chrome_idx;
            if ci >= 0 {
                let cs = chrome_mut(ci as usize);
                let at = cs.active_tab;
                if cs.tabs[at].bridge_mode {
                    cs.bridge_frames = cs.bridge_frames.wrapping_add(1);
                    dirty = true;
                }
            }
        }
    }
    dirty
}
