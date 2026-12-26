//! Native macOS Carbon `RegisterEventHotKey` global hotkey manager (`M4.5b-02` & `M4.5b-04`).
//!
//! Uses `Carbon.framework` (`HIToolbox`) global hotkeys which work for `LSUIElement` accessory
//! apps WITHOUT requiring macOS Accessibility or Input Monitoring permission. Posts pressed
//! shortcut actions onto an async `mpsc` channel drained by GPUI's main loop.

use std::sync::mpsc::{Receiver, Sender};

use crate::docking::{HotkeySpec, SavedLayout};

/// Action emitted when a registered global hotkey is pressed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HotkeyAction {
    ToggleCompanion,
    ApplyLayout(String),
}

/// Summary of currently active global hotkeys (for Preferences & Menu Bar labels).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ActiveHotkeysSummary {
    pub toggle_label: Option<String>,
    pub registered_count: usize,
    pub errors: Vec<String>,
}

#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
mod imp {
    use std::ffi::c_void;
    use std::sync::{Mutex, OnceLock};

    use super::{ActiveHotkeysSummary, HotkeyAction, HotkeySpec, Receiver, SavedLayout, Sender};
    use std::collections::HashMap;
    use std::sync::mpsc;

    type OSStatus = i32;
    type EventHandlerCallRef = *mut c_void;
    type EventRef = *mut c_void;
    type EventTargetRef = *mut c_void;
    type EventHandlerRef = *mut c_void;
    type EventHotKeyRef = *mut c_void;

    const NO_ERR: OSStatus = 0;
    const EVENT_NOT_HANDLED_ERR: OSStatus = -9874;
    const K_EVENT_CLASS_KEYBOARD: u32 = 0x6B65_7962; // 'keyb'
    const K_EVENT_HOT_KEY_PRESSED: u32 = 5;
    const K_EVENT_PARAM_DIRECT_OBJECT: u32 = 0x2D2D_2D2D; // '----'
    const TYPE_EVENT_HOT_KEY_ID: u32 = 0x686B_6964; // 'hkid'
    const CYRD_SIGNATURE: u32 = 0x4359_5244; // 'CYRD'

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct EventTypeSpec {
        event_class: u32,
        event_kind: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct EventHotKeyID {
        signature: u32,
        id: u32,
    }

    type EventHandlerProcPtr =
        extern "C" fn(EventHandlerCallRef, EventRef, *mut c_void) -> OSStatus;

    #[link(name = "Carbon", kind = "framework")]
    unsafe extern "C" {
        fn GetApplicationEventTarget() -> EventTargetRef;
        fn InstallEventHandler(
            in_target: EventTargetRef,
            in_handler: EventHandlerProcPtr,
            in_num_types: usize,
            in_list: *const EventTypeSpec,
            in_user_data: *mut c_void,
            out_ref: *mut EventHandlerRef,
        ) -> OSStatus;
        fn RemoveEventHandler(in_handler_ref: EventHandlerRef) -> OSStatus;
        fn RegisterEventHotKey(
            in_hot_key_code: u32,
            in_hot_key_modifiers: u32,
            in_hot_key_id: EventHotKeyID,
            in_target: EventTargetRef,
            in_options: u32,
            out_ref: *mut EventHotKeyRef,
        ) -> OSStatus;
        fn UnregisterEventHotKey(in_hot_key: EventHotKeyRef) -> OSStatus;
        fn GetEventParameter(
            in_event: EventRef,
            in_name: u32,
            in_desired_type: u32,
            out_actual_type: *mut u32,
            in_buffer_size: usize,
            out_actual_size: *mut usize,
            out_data: *mut c_void,
        ) -> OSStatus;
    }

    struct GlobalDispatch {
        tx: Option<Sender<HotkeyAction>>,
        id_to_action: HashMap<u32, HotkeyAction>,
    }

    static DISPATCH: OnceLock<Mutex<GlobalDispatch>> = OnceLock::new();

    fn dispatch_lock() -> &'static Mutex<GlobalDispatch> {
        DISPATCH.get_or_init(|| {
            Mutex::new(GlobalDispatch {
                tx: None,
                id_to_action: HashMap::new(),
            })
        })
    }

    extern "C" fn hotkey_event_handler(
        _next_handler: EventHandlerCallRef,
        event: EventRef,
        _user_data: *mut c_void,
    ) -> OSStatus {
        let mut hk_id = EventHotKeyID::default();
        let status = unsafe {
            GetEventParameter(
                event,
                K_EVENT_PARAM_DIRECT_OBJECT,
                TYPE_EVENT_HOT_KEY_ID,
                std::ptr::null_mut(),
                std::mem::size_of::<EventHotKeyID>(),
                std::ptr::null_mut(),
                (&raw mut hk_id).cast::<c_void>(),
            )
        };
        if status == NO_ERR
            && hk_id.signature == CYRD_SIGNATURE
            && let Ok(guard) = dispatch_lock().lock()
            && let Some(action) = guard.id_to_action.get(&hk_id.id).cloned()
            && let Some(ref tx) = guard.tx
        {
            let _ = tx.send(action);
            return NO_ERR;
        }
        EVENT_NOT_HANDLED_ERR
    }

    pub struct GlobalHotkeyManager {
        handler_ref: EventHandlerRef,
        registered_refs: Vec<EventHotKeyRef>,
        disabled: bool,
        install_error: Option<String>,
        summary: ActiveHotkeysSummary,
    }

    impl GlobalHotkeyManager {
        pub fn init(
            global_toggle: Option<&str>,
            layouts: &[SavedLayout],
        ) -> (Self, Receiver<HotkeyAction>) {
            let (tx, rx) = mpsc::channel();
            let disabled = cfg!(test)
                || std::env::var("CALLYARD_DISABLE_GLOBAL_HOTKEYS")
                    .is_ok_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));

            if disabled {
                let summary = Self::compute_disabled_summary(global_toggle, None);
                return (
                    Self {
                        handler_ref: std::ptr::null_mut(),
                        registered_refs: Vec::new(),
                        disabled: true,
                        install_error: None,
                        summary,
                    },
                    rx,
                );
            }

            if let Ok(mut guard) = dispatch_lock().lock() {
                guard.tx = Some(tx);
                guard.id_to_action.clear();
            }

            let spec = EventTypeSpec {
                event_class: K_EVENT_CLASS_KEYBOARD,
                event_kind: K_EVENT_HOT_KEY_PRESSED,
            };
            let mut handler_ref: EventHandlerRef = std::ptr::null_mut();
            let status = unsafe {
                InstallEventHandler(
                    GetApplicationEventTarget(),
                    hotkey_event_handler,
                    1,
                    &raw const spec,
                    std::ptr::null_mut(),
                    &raw mut handler_ref,
                )
            };
            let install_error = if status == NO_ERR {
                None
            } else {
                Some(format!(
                    "macOS Carbon InstallEventHandler failed (status {status}); global hotkeys unavailable"
                ))
            };
            let mut mgr = Self {
                handler_ref: if status == NO_ERR {
                    handler_ref
                } else {
                    std::ptr::null_mut()
                },
                registered_refs: Vec::new(),
                disabled: status != NO_ERR,
                install_error,
                summary: ActiveHotkeysSummary::default(),
            };
            mgr.sync_hotkeys(global_toggle, layouts);
            (mgr, rx)
        }

        fn compute_disabled_summary(
            global_toggle: Option<&str>,
            install_error: Option<&str>,
        ) -> ActiveHotkeysSummary {
            let toggle_label = global_toggle
                .filter(|s| !s.eq_ignore_ascii_case("none") && !s.eq_ignore_ascii_case("off"))
                .and_then(|s| HotkeySpec::parse(s).ok())
                .map(|sp| sp.mac_display_label());
            let mut errors = Vec::new();
            if let Some(err) = install_error {
                errors.push(err.to_string());
            }
            ActiveHotkeysSummary {
                toggle_label,
                registered_count: 0,
                errors,
            }
        }

        pub fn summary(&self) -> &ActiveHotkeysSummary {
            &self.summary
        }

        pub fn sync_hotkeys(
            &mut self,
            global_toggle: Option<&str>,
            layouts: &[SavedLayout],
        ) -> ActiveHotkeysSummary {
            self.unregister_all();
            if self.disabled {
                self.summary =
                    Self::compute_disabled_summary(global_toggle, self.install_error.as_deref());
                return self.summary.clone();
            }

            let mut id_map = HashMap::new();
            let mut seen_specs: HashMap<String, String> = HashMap::new();
            let mut errors = Vec::new();
            let mut toggle_label = None;
            let mut next_id = 1u32;

            let target = unsafe { GetApplicationEventTarget() };
            let mut try_register =
                |spec: &HotkeySpec, action: HotkeyAction, owner: &str| -> Result<(), String> {
                    let canon = spec.canonical_string();
                    if let Some(prev) = seen_specs.get(&canon) {
                        return Err(format!(
                            "duplicate hotkey {} ({owner} conflicts with {prev})",
                            spec.mac_display_label()
                        ));
                    }
                    let hk_id = EventHotKeyID {
                        signature: CYRD_SIGNATURE,
                        id: next_id,
                    };
                    let mut out_ref: EventHotKeyRef = std::ptr::null_mut();
                    let st = unsafe {
                        RegisterEventHotKey(
                            spec.mac_keycode,
                            spec.carbon_modifiers(),
                            hk_id,
                            target,
                            0,
                            &raw mut out_ref,
                        )
                    };
                    if st == NO_ERR && !out_ref.is_null() {
                        self.registered_refs.push(out_ref);
                        id_map.insert(next_id, action);
                        seen_specs.insert(canon, owner.to_string());
                        next_id = next_id.saturating_add(1);
                        Ok(())
                    } else {
                        Err(format!(
                            "macOS refused hotkey {} for {owner} (status {st})",
                            spec.mac_display_label()
                        ))
                    }
                };

            if let Some(raw) = global_toggle
                && !raw.eq_ignore_ascii_case("none")
                && !raw.eq_ignore_ascii_case("off")
            {
                match HotkeySpec::parse(raw) {
                    Ok(spec) => {
                        match try_register(&spec, HotkeyAction::ToggleCompanion, "Toggle Companion")
                        {
                            Ok(()) => toggle_label = Some(spec.mac_display_label()),
                            Err(e) => errors.push(e),
                        }
                    }
                    Err(err) => errors.push(err),
                }
            }

            for layout in layouts {
                if let Some(ref raw) = layout.hotkey {
                    match HotkeySpec::parse(raw) {
                        Ok(spec) => {
                            if let Err(e) = try_register(
                                &spec,
                                HotkeyAction::ApplyLayout(layout.id.clone()),
                                &format!("Layout {}", layout.name),
                            ) {
                                errors.push(e);
                            }
                        }
                        Err(err) => errors.push(format!("Layout {}: {err}", layout.name)),
                    }
                }
            }

            if let Ok(mut guard) = dispatch_lock().lock() {
                guard.id_to_action = id_map;
            }

            self.summary = ActiveHotkeysSummary {
                toggle_label,
                registered_count: self.registered_refs.len(),
                errors,
            };
            self.summary.clone()
        }

        fn unregister_all(&mut self) {
            for r in self.registered_refs.drain(..) {
                if !r.is_null() {
                    unsafe {
                        let _ = UnregisterEventHotKey(r);
                    }
                }
            }
            if let Ok(mut guard) = dispatch_lock().lock() {
                guard.id_to_action.clear();
            }
        }
    }

    impl Drop for GlobalHotkeyManager {
        fn drop(&mut self) {
            self.unregister_all();
            if !self.handler_ref.is_null() {
                unsafe {
                    let _ = RemoveEventHandler(self.handler_ref);
                }
                self.handler_ref = std::ptr::null_mut();
            }
            if let Ok(mut guard) = dispatch_lock().lock() {
                guard.tx = None;
            }
        }
    }
}

#[cfg(not(target_os = "macos"))]
mod imp {
    use super::{ActiveHotkeysSummary, HotkeyAction, HotkeySpec, Receiver, SavedLayout};
    use std::sync::mpsc;

    pub struct GlobalHotkeyManager {
        summary: ActiveHotkeysSummary,
    }

    impl GlobalHotkeyManager {
        pub fn init(
            global_toggle: Option<&str>,
            _layouts: &[SavedLayout],
        ) -> (Self, Receiver<HotkeyAction>) {
            let (_tx, rx) = mpsc::channel();
            let toggle_label = global_toggle
                .and_then(|s| HotkeySpec::parse(s).ok())
                .map(|sp| sp.mac_display_label());
            (
                Self {
                    summary: ActiveHotkeysSummary {
                        toggle_label,
                        registered_count: 0,
                        errors: Vec::new(),
                    },
                },
                rx,
            )
        }

        pub fn summary(&self) -> &ActiveHotkeysSummary {
            &self.summary
        }

        pub fn sync_hotkeys(
            &mut self,
            global_toggle: Option<&str>,
            _layouts: &[SavedLayout],
        ) -> ActiveHotkeysSummary {
            let toggle_label = global_toggle
                .and_then(|s| HotkeySpec::parse(s).ok())
                .map(|sp| sp.mac_display_label());
            self.summary = ActiveHotkeysSummary {
                toggle_label,
                registered_count: 0,
                errors: Vec::new(),
            };
            self.summary.clone()
        }
    }
}

pub use imp::GlobalHotkeyManager;
