use crate::sys_proxy::to_wide;
use std::path::Path;
use std::ptr::{null, null_mut};
use windows_sys::core::GUID;
use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::{
    FwpmEngineClose0, FwpmEngineOpen0, FwpmFilterAdd0, FwpmFilterDeleteById0, FwpmFreeMemory0,
    FwpmGetAppIdFromFileName0, FwpmSubLayerAdd0, FwpmTransactionAbort0, FwpmTransactionBegin0,
    FwpmTransactionCommit0, FWPM_ACTION0, FWPM_CONDITION_ALE_APP_ID, FWPM_CONDITION_FLAGS,
    FWPM_CONDITION_IP_ARRIVAL_INTERFACE, FWPM_CONDITION_IP_LOCAL_INTERFACE,
    FWPM_CONDITION_IP_NEXTHOP_INTERFACE, FWPM_CONDITION_IP_REMOTE_ADDRESS,
    FWPM_CONDITION_IP_REMOTE_PORT, FWPM_DISPLAY_DATA0, FWPM_FILTER0, FWPM_FILTER_CONDITION0,
    FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPM_LAYER_ALE_AUTH_CONNECT_V6,
    FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6, FWPM_SESSION0,
    FWPM_SESSION_FLAG_DYNAMIC, FWPM_SUBLAYER0, FWP_ACTION_BLOCK, FWP_ACTION_PERMIT, FWP_BYTE_BLOB,
    FWP_BYTE_BLOB_TYPE, FWP_CONDITION_FLAG_IS_LOOPBACK, FWP_CONDITION_VALUE0,
    FWP_CONDITION_VALUE0_0, FWP_MATCH_EQUAL, FWP_MATCH_FLAGS_ALL_SET, FWP_UINT16, FWP_UINT32,
    FWP_UINT64, FWP_UINT8, FWP_V4_ADDR_AND_MASK, FWP_V4_ADDR_MASK, FWP_V6_ADDR_AND_MASK,
    FWP_V6_ADDR_MASK, FWP_VALUE0, FWP_VALUE0_0,
};
use windows_sys::Win32::System::Rpc::RPC_C_AUTHN_WINNT;

// Unique sublayer key owned by avel.exe (weight 0xFFFE, distinct from Xray's dynamic sublayer).
const AVEL_KILLSWITCH_SUBLAYER_KEY: GUID = GUID {
    data1: 0xa7c3_f841,
    data2: 0x9e12,
    data3: 0x4b6d,
    data4: [0x8c, 0x2f, 0x51, 0xd0, 0xe8, 0xa3, 0x7b, 0x49],
};

// Fail-closed WFP Kill-Switch owned by avel.exe inside a dynamic WFP session.
// Survives avel-core.exe crashes with 0 ms leak gap, and auto-cleans in kernel mode
// if avel.exe itself exits or is terminated.
pub struct WfpKillSwitch {
    engine: HANDLE,
    filter_ids: Vec<u64>,
}

impl WfpKillSwitch {
    pub fn new() -> Self {
        Self {
            engine: null_mut(),
            filter_ids: Vec::new(),
        }
    }

    pub fn is_engaged(&self) -> bool {
        !self.engine.is_null()
    }

    // Engage or atomically refresh the WFP Kill-Switch filters inside a transaction.
    // Permits loopback, avel-core.exe (by AppId), optional active TUN LUID, and non-DNS LAN;
    // blocks all other IPv4/IPv6 traffic (including DNS ports 53/853 outside TUN/core).
    pub fn engage(&mut self, core_exe: &Path, tun_luid: Option<u64>) -> Result<(), String> {
        unsafe {
            let mut opened_fresh = false;
            if self.engine.is_null() {
                let name_w = to_wide("avel-xray Kill-Switch");
                let desc_w = to_wide("Fail-closed WFP Kill-Switch session owned by avel.exe");
                let mut session: FWPM_SESSION0 = std::mem::zeroed();
                session.displayData = FWPM_DISPLAY_DATA0 {
                    name: name_w.as_ptr() as *mut u16,
                    description: desc_w.as_ptr() as *mut u16,
                };
                session.flags = FWPM_SESSION_FLAG_DYNAMIC;

                let mut engine: HANDLE = null_mut();
                let rc = FwpmEngineOpen0(
                    null(),
                    RPC_C_AUTHN_WINNT,
                    null(),
                    &session,
                    &mut engine,
                );
                if rc != 0 || engine.is_null() {
                    return Err(format!("FwpmEngineOpen0 failed (0x{:08X})", rc));
                }

                let sub_name_w = to_wide("avel-xray Kill-Switch Sublayer");
                let sub_desc_w = to_wide("Fail-closed outbound/inbound block outside TUN and LAN");
                let mut sublayer: FWPM_SUBLAYER0 = std::mem::zeroed();
                sublayer.subLayerKey = AVEL_KILLSWITCH_SUBLAYER_KEY;
                sublayer.displayData = FWPM_DISPLAY_DATA0 {
                    name: sub_name_w.as_ptr() as *mut u16,
                    description: sub_desc_w.as_ptr() as *mut u16,
                };
                sublayer.weight = 0xFFFE;

                let rc = FwpmSubLayerAdd0(engine, &sublayer, null_mut());
                if rc != 0 {
                    FwpmEngineClose0(engine);
                    return Err(format!("FwpmSubLayerAdd0 failed (0x{:08X})", rc));
                }
                self.engine = engine;
                opened_fresh = true;
            }

            let core_w = to_wide(&core_exe.to_string_lossy());
            let mut app_id: *mut FWP_BYTE_BLOB = null_mut();
            let rc = FwpmGetAppIdFromFileName0(core_w.as_ptr(), &mut app_id);
            if rc != 0 || app_id.is_null() {
                if opened_fresh {
                    self.disarm();
                }
                return Err(format!(
                    "FwpmGetAppIdFromFileName0 failed for {} (0x{:08X})",
                    core_exe.display(),
                    rc
                ));
            }

            let res = self.install_filters_tx(app_id, tun_luid);
            FwpmFreeMemory0(&mut app_id as *mut *mut FWP_BYTE_BLOB as *mut *mut core::ffi::c_void);

            if let Err(e) = res {
                if opened_fresh {
                    self.disarm();
                }
                return Err(e);
            }
            Ok(())
        }
    }

    unsafe fn install_filters_tx(
        &mut self,
        core_app_id: *mut FWP_BYTE_BLOB,
        tun_luid: Option<u64>,
    ) -> Result<(), String> {
        let rc = FwpmTransactionBegin0(self.engine, 0);
        if rc != 0 {
            return Err(format!("FwpmTransactionBegin0 failed (0x{:08X})", rc));
        }

        let mut new_ids: Vec<u64> = Vec::with_capacity(28);
        let build_res = (|| -> Result<(), String> {
            // Delete previous filter set inside the same transaction so there is 0 ms gap.
            for &id in &self.filter_ids {
                let _ = FwpmFilterDeleteById0(self.engine, id);
            }

            let connect_layers = [
                FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                FWPM_LAYER_ALE_AUTH_CONNECT_V6,
            ];
            let recv_layers = [
                FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
                FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
            ];
            let all_layers = [
                FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                FWPM_LAYER_ALE_AUTH_CONNECT_V6,
                FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
                FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
            ];

            // Weight 15: Permit loopback on all layers.
            let loopback_cond = FWPM_FILTER_CONDITION0 {
                fieldKey: FWPM_CONDITION_FLAGS,
                matchType: FWP_MATCH_FLAGS_ALL_SET,
                conditionValue: FWP_CONDITION_VALUE0 {
                    r#type: FWP_UINT32,
                    Anonymous: FWP_CONDITION_VALUE0_0 {
                        uint32: FWP_CONDITION_FLAG_IS_LOOPBACK,
                    },
                },
            };
            for layer in all_layers {
                new_ids.push(add_filter(
                    self.engine,
                    layer,
                    "Avel KS: permit loopback",
                    FWP_ACTION_PERMIT,
                    15,
                    &[loopback_cond],
                )?);
            }

            // Weight 14: Permit avel-core.exe so it can dial the VPN server and bootstrap DNS.
            let core_cond = FWPM_FILTER_CONDITION0 {
                fieldKey: FWPM_CONDITION_ALE_APP_ID,
                matchType: FWP_MATCH_EQUAL,
                conditionValue: FWP_CONDITION_VALUE0 {
                    r#type: FWP_BYTE_BLOB_TYPE,
                    Anonymous: FWP_CONDITION_VALUE0_0 {
                        byteBlob: core_app_id,
                    },
                },
            };
            for layer in all_layers {
                new_ids.push(add_filter(
                    self.engine,
                    layer,
                    "Avel KS: permit avel-core",
                    FWP_ACTION_PERMIT,
                    14,
                    &[core_cond],
                )?);
            }

            // Weight 13: Permit traffic routed strictly through active TUN LUID (if connected).
            if let Some(mut luid_val) = tun_luid {
                let luid_ptr: *mut u64 = &mut luid_val;
                let local_if = FWPM_FILTER_CONDITION0 {
                    fieldKey: FWPM_CONDITION_IP_LOCAL_INTERFACE,
                    matchType: FWP_MATCH_EQUAL,
                    conditionValue: FWP_CONDITION_VALUE0 {
                        r#type: FWP_UINT64,
                        Anonymous: FWP_CONDITION_VALUE0_0 { uint64: luid_ptr },
                    },
                };
                let nexthop_if = FWPM_FILTER_CONDITION0 {
                    fieldKey: FWPM_CONDITION_IP_NEXTHOP_INTERFACE,
                    matchType: FWP_MATCH_EQUAL,
                    conditionValue: FWP_CONDITION_VALUE0 {
                        r#type: FWP_UINT64,
                        Anonymous: FWP_CONDITION_VALUE0_0 { uint64: luid_ptr },
                    },
                };
                let arrival_if = FWPM_FILTER_CONDITION0 {
                    fieldKey: FWPM_CONDITION_IP_ARRIVAL_INTERFACE,
                    matchType: FWP_MATCH_EQUAL,
                    conditionValue: FWP_CONDITION_VALUE0 {
                        r#type: FWP_UINT64,
                        Anonymous: FWP_CONDITION_VALUE0_0 { uint64: luid_ptr },
                    },
                };
                for layer in connect_layers {
                    new_ids.push(add_filter(
                        self.engine,
                        layer,
                        "Avel KS: permit TUN outbound",
                        FWP_ACTION_PERMIT,
                        13,
                        &[local_if, nexthop_if],
                    )?);
                }
                for layer in recv_layers {
                    new_ids.push(add_filter(
                        self.engine,
                        layer,
                        "Avel KS: permit TUN inbound",
                        FWP_ACTION_PERMIT,
                        13,
                        &[arrival_if],
                    )?);
                }
            }

            // Weight 10: Block DNS (ports 53 and 853) outside loopback / avel-core / TUN
            // so even LAN router resolvers cannot leak queries when TUN is down.
            let dns_ports = [
                FWPM_FILTER_CONDITION0 {
                    fieldKey: FWPM_CONDITION_IP_REMOTE_PORT,
                    matchType: FWP_MATCH_EQUAL,
                    conditionValue: FWP_CONDITION_VALUE0 {
                        r#type: FWP_UINT16,
                        Anonymous: FWP_CONDITION_VALUE0_0 { uint16: 53 },
                    },
                },
                FWPM_FILTER_CONDITION0 {
                    fieldKey: FWPM_CONDITION_IP_REMOTE_PORT,
                    matchType: FWP_MATCH_EQUAL,
                    conditionValue: FWP_CONDITION_VALUE0 {
                        r#type: FWP_UINT16,
                        Anonymous: FWP_CONDITION_VALUE0_0 { uint16: 853 },
                    },
                },
            ];
            for layer in connect_layers {
                new_ids.push(add_filter(
                    self.engine,
                    layer,
                    "Avel KS: block non-TUN DNS",
                    FWP_ACTION_BLOCK,
                    10,
                    &dns_ports,
                )?);
            }

            // Weight 5: Permit private/link-local/multicast/broadcast LAN subnets.
            let mut v4_lan = [
                FWP_V4_ADDR_AND_MASK { addr: u32::from_be_bytes([10, 0, 0, 0]), mask: 0xFF00_0000 },
                FWP_V4_ADDR_AND_MASK { addr: u32::from_be_bytes([172, 16, 0, 0]), mask: 0xFFF0_0000 },
                FWP_V4_ADDR_AND_MASK { addr: u32::from_be_bytes([192, 168, 0, 0]), mask: 0xFFFF_0000 },
                FWP_V4_ADDR_AND_MASK { addr: u32::from_be_bytes([169, 254, 0, 0]), mask: 0xFFFF_0000 },
                FWP_V4_ADDR_AND_MASK { addr: u32::from_be_bytes([224, 0, 0, 0]), mask: 0xF000_0000 },
                FWP_V4_ADDR_AND_MASK { addr: u32::from_be_bytes([255, 255, 255, 255]), mask: 0xFFFF_FFFF },
            ];
            let v4_conds: Vec<FWPM_FILTER_CONDITION0> = v4_lan
                .iter_mut()
                .map(|m| FWPM_FILTER_CONDITION0 {
                    fieldKey: FWPM_CONDITION_IP_REMOTE_ADDRESS,
                    matchType: FWP_MATCH_EQUAL,
                    conditionValue: FWP_CONDITION_VALUE0 {
                        r#type: FWP_V4_ADDR_MASK,
                        Anonymous: FWP_CONDITION_VALUE0_0 {
                            v4AddrMask: m as *mut FWP_V4_ADDR_AND_MASK,
                        },
                    },
                })
                .collect();
            for layer in [
                FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
            ] {
                new_ids.push(add_filter(
                    self.engine,
                    layer,
                    "Avel KS: permit LAN IPv4",
                    FWP_ACTION_PERMIT,
                    5,
                    &v4_conds,
                )?);
            }

            let mut v6_lan = [
                FWP_V6_ADDR_AND_MASK {
                    addr: [0xfc, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
                    prefixLength: 7,
                },
                FWP_V6_ADDR_AND_MASK {
                    addr: [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
                    prefixLength: 10,
                },
                FWP_V6_ADDR_AND_MASK {
                    addr: [0xff, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
                    prefixLength: 8,
                },
            ];
            let v6_conds: Vec<FWPM_FILTER_CONDITION0> = v6_lan
                .iter_mut()
                .map(|m| FWPM_FILTER_CONDITION0 {
                    fieldKey: FWPM_CONDITION_IP_REMOTE_ADDRESS,
                    matchType: FWP_MATCH_EQUAL,
                    conditionValue: FWP_CONDITION_VALUE0 {
                        r#type: FWP_V6_ADDR_MASK,
                        Anonymous: FWP_CONDITION_VALUE0_0 {
                            v6AddrMask: m as *mut FWP_V6_ADDR_AND_MASK,
                        },
                    },
                })
                .collect();
            for layer in [
                FWPM_LAYER_ALE_AUTH_CONNECT_V6,
                FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
            ] {
                new_ids.push(add_filter(
                    self.engine,
                    layer,
                    "Avel KS: permit LAN IPv6",
                    FWP_ACTION_PERMIT,
                    5,
                    &v6_conds,
                )?);
            }

            // Weight 1: Catch-all BLOCK for all other IPv4 & IPv6 traffic.
            for layer in all_layers {
                new_ids.push(add_filter(
                    self.engine,
                    layer,
                    "Avel KS: block all non-LAN",
                    FWP_ACTION_BLOCK,
                    1,
                    &[],
                )?);
            }
            Ok(())
        })();

        match build_res {
            Ok(()) => {
                let commit_rc = FwpmTransactionCommit0(self.engine);
                if commit_rc != 0 {
                    let _ = FwpmTransactionAbort0(self.engine);
                    return Err(format!("FwpmTransactionCommit0 failed (0x{:08X})", commit_rc));
                }
                self.filter_ids = new_ids;
                Ok(())
            }
            Err(e) => {
                let _ = FwpmTransactionAbort0(self.engine);
                Err(e)
            }
        }
    }

    pub fn disarm(&mut self) {
        unsafe {
            if !self.engine.is_null() {
                let _ = FwpmEngineClose0(self.engine);
                self.engine = null_mut();
            }
            self.filter_ids.clear();
        }
    }
}

impl Drop for WfpKillSwitch {
    fn drop(&mut self) {
        self.disarm();
    }
}

unsafe fn add_filter(
    engine: HANDLE,
    layer: GUID,
    name: &str,
    action: u32,
    weight: u8,
    conditions: &[FWPM_FILTER_CONDITION0],
) -> Result<u64, String> {
    let name_w = to_wide(name);
    let mut filter: FWPM_FILTER0 = std::mem::zeroed();
    filter.displayData = FWPM_DISPLAY_DATA0 {
        name: name_w.as_ptr() as *mut u16,
        description: null_mut(),
    };
    filter.layerKey = layer;
    filter.subLayerKey = AVEL_KILLSWITCH_SUBLAYER_KEY;
    filter.weight = FWP_VALUE0 {
        r#type: FWP_UINT8,
        Anonymous: FWP_VALUE0_0 { uint8: weight },
    };
    filter.numFilterConditions = conditions.len() as u32;
    filter.filterCondition = if conditions.is_empty() {
        null_mut()
    } else {
        conditions.as_ptr() as *mut FWPM_FILTER_CONDITION0
    };
    filter.action = FWPM_ACTION0 {
        r#type: action,
        Anonymous: std::mem::zeroed(),
    };

    let mut id: u64 = 0;
    let rc = FwpmFilterAdd0(engine, &filter, null_mut(), &mut id);
    if rc != 0 {
        return Err(format!("FwpmFilterAdd0 '{}' failed (0x{:08X})", name, rc));
    }
    Ok(id)
}
