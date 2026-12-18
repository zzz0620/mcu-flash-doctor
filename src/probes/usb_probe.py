"""Windows 原生只读 USB 调试器与驱动探针（SetupAPI + CfgMgr32）。

特点：
- 完全只读调用 Windows SetupAPI / CfgMgr32，不写入注册表，不拉起外部 PowerShell 慢进程。
- 精确采集每个 USB 调试器设备的 VID/PID、实际绑定驱动服务名（STTub30/WinUSB/HidUsb/FTDIBUS）、
  PnP ProblemCode（0=正常，28=未装驱动，10=启动失败，43=硬件描述符失败等）。
- 正确区分 USB 复合父设备（usbccgp）与调试子接口（MI_00 等），避免把复合设备误判为驱动错误。
"""

from __future__ import annotations

import ctypes
import ctypes.wintypes as wt
import re
import sys
from typing import Iterable

from ..models import ProbeVendor, UsbDebugDevice, UsbSnapshot
from ..rules_loader import RulesDatabase, UsbProbeSignature

DIGCF_PRESENT = 0x00000002
DIGCF_ALLCLASSES = 0x00000004
SPDRP_DEVICEDESC = 0x00000000
SPDRP_SERVICE = 0x00000004
SPDRP_CLASS = 0x00000007
SPDRP_FRIENDLYNAME = 0x0000000C
DN_HAS_PROBLEM = 0x00000400

_PROBLEM_MAP = {
    -1: "无法查询设备状态（CM_Get_DevNode_Status 调用失败）",
    0: "正常",
    1: "Code 1: 设备配置不正确",
    10: "Code 10: 设备无法启动（常见于驱动不兼容或固件异常）",
    18: "Code 18: 需要重新安装此设备的驱动程序",
    22: "Code 22: 设备已被禁用",
    28: "Code 28: 未安装此设备的驱动程序",
    31: "Code 31: Windows 无法加载设备所需驱动",
    39: "Code 39: 驱动程序损坏或丢失",
    43: "Code 43: 设备报告异常被 Windows 停止（常见于 USB 供电不足/硬件异常）",
    45: "Code 45: 设备当前未连接",
    52: "Code 52: 驱动程序数字签名未验证",
}

_VID_PID_RE = re.compile(r"VID_([0-9A-F]{4})&PID_([0-9A-F]{4})", re.IGNORECASE)
_MI_RE = re.compile(r"&MI_([0-9A-F]{2})", re.IGNORECASE)


class SP_DEVINFO_DATA(ctypes.Structure):
    _fields_ = [
        ("cbSize", wt.DWORD),
        ("ClassGuid", ctypes.c_byte * 16),
        ("DevInst", wt.DWORD),
        ("Reserved", ctypes.c_void_p),
    ]


def _get_registry_property(setupapi, hdevinfo, devinfo_data, prop_id: int) -> str:
    reg_type = wt.DWORD()
    req_size = wt.DWORD()
    setupapi.SetupDiGetDeviceRegistryPropertyW(
        hdevinfo,
        ctypes.byref(devinfo_data),
        prop_id,
        ctypes.byref(reg_type),
        None,
        0,
        ctypes.byref(req_size),
    )
    if req_size.value == 0:
        return ""
    buf = ctypes.create_unicode_buffer((req_size.value // 2) + 2)
    ok = setupapi.SetupDiGetDeviceRegistryPropertyW(
        hdevinfo,
        ctypes.byref(devinfo_data),
        prop_id,
        ctypes.byref(reg_type),
        ctypes.byref(buf),
        req_size.value,
        None,
    )
    return buf.value.strip() if ok else ""


def _get_instance_id(setupapi, hdevinfo, devinfo_data) -> str:
    req_size = wt.DWORD()
    setupapi.SetupDiGetDeviceInstanceIdW(
        hdevinfo, ctypes.byref(devinfo_data), None, 0, ctypes.byref(req_size)
    )
    if req_size.value == 0:
        return ""
    buf = ctypes.create_unicode_buffer(req_size.value + 2)
    ok = setupapi.SetupDiGetDeviceInstanceIdW(
        hdevinfo, ctypes.byref(devinfo_data), buf, req_size.value, None
    )
    return buf.value.strip() if ok else ""


def _get_problem_code(cfgmgr32, dev_inst: int) -> int:
    status = wt.ULONG()
    problem = wt.ULONG()
    ret = cfgmgr32.CM_Get_DevNode_Status(
        ctypes.byref(status), ctypes.byref(problem), dev_inst, 0
    )
    if ret != 0:
        return -1
    if status.value & DN_HAS_PROBLEM:
        return int(problem.value)
    return 0


def _match_signature(
    vid: str, pid: str, name: str, signatures: Iterable[UsbProbeSignature]
) -> UsbProbeSignature | None:
    vid_u = vid.upper()
    pid_u = pid.upper()
    for sig in signatures:
        if sig.vid == vid_u and (sig.pid == pid_u or sig.pid == "*"):
            return sig
    # 兜底识别未列入固定 VID/PID 的开源 CMSIS-DAP / DAPLink
    name_l = name.lower()
    if any(k in name_l for k in ("cmsis-dap", "daplink", "dap-link", "st-link", "stlink", "j-link", "jlink")):
        if "st-link" in name_l or "stlink" in name_l:
            return UsbProbeSignature(vid_u, pid_u, ProbeVendor.STLINK, name, True, False, False, "stlink")
        if "j-link" in name_l or "jlink" in name_l:
            return UsbProbeSignature(vid_u, pid_u, ProbeVendor.JLINK, name, True, True, False, "jlink")
        return UsbProbeSignature(vid_u, pid_u, ProbeVendor.CMSIS_DAP, name, True, True, True, "cmsis-dap")
    return None


def _collect_serial_ports_by_vid_pid() -> tuple[dict[tuple[str, str], list[str]], str]:
    ports_map: dict[tuple[str, str], list[str]] = {}
    try:
        from serial.tools import list_ports

        for p in list_ports.comports():
            if p.vid is not None and p.pid is not None:
                key = (f"{p.vid:04X}", f"{p.pid:04X}")
                ports_map.setdefault(key, []).append(f"{p.device} ({p.description})")
        return ports_map, ""
    except Exception as exc:
        return ports_map, f"串口枚举模块加载失败: {exc}"


def _is_non_debug_child_interface(dev_class: str, service: str, desc: str) -> bool:
    """过滤复合调试器下的纯串口/纯大容量存储子接口，避免误把串口或 U 盘当成调试接口。"""
    cls_l = dev_class.lower()
    svc_l = service.lower()
    desc_l = desc.lower()
    if cls_l in ("ports", "diskdrive", "volume", "usbstor"):
        return True
    if svc_l in ("usbser", "usbstor", "ftser2k", "disk"):
        return True
    if "mass storage" in desc_l or "virtual com" in desc_l or "usb serial port" in desc_l:
        return True
    return False


def probe_usb_devices(rules: RulesDatabase) -> UsbSnapshot:
    """只读枚举当前接入本机的 USB 调试器及真实驱动绑定状态。"""
    if sys.platform != "win32":
        return UsbSnapshot(probe_ok=False, probe_error="当前 USB 驱动探针仅支持 Windows 平台")

    try:
        setupapi = ctypes.windll.setupapi
        cfgmgr32 = ctypes.windll.cfgmgr32
        setupapi.SetupDiGetClassDevsW.restype = ctypes.c_void_p
        setupapi.SetupDiGetClassDevsW.argtypes = [ctypes.c_void_p, wt.LPCWSTR, wt.HWND, wt.DWORD]
        setupapi.SetupDiEnumDeviceInfo.argtypes = [ctypes.c_void_p, wt.DWORD, ctypes.POINTER(SP_DEVINFO_DATA)]
        setupapi.SetupDiDestroyDeviceInfoList.argtypes = [ctypes.c_void_p]
        setupapi.SetupDiGetDeviceInstanceIdW.argtypes = [
            ctypes.c_void_p, ctypes.POINTER(SP_DEVINFO_DATA), wt.LPWSTR, wt.DWORD, ctypes.POINTER(wt.DWORD)
        ]
        setupapi.SetupDiGetDeviceRegistryPropertyW.argtypes = [
            ctypes.c_void_p, ctypes.POINTER(SP_DEVINFO_DATA), wt.DWORD,
            ctypes.POINTER(wt.DWORD), ctypes.c_void_p, wt.DWORD, ctypes.POINTER(wt.DWORD)
        ]
        cfgmgr32.CM_Get_DevNode_Status.argtypes = [
            ctypes.POINTER(wt.ULONG), ctypes.POINTER(wt.ULONG), wt.DWORD, wt.ULONG
        ]
    except Exception as exc:
        return UsbSnapshot(probe_ok=False, probe_error=f"加载 Windows SetupAPI 失败: {exc}")

    hdevinfo = setupapi.SetupDiGetClassDevsW(None, "USB", None, DIGCF_PRESENT | DIGCF_ALLCLASSES)
    if not hdevinfo or hdevinfo == ctypes.c_void_p(-1).value:
        return UsbSnapshot(probe_ok=False, probe_error="SetupDiGetClassDevsW 调用失败")

    serial_map, serial_err = _collect_serial_ports_by_vid_pid()
    raw_matches: list[tuple[str, str, str, str, str, str, int, UsbProbeSignature]] = []
    raw_usb_count = 0

    try:
        idx = 0
        devinfo = SP_DEVINFO_DATA()
        devinfo.cbSize = ctypes.sizeof(SP_DEVINFO_DATA)
        while setupapi.SetupDiEnumDeviceInfo(hdevinfo, idx, ctypes.byref(devinfo)):
            idx += 1
            raw_usb_count += 1
            inst_id = _get_instance_id(setupapi, hdevinfo, devinfo)
            m = _VID_PID_RE.search(inst_id)
            if not m:
                continue
            vid, pid = m.group(1).upper(), m.group(2).upper()
            friendly = _get_registry_property(setupapi, hdevinfo, devinfo, SPDRP_FRIENDLYNAME)
            desc = _get_registry_property(setupapi, hdevinfo, devinfo, SPDRP_DEVICEDESC)
            service = _get_registry_property(setupapi, hdevinfo, devinfo, SPDRP_SERVICE)
            dev_class = _get_registry_property(setupapi, hdevinfo, devinfo, SPDRP_CLASS)
            display_name = friendly or desc or inst_id

            sig = _match_signature(vid, pid, display_name, rules.usb_probes)
            if not sig:
                continue
            if _is_non_debug_child_interface(dev_class, service, display_name):
                continue

            prob = _get_problem_code(cfgmgr32, devinfo.DevInst)
            raw_matches.append((inst_id, vid, pid, display_name, service, desc, prob, sig))
    finally:
        setupapi.SetupDiDestroyDeviceInfoList(hdevinfo)

    # 复合设备归并：若同一 (VID, PID) 同时存在 usbccgp 父节点和 MI_xx 调试子接口，
    # 优先保留调试子接口，同时绝不丢弃任何存在 PnP 异常（problem_code != 0）的故障节点！
    grouped: dict[tuple[str, str], list[tuple[str, str, str, str, str, str, int, UsbProbeSignature]]] = {}
    for row in raw_matches:
        grouped.setdefault((row[1], row[2]), []).append(row)

    devices: list[UsbDebugDevice] = []
    for (vid, pid), rows in grouped.items():
        children = [r for r in rows if _MI_RE.search(r[0]) and r[4].lower() != "usbccgp"]
        faulty_parents = [r for r in rows if r not in children and r[6] != 0]
        if children:
            selected = children + faulty_parents
        else:
            selected = rows
        # 对 FT2232 双通道，Interface 0 (MI_00) 通常是 JTAG，Interface 1 (MI_01) 通常是 UART；仅保留正常 MI_00 与全部故障项
        if vid == "0403" and pid in ("6010", "6011") and len(selected) > 1:
            mi00 = [r for r in selected if "&MI_00" in r[0].upper() or r[6] != 0]
            if mi00:
                selected = mi00

        for inst_id, v, p, display_name, service, desc, prob, sig in selected:
            svc_l = service.lower()
            hint = sig.interface_hint
            if sig.vendor == ProbeVendor.CMSIS_DAP:
                if "winusb" in svc_l:
                    hint = "cmsis-dap-v2 (WinUSB)"
                elif "hid" in svc_l:
                    hint = "cmsis-dap-v1 (HID)"
            elif sig.vendor == ProbeVendor.STLINK:
                hint = f"{sig.interface_hint} ({service or '无驱动'})"
            elif sig.vendor == ProbeVendor.FTDI_JTAG:
                hint = f"{sig.interface_hint} ({service or '无驱动'})"

            devices.append(
                UsbDebugDevice(
                    instance_id=inst_id,
                    name=f"{sig.name} [{display_name}]" if display_name != sig.name else sig.name,
                    vendor=sig.vendor,
                    vid=v,
                    pid=p,
                    service=service or "(未绑定)",
                    driver_desc=desc or display_name,
                    problem_code=prob,
                    problem_desc=_PROBLEM_MAP.get(prob, f"Code {prob}: Windows 设备管理器报告异常"),
                    is_present=True,
                    supports_swd=sig.supports_swd,
                    supports_jtag=sig.supports_jtag,
                    jtag_uncertain=sig.jtag_uncertain,
                    serial_ports=serial_map.get((v, p), []),
                    interface_hint=hint,
                )
            )

    return UsbSnapshot(probe_ok=True, serial_probe_error=serial_err, devices=devices, raw_usb_count=raw_usb_count)
