use std::mem::size_of;

use crate::winapi::*;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AccessLevel {
    FullRead,
    Limited,
    Protected,
}

impl AccessLevel {
    pub fn label_tr(self) -> &'static str {
        match self {
            AccessLevel::FullRead => "Tam (RAM)",
            AccessLevel::Limited => "Kısıtlı",
            AccessLevel::Protected => "Korumalı",
        }
    }

    pub fn json_str(self) -> &'static str {
        match self {
            AccessLevel::FullRead => "full",
            AccessLevel::Limited => "limited",
            AccessLevel::Protected => "protected",
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct SystemMemory {
    pub total_phys: u64,
    pub avail_phys: u64,
    pub used_phys: u64,
    pub memory_load_pct: u32,
    pub total_pagefile: u64,
    pub avail_pagefile: u64,
    pub used_pagefile: u64,
    pub commit_total: u64,
    pub commit_limit: u64,
    pub commit_peak: u64,
    pub system_cache: u64,
    pub kernel_total: u64,
    pub kernel_paged: u64,
    pub kernel_nonpaged: u64,
    pub page_size: u64,
    pub handle_count: u32,
    pub process_count: u32,
    pub thread_count: u32,
}

#[derive(Clone, Debug)]
pub struct ProcessInfo {
    pub pid: u32,
    pub ppid: u32,
    pub name: String,
    pub exe_path: String,
    pub access: AccessLevel,
    pub working_set: u64,
    pub peak_working_set: u64,
    pub private_bytes: u64,
    pub pagefile_usage: u64,
    pub page_faults: u32,
    pub thread_count: u32,
    pub base_priority: i32,
    pub handle_count: u32,
    pub io_read_bytes: u64,
    pub io_write_bytes: u64,
    pub delta_ws: i64,
    pub delta_private: i64,
    pub delta_faults: u32,
}

#[derive(Clone, Debug)]
pub struct MemoryRegion {
    pub base_address: usize,
    pub allocation_base: usize,
    pub size: usize,
    pub state: u32,
    pub protect: u32,
    pub region_type: u32,
    pub mapped_file: String,
}

impl MemoryRegion {
    pub fn state_str(&self) -> &'static str {
        match self.state {
            MEM_COMMIT => "COMMIT",
            MEM_RESERVE => "RESERVE",
            MEM_FREE => "FREE",
            _ => "OTHER",
        }
    }

    pub fn type_str(&self) -> &'static str {
        match self.region_type {
            MEM_PRIVATE => "PRIVATE",
            MEM_IMAGE => "IMAGE",
            MEM_MAPPED => "MAPPED",
            _ => "-",
        }
    }

    pub fn protect_str(&self) -> String {
        protect_to_string(self.protect)
    }

    pub fn is_committed(&self) -> bool {
        self.state == MEM_COMMIT
    }

    pub fn is_guard(&self) -> bool {
        (self.protect & PAGE_GUARD) != 0
    }

    pub fn is_readable(&self) -> bool {
        if !self.is_committed() || self.is_guard() {
            return false;
        }
        let base = self.protect & 0xFF;
        matches!(
            base,
            PAGE_READONLY
                | PAGE_READWRITE
                | PAGE_WRITECOPY
                | PAGE_EXECUTE_READ
                | PAGE_EXECUTE_READWRITE
                | PAGE_EXECUTE_WRITECOPY
        )
    }

    pub fn is_writable(&self) -> bool {
        let base = self.protect & 0xFF;
        matches!(
            base,
            PAGE_READWRITE | PAGE_WRITECOPY | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY
        )
    }

    pub fn is_executable(&self) -> bool {
        let base = self.protect & 0xFF;
        matches!(
            base,
            PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY
        )
    }
}

#[derive(Clone, Debug, Default)]
pub struct RegionSummary {
    pub total_regions: usize,
    pub committed_bytes: u64,
    pub reserved_bytes: u64,
    pub private_bytes: u64,
    pub image_bytes: u64,
    pub mapped_bytes: u64,
    pub readable_bytes: u64,
    pub writable_bytes: u64,
    pub executable_bytes: u64,
}

#[derive(Clone, Debug)]
pub struct ModuleInfo {
    pub name: String,
    pub path: String,
    pub base_address: usize,
    pub size: u32,
}

#[derive(Clone, Debug)]
pub struct ThreadInfo {
    pub tid: u32,
    pub owner_pid: u32,
    pub base_priority: i32,
    pub delta_priority: i32,
}

#[derive(Clone, Debug)]
pub struct FoundString {
    pub address: usize,
    pub encoding: &'static str,
    pub text: String,
}

#[derive(Clone, Debug)]
pub struct SearchHit {
    pub address: usize,
    pub encoding: &'static str,
    pub context: String,
}

/// Attempts to enable `SeDebugPrivilege` on the current process token so protected
/// system/admin processes can be inspected when running elevated.
pub fn enable_debug_privilege() -> bool {
    unsafe {
        let mut token: HANDLE = std::ptr::null_mut();
        if OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
            &mut token,
        ) == 0
        {
            return false;
        }
        let _token_guard = SafeHandle(token);

        let priv_name = to_wide_null("SeDebugPrivilege");
        let mut luid = LUID::default();
        if LookupPrivilegeValueW(std::ptr::null(), priv_name.as_ptr(), &mut luid) == 0 {
            return false;
        }

        let tp = TOKEN_PRIVILEGES {
            PrivilegeCount: 1,
            Privileges: [LUID_AND_ATTRIBUTES {
                Luid: luid,
                Attributes: SE_PRIVILEGE_ENABLED,
            }],
        };

        let ok = AdjustTokenPrivileges(
            token,
            0,
            &tp,
            size_of::<TOKEN_PRIVILEGES>() as DWORD,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        );
        ok != 0 && GetLastError() == 0
    }
}

/// Returns current local wall-clock time formatted as `"HH:MM:SS"`.
pub fn get_local_hms() -> String {
    unsafe {
        let mut st = SYSTEMTIME::default();
        GetLocalTime(&mut st);
        format!("{:02}:{:02}:{:02}", st.wHour, st.wMinute, st.wSecond)
    }
}

/// Reads global physical memory, commit charge, and kernel pool statistics.
pub fn read_system_memory() -> Result<SystemMemory, String> {
    unsafe {
        let mut ms = MEMORYSTATUSEX {
            dwLength: size_of::<MEMORYSTATUSEX>() as DWORD,
            ..Default::default()
        };
        if GlobalMemoryStatusEx(&mut ms) == 0 {
            return Err(format!(
                "GlobalMemoryStatusEx başarısız (hata {})",
                GetLastError()
            ));
        }

        let mut pi = PERFORMANCE_INFORMATION {
            cb: size_of::<PERFORMANCE_INFORMATION>() as DWORD,
            ..Default::default()
        };
        if GetPerformanceInfo(&mut pi, pi.cb) == 0 {
            return Err(format!(
                "GetPerformanceInfo başarısız (hata {})",
                GetLastError()
            ));
        }

        let page_size = (pi.PageSize as u64).max(4096);
        let used_phys = ms.ullTotalPhys.saturating_sub(ms.ullAvailPhys);
        let used_pagefile = ms.ullTotalPageFile.saturating_sub(ms.ullAvailPageFile);

        Ok(SystemMemory {
            total_phys: ms.ullTotalPhys,
            avail_phys: ms.ullAvailPhys,
            used_phys,
            memory_load_pct: ms.dwMemoryLoad,
            total_pagefile: ms.ullTotalPageFile,
            avail_pagefile: ms.ullAvailPageFile,
            used_pagefile,
            commit_total: (pi.CommitTotal as u64).saturating_mul(page_size),
            commit_limit: (pi.CommitLimit as u64).saturating_mul(page_size),
            commit_peak: (pi.CommitPeak as u64).saturating_mul(page_size),
            system_cache: (pi.SystemCache as u64).saturating_mul(page_size),
            kernel_total: (pi.KernelTotal as u64).saturating_mul(page_size),
            kernel_paged: (pi.KernelPaged as u64).saturating_mul(page_size),
            kernel_nonpaged: (pi.KernelNonpaged as u64).saturating_mul(page_size),
            page_size,
            handle_count: pi.HandleCount,
            process_count: pi.ProcessCount,
            thread_count: pi.ThreadCount,
        })
    }
}

fn open_process_best_effort(pid: u32) -> (Option<SafeHandle>, AccessLevel) {
    if pid == 0 {
        return (None, AccessLevel::Protected);
    }
    unsafe {
        let full = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, 0, pid);
        if !full.is_null() {
            return (Some(SafeHandle(full)), AccessLevel::FullRead);
        }
        let limited = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if !limited.is_null() {
            return (Some(SafeHandle(limited)), AccessLevel::Limited);
        }
        (None, AccessLevel::Protected)
    }
}

fn open_process_for_vm_read(pid: u32) -> Result<SafeHandle, String> {
    unsafe {
        let h = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, 0, pid);
        if !h.is_null() {
            return Ok(SafeHandle(h));
        }
        let h_read = OpenProcess(PROCESS_VM_READ, 0, pid);
        if !h_read.is_null() {
            return Ok(SafeHandle(h_read));
        }
        let err = GetLastError();
        Err(format!(
            "PID {} için bellek okuma erişimi alınamadı (Win32 hata: {} - Yönetici yetkisi gerekebilir)",
            pid, err
        ))
    }
}

/// Takes a snapshot of all currently running processes and their RAM counters.
pub fn snapshot_processes() -> Result<Vec<ProcessInfo>, String> {
    unsafe {
        let snap_raw = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snap_raw == INVALID_HANDLE_VALUE || snap_raw.is_null() {
            return Err(format!(
                "CreateToolhelp32Snapshot(PROCESS) başarısız (hata {})",
                GetLastError()
            ));
        }
        let snap = SafeHandle(snap_raw);

        let mut pe = PROCESSENTRY32W::default();
        if Process32FirstW(snap.raw(), &mut pe) == 0 {
            return Err(format!("Process32FirstW başarısız (hata {})", GetLastError()));
        }

        let mut processes = Vec::with_capacity(256);
        loop {
            let pid = pe.th32ProcessID;
            let mut name = wide_buf_to_string(&pe.szExeFile);
            if pid == 0 && name.is_empty() {
                name = "[System Idle Process]".to_string();
            }

            let (handle_opt, access) = open_process_best_effort(pid);
            let mut exe_path = String::new();
            let mut working_set = 0u64;
            let mut peak_working_set = 0u64;
            let mut private_bytes = 0u64;
            let mut pagefile_usage = 0u64;
            let mut page_faults = 0u32;
            let mut handle_count = 0u32;
            let mut io_read_bytes = 0u64;
            let mut io_write_bytes = 0u64;

            if let Some(ref handle) = handle_opt {
                let mut path_buf = [0u16; 1024];
                let mut path_len = path_buf.len() as DWORD;
                if QueryFullProcessImageNameW(handle.raw(), 0, path_buf.as_mut_ptr(), &mut path_len)
                    != 0
                {
                    exe_path = String::from_utf16_lossy(&path_buf[..path_len as usize]);
                }

                let mut pmc = PROCESS_MEMORY_COUNTERS_EX {
                    cb: size_of::<PROCESS_MEMORY_COUNTERS_EX>() as DWORD,
                    ..Default::default()
                };
                if GetProcessMemoryInfo(handle.raw(), &mut pmc, pmc.cb) != 0 {
                    working_set = pmc.WorkingSetSize as u64;
                    peak_working_set = pmc.PeakWorkingSetSize as u64;
                    private_bytes = pmc.PrivateUsage as u64;
                    pagefile_usage = pmc.PagefileUsage as u64;
                    page_faults = pmc.PageFaultCount;
                }

                let mut hc: DWORD = 0;
                if GetProcessHandleCount(handle.raw(), &mut hc) != 0 {
                    handle_count = hc;
                }

                let mut io = IO_COUNTERS::default();
                if GetProcessIoCounters(handle.raw(), &mut io) != 0 {
                    io_read_bytes = io.ReadTransferCount;
                    io_write_bytes = io.WriteTransferCount;
                }
            }

            processes.push(ProcessInfo {
                pid,
                ppid: pe.th32ParentProcessID,
                name,
                exe_path,
                access,
                working_set,
                peak_working_set,
                private_bytes,
                pagefile_usage,
                page_faults,
                thread_count: pe.cntThreads,
                base_priority: pe.pcPriClassBase,
                handle_count,
                io_read_bytes,
                io_write_bytes,
                delta_ws: 0,
                delta_private: 0,
                delta_faults: 0,
            });

            pe = PROCESSENTRY32W::default();
            if Process32NextW(snap.raw(), &mut pe) == 0 {
                break;
            }
        }

        Ok(processes)
    }
}

/// Queries all committed and reserved virtual memory regions of a target process.
pub fn inspect_regions(pid: u32) -> Result<Vec<MemoryRegion>, String> {
    let handle = open_process_for_vm_read(pid).or_else(|err| {
        let (opt, _) = open_process_best_effort(pid);
        opt.ok_or(err)
    })?;

    unsafe {
        let mut sys_info = SYSTEM_INFO::default();
        GetSystemInfo(&mut sys_info);
        let max_addr = sys_info.lpMaximumApplicationAddress as usize;

        let mut regions = Vec::with_capacity(256);
        let mut addr: usize = 0;
        let mut map_buf = [0u16; 512];

        while addr < max_addr {
            let mut mbi = MEMORY_BASIC_INFORMATION::default();
            let queried = VirtualQueryEx(
                handle.raw(),
                addr as LPCVOID,
                &mut mbi,
                size_of::<MEMORY_BASIC_INFORMATION>(),
            );
            if queried == 0 || mbi.RegionSize == 0 {
                break;
            }

            if mbi.State == MEM_COMMIT || mbi.State == MEM_RESERVE {
                let mut mapped_file = String::new();
                if mbi.State == MEM_COMMIT
                    && (mbi.Type == MEM_IMAGE || mbi.Type == MEM_MAPPED)
                {
                    let len = GetMappedFileNameW(
                        handle.raw(),
                        mbi.BaseAddress,
                        map_buf.as_mut_ptr(),
                        map_buf.len() as DWORD,
                    );
                    if len > 0 {
                        let full = String::from_utf16_lossy(
                            &map_buf[..(len as usize).min(map_buf.len())],
                        );
                        mapped_file = shorten_device_path(&full);
                    }
                }

                regions.push(MemoryRegion {
                    base_address: mbi.BaseAddress as usize,
                    allocation_base: mbi.AllocationBase as usize,
                    size: mbi.RegionSize,
                    state: mbi.State,
                    protect: mbi.Protect,
                    region_type: mbi.Type,
                    mapped_file,
                });
            }

            match addr.checked_add(mbi.RegionSize) {
                Some(next) if next > addr => addr = next,
                _ => break,
            }
        }

        Ok(regions)
    }
}

pub fn summarize_regions(regions: &[MemoryRegion]) -> RegionSummary {
    let mut sum = RegionSummary {
        total_regions: regions.len(),
        ..Default::default()
    };
    for r in regions {
        let sz = r.size as u64;
        if r.state == MEM_COMMIT {
            sum.committed_bytes = sum.committed_bytes.saturating_add(sz);
            match r.region_type {
                MEM_PRIVATE => sum.private_bytes = sum.private_bytes.saturating_add(sz),
                MEM_IMAGE => sum.image_bytes = sum.image_bytes.saturating_add(sz),
                MEM_MAPPED => sum.mapped_bytes = sum.mapped_bytes.saturating_add(sz),
                _ => {}
            }
            if r.is_readable() {
                sum.readable_bytes = sum.readable_bytes.saturating_add(sz);
            }
            if r.is_writable() {
                sum.writable_bytes = sum.writable_bytes.saturating_add(sz);
            }
            if r.is_executable() {
                sum.executable_bytes = sum.executable_bytes.saturating_add(sz);
            }
        } else if r.state == MEM_RESERVE {
            sum.reserved_bytes = sum.reserved_bytes.saturating_add(sz);
        }
    }
    sum
}

/// Enumerates loaded DLL and EXE modules inside the target process.
pub fn inspect_modules(pid: u32) -> Result<Vec<ModuleInfo>, String> {
    unsafe {
        let mut snap_raw = INVALID_HANDLE_VALUE;
        for _ in 0..4 {
            snap_raw = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
            if snap_raw != INVALID_HANDLE_VALUE && !snap_raw.is_null() {
                break;
            }
            // ERROR_BAD_LENGTH (24) can happen transiently while loader lock is busy.
            if GetLastError() != 24 {
                break;
            }
        }
        if snap_raw == INVALID_HANDLE_VALUE || snap_raw.is_null() {
            return Err(format!(
                "PID {} için modüller okunamadı (Win32 hata: {})",
                pid,
                GetLastError()
            ));
        }
        let snap = SafeHandle(snap_raw);

        let mut me = MODULEENTRY32W::default();
        if Module32FirstW(snap.raw(), &mut me) == 0 {
            return Err(format!("Module32FirstW başarısız (hata {})", GetLastError()));
        }

        let mut modules = Vec::with_capacity(64);
        loop {
            modules.push(ModuleInfo {
                name: wide_buf_to_string(&me.szModule),
                path: wide_buf_to_string(&me.szExePath),
                base_address: me.modBaseAddr as usize,
                size: me.modBaseSize,
            });
            me = MODULEENTRY32W::default();
            if Module32NextW(snap.raw(), &mut me) == 0 {
                break;
            }
        }
        Ok(modules)
    }
}

/// Enumerates all active threads belonging to `pid`.
pub fn inspect_threads(pid: u32) -> Result<Vec<ThreadInfo>, String> {
    unsafe {
        let snap_raw = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
        if snap_raw == INVALID_HANDLE_VALUE || snap_raw.is_null() {
            return Err(format!(
                "CreateToolhelp32Snapshot(THREAD) başarısız (hata {})",
                GetLastError()
            ));
        }
        let snap = SafeHandle(snap_raw);

        let mut te = THREADENTRY32 {
            dwSize: size_of::<THREADENTRY32>() as DWORD,
            ..Default::default()
        };
        if Thread32First(snap.raw(), &mut te) == 0 {
            return Err(format!("Thread32First başarısız (hata {})", GetLastError()));
        }

        let mut threads = Vec::new();
        loop {
            if te.th32OwnerProcessID == pid {
                threads.push(ThreadInfo {
                    tid: te.th32ThreadID,
                    owner_pid: te.th32OwnerProcessID,
                    base_priority: te.tpBasePri,
                    delta_priority: te.tpDeltaPri,
                });
            }
            te.dwSize = size_of::<THREADENTRY32>() as DWORD;
            if Thread32Next(snap.raw(), &mut te) == 0 {
                break;
            }
        }
        Ok(threads)
    }
}

/// Directly reads `len` bytes from live virtual memory of `pid` at `address`.
pub fn read_process_bytes(pid: u32, address: usize, len: usize) -> Result<Vec<u8>, String> {
    if len == 0 {
        return Ok(Vec::new());
    }
    let handle = open_process_for_vm_read(pid)?;
    read_handle_bytes(handle.raw(), address, len).ok_or_else(|| unsafe {
        format!(
            "0x{:016X} adresinden RAM okunamadı (Win32 hata: {})",
            address,
            GetLastError()
        )
    })
}

fn read_handle_bytes(handle: HANDLE, address: usize, len: usize) -> Option<Vec<u8>> {
    let mut buf = vec![0u8; len];
    let mut bytes_read: SIZE_T = 0;
    unsafe {
        let ok = ReadProcessMemory(
            handle,
            address as LPCVOID,
            buf.as_mut_ptr() as LPVOID,
            len,
            &mut bytes_read,
        );
        if (ok != 0 || bytes_read > 0) && bytes_read > 0 {
            buf.truncate(bytes_read);
            Some(buf)
        } else {
            None
        }
    }
}

/// Finds the first readable committed region with live non-zero RAM bytes (preferring private RAM).
pub fn find_readable_sample(
    pid: u32,
    regions: &[MemoryRegion],
    len: usize,
) -> Result<(usize, Vec<u8>), String> {
    let handle = open_process_for_vm_read(pid)?;
    let want = len.max(16);

    let mut fallback: Option<(usize, Vec<u8>)> = None;
    for pref in [MEM_PRIVATE, MEM_IMAGE, MEM_MAPPED, 0] {
        for r in regions {
            if !r.is_readable() {
                continue;
            }
            if pref != 0 && r.region_type != pref {
                continue;
            }
            let read_len = want.min(r.size);
            if let Some(bytes) = read_handle_bytes(handle.raw(), r.base_address, read_len) {
                if bytes.iter().any(|&b| b != 0) {
                    return Ok((r.base_address, bytes));
                }
                if fallback.is_none() {
                    fallback = Some((r.base_address, bytes));
                }
            }
        }
    }

    fallback.ok_or_else(|| {
        format!(
            "PID {} içinde okunabilir aktif bellek bölgesi bulunamadı",
            pid
        )
    })
}

/// Scans readable committed RAM regions of `pid` for printable ASCII and UTF-16LE strings.
pub fn scan_live_strings(
    pid: u32,
    regions: &[MemoryRegion],
    min_len: usize,
    max_results: usize,
    max_scan_bytes: usize,
) -> Result<Vec<FoundString>, String> {
    let handle = open_process_for_vm_read(pid)?;
    let min_len = min_len.max(4);
    let max_results = max_results.max(1);
    let chunk_size: usize = 64 * 1024;

    let mut results = Vec::new();
    let mut scanned = 0usize;

    'regions: for r in regions {
        if !r.is_readable() {
            continue;
        }
        let mut offset = 0usize;
        while offset < r.size {
            if scanned >= max_scan_bytes || results.len() >= max_results {
                break 'regions;
            }
            let to_read = chunk_size
                .min(r.size - offset)
                .min(max_scan_bytes - scanned);
            let addr = r.base_address.saturating_add(offset);
            let sub_reads = read_chunk_resilient(handle.raw(), addr, to_read);
            if sub_reads.is_empty() {
                scanned = scanned.saturating_add(to_read);
            } else {
                for (sub_addr, buf) in sub_reads {
                    scanned = scanned.saturating_add(buf.len());
                    extract_ascii_strings(&buf, sub_addr, min_len, max_results, &mut results);
                    if results.len() < max_results {
                        extract_utf16le_strings(&buf, sub_addr, min_len, max_results, &mut results);
                    }
                    if results.len() >= max_results {
                        break 'regions;
                    }
                }
            }
            offset = offset.saturating_add(to_read);
        }
    }

    Ok(results)
}

fn read_chunk_resilient(handle: HANDLE, addr: usize, to_read: usize) -> Vec<(usize, Vec<u8>)> {
    if let Some(buf) = read_handle_bytes(handle, addr, to_read) {
        if buf.len() == to_read {
            return vec![(addr, buf)];
        }
        let got = buf.len();
        let mut out = vec![(addr, buf)];
        let page = 4096usize;
        let mut off = ((got / page) + 1) * page;
        while off < to_read {
            let p_len = page.min(to_read - off);
            let p_addr = addr.saturating_add(off);
            if let Some(p_buf) = read_handle_bytes(handle, p_addr, p_len) {
                out.push((p_addr, p_buf));
            }
            off += page;
        }
        return out;
    }

    // Whole chunk failed (e.g. a concurrent decommit/guard page inside the 64 KiB span);
    // retry page-by-page so adjacent valid pages are still read.
    let mut out = Vec::new();
    let page = 4096usize;
    let mut off = 0usize;
    while off < to_read {
        let p_len = page.min(to_read - off);
        let p_addr = addr.saturating_add(off);
        if let Some(p_buf) = read_handle_bytes(handle, p_addr, p_len) {
            out.push((p_addr, p_buf));
        }
        off += page;
    }
    out
}

fn extract_ascii_strings(
    buf: &[u8],
    base_addr: usize,
    min_len: usize,
    max_results: usize,
    out: &mut Vec<FoundString>,
) {
    let mut start: Option<usize> = None;
    for (i, &b) in buf.iter().enumerate() {
        let printable = (0x20..=0x7E).contains(&b);
        if printable {
            if start.is_none() {
                start = Some(i);
            }
        } else if let Some(s) = start.take() {
            if i - s >= min_len {
                let text = String::from_utf8_lossy(&buf[s..i]).to_string();
                out.push(FoundString {
                    address: base_addr.saturating_add(s),
                    encoding: "ASCII",
                    text: truncate_chars(&text, 160),
                });
                if out.len() >= max_results {
                    return;
                }
            }
        }
    }
    if let Some(s) = start {
        if buf.len() - s >= min_len && out.len() < max_results {
            let text = String::from_utf8_lossy(&buf[s..]).to_string();
            out.push(FoundString {
                address: base_addr.saturating_add(s),
                encoding: "ASCII",
                text: truncate_chars(&text, 160),
            });
        }
    }
}

fn extract_utf16le_strings(
    buf: &[u8],
    base_addr: usize,
    min_len: usize,
    max_results: usize,
    out: &mut Vec<FoundString>,
) {
    let mut run_start: Option<usize> = None;
    let mut chars = Vec::new();
    let mut i = 0usize;
    while i + 1 < buf.len() {
        let lo = buf[i];
        let hi = buf[i + 1];
        if hi == 0 && (0x20..=0x7E).contains(&lo) {
            if run_start.is_none() {
                run_start = Some(i);
            }
            chars.push(lo);
        } else {
            if let Some(s) = run_start.take() {
                if chars.len() >= min_len {
                    let text = String::from_utf8_lossy(&chars).to_string();
                    out.push(FoundString {
                        address: base_addr.saturating_add(s),
                        encoding: "UTF16",
                        text: truncate_chars(&text, 160),
                    });
                    if out.len() >= max_results {
                        return;
                    }
                }
                chars.clear();
            }
        }
        i += 2;
    }
    if let Some(s) = run_start {
        if chars.len() >= min_len && out.len() < max_results {
            let text = String::from_utf8_lossy(&chars).to_string();
            out.push(FoundString {
                address: base_addr.saturating_add(s),
                encoding: "UTF16",
                text: truncate_chars(&text, 160),
            });
        }
    }
}

/// Searches readable committed RAM regions of `pid` for `needle` (both UTF-8 and UTF-16LE).
pub fn search_live_ram(
    pid: u32,
    regions: &[MemoryRegion],
    needle: &str,
    max_results: usize,
    max_scan_bytes: usize,
) -> Result<Vec<SearchHit>, String> {
    if needle.is_empty() {
        return Ok(Vec::new());
    }
    let handle = open_process_for_vm_read(pid)?;
    let utf8_pat = needle.as_bytes();
    let utf16_pat: Vec<u8> = needle
        .encode_utf16()
        .flat_map(|u| u.to_le_bytes())
        .collect();
    let max_pat = utf8_pat.len().max(utf16_pat.len());
    let chunk_size: usize = 64 * 1024;
    let max_results = max_results.max(1);

    let mut hits = Vec::new();
    let mut scanned = 0usize;

    'regions: for r in regions {
        if !r.is_readable() {
            continue;
        }
        let mut offset = 0usize;
        let mut tail: Vec<u8> = Vec::new();
        let mut next_expected_addr = r.base_address;

        while offset < r.size {
            if scanned >= max_scan_bytes || hits.len() >= max_results {
                break 'regions;
            }
            let to_read = chunk_size
                .min(r.size - offset)
                .min(max_scan_bytes - scanned);
            let addr = r.base_address.saturating_add(offset);
            let sub_reads = read_chunk_resilient(handle.raw(), addr, to_read);
            if sub_reads.is_empty() {
                tail.clear();
                scanned = scanned.saturating_add(to_read);
            } else {
                for (sub_addr, chunk) in sub_reads {
                    if sub_addr != next_expected_addr {
                        tail.clear();
                    }
                    next_expected_addr = sub_addr.saturating_add(chunk.len());
                    scanned = scanned.saturating_add(chunk.len());

                    let tail_len = tail.len();
                    let mut combined = Vec::with_capacity(tail_len + chunk.len());
                    combined.extend_from_slice(&tail);
                    combined.extend_from_slice(&chunk);
                    let combined_base = sub_addr.saturating_sub(tail_len);

                    let min_utf8 = (tail_len + 1).saturating_sub(utf8_pat.len());
                    scan_pattern(
                        &combined,
                        combined_base,
                        utf8_pat,
                        "UTF-8",
                        min_utf8,
                        max_results,
                        &mut hits,
                    );
                    if hits.len() < max_results && utf16_pat != utf8_pat {
                        let min_utf16 = (tail_len + 1).saturating_sub(utf16_pat.len());
                        scan_pattern(
                            &combined,
                            combined_base,
                            &utf16_pat,
                            "UTF-16LE",
                            min_utf16,
                            max_results,
                            &mut hits,
                        );
                    }
                    if hits.len() >= max_results {
                        break 'regions;
                    }

                    let keep = max_pat.saturating_sub(1).min(combined.len());
                    tail.clear();
                    tail.extend_from_slice(&combined[combined.len() - keep..]);
                }
            }
            offset = offset.saturating_add(to_read);
        }
    }

    Ok(hits)
}

fn scan_pattern(
    haystack: &[u8],
    base_addr: usize,
    pattern: &[u8],
    encoding: &'static str,
    min_start: usize,
    max_results: usize,
    hits: &mut Vec<SearchHit>,
) {
    if pattern.is_empty() || haystack.len() < pattern.len() {
        return;
    }
    let mut pos = min_start;
    while pos + pattern.len() <= haystack.len() {
        if let Some(rel) = haystack[pos..]
            .windows(pattern.len())
            .position(|w| w == pattern)
        {
            let match_idx = pos + rel;
            let ctx_start = match_idx.saturating_sub(24);
            let ctx_end = (match_idx + pattern.len() + 24).min(haystack.len());
            let context = render_printable_context(&haystack[ctx_start..ctx_end], encoding);
            hits.push(SearchHit {
                address: base_addr.saturating_add(match_idx),
                encoding,
                context,
            });
            if hits.len() >= max_results {
                return;
            }
            pos = match_idx + 1;
        } else {
            break;
        }
    }
}

fn render_printable_context(slice: &[u8], encoding: &str) -> String {
    if encoding == "UTF-16LE" {
        let mut out = String::new();
        let mut i = 0;
        while i + 1 < slice.len() {
            if slice[i + 1] == 0 && (0x20..=0x7E).contains(&slice[i]) {
                out.push(slice[i] as char);
            } else if slice[i] != 0 || slice[i + 1] != 0 {
                out.push('.');
            }
            i += 2;
        }
        return out;
    }
    slice
        .iter()
        .map(|&b| if (0x20..=0x7E).contains(&b) { b as char } else { '.' })
        .collect()
}

fn protect_to_string(protect: DWORD) -> String {
    if protect == 0 {
        return "-".to_string();
    }
    let base = match protect & 0xFF {
        PAGE_NOACCESS => "NOACCESS",
        PAGE_READONLY => "R",
        PAGE_READWRITE => "RW",
        PAGE_WRITECOPY => "WC",
        PAGE_EXECUTE => "X",
        PAGE_EXECUTE_READ => "RX",
        PAGE_EXECUTE_READWRITE => "RWX",
        PAGE_EXECUTE_WRITECOPY => "XWC",
        _ => "?",
    };
    let mut s = String::from(base);
    if (protect & PAGE_GUARD) != 0 {
        s.push_str("+G");
    }
    if (protect & PAGE_NOCACHE) != 0 {
        s.push_str("+NC");
    }
    if (protect & PAGE_WRITECOMBINE) != 0 {
        s.push_str("+WCB");
    }
    s
}

fn shorten_device_path(path: &str) -> String {
    if let Some(rest) = path.strip_prefix("\\Device\\") {
        if let Some(idx) = rest.find('\\') {
            return rest[idx..].to_string();
        }
    }
    path.to_string()
}

fn truncate_chars(s: &str, max_chars: usize) -> String {
    let mut out = String::new();
    for (idx, ch) in s.chars().enumerate() {
        if idx >= max_chars {
            out.push_str("...");
            break;
        }
        out.push(ch);
    }
    out
}
