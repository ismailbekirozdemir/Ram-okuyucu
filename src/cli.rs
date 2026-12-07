use std::cmp::Ordering;
use std::thread;
use std::time::Duration;

use crate::events::EventTracker;
use crate::format::{
    format_bar, format_bytes, format_delta_bytes, format_hex_dump, json_escape, pad_left,
    pad_right, parse_hex_or_dec, truncate_display,
};
use crate::memory::{
    find_readable_sample, get_local_hms, inspect_modules, inspect_regions, inspect_threads,
    read_process_bytes, read_system_memory, scan_live_strings, search_live_ram, snapshot_processes,
    summarize_regions, ProcessInfo, SystemMemory,
};
use crate::winapi::GetCurrentProcessId;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SortField {
    WorkingSet,
    PrivateBytes,
    Pid,
    Name,
    PageFaults,
    Threads,
    DeltaWs,
}

impl SortField {
    pub fn label_tr(self) -> &'static str {
        match self {
            SortField::WorkingSet => "Aktif RAM (WS)",
            SortField::PrivateBytes => "Özel RAM",
            SortField::Pid => "PID",
            SortField::Name => "Süreç Adı",
            SortField::PageFaults => "PageFault",
            SortField::Threads => "Thread",
            SortField::DeltaWs => "ΔRAM",
        }
    }

    pub fn next(self) -> Self {
        match self {
            SortField::WorkingSet => SortField::PrivateBytes,
            SortField::PrivateBytes => SortField::DeltaWs,
            SortField::DeltaWs => SortField::PageFaults,
            SortField::PageFaults => SortField::Threads,
            SortField::Threads => SortField::Pid,
            SortField::Pid => SortField::Name,
            SortField::Name => SortField::WorkingSet,
        }
    }

    pub fn from_arg(s: &str) -> Result<Self, String> {
        match s.to_ascii_lowercase().as_str() {
            "ws" | "ram" | "workingset" => Ok(SortField::WorkingSet),
            "priv" | "private" => Ok(SortField::PrivateBytes),
            "pid" => Ok(SortField::Pid),
            "name" | "ad" => Ok(SortField::Name),
            "faults" | "pf" | "pagefault" => Ok(SortField::PageFaults),
            "thr" | "threads" => Ok(SortField::Threads),
            "delta" | "dram" => Ok(SortField::DeltaWs),
            _ => Err(format!(
                "Geçersiz sıralama alanı '{}'. Geçerli değerler: ws, priv, pid, name, faults, thr, delta",
                s
            )),
        }
    }
}

pub fn compare_processes(
    a: &ProcessInfo,
    b: &ProcessInfo,
    field: SortField,
    ascending: bool,
) -> Ordering {
    let ord = match field {
        SortField::WorkingSet => a.working_set.cmp(&b.working_set),
        SortField::PrivateBytes => a.private_bytes.cmp(&b.private_bytes),
        SortField::Pid => a.pid.cmp(&b.pid),
        SortField::Name => a.name.to_ascii_lowercase().cmp(&b.name.to_ascii_lowercase()),
        SortField::PageFaults => a.page_faults.cmp(&b.page_faults),
        SortField::Threads => a.thread_count.cmp(&b.thread_count),
        SortField::DeltaWs => a.delta_ws.cmp(&b.delta_ws),
    };
    let ord = if ascending { ord } else { ord.reverse() };
    ord.then_with(|| a.pid.cmp(&b.pid))
}

pub fn sort_processes(procs: &mut [ProcessInfo], field: SortField, ascending: bool) {
    procs.sort_by(|a, b| compare_processes(a, b, field, ascending));
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum InspectMode {
    Regions,
    Modules,
    Threads,
    Hex { addr: Option<usize>, len: usize },
    Strings { min_len: usize, limit: usize },
    Search { query: String, limit: usize },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CliAction {
    Tui {
        interval_ms: u64,
    },
    Help,
    Once {
        top: Option<usize>,
        all: bool,
        sort: SortField,
        filter: Option<String>,
        json: bool,
    },
    Watch {
        interval_ms: u64,
        ticks: Option<u64>,
        threshold_kb: u64,
    },
    Inspect {
        pid: u32,
        mode: InspectMode,
        json: bool,
    },
}

pub fn parse_args(args: &[String]) -> Result<CliAction, String> {
    let mut help = false;
    let mut once = false;
    let mut all = false;
    let mut top: Option<usize> = None;
    let mut sort = SortField::WorkingSet;
    let mut filter: Option<String> = None;
    let mut json = false;

    let mut watch_mode = false;
    let mut interval_ms: u64 = 1000;
    let mut ticks: Option<u64> = None;
    let mut threshold_kb: u64 = 1024;

    let mut target_pid: Option<u32> = None;
    let mut want_regions = false;
    let mut want_modules = false;
    let mut want_threads = false;
    let mut want_hex: Option<usize> = None;
    let mut hex_addr: Option<usize> = None;
    let mut want_strings: Option<usize> = None;
    let mut min_len: usize = 5;
    let mut search_query: Option<String> = None;
    let mut limit_override: Option<usize> = None;

    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        match arg {
            "-h" | "--help" => {
                help = true;
            }
            "-1" | "--once" => {
                once = true;
            }
            "--all" => {
                all = true;
            }
            "--json" => {
                json = true;
            }
            "--top" => {
                i += 1;
                let val = args
                    .get(i)
                    .ok_or_else(|| "--top için bir sayı belirtin".to_string())?;
                let n: usize = val
                    .parse()
                    .map_err(|_| format!("--top geçersiz sayı: '{}'", val))?;
                top = Some(n);
            }
            "--sort" => {
                i += 1;
                let val = args
                    .get(i)
                    .ok_or_else(|| "--sort için alan adı belirtin".to_string())?;
                sort = SortField::from_arg(val)?;
            }
            "--filter" => {
                i += 1;
                let val = args
                    .get(i)
                    .ok_or_else(|| "--filter için metin belirtin".to_string())?;
                filter = Some(val.clone());
            }
            "--interval" | "-i" => {
                i += 1;
                let val = args
                    .get(i)
                    .ok_or_else(|| "--interval için milisaniye değeri belirtin".to_string())?;
                interval_ms = val
                    .parse::<u64>()
                    .map_err(|_| format!("--interval geçersiz sayı: '{}'", val))?
                    .max(100);
            }
            "--watch" => {
                watch_mode = true;
                if let Some(next) = args.get(i + 1) {
                    if !next.starts_with('-') {
                        if let Ok(ms) = next.parse::<u64>() {
                            interval_ms = ms.max(100);
                            i += 1;
                        }
                    }
                }
            }
            "--ticks" => {
                i += 1;
                let val = args
                    .get(i)
                    .ok_or_else(|| "--ticks için sayı belirtin".to_string())?;
                ticks = Some(
                    val.parse::<u64>()
                        .map_err(|_| format!("--ticks geçersiz sayı: '{}'", val))?
                        .max(1),
                );
            }
            "--threshold-kb" => {
                i += 1;
                let val = args
                    .get(i)
                    .ok_or_else(|| "--threshold-kb için KB değeri belirtin".to_string())?;
                threshold_kb = val
                    .parse::<u64>()
                    .map_err(|_| format!("--threshold-kb geçersiz sayı: '{}'", val))?
                    .max(1);
            }
            "--pid" => {
                i += 1;
                let val = args
                    .get(i)
                    .ok_or_else(|| "--pid için süreç kimliği belirtin".to_string())?;
                target_pid = Some(
                    val.parse::<u32>()
                        .map_err(|_| format!("--pid geçersiz PID: '{}'", val))?,
                );
            }
            "--self" => {
                target_pid = Some(unsafe { GetCurrentProcessId() });
            }
            "--regions" => {
                want_regions = true;
            }
            "--modules" => {
                want_modules = true;
            }
            "--threads" => {
                want_threads = true;
            }
            "--hex" => {
                let mut len = 256usize;
                if let Some(next) = args.get(i + 1) {
                    if !next.starts_with('-') {
                        if let Ok(parsed) = next.parse::<usize>() {
                            len = parsed.clamp(16, 65536);
                            i += 1;
                        }
                    }
                }
                want_hex = Some(len);
            }
            "--addr" => {
                i += 1;
                let val = args
                    .get(i)
                    .ok_or_else(|| "--addr için bellek adresi belirtin".to_string())?;
                hex_addr = Some(parse_hex_or_dec(val)?);
            }
            "--strings" => {
                let mut limit = 50usize;
                if let Some(next) = args.get(i + 1) {
                    if !next.starts_with('-') {
                        if let Ok(parsed) = next.parse::<usize>() {
                            limit = parsed.clamp(1, 5000);
                            i += 1;
                        }
                    }
                }
                want_strings = Some(limit);
            }
            "--min-len" => {
                i += 1;
                let val = args
                    .get(i)
                    .ok_or_else(|| "--min-len için sayı belirtin".to_string())?;
                min_len = val
                    .parse::<usize>()
                    .map_err(|_| format!("--min-len geçersiz sayı: '{}'", val))?
                    .clamp(2, 128);
            }
            "--search" => {
                i += 1;
                let val = args
                    .get(i)
                    .ok_or_else(|| "--search için aranacak metni belirtin".to_string())?;
                search_query = Some(val.clone());
            }
            "--limit" => {
                i += 1;
                let val = args
                    .get(i)
                    .ok_or_else(|| "--limit için sayı belirtin".to_string())?;
                limit_override = Some(
                    val.parse::<usize>()
                        .map_err(|_| format!("--limit geçersiz sayı: '{}'", val))?
                        .clamp(1, 5000),
                );
            }
            unknown => {
                return Err(format!(
                    "Bilinmeyen argüman: '{}'. Yardım için --help kullanın.",
                    unknown
                ));
            }
        }
        i += 1;
    }

    if help {
        return Ok(CliAction::Help);
    }

    if let Some(pid) = target_pid {
        let mode = if let Some(query) = search_query {
            InspectMode::Search {
                query,
                limit: limit_override.unwrap_or(50),
            }
        } else if let Some(limit) = want_strings {
            InspectMode::Strings {
                min_len,
                limit: limit_override.unwrap_or(limit),
            }
        } else if let Some(len) = want_hex {
            InspectMode::Hex {
                addr: hex_addr,
                len,
            }
        } else if hex_addr.is_some() {
            InspectMode::Hex {
                addr: hex_addr,
                len: 256,
            }
        } else if want_modules {
            InspectMode::Modules
        } else if want_threads {
            InspectMode::Threads
        } else {
            let _ = want_regions;
            InspectMode::Regions
        };

        return Ok(CliAction::Inspect { pid, mode, json });
    }

    if watch_mode {
        return Ok(CliAction::Watch {
            interval_ms,
            ticks,
            threshold_kb,
        });
    }

    if once || json || all || top.is_some() || filter.is_some() {
        return Ok(CliAction::Once {
            top,
            all,
            sort,
            filter,
            json,
        });
    }

    Ok(CliAction::Tui { interval_ms })
}

pub fn print_help() {
    println!(
        "\
RamOkuyucu v0.1.0 - Aktif RAM Okuyucu ve Canlı Bellek Olayları İzleyici

KULLANIM:
  ram_okuyucu.exe [SEÇENEKLER]

MODLAR:
  (argümansız)           Etkileşimli tam ekran TUI arayüzünü başlatır
  -1, --once             Anlık sistem RAM durumunu ve süreç listesini yazdırır
  --watch [MS]           Canlı RAM olaylarını (başlayan/kapanan/büyüyen süreçler) akıtır
  --pid <PID>            Belirtilen sürecin aktif RAM belleğini inceler
  --self                 Kendi sürecinin aktif RAM belleğini inceler
  -h, --help             Bu yardım mesajını gösterir

SÜREÇ LİSTESİ SEÇENEKLERİ (--once):
  --top <N>              İlk N süreci gösterir (varsayılan: 25)
  --all                  Tüm süreçleri listeler
  --sort <ALAN>          Sıralama: ws | priv | pid | name | faults | thr | delta
  --filter <METİN>       Süreç adı veya dosya yoluna göre filtreler
  --json                 Çıktıyı JSON biçiminde üretir

İZLEME SEÇENEKLERİ (--watch / TUI):
  -i, --interval <MS>    Yenileme aralığı milisaniye cinsinden (varsayılan: 1000)
  --ticks <N>            --watch modunda N örnekleme sonrası durur
  --threshold-kb <KB>    RAM değişim olayı eşiği KiB cinsinden (varsayılan: 1024)

AKTİF RAM İNCELEME SEÇENEKLERİ (--pid / --self ile birlikte):
  --regions              VirtualQueryEx ile sanal bellek haritasını listeler (varsayılan)
  --hex [BAYT]           ReadProcessMemory ile canlı RAM hex dökümü alır (varsayılan: 256)
  --addr <HEX>           --hex için başlangıç sanal bellek adresi (örn. 0x7FF600001000)
  --strings [ADET]       Sürecin okunabilir canlı RAM'inden ASCII/UTF-16 string tarar
  --min-len <N>          --strings için minimum karakter uzunluğu (varsayılan: 5)
  --search <METİN>       Sürecin canlı RAM'inde UTF-8 ve UTF-16LE metin arar
  --modules              Sürece yüklü DLL/EXE modüllerini listeler
  --threads              Sürecin aktif thread listesini gösterir
  --json                 İnceleme sonucunu JSON biçiminde üretir

ÖRNEKLER:
  ram_okuyucu.exe --once --top 20 --sort ws
  ram_okuyucu.exe --watch 500 --threshold-kb 512
  ram_okuyucu.exe --self --hex 128
  ram_okuyucu.exe --pid 1234 --strings 40 --min-len 6
  ram_okuyucu.exe --pid 1234 --search \"http\"
"
    );
}

pub fn run_once(
    top: Option<usize>,
    all: bool,
    sort: SortField,
    filter: Option<&str>,
    json: bool,
    debug_priv: bool,
) -> Result<(), String> {
    let sys = read_system_memory()?;
    let mut procs = snapshot_processes()?;

    if let Some(f) = filter {
        let needle = f.to_ascii_lowercase();
        procs.retain(|p| {
            p.name.to_ascii_lowercase().contains(&needle)
                || p.exe_path.to_ascii_lowercase().contains(&needle)
                || p.pid.to_string() == needle
        });
    }

    sort_processes(&mut procs, sort, matches!(sort, SortField::Pid | SortField::Name));

    let total_found = procs.len();
    if !all {
        let limit = top.unwrap_or(25);
        procs.truncate(limit);
    }

    if json {
        print_once_json(&sys, total_found, &procs, debug_priv);
        return Ok(());
    }

    let now = get_local_hms();
    let ratio = if sys.total_phys > 0 {
        sys.used_phys as f64 / sys.total_phys as f64
    } else {
        0.0
    };
    let priv_label = if debug_priv {
        "SeDebugPrivilege: AÇIK"
    } else {
        "SeDebugPrivilege: KAPALI (Standart Kullanıcı)"
    };

    println!(
        "=== RamOkuyucu Anlık Rapor [{}] ({}) ===",
        now, priv_label
    );
    println!(
        "Fiziksel RAM : [{}] {:>3}% | Kullanılan: {} / {} (Boş: {})",
        format_bar(ratio, 24),
        sys.memory_load_pct,
        format_bytes(sys.used_phys),
        format_bytes(sys.total_phys),
        format_bytes(sys.avail_phys)
    );
    println!(
        "Commit Yükü  : {} / {} (Zirve: {}) | Sayfa Dosyası: {} / {}",
        format_bytes(sys.commit_total),
        format_bytes(sys.commit_limit),
        format_bytes(sys.commit_peak),
        format_bytes(sys.used_pagefile),
        format_bytes(sys.total_pagefile)
    );
    println!(
        "Çekirdek RAM : Toplam {} (Sayfalı: {}, Sayfasız: {}) | Önbellek: {}",
        format_bytes(sys.kernel_total),
        format_bytes(sys.kernel_paged),
        format_bytes(sys.kernel_nonpaged),
        format_bytes(sys.system_cache)
    );
    println!(
        "Sistem Yükü  : {} Süreç | {} Thread | {} Handle | Sayfa Boyutu: {}",
        sys.process_count,
        sys.thread_count,
        sys.handle_count,
        format_bytes(sys.page_size)
    );
    println!();
    println!(
        "Gösterilen: {} / {} süreç (Sıralama: {})",
        procs.len(),
        total_found,
        sort.label_tr()
    );
    println!(
        "{}  {}  {}  {}  {}  {}  {}  {}",
        pad_left("PID", 7),
        pad_right("Süreç Adı", 28),
        pad_left("Aktif RAM (WS)", 14),
        pad_left("Özel RAM", 12),
        pad_left("PageFault", 11),
        pad_left("Thr", 5),
        pad_left("Hnd", 7),
        pad_right("Erişim", 10)
    );
    println!("{}", "-".repeat(106));

    for p in &procs {
        println!(
            "{}  {}  {}  {}  {}  {}  {}  {}",
            pad_left(&p.pid.to_string(), 7),
            pad_right(&truncate_display(&p.name, 28), 28),
            pad_left(&format_bytes(p.working_set), 14),
            pad_left(&format_bytes(p.private_bytes), 12),
            pad_left(&p.page_faults.to_string(), 11),
            pad_left(&p.thread_count.to_string(), 5),
            pad_left(&p.handle_count.to_string(), 7),
            pad_right(p.access.label_tr(), 10)
        );
    }

    Ok(())
}

fn print_once_json(
    sys: &SystemMemory,
    total_found: usize,
    procs: &[ProcessInfo],
    debug_priv: bool,
) {
    let mut out = String::with_capacity(4096);
    out.push_str("{\n");
    out.push_str(&format!("  \"timestamp\": \"{}\",\n", json_escape(&get_local_hms())));
    out.push_str(&format!("  \"debug_privilege\": {},\n", debug_priv));
    out.push_str("  \"system\": {\n");
    out.push_str(&format!("    \"total_phys\": {},\n", sys.total_phys));
    out.push_str(&format!("    \"used_phys\": {},\n", sys.used_phys));
    out.push_str(&format!("    \"avail_phys\": {},\n", sys.avail_phys));
    out.push_str(&format!("    \"memory_load_pct\": {},\n", sys.memory_load_pct));
    out.push_str(&format!("    \"total_pagefile\": {},\n", sys.total_pagefile));
    out.push_str(&format!("    \"avail_pagefile\": {},\n", sys.avail_pagefile));
    out.push_str(&format!("    \"used_pagefile\": {},\n", sys.used_pagefile));
    out.push_str(&format!("    \"commit_total\": {},\n", sys.commit_total));
    out.push_str(&format!("    \"commit_limit\": {},\n", sys.commit_limit));
    out.push_str(&format!("    \"commit_peak\": {},\n", sys.commit_peak));
    out.push_str(&format!("    \"system_cache\": {},\n", sys.system_cache));
    out.push_str(&format!("    \"kernel_total\": {},\n", sys.kernel_total));
    out.push_str(&format!("    \"kernel_paged\": {},\n", sys.kernel_paged));
    out.push_str(&format!("    \"kernel_nonpaged\": {},\n", sys.kernel_nonpaged));
    out.push_str(&format!("    \"page_size\": {},\n", sys.page_size));
    out.push_str(&format!("    \"process_count\": {},\n", sys.process_count));
    out.push_str(&format!("    \"thread_count\": {},\n", sys.thread_count));
    out.push_str(&format!("    \"handle_count\": {}\n", sys.handle_count));
    out.push_str("  },\n");
    out.push_str(&format!("  \"process_count\": {},\n", total_found));
    out.push_str("  \"processes\": [\n");
    for (idx, p) in procs.iter().enumerate() {
        let comma = if idx + 1 < procs.len() { "," } else { "" };
        out.push_str(&format!(
            "    {{\"pid\": {}, \"ppid\": {}, \"name\": \"{}\", \"exe_path\": \"{}\", \"access\": \"{}\", \"working_set\": {}, \"peak_working_set\": {}, \"private_bytes\": {}, \"pagefile_usage\": {}, \"page_faults\": {}, \"thread_count\": {}, \"base_priority\": {}, \"handle_count\": {}, \"io_read_bytes\": {}, \"io_write_bytes\": {}}}{}\n",
            p.pid,
            p.ppid,
            json_escape(&p.name),
            json_escape(&p.exe_path),
            p.access.json_str(),
            p.working_set,
            p.peak_working_set,
            p.private_bytes,
            p.pagefile_usage,
            p.page_faults,
            p.thread_count,
            p.base_priority,
            p.handle_count,
            p.io_read_bytes,
            p.io_write_bytes,
            comma
        ));
    }
    out.push_str("  ]\n}\n");
    print!("{}", out);
}

pub fn run_watch(interval_ms: u64, ticks: Option<u64>, threshold_kb: u64) -> Result<(), String> {
    let mut tracker = EventTracker::new(threshold_kb.saturating_mul(1024), 500);
    println!(
        "=== RamOkuyucu Canlı Bellek Olay Akışı (Aralık: {} ms, Eşik: {} KiB) ===",
        interval_ms, threshold_kb
    );
    println!("Çıkmak için Ctrl+C tuşlarına basın.\n");

    let mut tick = 0u64;
    loop {
        let sys = read_system_memory()?;
        let mut procs = snapshot_processes()?;
        let events = tracker.update(&mut procs);

        if tick == 0 {
            println!(
                "[{}] Başlangıç ölçümü alındı: {} süreç | Aktif Fiziksel RAM: {} / {} ({}%)",
                get_local_hms(),
                procs.len(),
                format_bytes(sys.used_phys),
                format_bytes(sys.total_phys),
                sys.memory_load_pct
            );
        } else if events.is_empty() {
            println!(
                "[{}] Fiziksel RAM: {} / {} ({}%) | Önemli bellek olayı yok ({} süreç)",
                get_local_hms(),
                format_bytes(sys.used_phys),
                format_bytes(sys.total_phys),
                sys.memory_load_pct,
                procs.len()
            );
        } else {
            for ev in &events {
                let delta_str = if ev.delta_bytes != 0 {
                    format!(" ({})", format_delta_bytes(ev.delta_bytes))
                } else {
                    String::new()
                };
                println!(
                    "[{}] [{}] PID {:>6} {:<24} {}{}",
                    ev.timestamp,
                    ev.kind.tag_tr(),
                    ev.pid,
                    truncate_display(&ev.process_name, 24),
                    ev.detail,
                    delta_str
                );
            }
        }

        tick += 1;
        if let Some(limit) = ticks {
            if tick >= limit {
                break;
            }
        }
        thread::sleep(Duration::from_millis(interval_ms));
    }

    Ok(())
}

pub fn run_inspect(pid: u32, mode: &InspectMode, json: bool) -> Result<(), String> {
    let proc_info = snapshot_processes()
        .ok()
        .and_then(|list| list.into_iter().find(|p| p.pid == pid));

    match mode {
        InspectMode::Regions => {
            let regions = inspect_regions(pid)?;
            let summary = summarize_regions(&regions);
            if json {
                let mut out = String::from("{\n");
                out.push_str(&format!("  \"pid\": {},\n", pid));
                out.push_str(&format!("  \"total_regions\": {},\n", summary.total_regions));
                out.push_str(&format!("  \"committed_bytes\": {},\n", summary.committed_bytes));
                out.push_str(&format!("  \"reserved_bytes\": {},\n", summary.reserved_bytes));
                out.push_str(&format!("  \"private_bytes\": {},\n", summary.private_bytes));
                out.push_str(&format!("  \"image_bytes\": {},\n", summary.image_bytes));
                out.push_str(&format!("  \"mapped_bytes\": {},\n", summary.mapped_bytes));
                out.push_str("  \"regions\": [\n");
                for (i, r) in regions.iter().enumerate() {
                    let comma = if i + 1 < regions.len() { "," } else { "" };
                    out.push_str(&format!(
                        "    {{\"base\": \"0x{:016X}\", \"allocation_base\": \"0x{:016X}\", \"size\": {}, \"state\": \"{}\", \"protect\": \"{}\", \"type\": \"{}\", \"mapped_file\": \"{}\"}}{}\n",
                        r.base_address,
                        r.allocation_base,
                        r.size,
                        r.state_str(),
                        json_escape(&r.protect_str()),
                        r.type_str(),
                        json_escape(&r.mapped_file),
                        comma
                    ));
                }
                out.push_str("  ]\n}\n");
                print!("{}", out);
                return Ok(());
            }

            print_inspect_header(pid, proc_info.as_ref(), "Sanal Bellek Haritası (VirtualQueryEx)");
            println!(
                "Bölgeler: {} | Commit: {} | Reserve: {} | Private: {} | Image: {} | Mapped: {}",
                summary.total_regions,
                format_bytes(summary.committed_bytes),
                format_bytes(summary.reserved_bytes),
                format_bytes(summary.private_bytes),
                format_bytes(summary.image_bytes),
                format_bytes(summary.mapped_bytes)
            );
            println!();
            println!(
                "{}  {}  {}  {}  {}  {}",
                pad_right("Taban Adres", 18),
                pad_left("Boyut", 12),
                pad_right("Durum", 8),
                pad_right("Koruma", 10),
                pad_right("Tip", 8),
                "Eşlenen Dosya"
            );
            println!("{}", "-".repeat(96));
            for r in &regions {
                println!(
                    "0x{:016X}  {}  {}  {}  {}  {}",
                    r.base_address,
                    pad_left(&format_bytes(r.size as u64), 12),
                    pad_right(r.state_str(), 8),
                    pad_right(&r.protect_str(), 10),
                    pad_right(r.type_str(), 8),
                    truncate_display(&r.mapped_file, 44)
                );
            }
        }
        InspectMode::Modules => {
            let mut modules = inspect_modules(pid)?;
            modules.sort_by(|a, b| a.base_address.cmp(&b.base_address));
            if json {
                let mut out = format!("{{\n  \"pid\": {},\n  \"modules\": [\n", pid);
                for (i, m) in modules.iter().enumerate() {
                    let comma = if i + 1 < modules.len() { "," } else { "" };
                    out.push_str(&format!(
                        "    {{\"name\": \"{}\", \"base\": \"0x{:016X}\", \"size\": {}, \"path\": \"{}\"}}{}\n",
                        json_escape(&m.name),
                        m.base_address,
                        m.size,
                        json_escape(&m.path),
                        comma
                    ));
                }
                out.push_str("  ]\n}\n");
                print!("{}", out);
                return Ok(());
            }

            print_inspect_header(pid, proc_info.as_ref(), "Yüklü Modüller (DLL / EXE)");
            println!(
                "{}  {}  {}  {}",
                pad_right("Taban Adres", 18),
                pad_left("Boyut", 12),
                pad_right("Modül", 28),
                "Tam Yol"
            );
            println!("{}", "-".repeat(96));
            for m in &modules {
                println!(
                    "0x{:016X}  {}  {}  {}",
                    m.base_address,
                    pad_left(&format_bytes(m.size as u64), 12),
                    pad_right(&truncate_display(&m.name, 28), 28),
                    m.path
                );
            }
        }
        InspectMode::Threads => {
            let mut threads = inspect_threads(pid)?;
            threads.sort_by_key(|t| t.tid);
            if json {
                let mut out = format!("{{\n  \"pid\": {},\n  \"threads\": [\n", pid);
                for (i, t) in threads.iter().enumerate() {
                    let comma = if i + 1 < threads.len() { "," } else { "" };
                    out.push_str(&format!(
                        "    {{\"tid\": {}, \"owner_pid\": {}, \"base_priority\": {}, \"delta_priority\": {}}}{}\n",
                        t.tid, t.owner_pid, t.base_priority, t.delta_priority, comma
                    ));
                }
                out.push_str("  ]\n}\n");
                print!("{}", out);
                return Ok(());
            }

            print_inspect_header(pid, proc_info.as_ref(), "Aktif Thread Listesi");
            println!(
                "Toplam Thread: {}\n{}  {}  {}",
                threads.len(),
                pad_left("TID", 8),
                pad_left("Temel Öncelik", 14),
                pad_left("Delta Öncelik", 14)
            );
            println!("{}", "-".repeat(42));
            for t in &threads {
                println!(
                    "{}  {}  {}",
                    pad_left(&t.tid.to_string(), 8),
                    pad_left(&t.base_priority.to_string(), 14),
                    pad_left(&t.delta_priority.to_string(), 14)
                );
            }
        }
        InspectMode::Hex { addr, len } => {
            let (base_addr, bytes) = if let Some(target_addr) = addr {
                (*target_addr, read_process_bytes(pid, *target_addr, *len)?)
            } else {
                let regions = inspect_regions(pid)?;
                find_readable_sample(pid, &regions, *len)?
            };

            if json {
                let hex_str: Vec<String> = bytes.iter().map(|b| format!("{:02X}", b)).collect();
                println!(
                    "{{\n  \"pid\": {},\n  \"address\": \"0x{:016X}\",\n  \"length\": {},\n  \"hex\": \"{}\"\n}}",
                    pid,
                    base_addr,
                    bytes.len(),
                    hex_str.join(" ")
                );
                return Ok(());
            }

            print_inspect_header(pid, proc_info.as_ref(), "Canlı RAM Hex Dökümü (ReadProcessMemory)");
            println!(
                "Başlangıç Adresi: 0x{:016X} | Okunan Bayt: {}\n",
                base_addr,
                bytes.len()
            );
            for line in format_hex_dump(base_addr, &bytes) {
                println!("{}", line);
            }
        }
        InspectMode::Strings { min_len, limit } => {
            let regions = inspect_regions(pid)?;
            let found = scan_live_strings(pid, &regions, *min_len, *limit, 16 * 1024 * 1024)?;
            if json {
                let mut out = format!("{{\n  \"pid\": {},\n  \"strings\": [\n", pid);
                for (i, s) in found.iter().enumerate() {
                    let comma = if i + 1 < found.len() { "," } else { "" };
                    out.push_str(&format!(
                        "    {{\"address\": \"0x{:016X}\", \"encoding\": \"{}\", \"text\": \"{}\"}}{}\n",
                        s.address,
                        s.encoding,
                        json_escape(&s.text),
                        comma
                    ));
                }
                out.push_str("  ]\n}\n");
                print!("{}", out);
                return Ok(());
            }

            print_inspect_header(
                pid,
                proc_info.as_ref(),
                "Canlı RAM String Tarama (ASCII & UTF-16LE)",
            );
            println!(
                "Bulunan String: {} (min uzunluk: {}, sınır: {})\n",
                found.len(),
                min_len,
                limit
            );
            println!(
                "{}  {}  {}",
                pad_right("Adres", 18),
                pad_right("Kodlama", 8),
                "Metin"
            );
            println!("{}", "-".repeat(96));
            for s in &found {
                println!(
                    "0x{:016X}  {}  {}",
                    s.address,
                    pad_right(s.encoding, 8),
                    s.text
                );
            }
        }
        InspectMode::Search { query, limit } => {
            let regions = inspect_regions(pid)?;
            let hits = search_live_ram(pid, &regions, query, *limit, 32 * 1024 * 1024)?;
            if json {
                let mut out = format!(
                    "{{\n  \"pid\": {},\n  \"query\": \"{}\",\n  \"hits\": [\n",
                    pid,
                    json_escape(query)
                );
                for (i, h) in hits.iter().enumerate() {
                    let comma = if i + 1 < hits.len() { "," } else { "" };
                    out.push_str(&format!(
                        "    {{\"address\": \"0x{:016X}\", \"encoding\": \"{}\", \"context\": \"{}\"}}{}\n",
                        h.address,
                        h.encoding,
                        json_escape(&h.context),
                        comma
                    ));
                }
                out.push_str("  ]\n}\n");
                print!("{}", out);
                return Ok(());
            }

            print_inspect_header(pid, proc_info.as_ref(), "Canlı RAM Metin Arama");
            println!("Aranan: \"{}\" | Eşleşme: {}\n", query, hits.len());
            println!(
                "{}  {}  {}",
                pad_right("Adres", 18),
                pad_right("Kodlama", 9),
                "Bağlam"
            );
            println!("{}", "-".repeat(96));
            for h in &hits {
                println!(
                    "0x{:016X}  {}  {}",
                    h.address,
                    pad_right(h.encoding, 9),
                    h.context
                );
            }
        }
    }

    Ok(())
}

fn print_inspect_header(pid: u32, info: Option<&ProcessInfo>, title: &str) {
    println!("=== RamOkuyucu :: {} ===", title);
    if let Some(p) = info {
        println!(
            "Süreç: {} (PID: {}, PPID: {}) | Aktif RAM (WS): {} | Özel RAM: {} | Erişim: {}",
            p.name,
            p.pid,
            p.ppid,
            format_bytes(p.working_set),
            format_bytes(p.private_bytes),
            p.access.label_tr()
        );
        if !p.exe_path.is_empty() {
            println!("Yol  : {}", p.exe_path);
        }
    } else {
        println!("PID  : {}", pid);
    }
    println!();
}
