mod cli;
mod events;
mod format;
mod memory;
mod tui;
mod winapi;

use std::process::ExitCode;

use cli::{parse_args, print_help, run_inspect, run_once, run_watch, CliAction, SortField};
use memory::enable_debug_privilege;
use tui::{is_interactive_console, run_tui};
use winapi::{SetConsoleCP, SetConsoleOutputCP, CP_UTF8};

fn main() -> ExitCode {
    unsafe {
        SetConsoleOutputCP(CP_UTF8);
        SetConsoleCP(CP_UTF8);
    }

    let debug_priv = enable_debug_privilege();
    let args: Vec<String> = std::env::args().skip(1).collect();

    let action = match parse_args(&args) {
        Ok(act) => act,
        Err(err) => {
            eprintln!("Hata: {}", err);
            return ExitCode::from(2);
        }
    };

    let result = match action {
        CliAction::Help => {
            print_help();
            Ok(())
        }
        CliAction::Once {
            top,
            all,
            sort,
            filter,
            json,
        } => run_once(top, all, sort, filter.as_deref(), json, debug_priv),
        CliAction::Watch {
            interval_ms,
            ticks,
            threshold_kb,
        } => run_watch(interval_ms, ticks, threshold_kb),
        CliAction::Inspect { pid, mode, json } => run_inspect(pid, &mode, json),
        CliAction::Tui { interval_ms } => {
            if is_interactive_console() {
                run_tui(interval_ms, debug_priv)
            } else {
                eprintln!(
                    "Not: Etkileşimli konsol algılanmadı; tek seferlik anlık RAM raporu (--once) moduna geçiliyor.\n"
                );
                run_once(Some(25), false, SortField::WorkingSet, None, false, debug_priv)
            }
        }
    };

    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("Hata: {}", err);
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use std::mem::size_of;

    use crate::cli::{parse_args, CliAction, InspectMode, SortField};
    use crate::events::{EventTracker, RamEventKind};
    use crate::format::{
        format_bytes, format_delta_bytes, format_hex_dump, pad_left, pad_right, parse_hex_or_dec,
        truncate_display,
    };
    use crate::memory::{
        inspect_modules, inspect_regions, inspect_threads, read_process_bytes, read_system_memory,
        scan_live_strings, search_live_ram, snapshot_processes, summarize_regions, AccessLevel,
        ProcessInfo,
    };
    use crate::winapi::*;

    #[test]
    fn win32_struct_sizes_match_x86_64_abi() {
        assert_eq!(size_of::<MEMORYSTATUSEX>(), 64);
        assert_eq!(size_of::<MEMORY_BASIC_INFORMATION>(), 48);
        assert_eq!(size_of::<PROCESS_MEMORY_COUNTERS_EX>(), 80);
        assert_eq!(size_of::<PERFORMANCE_INFORMATION>(), 104);
        assert_eq!(size_of::<INPUT_RECORD>(), 20);
        assert_eq!(size_of::<TOKEN_PRIVILEGES>(), 16);
        assert_eq!(size_of::<CONSOLE_SCREEN_BUFFER_INFO>(), 22);
        assert_eq!(size_of::<IO_COUNTERS>(), 48);
        assert_eq!(size_of::<THREADENTRY32>(), 28);
        assert_eq!(size_of::<SYSTEM_INFO>(), 48);
        assert_eq!(size_of::<PROCESSENTRY32W>(), 568);
        assert_eq!(size_of::<MODULEENTRY32W>(), 1080);
    }

    #[test]
    fn formatters_and_turkish_utf8_padding_work() {
        assert_eq!(format_bytes(512), "512 B");
        assert_eq!(format_bytes(1536), "1.5 KiB");
        assert_eq!(format_bytes(2 * 1024 * 1024), "2.0 MiB");
        assert_eq!(format_bytes(3 * 1024 * 1024 * 1024), "3.00 GiB");

        assert_eq!(format_delta_bytes(0), "0 B");
        assert_eq!(format_delta_bytes(2 * 1024 * 1024), "+2.0 MiB");
        assert_eq!(format_delta_bytes(-(512 * 1024)), "-512.0 KiB");

        let text = "çğıİöşü_süreç_adı";
        let truncated = truncate_display(text, 7);
        assert_eq!(truncated.chars().count(), 7);
        assert!(truncated.ends_with('…'));

        assert_eq!(pad_right("şiş", 6).chars().count(), 6);
        assert_eq!(pad_left("ğü", 5).chars().count(), 5);

        let dump = format_hex_dump(0x1000, b"RAM_OKUYUCU!\x00\x01\x02\x03AB");
        assert_eq!(dump.len(), 2);
        assert!(dump[0].starts_with("0000000000001000  52 41 4D"));
        assert!(dump[0].contains("|RAM_OKUYUCU!....|"));
        assert!(dump[1].starts_with("0000000000001010  41 42"));

        assert_eq!(parse_hex_or_dec("0x7FF600001000").unwrap(), 0x7FF600001000);
        assert_eq!(parse_hex_or_dec("12345").unwrap(), 12345);
    }

    fn make_proc(pid: u32, name: &str, ws: u64, priv_b: u64, faults: u32) -> ProcessInfo {
        ProcessInfo {
            pid,
            ppid: 1,
            name: name.to_string(),
            exe_path: String::new(),
            access: AccessLevel::FullRead,
            working_set: ws,
            peak_working_set: ws,
            private_bytes: priv_b,
            pagefile_usage: priv_b,
            page_faults: faults,
            thread_count: 1,
            base_priority: 8,
            handle_count: 10,
            io_read_bytes: 0,
            io_write_bytes: 0,
            delta_ws: 0,
            delta_private: 0,
            delta_faults: 0,
        }
    }

    #[test]
    fn event_tracker_detects_all_ram_event_kinds() {
        let mut tracker = EventTracker::new(1024 * 1024, 500);
        let mut snap1 = vec![
            make_proc(100, "grower.exe", 10 * 1024 * 1024, 8 * 1024 * 1024, 100),
            make_proc(200, "shrinker.exe", 20 * 1024 * 1024, 15 * 1024 * 1024, 50),
            make_proc(300, "leaver.exe", 5 * 1024 * 1024, 4 * 1024 * 1024, 20),
        ];

        // Baseline tick emits nothing.
        let ev1 = tracker.update_with_timestamp(&mut snap1, "10:00:00");
        assert!(ev1.is_empty());
        assert!(tracker.is_initialized());

        let mut snap2 = vec![
            make_proc(100, "grower.exe", 14 * 1024 * 1024, 12 * 1024 * 1024, 900),
            make_proc(200, "shrinker.exe", 16 * 1024 * 1024, 11 * 1024 * 1024, 60),
            make_proc(400, "newcomer.exe", 6 * 1024 * 1024, 3 * 1024 * 1024, 15),
        ];
        let ev2 = tracker.update_with_timestamp(&mut snap2, "10:00:01");

        assert_eq!(snap2[0].delta_ws, 4 * 1024 * 1024);
        assert_eq!(snap2[0].delta_faults, 800);
        assert_eq!(snap2[1].delta_ws, -4 * 1024 * 1024);

        assert!(ev2
            .iter()
            .any(|e| e.pid == 100 && e.kind == RamEventKind::MemGrow));
        assert!(ev2
            .iter()
            .any(|e| e.pid == 100 && e.kind == RamEventKind::PageFaultBurst));
        assert!(ev2
            .iter()
            .any(|e| e.pid == 200 && e.kind == RamEventKind::MemShrink));
        assert!(ev2
            .iter()
            .any(|e| e.pid == 400 && e.kind == RamEventKind::Started));
        assert!(ev2
            .iter()
            .any(|e| e.pid == 300 && e.kind == RamEventKind::Exited));
    }

    #[test]
    fn cli_parser_supports_all_modes() {
        assert_eq!(
            parse_args(&[]).unwrap(),
            CliAction::Tui { interval_ms: 1000 }
        );
        assert_eq!(
            parse_args(&[
                "--once".into(),
                "--top".into(),
                "10".into(),
                "--sort".into(),
                "priv".into(),
                "--json".into()
            ])
            .unwrap(),
            CliAction::Once {
                top: Some(10),
                all: false,
                sort: SortField::PrivateBytes,
                filter: None,
                json: true
            }
        );
        assert_eq!(
            parse_args(&[
                "--pid".into(),
                "42".into(),
                "--hex".into(),
                "128".into(),
                "--addr".into(),
                "0x1000".into()
            ])
            .unwrap(),
            CliAction::Inspect {
                pid: 42,
                mode: InspectMode::Hex {
                    addr: Some(0x1000),
                    len: 128
                },
                json: false
            }
        );
    }

    #[test]
    fn live_windows_ram_and_self_memory_read_work() {
        let sys = read_system_memory().expect("read_system_memory başarısız");
        assert!(sys.total_phys > 0);
        assert!(sys.page_size >= 4096);
        assert!(sys.process_count > 0);

        let procs = snapshot_processes().expect("snapshot_processes başarısız");
        let self_pid = unsafe { GetCurrentProcessId() };
        assert!(procs.iter().any(|p| p.pid == self_pid));

        let canary = b"RAM_OKUYUCU_CANLI_ISARET_2026_987654321".to_vec();
        let canary_addr = canary.as_ptr() as usize;
        let read_back = read_process_bytes(self_pid, canary_addr, canary.len())
            .expect("read_process_bytes kendi belleğini okuyamadı");
        assert_eq!(read_back, canary);

        let regions = inspect_regions(self_pid).expect("inspect_regions başarısız");
        assert!(!regions.is_empty());
        let summary = summarize_regions(&regions);
        assert!(summary.committed_bytes > 0);

        // Locate the region containing our heap canary and verify search_live_ram finds it.
        let matching_regions: Vec<_> = regions
            .iter()
            .filter(|r| {
                let end = r.base_address.saturating_add(r.size);
                canary_addr >= r.base_address && canary_addr < end
            })
            .cloned()
            .collect();
        assert!(
            !matching_regions.is_empty(),
            "Canary adresi sanal bellek bölgelerinde bulunamadı"
        );
        let hits = search_live_ram(
            self_pid,
            &matching_regions,
            "RAM_OKUYUCU_CANLI_ISARET_2026_987654321",
            64,
            32 * 1024 * 1024,
        )
        .expect("search_live_ram başarısız");
        assert!(
            hits.iter().any(|h| h.address == canary_addr),
            "Canary tam adresi canlı RAM aramasında bulunamadı"
        );

        let strings = scan_live_strings(self_pid, &matching_regions, 6, 50, 4 * 1024 * 1024)
            .expect("scan_live_strings başarısız");
        assert!(!strings.is_empty());

        let modules = inspect_modules(self_pid).expect("inspect_modules başarısız");
        assert!(!modules.is_empty());

        let threads = inspect_threads(self_pid).expect("inspect_threads başarısız");
        assert!(!threads.is_empty());
    }
}
