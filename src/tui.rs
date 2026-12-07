use std::io::{self, Write};
use std::time::{Duration, Instant};

use crate::cli::{compare_processes, SortField};
use crate::events::{EventTracker, RamEventKind};
use crate::format::{
    format_bar, format_bytes, format_delta_bytes, format_hex_dump, pad_left, pad_right,
    truncate_display,
};
use crate::memory::{
    find_readable_sample, get_local_hms, inspect_modules, inspect_regions, inspect_threads,
    read_process_bytes, read_system_memory, scan_live_strings, snapshot_processes,
    summarize_regions, FoundString, MemoryRegion, ModuleInfo, ProcessInfo, RegionSummary,
    SystemMemory, ThreadInfo,
};
use crate::winapi::*;

const RESET: &str = "\x1b[0m";
const BOLD: &str = "\x1b[1m";
const DIM: &str = "\x1b[2m";
const CYAN: &str = "\x1b[36m";
const BRIGHT_CYAN: &str = "\x1b[96m";
const BRIGHT_GREEN: &str = "\x1b[92m";
const YELLOW: &str = "\x1b[33m";
const RED: &str = "\x1b[31m";
const MAGENTA: &str = "\x1b[35m";
const INVERT: &str = "\x1b[7m";

#[derive(Clone, Copy, PartialEq, Eq)]
enum View {
    Main,
    Events,
    Inspect,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum InspectTab {
    Regions = 1,
    Hex = 2,
    Strings = 3,
    Modules = 4,
    Threads = 5,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum EventFilter {
    All,
    Lifecycle,
    MemoryDelta,
    PageFault,
}

impl EventFilter {
    fn label_tr(self) -> &'static str {
        match self {
            EventFilter::All => "Tümü",
            EventFilter::Lifecycle => "Başladı/Kapandı",
            EventFilter::MemoryDelta => "RAM Değişimleri",
            EventFilter::PageFault => "PageFault",
        }
    }

    fn matches(self, kind: RamEventKind) -> bool {
        match self {
            EventFilter::All => true,
            EventFilter::Lifecycle => matches!(kind, RamEventKind::Started | RamEventKind::Exited),
            EventFilter::MemoryDelta => {
                matches!(kind, RamEventKind::MemGrow | RamEventKind::MemShrink)
            }
            EventFilter::PageFault => matches!(kind, RamEventKind::PageFaultBurst),
        }
    }
}

enum KeyInput {
    Char(char),
    Up,
    Down,
    PageUp,
    PageDown,
    Home,
    End,
    Enter,
    Esc,
    Backspace,
    Tab,
    CtrlC,
}

struct TerminalGuard {
    in_handle: HANDLE,
    out_handle: HANDLE,
    orig_in_mode: DWORD,
    orig_out_mode: DWORD,
    active: bool,
}

impl TerminalGuard {
    fn enter() -> Result<Self, String> {
        unsafe {
            SetConsoleOutputCP(CP_UTF8);
            SetConsoleCP(CP_UTF8);
            let title = to_wide_null("RamOkuyucu - Aktif RAM ve Canlı Bellek İzleyici");
            SetConsoleTitleW(title.as_ptr());

            let out_handle = GetStdHandle(STD_OUTPUT_HANDLE);
            let in_handle = GetStdHandle(STD_INPUT_HANDLE);
            if out_handle.is_null()
                || out_handle == INVALID_HANDLE_VALUE
                || in_handle.is_null()
                || in_handle == INVALID_HANDLE_VALUE
            {
                return Err("Konsol tutamaçları alınamadı".to_string());
            }

            let mut orig_out_mode: DWORD = 0;
            let mut orig_in_mode: DWORD = 0;
            if GetConsoleMode(out_handle, &mut orig_out_mode) == 0
                || GetConsoleMode(in_handle, &mut orig_in_mode) == 0
            {
                return Err("Etkileşimli konsol modu okunamadı".to_string());
            }

            let new_out_mode =
                orig_out_mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING | ENABLE_PROCESSED_OUTPUT;
            if SetConsoleMode(out_handle, new_out_mode) == 0 {
                return Err("ANSI VT100 konsol modu etkinleştirilemedi".to_string());
            }

            // Enable window/raw key input without line buffering or echo; handle Ctrl+C cleanly.
            let new_in_mode = ENABLE_EXTENDED_FLAGS | ENABLE_WINDOW_INPUT;
            SetConsoleMode(in_handle, new_in_mode);

            let mut out = io::stdout();
            let _ = out.write_all(b"\x1b[?1049h\x1b[?25l\x1b[2J\x1b[H");
            let _ = out.flush();

            Ok(Self {
                in_handle,
                out_handle,
                orig_in_mode,
                orig_out_mode,
                active: true,
            })
        }
    }
}

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        if self.active {
            let mut out = io::stdout();
            let _ = out.write_all(b"\x1b[0m\x1b[?25h\x1b[?1049l");
            let _ = out.flush();
            unsafe {
                SetConsoleMode(self.out_handle, self.orig_out_mode);
                SetConsoleMode(self.in_handle, self.orig_in_mode);
            }
            self.active = false;
        }
    }
}

pub fn is_interactive_console() -> bool {
    unsafe {
        let out_h = GetStdHandle(STD_OUTPUT_HANDLE);
        let in_h = GetStdHandle(STD_INPUT_HANDLE);
        if out_h.is_null()
            || out_h == INVALID_HANDLE_VALUE
            || in_h.is_null()
            || in_h == INVALID_HANDLE_VALUE
        {
            return false;
        }
        let mut out_mode: DWORD = 0;
        let mut in_mode: DWORD = 0;
        GetConsoleMode(out_h, &mut out_mode) != 0 && GetConsoleMode(in_h, &mut in_mode) != 0
    }
}

fn get_console_size(out_handle: HANDLE) -> (usize, usize) {
    unsafe {
        let mut info = CONSOLE_SCREEN_BUFFER_INFO::default();
        if GetConsoleScreenBufferInfo(out_handle, &mut info) != 0 {
            let cols = (info.srWindow.Right - info.srWindow.Left + 1).max(60) as usize;
            let rows = (info.srWindow.Bottom - info.srWindow.Top + 1).max(18) as usize;
            return (cols, rows);
        }
    }
    (110, 32)
}

fn poll_keys(in_handle: HANDLE) -> Vec<KeyInput> {
    let mut keys = Vec::new();
    unsafe {
        let mut count: DWORD = 0;
        if GetNumberOfConsoleInputEvents(in_handle, &mut count) == 0 || count == 0 {
            return keys;
        }

        let to_read = count.min(32) as usize;
        let mut records = vec![INPUT_RECORD::default(); to_read];
        let mut read_count: DWORD = 0;
        if ReadConsoleInputW(in_handle, records.as_mut_ptr(), to_read as DWORD, &mut read_count) == 0
        {
            return keys;
        }

        for rec in &records[..read_count as usize] {
            if rec.EventType != KEY_EVENT {
                continue;
            }
            let ke = rec.Event.KeyEvent;
            if ke.bKeyDown == 0 {
                continue;
            }
            let ctrl = (ke.dwControlKeyState & (LEFT_CTRL_PRESSED | RIGHT_CTRL_PRESSED)) != 0;
            if ctrl && (ke.wVirtualKeyCode == b'C' as WORD || ke.UnicodeChar == 3) {
                keys.push(KeyInput::CtrlC);
                continue;
            }

            match ke.wVirtualKeyCode {
                VK_UP => keys.push(KeyInput::Up),
                VK_DOWN => keys.push(KeyInput::Down),
                VK_PRIOR => keys.push(KeyInput::PageUp),
                VK_NEXT => keys.push(KeyInput::PageDown),
                VK_HOME => keys.push(KeyInput::Home),
                VK_END => keys.push(KeyInput::End),
                VK_RETURN => keys.push(KeyInput::Enter),
                VK_ESCAPE => keys.push(KeyInput::Esc),
                VK_BACK => keys.push(KeyInput::Backspace),
                VK_TAB => keys.push(KeyInput::Tab),
                _ => {
                    let uc = ke.UnicodeChar as u32;
                    if uc >= 0x20 {
                        if let Some(ch) = char::from_u32(uc) {
                            keys.push(KeyInput::Char(ch));
                        }
                    }
                }
            }
        }
    }
    keys
}

struct InspectState {
    pid: u32,
    name: String,
    tab: InspectTab,
    scroll: usize,
    regions: Vec<MemoryRegion>,
    summary: RegionSummary,
    readable_indices: Vec<usize>,
    selected_readable_idx: usize,
    hex_base: usize,
    hex_offset: usize,
    hex_bytes: Vec<u8>,
    hex_error: Option<String>,
    strings: Vec<FoundString>,
    strings_error: Option<String>,
    modules: Vec<ModuleInfo>,
    modules_error: Option<String>,
    threads: Vec<ThreadInfo>,
    threads_error: Option<String>,
    regions_error: Option<String>,
}

impl InspectState {
    fn load(pid: u32, name: String) -> Self {
        let mut st = Self {
            pid,
            name,
            tab: InspectTab::Regions,
            scroll: 0,
            regions: Vec::new(),
            summary: RegionSummary::default(),
            readable_indices: Vec::new(),
            selected_readable_idx: 0,
            hex_base: 0,
            hex_offset: 0,
            hex_bytes: Vec::new(),
            hex_error: None,
            strings: Vec::new(),
            strings_error: None,
            modules: Vec::new(),
            modules_error: None,
            threads: Vec::new(),
            threads_error: None,
            regions_error: None,
        };
        st.reload_current_tab();
        st
    }

    fn reload_regions(&mut self) {
        match inspect_regions(self.pid) {
            Ok(regs) => {
                self.summary = summarize_regions(&regs);
                self.readable_indices = regs
                    .iter()
                    .enumerate()
                    .filter(|(_, r)| r.is_readable())
                    .map(|(idx, _)| idx)
                    .collect();
                self.regions = regs;
                self.regions_error = None;
            }
            Err(e) => {
                self.regions.clear();
                self.readable_indices.clear();
                self.regions_error = Some(e);
            }
        }
    }

    fn reload_hex(&mut self) {
        if self.regions.is_empty() && self.regions_error.is_none() {
            self.reload_regions();
        }
        if self.readable_indices.is_empty() {
            match find_readable_sample(self.pid, &self.regions, 512) {
                Ok((addr, bytes)) => {
                    self.hex_base = addr;
                    self.hex_bytes = bytes;
                    self.hex_error = None;
                }
                Err(e) => {
                    self.hex_bytes.clear();
                    self.hex_error = Some(e);
                }
            }
            return;
        }

        if self.selected_readable_idx >= self.readable_indices.len() {
            self.selected_readable_idx = 0;
        }
        let reg = &self.regions[self.readable_indices[self.selected_readable_idx]];
        if self.hex_offset >= reg.size {
            self.hex_offset = 0;
        }
        let target_addr = reg.base_address.saturating_add(self.hex_offset);
        let max_len = (reg.size - self.hex_offset).min(512);
        match read_process_bytes(self.pid, target_addr, max_len) {
            Ok(bytes) => {
                self.hex_base = target_addr;
                self.hex_bytes = bytes;
                self.hex_error = None;
            }
            Err(e) => {
                self.hex_base = target_addr;
                self.hex_bytes.clear();
                self.hex_error = Some(e);
            }
        }
    }

    fn reload_strings(&mut self) {
        if self.regions.is_empty() && self.regions_error.is_none() {
            self.reload_regions();
        }
        match scan_live_strings(self.pid, &self.regions, 5, 300, 12 * 1024 * 1024) {
            Ok(list) => {
                self.strings = list;
                self.strings_error = None;
            }
            Err(e) => {
                self.strings.clear();
                self.strings_error = Some(e);
            }
        }
    }

    fn reload_modules(&mut self) {
        match inspect_modules(self.pid) {
            Ok(mut mods) => {
                mods.sort_by_key(|m| m.base_address);
                self.modules = mods;
                self.modules_error = None;
            }
            Err(e) => {
                self.modules.clear();
                self.modules_error = Some(e);
            }
        }
    }

    fn reload_threads(&mut self) {
        match inspect_threads(self.pid) {
            Ok(mut thrs) => {
                thrs.sort_by_key(|t| t.tid);
                self.threads = thrs;
                self.threads_error = None;
            }
            Err(e) => {
                self.threads.clear();
                self.threads_error = Some(e);
            }
        }
    }

    fn reload_current_tab(&mut self) {
        match self.tab {
            InspectTab::Regions => self.reload_regions(),
            InspectTab::Hex => {
                if self.regions.is_empty() {
                    self.reload_regions();
                    if !self.readable_indices.is_empty() {
                        // Pick first non-zero sample region index when entering Hex view first time.
                        if let Ok((sample_addr, _)) =
                            find_readable_sample(self.pid, &self.regions, 256)
                        {
                            if let Some(pos) = self
                                .readable_indices
                                .iter()
                                .position(|&ri| self.regions[ri].base_address == sample_addr)
                            {
                                self.selected_readable_idx = pos;
                            }
                        }
                    }
                }
                self.reload_hex();
            }
            InspectTab::Strings => self.reload_strings(),
            InspectTab::Modules => self.reload_modules(),
            InspectTab::Threads => self.reload_threads(),
        }
    }
}

struct AppState {
    debug_priv: bool,
    interval_ms: u64,
    paused: bool,
    view: View,
    sort: SortField,
    sort_asc: bool,
    filter_text: String,
    filter_editing: bool,
    selected_pid: Option<u32>,
    selected_row: usize,
    scroll_row: usize,
    event_scroll: usize,
    event_filter: EventFilter,
    sys: SystemMemory,
    procs: Vec<ProcessInfo>,
    tracker: EventTracker,
    last_error: Option<String>,
    inspect: Option<InspectState>,
}

impl AppState {
    fn new(interval_ms: u64, debug_priv: bool) -> Self {
        Self {
            debug_priv,
            interval_ms,
            paused: false,
            view: View::Main,
            sort: SortField::WorkingSet,
            sort_asc: false,
            filter_text: String::new(),
            filter_editing: false,
            selected_pid: None,
            selected_row: 0,
            scroll_row: 0,
            event_scroll: 0,
            event_filter: EventFilter::All,
            sys: SystemMemory::default(),
            procs: Vec::new(),
            tracker: EventTracker::default(),
            last_error: None,
            inspect: None,
        }
    }

    fn refresh(&mut self) {
        match (read_system_memory(), snapshot_processes()) {
            (Ok(sys), Ok(mut procs)) => {
                self.sys = sys;
                self.tracker.update(&mut procs);
                self.procs = procs;
                self.last_error = None;
            }
            (Err(e), _) | (_, Err(e)) => {
                self.last_error = Some(e);
            }
        }
    }

    fn filtered_sorted_indices(&self) -> Vec<usize> {
        let mut indices: Vec<usize> = (0..self.procs.len()).collect();
        if !self.filter_text.is_empty() {
            let needle = self.filter_text.to_ascii_lowercase();
            indices.retain(|&idx| {
                let p = &self.procs[idx];
                p.name.to_ascii_lowercase().contains(&needle)
                    || p.exe_path.to_ascii_lowercase().contains(&needle)
                    || p.pid.to_string().contains(&needle)
            });
        }

        indices.sort_by(|&ia, &ib| {
            compare_processes(&self.procs[ia], &self.procs[ib], self.sort, self.sort_asc)
        });
        indices
    }
}

pub fn run_tui(interval_ms: u64, debug_priv: bool) -> Result<(), String> {
    let guard = TerminalGuard::enter()?;
    let mut app = AppState::new(interval_ms, debug_priv);
    app.refresh();

    let mut last_tick = Instant::now();
    let refresh_every = Duration::from_millis(interval_ms);
    let mut dirty = true;

    loop {
        if !app.paused && last_tick.elapsed() >= refresh_every {
            app.refresh();
            if app.view == View::Inspect {
                if let Some(ref mut insp) = app.inspect {
                    if insp.tab == InspectTab::Hex {
                        insp.reload_hex();
                    }
                }
            }
            last_tick = Instant::now();
            dirty = true;
        }

        for key in poll_keys(guard.in_handle) {
            dirty = true;
            if matches!(key, KeyInput::CtrlC) {
                return Ok(());
            }
            if handle_key(&mut app, key, &guard) {
                return Ok(());
            }
        }

        if dirty {
            let (cols, rows) = get_console_size(guard.out_handle);
            let frame = render_frame(&mut app, cols, rows);
            let mut out = io::stdout();
            let _ = out.write_all(frame.as_bytes());
            let _ = out.flush();
            dirty = false;
        }

        std::thread::sleep(Duration::from_millis(30));
    }
}

fn handle_key(app: &mut AppState, key: KeyInput, guard: &TerminalGuard) -> bool {
    if app.filter_editing {
        match key {
            KeyInput::Esc | KeyInput::Enter => {
                app.filter_editing = false;
            }
            KeyInput::Backspace => {
                app.filter_text.pop();
                app.selected_row = 0;
                app.scroll_row = 0;
            }
            KeyInput::Char(ch) => {
                app.filter_text.push(ch);
                app.selected_row = 0;
                app.scroll_row = 0;
            }
            _ => {}
        }
        return false;
    }

    match app.view {
        View::Main => handle_main_key(app, key, guard),
        View::Events => handle_events_key(app, key, guard),
        View::Inspect => handle_inspect_key(app, key),
    }
}

fn handle_main_key(app: &mut AppState, key: KeyInput, guard: &TerminalGuard) -> bool {
    let (_, rows) = get_console_size(guard.out_handle);
    let page_step = rows.saturating_sub(14).max(5);

    match key {
        KeyInput::Char('q') | KeyInput::Char('Q') => return true,
        KeyInput::Esc => {
            if !app.filter_text.is_empty() {
                app.filter_text.clear();
                app.selected_row = 0;
                app.scroll_row = 0;
            }
        }
        KeyInput::Char('/') => {
            app.filter_editing = true;
        }
        KeyInput::Char('p') | KeyInput::Char('P') | KeyInput::Char(' ') => {
            app.paused = !app.paused;
        }
        KeyInput::Char('r') | KeyInput::Char('R') => {
            app.refresh();
        }
        KeyInput::Char('s') | KeyInput::Char('S') => {
            app.sort = app.sort.next();
            app.sort_asc = matches!(app.sort, SortField::Pid | SortField::Name);
        }
        KeyInput::Char('o') | KeyInput::Char('O') => {
            app.sort_asc = !app.sort_asc;
        }
        KeyInput::Char('e') | KeyInput::Char('E') | KeyInput::Tab => {
            app.view = View::Events;
            app.event_scroll = 0;
        }
        KeyInput::Up | KeyInput::Char('k') | KeyInput::Char('K') => {
            move_main_selection(app, -1);
        }
        KeyInput::Down | KeyInput::Char('j') | KeyInput::Char('J') => {
            move_main_selection(app, 1);
        }
        KeyInput::PageUp => {
            move_main_selection(app, -(page_step as isize));
        }
        KeyInput::PageDown => {
            move_main_selection(app, page_step as isize);
        }
        KeyInput::Home => {
            move_main_selection(app, isize::MIN / 2);
        }
        KeyInput::End => {
            move_main_selection(app, isize::MAX / 2);
        }
        KeyInput::Enter => {
            let indices = app.filtered_sorted_indices();
            if let Some(&proc_idx) = indices.get(app.selected_row) {
                let pid = app.procs[proc_idx].pid;
                let name = app.procs[proc_idx].name.clone();
                app.inspect = Some(InspectState::load(pid, name));
                app.view = View::Inspect;
            }
        }
        _ => {}
    }
    false
}

fn move_main_selection(app: &mut AppState, delta: isize) {
    let indices = app.filtered_sorted_indices();
    if indices.is_empty() {
        app.selected_row = 0;
        app.selected_pid = None;
        return;
    }
    let max_idx = indices.len() - 1;
    let cur = app.selected_row as isize;
    let next = (cur.saturating_add(delta)).clamp(0, max_idx as isize) as usize;
    app.selected_row = next;
    app.selected_pid = Some(app.procs[indices[next]].pid);
}

fn handle_events_key(app: &mut AppState, key: KeyInput, guard: &TerminalGuard) -> bool {
    let (_, rows) = get_console_size(guard.out_handle);
    let page_step = rows.saturating_sub(10).max(5);
    let total = app
        .tracker
        .history()
        .iter()
        .filter(|e| app.event_filter.matches(e.kind))
        .count();
    let max_scroll = total.saturating_sub(1);

    match key {
        KeyInput::Char('q') | KeyInput::Char('Q') => return true,
        KeyInput::Esc | KeyInput::Backspace | KeyInput::Tab | KeyInput::Char('e') | KeyInput::Char('E') => {
            app.view = View::Main;
        }
        KeyInput::Char('p') | KeyInput::Char('P') | KeyInput::Char(' ') => {
            app.paused = !app.paused;
        }
        KeyInput::Char('r') | KeyInput::Char('R') => {
            app.refresh();
        }
        KeyInput::Char('c') | KeyInput::Char('C') => {
            app.tracker.clear_history();
            app.event_scroll = 0;
        }
        KeyInput::Char('a') | KeyInput::Char('A') => {
            app.event_filter = EventFilter::All;
            app.event_scroll = 0;
        }
        KeyInput::Char('1') => {
            app.event_filter = EventFilter::Lifecycle;
            app.event_scroll = 0;
        }
        KeyInput::Char('2') => {
            app.event_filter = EventFilter::MemoryDelta;
            app.event_scroll = 0;
        }
        KeyInput::Char('3') => {
            app.event_filter = EventFilter::PageFault;
            app.event_scroll = 0;
        }
        KeyInput::Up | KeyInput::Char('k') | KeyInput::Char('K') => {
            app.event_scroll = app.event_scroll.saturating_sub(1);
        }
        KeyInput::Down | KeyInput::Char('j') | KeyInput::Char('J') => {
            app.event_scroll = (app.event_scroll + 1).min(max_scroll);
        }
        KeyInput::PageUp => {
            app.event_scroll = app.event_scroll.saturating_sub(page_step);
        }
        KeyInput::PageDown => {
            app.event_scroll = (app.event_scroll + page_step).min(max_scroll);
        }
        KeyInput::Home => {
            app.event_scroll = 0;
        }
        KeyInput::End => {
            app.event_scroll = max_scroll;
        }
        _ => {}
    }
    false
}

fn handle_inspect_key(app: &mut AppState, key: KeyInput) -> bool {
    let Some(ref mut insp) = app.inspect else {
        app.view = View::Main;
        return false;
    };

    match key {
        KeyInput::Char('q') | KeyInput::Char('Q') => return true,
        KeyInput::Esc | KeyInput::Backspace => {
            app.view = View::Main;
            app.inspect = None;
            return false;
        }
        KeyInput::Char('1') => {
            insp.tab = InspectTab::Regions;
            insp.scroll = 0;
            insp.reload_current_tab();
        }
        KeyInput::Char('2') => {
            insp.tab = InspectTab::Hex;
            insp.scroll = 0;
            insp.reload_current_tab();
        }
        KeyInput::Char('3') => {
            insp.tab = InspectTab::Strings;
            insp.scroll = 0;
            insp.reload_current_tab();
        }
        KeyInput::Char('4') => {
            insp.tab = InspectTab::Modules;
            insp.scroll = 0;
            insp.reload_current_tab();
        }
        KeyInput::Char('5') => {
            insp.tab = InspectTab::Threads;
            insp.scroll = 0;
            insp.reload_current_tab();
        }
        KeyInput::Tab => {
            insp.tab = match insp.tab {
                InspectTab::Regions => InspectTab::Hex,
                InspectTab::Hex => InspectTab::Strings,
                InspectTab::Strings => InspectTab::Modules,
                InspectTab::Modules => InspectTab::Threads,
                InspectTab::Threads => InspectTab::Regions,
            };
            insp.scroll = 0;
            insp.reload_current_tab();
        }
        KeyInput::Char('r') | KeyInput::Char('R') => {
            insp.reload_current_tab();
        }
        KeyInput::Char('[') => {
            if insp.tab == InspectTab::Hex && !insp.readable_indices.is_empty() {
                if insp.selected_readable_idx == 0 {
                    insp.selected_readable_idx = insp.readable_indices.len() - 1;
                } else {
                    insp.selected_readable_idx -= 1;
                }
                insp.hex_offset = 0;
                insp.reload_hex();
            }
        }
        KeyInput::Char(']') => {
            if insp.tab == InspectTab::Hex && !insp.readable_indices.is_empty() {
                insp.selected_readable_idx =
                    (insp.selected_readable_idx + 1) % insp.readable_indices.len();
                insp.hex_offset = 0;
                insp.reload_hex();
            }
        }
        KeyInput::Up | KeyInput::Char('k') | KeyInput::Char('K') => {
            if insp.tab == InspectTab::Hex {
                insp.hex_offset = insp.hex_offset.saturating_sub(64);
                insp.reload_hex();
            } else {
                insp.scroll = insp.scroll.saturating_sub(1);
            }
        }
        KeyInput::Down | KeyInput::Char('j') | KeyInput::Char('J') => {
            if insp.tab == InspectTab::Hex {
                insp.hex_offset = insp.hex_offset.saturating_add(64);
                insp.reload_hex();
            } else {
                insp.scroll = insp.scroll.saturating_add(1);
            }
        }
        KeyInput::PageUp => {
            if insp.tab == InspectTab::Hex {
                insp.hex_offset = insp.hex_offset.saturating_sub(512);
                insp.reload_hex();
            } else {
                insp.scroll = insp.scroll.saturating_sub(15);
            }
        }
        KeyInput::PageDown => {
            if insp.tab == InspectTab::Hex {
                insp.hex_offset = insp.hex_offset.saturating_add(512);
                insp.reload_hex();
            } else {
                insp.scroll = insp.scroll.saturating_add(15);
            }
        }
        KeyInput::Home => {
            if insp.tab == InspectTab::Hex {
                insp.hex_offset = 0;
                insp.reload_hex();
            } else {
                insp.scroll = 0;
            }
        }
        _ => {}
    }
    false
}

fn render_frame(app: &mut AppState, cols: usize, rows: usize) -> String {
    let mut lines: Vec<String> = Vec::with_capacity(rows);
    let w = cols.saturating_sub(1).max(40);

    match app.view {
        View::Main => render_main_view(app, w, rows, &mut lines),
        View::Events => render_events_view(app, w, rows, &mut lines),
        View::Inspect => render_inspect_view(app, w, rows, &mut lines),
    }

    let mut frame = String::with_capacity(cols * rows + 512);
    frame.push_str("\x1b[H");
    for (idx, line) in lines.iter().take(rows).enumerate() {
        frame.push_str(line);
        frame.push_str("\x1b[K");
        if idx + 1 < rows {
            frame.push_str("\r\n");
        }
    }
    if lines.len() < rows {
        for idx in lines.len()..rows {
            frame.push_str("\x1b[K");
            if idx + 1 < rows {
                frame.push_str("\r\n");
            }
        }
    }
    frame.push_str("\x1b[J");
    frame
}

fn render_system_header(app: &AppState, w: usize, out: &mut Vec<String>) {
    let priv_badge = if app.debug_priv {
        format!("{}[Debug/Admin]{}", BRIGHT_GREEN, RESET)
    } else {
        format!("{}[Standart Yetki]{}", YELLOW, RESET)
    };
    let status = if app.paused {
        format!("{}DURAKLATILDI{}", YELLOW, RESET)
    } else {
        format!("{}CANLI ({}ms){}", BRIGHT_GREEN, app.interval_ms, RESET)
    };

    let title_plain = format!(
        "RamOkuyucu | {} | {} süreci | {} olay",
        get_local_hms(),
        app.procs.len(),
        app.tracker.counts().total()
    );
    out.push(format!(
        "{}{}{}{}  {}  {}",
        BOLD,
        BRIGHT_CYAN,
        truncate_display(&title_plain, w.saturating_sub(32)),
        RESET,
        priv_badge,
        status
    ));

    let ratio = if app.sys.total_phys > 0 {
        app.sys.used_phys as f64 / app.sys.total_phys as f64
    } else {
        0.0
    };
    let bar_color = if app.sys.memory_load_pct >= 85 {
        RED
    } else if app.sys.memory_load_pct >= 65 {
        YELLOW
    } else {
        BRIGHT_GREEN
    };
    let bar_w = if w >= 100 { 22 } else { 12 };
    let ram_stats = format!(
        "{:>3}% | Kullanılan: {} / {} | Boş: {}",
        app.sys.memory_load_pct,
        format_bytes(app.sys.used_phys),
        format_bytes(app.sys.total_phys),
        format_bytes(app.sys.avail_phys)
    );
    let prefix = "Fiziksel RAM: [";
    let avail_for_stats = w.saturating_sub(prefix.chars().count() + bar_w + 2);
    let ram_line = format!(
        "{}{}{}{}] {}",
        prefix,
        bar_color,
        format_bar(ratio, bar_w),
        RESET,
        truncate_display(&ram_stats, avail_for_stats)
    );
    out.push(ram_line);

    let commit_line = format!(
        "Commit: {}/{} (Zirve {}) | Çekirdek: {} (Sayfasız {}) | Önbellek: {} | Thr:{} Hnd:{}",
        format_bytes(app.sys.commit_total),
        format_bytes(app.sys.commit_limit),
        format_bytes(app.sys.commit_peak),
        format_bytes(app.sys.kernel_total),
        format_bytes(app.sys.kernel_nonpaged),
        format_bytes(app.sys.system_cache),
        app.sys.thread_count,
        app.sys.handle_count
    );
    out.push(format!(
        "{}{}{}",
        DIM,
        truncate_display(&commit_line, w),
        RESET
    ));
}

fn render_main_view(app: &mut AppState, w: usize, rows: usize, out: &mut Vec<String>) {
    render_system_header(app, w, out);

    let filter_info = if app.filter_editing {
        format!(
            "{}Filtre yazılıyor: [{}_]{}",
            YELLOW, app.filter_text, RESET
        )
    } else if !app.filter_text.is_empty() {
        format!(
            "{}Filtre: '{}' (Esc temizle){}",
            CYAN, app.filter_text, RESET
        )
    } else {
        format!(
            "{}Sıralama: {} ({}){}",
            CYAN,
            app.sort.label_tr(),
            if app.sort_asc { "↑" } else { "↓" },
            RESET
        )
    };
    out.push(filter_info);

    // Reserve header (4 lines) + table header (2 lines) + event panel (at least 6 lines) + footer (1 line)
    let event_panel_rows = if rows >= 28 { 7 } else { 5 };
    let proc_rows = rows.saturating_sub(4 + 2 + 2 + event_panel_rows + 1).max(4);

    // Build table column header
    let name_w = w.saturating_sub(7 + 12 + 11 + 10 + 9 + 5 + 7 + 10 + 16).max(14);
    let col_hdr = format!(
        "{}  {}  {}  {}  {}  {}  {}  {}  {}",
        pad_left("PID", 7),
        pad_right("Süreç Adı", name_w),
        pad_left("Aktif RAM", 12),
        pad_left("Özel RAM", 11),
        pad_left("ΔRAM", 10),
        pad_left("PageFault", 9),
        pad_left("Thr", 5),
        pad_left("Hnd", 7),
        pad_right("Erişim", 10)
    );
    out.push(format!("{}{}{}", BOLD, truncate_display(&col_hdr, w), RESET));
    out.push("─".repeat(w.min(col_hdr.chars().count())));

    let indices = app.filtered_sorted_indices();
    let total_procs = indices.len();
    let mut selected_row = app.selected_row;
    if indices.is_empty() {
        selected_row = 0;
        app.selected_pid = None;
    } else {
        if let Some(pid) = app.selected_pid {
            if let Some(pos) = indices.iter().position(|&idx| app.procs[idx].pid == pid) {
                selected_row = pos;
            } else if selected_row >= total_procs {
                selected_row = total_procs - 1;
            }
        } else if selected_row >= total_procs {
            selected_row = total_procs - 1;
        }
        app.selected_pid = Some(app.procs[indices[selected_row]].pid);
    }

    let mut scroll_row = app.scroll_row;
    if selected_row < scroll_row {
        scroll_row = selected_row;
    } else if selected_row >= scroll_row + proc_rows {
        scroll_row = selected_row + 1 - proc_rows;
    }

    let visible_end = (scroll_row + proc_rows).min(total_procs);
    for vis_idx in scroll_row..visible_end {
        let p = &app.procs[indices[vis_idx]];
        let delta_str = format_delta_bytes(p.delta_ws);
        let row_plain = format!(
            "{}  {}  {}  {}  {}  {}  {}  {}  {}",
            pad_left(&p.pid.to_string(), 7),
            pad_right(&truncate_display(&p.name, name_w), name_w),
            pad_left(&format_bytes(p.working_set), 12),
            pad_left(&format_bytes(p.private_bytes), 11),
            pad_left(&delta_str, 10),
            pad_left(&p.page_faults.to_string(), 9),
            pad_left(&p.thread_count.to_string(), 5),
            pad_left(&p.handle_count.to_string(), 7),
            pad_right(p.access.label_tr(), 10)
        );
        let clipped = truncate_display(&row_plain, w);
        if vis_idx == selected_row {
            out.push(format!("{}{}{}{}", INVERT, BOLD, clipped, RESET));
        } else if p.delta_ws > 0 {
            out.push(format!("{}{}{}", BRIGHT_GREEN, clipped, RESET));
        } else if p.delta_ws < 0 {
            out.push(format!("{}{}{}", YELLOW, clipped, RESET));
        } else {
            out.push(clipped);
        }
    }
    for _ in (visible_end - scroll_row)..proc_rows {
        out.push(String::new());
    }

    app.selected_row = selected_row;
    app.scroll_row = scroll_row;

    // Event stream panel
    let counts = app.tracker.counts();
    let ev_title = format!(
        "Canlı RAM Olayları (Başladı:{} Kapandı:{} RAM+:{} RAM-:{} Fault:{}) [e/Tab: Tam Ekran]",
        counts.started, counts.exited, counts.mem_grow, counts.mem_shrink, counts.page_fault_burst
    );
    out.push(format!(
        "{}{}{}{}",
        BOLD,
        CYAN,
        truncate_display(&ev_title, w),
        RESET
    ));
    out.push("─".repeat(w));

    let ev_body_rows = event_panel_rows.saturating_sub(0);
    let events: Vec<_> = app.tracker.history().iter().take(ev_body_rows).collect();
    if events.is_empty() {
        out.push(format!(
            "{}Yeni RAM olayı bekleniyor (ilk ölçüm tamamlandı; süreç veya bellek değişimi olunca burada listelenecek)...{}",
            DIM, RESET
        ));
        for _ in 1..ev_body_rows {
            out.push(String::new());
        }
    } else {
        for ev in &events {
            let color = event_color(ev.kind);
            let line = format!(
                "{} [{}] PID {:>6} {:<20} {}",
                ev.timestamp,
                ev.kind.tag_tr(),
                ev.pid,
                truncate_display(&ev.process_name, 20),
                ev.detail
            );
            out.push(format!("{}{}{}", color, truncate_display(&line, w), RESET));
        }
        for _ in events.len()..ev_body_rows {
            out.push(String::new());
        }
    }

    let footer = if let Some(ref err) = app.last_error {
        format!("{}HATA: {}{}", RED, truncate_display(err, w.saturating_sub(6)), RESET)
    } else {
        let pos = if total_procs == 0 { 0 } else { app.selected_row + 1 };
        let help = format!(
            "[{}/{}] ↑↓/PgUp/PgDn:Seç | Enter:RAM İncele | e/Tab:Olaylar | s/o:Sırala | /:Filtre | p:Duraklat | q:Çık",
            pos, total_procs
        );
        format!("{}{}{}", BRIGHT_CYAN, truncate_display(&help, w), RESET)
    };
    out.push(footer);
}

fn render_events_view(app: &AppState, w: usize, rows: usize, out: &mut Vec<String>) {
    render_system_header(app, w, out);

    let counts = app.tracker.counts();
    let bar = format!(
        "Canlı RAM Olay Akışı | Filtre: [{}] | Başladı:{} Kapandı:{} RAM+:{} RAM-:{} Fault:{}",
        app.event_filter.label_tr(),
        counts.started,
        counts.exited,
        counts.mem_grow,
        counts.mem_shrink,
        counts.page_fault_burst
    );
    out.push(format!("{}{}{}{}", BOLD, MAGENTA, truncate_display(&bar, w), RESET));
    out.push("─".repeat(w));

    let body_rows = rows.saturating_sub(6).max(4);
    let filtered: Vec<_> = app
        .tracker
        .history()
        .iter()
        .filter(|e| app.event_filter.matches(e.kind))
        .collect();

    if filtered.is_empty() {
        out.push(format!(
            "{}Seçili filtrede henüz canlı RAM olayı yok.{}",
            DIM, RESET
        ));
        for _ in 1..body_rows {
            out.push(String::new());
        }
    } else {
        let start = app.event_scroll.min(filtered.len().saturating_sub(1));
        let end = (start + body_rows).min(filtered.len());
        for ev in &filtered[start..end] {
            let color = event_color(ev.kind);
            let line = format!(
                "{} [{}] PID {:>6} {:<24} {}",
                ev.timestamp,
                ev.kind.tag_tr(),
                ev.pid,
                truncate_display(&ev.process_name, 24),
                ev.detail
            );
            out.push(format!("{}{}{}", color, truncate_display(&line, w), RESET));
        }
        for _ in (end - start)..body_rows {
            out.push(String::new());
        }
    }

    let help = "Esc/Tab:Süreçler | a:Tümü | 1:Başladı/Kapandı | 2:RAM+/- | 3:PageFault | c:Temizle | ↑↓/PgUp/PgDn:Kaydır | q:Çık";
    out.push(format!("{}{}{}", BRIGHT_CYAN, truncate_display(help, w), RESET));
}

fn render_inspect_view(app: &mut AppState, w: usize, rows: usize, out: &mut Vec<String>) {
    let Some(ref mut insp) = app.inspect else {
        out.push("Süreç seçilmedi.".to_string());
        return;
    };

    let proc_opt = app.procs.iter().find(|p| p.pid == insp.pid);
    let header_stats = if let Some(p) = proc_opt {
        format!(
            "PID {} | {} | WS: {} (Zirve {}) | Özel: {} | Fault: {} | I/O O/Y: {}/{} | {}",
            p.pid,
            p.name,
            format_bytes(p.working_set),
            format_bytes(p.peak_working_set),
            format_bytes(p.private_bytes),
            p.page_faults,
            format_bytes(p.io_read_bytes),
            format_bytes(p.io_write_bytes),
            p.access.label_tr()
        )
    } else {
        format!("PID {} | {} (Aktif RAM İnceleme)", insp.pid, insp.name)
    };
    out.push(format!(
        "{}{}{}{}",
        BOLD,
        BRIGHT_CYAN,
        truncate_display(&header_stats, w),
        RESET
    ));

    let tabs = [
        (InspectTab::Regions, "1:Bellek Haritası"),
        (InspectTab::Hex, "2:Canlı Hex"),
        (InspectTab::Strings, "3:Canlı Stringler"),
        (InspectTab::Modules, "4:Yüklü DLL"),
        (InspectTab::Threads, "5:Thread"),
    ];
    let mut tab_line = String::new();
    for (t, label) in tabs {
        if insp.tab == t {
            tab_line.push_str(&format!("{}{}[{}]{} ", INVERT, BOLD, label, RESET));
        } else {
            tab_line.push_str(&format!("{}[{}]{} ", DIM, label, RESET));
        }
    }
    out.push(tab_line);
    out.push("─".repeat(w));

    let body_rows = rows.saturating_sub(4).max(5);
    let mut body: Vec<String> = Vec::new();

    match insp.tab {
        InspectTab::Regions => {
            if let Some(ref err) = insp.regions_error {
                body.push(format!("{}Hata: {}{}", RED, truncate_display(err, w), RESET));
            } else {
                let sum = &insp.summary;
                body.push(format!(
                    "{}Bölge: {} | Commit: {} | Reserve: {} | Private: {} | Image: {} | Mapped: {}{}",
                    CYAN,
                    sum.total_regions,
                    format_bytes(sum.committed_bytes),
                    format_bytes(sum.reserved_bytes),
                    format_bytes(sum.private_bytes),
                    format_bytes(sum.image_bytes),
                    format_bytes(sum.mapped_bytes),
                    RESET
                ));
                let hdr = format!(
                    "{}  {}  {}  {}  {}  {}",
                    pad_right("Taban Adres", 18),
                    pad_left("Boyut", 12),
                    pad_right("Durum", 8),
                    pad_right("Koruma", 9),
                    pad_right("Tip", 8),
                    "Eşlenen Dosya"
                );
                body.push(format!("{}{}{}", BOLD, truncate_display(&hdr, w), RESET));

                let data_rows = body_rows.saturating_sub(2);
                let max_scroll = insp.regions.len().saturating_sub(1);
                insp.scroll = insp.scroll.min(max_scroll);
                let end = (insp.scroll + data_rows).min(insp.regions.len());
                for r in &insp.regions[insp.scroll..end] {
                    let line = format!(
                        "0x{:016X}  {}  {}  {}  {}  {}",
                        r.base_address,
                        pad_left(&format_bytes(r.size as u64), 12),
                        pad_right(r.state_str(), 8),
                        pad_right(&r.protect_str(), 9),
                        pad_right(r.type_str(), 8),
                        r.mapped_file
                    );
                    body.push(truncate_display(&line, w));
                }
            }
        }
        InspectTab::Hex => {
            if let Some(ref err) = insp.hex_error {
                body.push(format!("{}Hata: {}{}", RED, truncate_display(err, w), RESET));
            } else {
                let reg_info = if !insp.readable_indices.is_empty() {
                    let reg = &insp.regions[insp.readable_indices[insp.selected_readable_idx]];
                    format!(
                        "Bölge {}/{} (0x{:016X}, {}, {}, +0x{:X}) | Adres: 0x{:016X} ({} bayt)",
                        insp.selected_readable_idx + 1,
                        insp.readable_indices.len(),
                        reg.base_address,
                        reg.type_str(),
                        reg.protect_str(),
                        insp.hex_offset,
                        insp.hex_base,
                        insp.hex_bytes.len()
                    )
                } else {
                    format!("Adres: 0x{:016X} ({} bayt)", insp.hex_base, insp.hex_bytes.len())
                };
                body.push(format!("{}{}{}", CYAN, truncate_display(&reg_info, w), RESET));
                for hl in format_hex_dump(insp.hex_base, &insp.hex_bytes)
                    .into_iter()
                    .take(body_rows.saturating_sub(1))
                {
                    body.push(truncate_display(&hl, w));
                }
            }
        }
        InspectTab::Strings => {
            if let Some(ref err) = insp.strings_error {
                body.push(format!("{}Hata: {}{}", RED, truncate_display(err, w), RESET));
            } else {
                body.push(format!(
                    "{}Okunan canlı RAM stringleri: {} (ASCII & UTF-16LE){}",
                    CYAN,
                    insp.strings.len(),
                    RESET
                ));
                let data_rows = body_rows.saturating_sub(1);
                let max_scroll = insp.strings.len().saturating_sub(1);
                insp.scroll = insp.scroll.min(max_scroll);
                let end = (insp.scroll + data_rows).min(insp.strings.len());
                for s in &insp.strings[insp.scroll..end] {
                    let line = format!(
                        "0x{:016X}  {}  {}",
                        s.address,
                        pad_right(s.encoding, 6),
                        s.text
                    );
                    body.push(truncate_display(&line, w));
                }
            }
        }
        InspectTab::Modules => {
            if let Some(ref err) = insp.modules_error {
                body.push(format!("{}Hata: {}{}", RED, truncate_display(err, w), RESET));
            } else {
                body.push(format!(
                    "{}Yüklü Modül Sayısı: {}{}",
                    CYAN,
                    insp.modules.len(),
                    RESET
                ));
                let data_rows = body_rows.saturating_sub(1);
                let max_scroll = insp.modules.len().saturating_sub(1);
                insp.scroll = insp.scroll.min(max_scroll);
                let end = (insp.scroll + data_rows).min(insp.modules.len());
                for m in &insp.modules[insp.scroll..end] {
                    let line = format!(
                        "0x{:016X}  {}  {}  {}",
                        m.base_address,
                        pad_left(&format_bytes(m.size as u64), 10),
                        pad_right(&truncate_display(&m.name, 26), 26),
                        m.path
                    );
                    body.push(truncate_display(&line, w));
                }
            }
        }
        InspectTab::Threads => {
            if let Some(ref err) = insp.threads_error {
                body.push(format!("{}Hata: {}{}", RED, truncate_display(err, w), RESET));
            } else {
                body.push(format!(
                    "{}Aktif Thread Sayısı: {}{}",
                    CYAN,
                    insp.threads.len(),
                    RESET
                ));
                let data_rows = body_rows.saturating_sub(1);
                let max_scroll = insp.threads.len().saturating_sub(1);
                insp.scroll = insp.scroll.min(max_scroll);
                let end = (insp.scroll + data_rows).min(insp.threads.len());
                for t in &insp.threads[insp.scroll..end] {
                    let line = format!(
                        "TID {:>8} | Temel Öncelik: {:>3} | Delta: {:>3}",
                        t.tid, t.base_priority, t.delta_priority
                    );
                    body.push(truncate_display(&line, w));
                }
            }
        }
    }

    for i in 0..body_rows {
        if i < body.len() {
            out.push(body[i].clone());
        } else {
            out.push(String::new());
        }
    }

    let footer = if insp.tab == InspectTab::Hex {
        "Esc/Backspace:Geri | 1-5/Tab:Sekme | [/]:Okunabilir Bölge Değiştir | ↑↓/PgUp/PgDn:Ofset | r:Yenile | q:Çık"
    } else {
        "Esc/Backspace:Geri | 1-5/Tab:Sekme | ↑↓/PgUp/PgDn:Kaydır | r:Yeniden Tara | q:Çık"
    };
    out.push(format!("{}{}{}", BRIGHT_CYAN, truncate_display(footer, w), RESET));
}

fn event_color(kind: RamEventKind) -> &'static str {
    match kind {
        RamEventKind::Started => BRIGHT_GREEN,
        RamEventKind::Exited => RED,
        RamEventKind::MemGrow => BRIGHT_CYAN,
        RamEventKind::MemShrink => YELLOW,
        RamEventKind::PageFaultBurst => MAGENTA,
    }
}
