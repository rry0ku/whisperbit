use std::path::{Path, PathBuf};
use std::sync::mpsc::Receiver;

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers, MouseButton, MouseEvent, MouseEventKind};
use ratatui::layout::Rect;
use whisperbit_core::Passphrase;
use zeroize::Zeroizing;

use crate::tui::finder::{ExternalFinder, detect_external_finder};
use crate::tui::ops::{
    CoverKind, CoverProbe, FormatChoice, JobRequest, JobResult, PayloadSource, PdfMethodChoice,
    probe_cover, spawn_job,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tab {
    Embed,
    Extract,
    Capacity,
    Detect,
}

impl Tab {
    pub const ALL: [Tab; 4] = [Tab::Embed, Tab::Extract, Tab::Capacity, Tab::Detect];

    pub fn label(self) -> &'static str {
        match self {
            Tab::Embed => "Embed",
            Tab::Extract => "Extract",
            Tab::Capacity => "Capacity",
            Tab::Detect => "Detect",
        }
    }

    pub fn index(self) -> usize {
        match self {
            Tab::Embed => 0,
            Tab::Extract => 1,
            Tab::Capacity => 2,
            Tab::Detect => 3,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PayloadMode {
    #[default]
    File,
    Message,
}

impl PayloadMode {
    pub fn toggle(self) -> Self {
        match self {
            PayloadMode::File => PayloadMode::Message,
            PayloadMode::Message => PayloadMode::File,
        }
    }
}

/// UTF-8-safe single-line text input with a char-index cursor.
#[derive(Debug, Clone, Default)]
pub struct TextInput {
    buf: String,
    cursor: usize,
}

fn char_to_byte_idx(s: &str, char_idx: usize) -> usize {
    s.char_indices()
        .nth(char_idx)
        .map_or(s.len(), |(idx, _)| idx)
}

fn delete_word_back_in(s: &mut String, cursor: &mut usize) {
    if *cursor == 0 {
        return;
    }
    let byte_end = char_to_byte_idx(s, *cursor);
    let prefix = &s[..byte_end];
    let chars: Vec<char> = prefix.chars().collect();
    let mut new_cursor = chars.len();
    // Skip trailing separators first
    while new_cursor > 0 && matches!(chars[new_cursor - 1], ' ' | '/' | '\\' | ',') {
        new_cursor -= 1;
    }
    // Delete back to the next separator
    while new_cursor > 0 && !matches!(chars[new_cursor - 1], ' ' | '/' | '\\' | ',') {
        new_cursor -= 1;
    }
    let byte_start = char_to_byte_idx(s, new_cursor);
    s.replace_range(byte_start..byte_end, "");
    *cursor = new_cursor;
}

impl TextInput {
    pub fn as_str(&self) -> &str {
        &self.buf
    }

    pub fn cursor(&self) -> usize {
        self.cursor
    }

    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    pub fn set(&mut self, value: impl Into<String>) {
        self.buf = value.into();
        self.cursor = self.buf.chars().count();
    }

    pub fn clear(&mut self) {
        self.buf.clear();
        self.cursor = 0;
    }

    pub fn insert_char(&mut self, c: char) {
        let byte_idx = char_to_byte_idx(&self.buf, self.cursor);
        self.buf.insert(byte_idx, c);
        self.cursor += 1;
    }

    pub fn backspace(&mut self) {
        if self.cursor == 0 {
            return;
        }
        let end = char_to_byte_idx(&self.buf, self.cursor);
        let start = char_to_byte_idx(&self.buf, self.cursor - 1);
        self.buf.replace_range(start..end, "");
        self.cursor -= 1;
    }

    pub fn delete(&mut self) {
        let len = self.buf.chars().count();
        if self.cursor >= len {
            return;
        }
        let start = char_to_byte_idx(&self.buf, self.cursor);
        let end = char_to_byte_idx(&self.buf, self.cursor + 1);
        self.buf.replace_range(start..end, "");
    }

    pub fn move_left(&mut self) {
        self.cursor = self.cursor.saturating_sub(1);
    }

    pub fn move_right(&mut self) {
        let len = self.buf.chars().count();
        if self.cursor < len {
            self.cursor += 1;
        }
    }

    pub fn move_home(&mut self) {
        self.cursor = 0;
    }

    pub fn move_end(&mut self) {
        self.cursor = self.buf.chars().count();
    }

    pub fn delete_word_back(&mut self) {
        delete_word_back_in(&mut self.buf, &mut self.cursor);
    }
}

/// Zeroizing single-line secret input (used for passphrases and inline secret messages).
#[derive(Clone)]
pub struct SecretInput {
    buf: Zeroizing<String>,
    cursor: usize,
}

impl Default for SecretInput {
    fn default() -> Self {
        Self {
            buf: Zeroizing::new(String::new()),
            cursor: 0,
        }
    }
}

impl SecretInput {
    pub fn as_str(&self) -> &str {
        self.buf.as_str()
    }

    pub fn cursor(&self) -> usize {
        self.cursor
    }

    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    pub fn clear(&mut self) {
        self.buf = Zeroizing::new(String::new());
        self.cursor = 0;
    }

    pub fn take(&mut self) -> Zeroizing<String> {
        self.cursor = 0;
        std::mem::replace(&mut self.buf, Zeroizing::new(String::new()))
    }

    pub fn insert_char(&mut self, c: char) {
        let byte_idx = char_to_byte_idx(self.buf.as_str(), self.cursor);
        self.buf.insert(byte_idx, c);
        self.cursor += 1;
    }

    pub fn backspace(&mut self) {
        if self.cursor == 0 {
            return;
        }
        let end = char_to_byte_idx(self.buf.as_str(), self.cursor);
        let start = char_to_byte_idx(self.buf.as_str(), self.cursor - 1);
        self.buf.replace_range(start..end, "");
        self.cursor -= 1;
    }

    pub fn delete(&mut self) {
        let len = self.buf.chars().count();
        if self.cursor >= len {
            return;
        }
        let start = char_to_byte_idx(self.buf.as_str(), self.cursor);
        let end = char_to_byte_idx(self.buf.as_str(), self.cursor + 1);
        self.buf.replace_range(start..end, "");
    }

    pub fn move_left(&mut self) {
        self.cursor = self.cursor.saturating_sub(1);
    }

    pub fn move_right(&mut self) {
        let len = self.buf.chars().count();
        if self.cursor < len {
            self.cursor += 1;
        }
    }

    pub fn move_home(&mut self) {
        self.cursor = 0;
    }

    pub fn move_end(&mut self) {
        self.cursor = self.buf.chars().count();
    }

    pub fn delete_word_back(&mut self) {
        delete_word_back_in(&mut self.buf, &mut self.cursor);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FieldId {
    Carrier,
    PayloadMode,
    Payload,
    Output,
    Branch,
    Format,
    Adaptive,
    PdfMethod,
    Overwrite,
    Passphrase,
    ConfirmPassphrase,
    RunButton,
}

impl FieldId {
    pub fn label(self, tab: Tab, payload_mode: PayloadMode) -> &'static str {
        match (tab, self) {
            (Tab::Embed, FieldId::Carrier) => "Cover file / repo",
            (Tab::Extract, FieldId::Carrier) => "Stego file / repo",
            (Tab::Capacity, FieldId::Carrier) => "Files / repos (comma-separated)",
            (Tab::Detect, FieldId::Carrier) => "Files / repos (comma-separated)",
            (Tab::Embed, FieldId::PayloadMode) => "Payload source",
            (Tab::Embed, FieldId::Payload) => match payload_mode {
                PayloadMode::File => "Payload file",
                PayloadMode::Message => "Secret message",
            },
            (Tab::Capacity, FieldId::Payload) => "Payload file (optional)",
            (Tab::Embed, FieldId::Output) => "Output file / new branch",
            (Tab::Extract, FieldId::Output) => "Output file",
            (_, FieldId::Branch) => "Git branch (optional)",
            (_, FieldId::Format) => "Format",
            (_, FieldId::Adaptive) => "Adaptive (S-UNIWARD+STC)",
            (_, FieldId::PdfMethod) => "PDF method",
            (_, FieldId::Overwrite) => "Overwrite existing",
            (_, FieldId::Passphrase) => "Passphrase",
            (_, FieldId::ConfirmPassphrase) => "Confirm passphrase",
            (Tab::Embed, FieldId::RunButton) => "Run embed",
            (Tab::Extract, FieldId::RunButton) => "Run extract",
            (Tab::Capacity, FieldId::RunButton) => "Check capacity",
            (Tab::Detect, FieldId::RunButton) => "Run detection",
            _ => "Field",
        }
    }

    pub fn is_text_input(self) -> bool {
        matches!(
            self,
            FieldId::Carrier
                | FieldId::Payload
                | FieldId::Output
                | FieldId::Branch
                | FieldId::Passphrase
                | FieldId::ConfirmPassphrase
        )
    }

    pub fn is_path_field(self, payload_mode: PayloadMode) -> bool {
        match self {
            FieldId::Carrier | FieldId::Output => true,
            FieldId::Payload => payload_mode == PayloadMode::File,
            _ => false,
        }
    }

    pub fn placeholder(self, tab: Tab, payload_mode: PayloadMode) -> &'static str {
        match (tab, self) {
            (Tab::Embed, FieldId::Carrier) => "e.g. photo.png, photo.jpg, song.wav, or repo/",
            (Tab::Embed, FieldId::Payload) => match payload_mode {
                PayloadMode::File => "e.g. secret.txt",
                PayloadMode::Message => "type secret message directly",
            },
            (Tab::Embed, FieldId::Output) => "e.g. photo_stego.png (auto-suggested on pick)",
            (Tab::Extract, FieldId::Carrier) => "e.g. stego.png (file with hidden data)",
            (Tab::Extract, FieldId::Output) => "e.g. recovered.txt (where to save secret)",
            (Tab::Capacity, FieldId::Carrier) => "e.g. photo.png, song.wav",
            (Tab::Capacity, FieldId::Payload) => "e.g. secret.txt (optional fit check)",
            (Tab::Detect, FieldId::Carrier) => "e.g. suspect.png, suspect.pdf",
            (_, FieldId::Branch) => "Git only (default: HEAD)",
            (_, FieldId::Passphrase) => "enter passphrase (hidden)",
            (_, FieldId::ConfirmPassphrase) => "re-type passphrase",
            _ => "",
        }
    }

    pub fn hint(self, tab: Tab, payload_mode: PayloadMode) -> &'static str {
        match (tab, self) {
            (Tab::Embed, FieldId::Carrier) => {
                "Pick the normal file (PNG, BMP, JPG, WEBP, WAV, FLAC, MP3, TXT, PDF, QR) or Git repo that will hold your secret."
            }
            (Tab::Embed, FieldId::PayloadMode) => {
                "Press Space or Left/Right to choose between hiding a file from disk or typing a secret message directly."
            }
            (Tab::Embed, FieldId::Payload) => match payload_mode {
                PayloadMode::File => "Pick the secret file you want to hide.",
                PayloadMode::Message => {
                    "Type your secret text directly (no file needed). It is zeroized after embedding."
                }
            },
            (Tab::Embed, FieldId::Output) => {
                "Path for the new output file containing your hidden data (or a new branch name for Git)."
            }
            (Tab::Extract, FieldId::Carrier) => {
                "Pick the stego file that already contains hidden data (auto-filled after Embed)."
            }
            (Tab::Extract, FieldId::Output) => {
                "New file path where your recovered secret should be saved, e.g. recovered.txt."
            }
            (Tab::Capacity, FieldId::Carrier) => {
                "One or more cover files or Git repos (separate multiple paths with commas)."
            }
            (Tab::Capacity, FieldId::Payload) => {
                "Optional secret file to check whether each cover file is large enough."
            }
            (Tab::Detect, FieldId::Carrier) => {
                "One or more files or Git repos to check for heuristic signs of hidden data."
            }
            (_, FieldId::Branch) => "Leave blank unless using a Git repo (defaults to HEAD).",
            (_, FieldId::Format) => {
                "Keep 'auto' for normal files. Switch to 'qr' only for QR code images."
            }
            (_, FieldId::Adaptive) => {
                "PNG/BMP only: concentrates ±1 changes in noisy textures using S-UNIWARD + STC (half capacity). Extract auto-detects this."
            }
            (_, FieldId::PdfMethod) => {
                "Used only for PDFs: metadata, invisible-text, or word-spacing."
            }
            (_, FieldId::Overwrite) => {
                "Allow replacing an existing output file (never overwrites Git branches)."
            }
            (Tab::Embed, FieldId::Passphrase) => {
                "Secret passphrase used to encrypt the payload. Masked and wiped from memory after submit."
            }
            (Tab::Embed, FieldId::ConfirmPassphrase) => {
                "Type the same passphrase again to avoid typos."
            }
            (Tab::Extract, FieldId::Passphrase) => "Enter the same passphrase used when embedding.",
            (Tab::Embed, FieldId::RunButton) => {
                "Press Enter or Ctrl+R to encrypt and hide the payload."
            }
            (Tab::Extract, FieldId::RunButton) => {
                "Press Enter or Ctrl+R to decrypt and save the hidden payload to Output file."
            }
            (Tab::Capacity, FieldId::RunButton) => {
                "Press Enter or Ctrl+R to measure available hidden storage."
            }
            (Tab::Detect, FieldId::RunButton) => {
                "Press Enter or Ctrl+R to run heuristic detection checks."
            }
            _ => "",
        }
    }
}

/// Auto-suggest an output path when a cover file or Git repo is chosen on Embed.
pub fn suggest_embed_output(cover: &Path) -> Option<String> {
    if cover.is_dir() {
        return Some("stego".to_owned());
    }
    let stem = cover.file_stem()?.to_str()?;
    let ext = cover.extension().and_then(|e| e.to_str());
    let file_name = match ext {
        Some(e) if !e.is_empty() => format!("{stem}_stego.{e}"),
        _ => format!("{stem}_stego"),
    };
    let suggested = match cover.parent() {
        Some(p) if !p.as_os_str().is_empty() => p.join(file_name),
        _ => PathBuf::from(file_name),
    };
    Some(suggested.to_string_lossy().into_owned())
}

/// Auto-suggest an output path when a stego file is chosen on Extract.
pub fn suggest_extract_output(stego: &Path) -> Option<String> {
    let suggested = match stego.parent() {
        Some(p) if !p.as_os_str().is_empty() => p.join("recovered.txt"),
        _ => PathBuf::from("recovered.txt"),
    };
    Some(suggested.to_string_lossy().into_owned())
}

/// Screen coordinates recorded during rendering for mouse hit-testing.
#[derive(Debug, Default, Clone)]
pub struct UiRegions {
    pub tab_bar: Rect,
    pub tab_spans: Vec<(u16, u16, Tab)>,
    pub form_area: Rect,
    pub field_rows: Vec<(u16, FieldId)>,
    pub result_area: Rect,
    pub picker_list: Option<Rect>,
    pub picker_scroll_offset: usize,
}

#[derive(Debug, Clone)]
pub enum ResultState {
    Idle,
    Running {
        label: String,
        tick: usize,
    },
    Done {
        is_error: bool,
        title: String,
        lines: Vec<String>,
        warnings: Vec<String>,
    },
}

#[derive(Debug, Clone)]
pub struct PickerEntry {
    pub path: PathBuf,
    pub name: String,
    pub is_dir: bool,
    pub is_parent: bool,
    pub size: u64,
}

#[derive(Debug, Clone)]
pub struct FilePicker {
    pub target: FieldId,
    pub current_dir: PathBuf,
    pub filter: String,
    pub show_hidden: bool,
    pub all_entries: Vec<PickerEntry>,
    pub entries: Vec<PickerEntry>,
    pub selected: usize,
    pub error: Option<String>,
}

fn fuzzy_match(query: &str, candidate: &str) -> bool {
    let q = query.trim().to_lowercase();
    if q.is_empty() {
        return true;
    }
    let mut chars = candidate
        .to_lowercase()
        .chars()
        .collect::<Vec<_>>()
        .into_iter();
    for qc in q.chars() {
        if !chars.any(|cc| cc == qc) {
            return false;
        }
    }
    true
}

fn home_dir() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
        .filter(|p| p.is_dir())
}

impl FilePicker {
    pub fn open(target: FieldId, start_dir: PathBuf) -> Self {
        let dir = if start_dir.is_dir() {
            start_dir
        } else {
            start_dir
                .parent()
                .map(Path::to_path_buf)
                .filter(|p| p.is_dir())
                .unwrap_or_else(|| PathBuf::from("."))
        };
        let mut picker = Self {
            target,
            current_dir: dir,
            filter: String::new(),
            show_hidden: false,
            all_entries: Vec::new(),
            entries: Vec::new(),
            selected: 0,
            error: None,
        };
        picker.reload();
        picker
    }

    pub fn reload(&mut self) {
        self.all_entries.clear();
        self.entries.clear();
        self.selected = 0;
        self.error = None;

        let read_dir = match std::fs::read_dir(&self.current_dir) {
            Ok(rd) => rd,
            Err(e) => {
                self.error = Some(format!("Cannot read directory: {e}"));
                return;
            }
        };

        let mut dirs = Vec::new();
        let mut files = Vec::new();
        for item in read_dir.flatten() {
            let path = item.path();
            let name = item.file_name().to_string_lossy().into_owned();
            if !self.show_hidden && name.starts_with('.') {
                continue;
            }
            let meta = item.metadata().ok();
            let is_dir = meta.as_ref().is_some_and(std::fs::Metadata::is_dir);
            let size = meta.map_or(0, |m| m.len());
            let entry = PickerEntry {
                path,
                name,
                is_dir,
                is_parent: false,
                size,
            };
            if is_dir {
                dirs.push(entry);
            } else {
                files.push(entry);
            }
        }
        dirs.sort_by_key(|a| a.name.to_lowercase());
        files.sort_by_key(|a| a.name.to_lowercase());
        self.all_entries.extend(dirs);
        self.all_entries.extend(files);
        self.apply_filter();
    }

    pub fn apply_filter(&mut self) {
        self.entries.clear();
        if self.filter.trim().is_empty()
            && let Some(parent) = self.current_dir.parent().map(Path::to_path_buf)
        {
            self.entries.push(PickerEntry {
                path: parent,
                name: "..".to_owned(),
                is_dir: true,
                is_parent: true,
                size: 0,
            });
        }
        for entry in &self.all_entries {
            if fuzzy_match(&self.filter, &entry.name) {
                self.entries.push(entry.clone());
            }
        }
        self.selected = 0;
    }

    pub fn move_up(&mut self) {
        if self.selected > 0 {
            self.selected -= 1;
        }
    }

    pub fn move_down(&mut self) {
        if self.selected + 1 < self.entries.len() {
            self.selected += 1;
        }
    }

    pub fn go_parent(&mut self) {
        if let Some(parent) = self.current_dir.parent().map(Path::to_path_buf) {
            self.current_dir = parent;
            self.filter.clear();
            self.reload();
        }
    }

    pub fn go_home(&mut self) {
        if let Some(home) = home_dir() {
            self.current_dir = home;
            self.filter.clear();
            self.reload();
        }
    }

    pub fn toggle_hidden(&mut self) {
        self.show_hidden = !self.show_hidden;
        self.reload();
    }
}

#[derive(Debug, Clone)]
pub enum Modal {
    FilePicker(FilePicker),
    Help,
}

#[derive(Debug, Default, Clone)]
pub struct TabForm {
    pub carrier: TextInput,
    pub payload: TextInput,
    pub output: TextInput,
    pub branch: TextInput,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
struct ProbeKey {
    tab: Option<Tab>,
    carrier: String,
    format: Option<FormatChoice>,
    pdf_method: Option<PdfMethodChoice>,
    adaptive: bool,
    branch: String,
}

pub struct App {
    pub tab: Tab,
    pub focus_idx: usize,
    pub should_quit: bool,

    pub embed_form: TabForm,
    pub extract_form: TabForm,
    pub capacity_form: TabForm,
    pub detect_form: TabForm,

    pub payload_mode: PayloadMode,
    pub secret_message: SecretInput,

    pub format: FormatChoice,
    pub adaptive: bool,
    pub pdf_method: PdfMethodChoice,
    pub overwrite: bool,
    pub passphrase: SecretInput,
    pub confirm_passphrase: SecretInput,

    pub cover_probe: CoverProbe,
    last_probe_key: ProbeKey,

    pub extracted_preview: Option<Zeroizing<String>>,
    pub show_extracted_preview: bool,

    pub result: ResultState,
    pub result_scroll: usize,
    pub modal: Option<Modal>,
    pub active_job: Option<Receiver<JobResult>>,
    pub external_finder: Option<ExternalFinder>,
    pub pending_external_browse: Option<FieldId>,
}

impl Default for App {
    fn default() -> Self {
        Self::new()
    }
}

impl App {
    pub fn new() -> Self {
        Self {
            tab: Tab::Embed,
            focus_idx: 0,
            should_quit: false,
            embed_form: TabForm::default(),
            extract_form: TabForm::default(),
            capacity_form: TabForm::default(),
            detect_form: TabForm::default(),
            payload_mode: PayloadMode::File,
            secret_message: SecretInput::default(),
            format: FormatChoice::Auto,
            adaptive: false,
            pdf_method: PdfMethodChoice::Metadata,
            overwrite: false,
            passphrase: SecretInput::default(),
            confirm_passphrase: SecretInput::default(),
            cover_probe: CoverProbe::default(),
            last_probe_key: ProbeKey::default(),
            extracted_preview: None,
            show_extracted_preview: false,
            result: ResultState::Idle,
            result_scroll: 0,
            modal: None,
            active_job: None,
            external_finder: detect_external_finder(),
            pending_external_browse: None,
        }
    }

    pub fn active_form(&self) -> &TabForm {
        match self.tab {
            Tab::Embed => &self.embed_form,
            Tab::Extract => &self.extract_form,
            Tab::Capacity => &self.capacity_form,
            Tab::Detect => &self.detect_form,
        }
    }

    fn active_form_mut(&mut self) -> &mut TabForm {
        match self.tab {
            Tab::Embed => &mut self.embed_form,
            Tab::Extract => &mut self.extract_form,
            Tab::Capacity => &mut self.capacity_form,
            Tab::Detect => &mut self.detect_form,
        }
    }

    pub fn refresh_cover_probe(&mut self) {
        let first_carrier = self
            .active_form()
            .carrier
            .as_str()
            .split(',')
            .next()
            .unwrap_or("")
            .trim()
            .to_owned();
        let branch = self.active_form().branch.as_str().trim().to_owned();
        let key = ProbeKey {
            tab: Some(self.tab),
            carrier: first_carrier.clone(),
            format: Some(self.format),
            pdf_method: Some(self.pdf_method),
            adaptive: self.adaptive,
            branch: branch.clone(),
        };
        if key == self.last_probe_key {
            return;
        }
        self.last_probe_key = key;

        if first_carrier.is_empty() {
            self.cover_probe = CoverProbe::default();
            return;
        }
        let branch_opt = if branch.is_empty() {
            None
        } else {
            Some(branch.as_str())
        };
        self.cover_probe = probe_cover(
            Path::new(&first_carrier),
            self.format,
            self.pdf_method,
            self.adaptive,
            branch_opt,
        );
        let len = self.current_fields().len();
        if self.focus_idx >= len {
            self.focus_idx = len.saturating_sub(1);
        }
    }

    /// Dynamic field list that hides options irrelevant to the detected cover type.
    pub fn current_fields(&self) -> Vec<FieldId> {
        let kind = self.cover_probe.kind;
        let show_branch = matches!(kind, CoverKind::Unknown | CoverKind::Git);
        let show_pdf = matches!(kind, CoverKind::Unknown | CoverKind::Pdf);
        let show_adaptive = matches!(kind, CoverKind::Unknown | CoverKind::ImageLsb);

        let mut out = Vec::with_capacity(12);
        match self.tab {
            Tab::Embed => {
                out.push(FieldId::Carrier);
                out.push(FieldId::PayloadMode);
                out.push(FieldId::Payload);
                out.push(FieldId::Output);
                if show_branch {
                    out.push(FieldId::Branch);
                }
                out.push(FieldId::Format);
                if show_adaptive {
                    out.push(FieldId::Adaptive);
                }
                if show_pdf {
                    out.push(FieldId::PdfMethod);
                }
                out.push(FieldId::Overwrite);
                out.push(FieldId::Passphrase);
                out.push(FieldId::ConfirmPassphrase);
                out.push(FieldId::RunButton);
            }
            Tab::Extract => {
                out.push(FieldId::Carrier);
                out.push(FieldId::Output);
                if show_branch {
                    out.push(FieldId::Branch);
                }
                out.push(FieldId::Format);
                if show_pdf {
                    out.push(FieldId::PdfMethod);
                }
                out.push(FieldId::Overwrite);
                out.push(FieldId::Passphrase);
                out.push(FieldId::RunButton);
            }
            Tab::Capacity => {
                out.push(FieldId::Carrier);
                out.push(FieldId::Payload);
                if show_branch {
                    out.push(FieldId::Branch);
                }
                out.push(FieldId::Format);
                if show_adaptive {
                    out.push(FieldId::Adaptive);
                }
                if show_pdf {
                    out.push(FieldId::PdfMethod);
                }
                out.push(FieldId::RunButton);
            }
            Tab::Detect => {
                out.push(FieldId::Carrier);
                if show_branch {
                    out.push(FieldId::Branch);
                }
                out.push(FieldId::Format);
                out.push(FieldId::RunButton);
            }
        }
        out
    }

    pub fn focused_field(&self) -> FieldId {
        let fields = self.current_fields();
        fields
            .get(self.focus_idx)
            .copied()
            .unwrap_or(FieldId::Carrier)
    }

    pub fn switch_tab(&mut self, tab: Tab) {
        if self.tab != tab {
            self.clear_secrets();
            self.tab = tab;
            self.focus_idx = 0;
            self.refresh_cover_probe();
        }
    }

    pub fn clear_secrets(&mut self) {
        self.passphrase.clear();
        self.confirm_passphrase.clear();
        self.secret_message.clear();
        self.extracted_preview = None;
        self.show_extracted_preview = false;
    }

    pub fn is_busy(&self) -> bool {
        self.active_job.is_some()
    }

    pub fn field_text(&self, field: FieldId) -> &str {
        match field {
            FieldId::Carrier => self.active_form().carrier.as_str(),
            FieldId::Payload => {
                if self.tab == Tab::Embed && self.payload_mode == PayloadMode::Message {
                    self.secret_message.as_str()
                } else {
                    self.active_form().payload.as_str()
                }
            }
            FieldId::Output => self.active_form().output.as_str(),
            FieldId::Branch => self.active_form().branch.as_str(),
            FieldId::Passphrase => self.passphrase.as_str(),
            FieldId::ConfirmPassphrase => self.confirm_passphrase.as_str(),
            _ => "",
        }
    }

    pub fn field_cursor(&self, field: FieldId) -> usize {
        match field {
            FieldId::Carrier => self.active_form().carrier.cursor(),
            FieldId::Payload => {
                if self.tab == Tab::Embed && self.payload_mode == PayloadMode::Message {
                    self.secret_message.cursor()
                } else {
                    self.active_form().payload.cursor()
                }
            }
            FieldId::Output => self.active_form().output.cursor(),
            FieldId::Branch => self.active_form().branch.cursor(),
            FieldId::Passphrase => self.passphrase.cursor(),
            FieldId::ConfirmPassphrase => self.confirm_passphrase.cursor(),
            _ => 0,
        }
    }

    /// Return `(payload_bytes, fits_opt)` for the live capacity preview bar on Embed.
    pub fn embed_payload_size_hint(&self) -> Option<usize> {
        if self.tab != Tab::Embed {
            return None;
        }
        match self.payload_mode {
            PayloadMode::Message => {
                let len = self.secret_message.as_str().len();
                if len > 0 { Some(len) } else { None }
            }
            PayloadMode::File => {
                let p = self.embed_form.payload.as_str().trim();
                if p.is_empty() {
                    return None;
                }
                std::fs::metadata(p)
                    .ok()
                    .and_then(|m| usize::try_from(m.len()).ok())
            }
        }
    }

    pub fn browse_start_dir(&self, target: FieldId) -> PathBuf {
        let existing = self.field_text(target).trim();
        let candidate = if !existing.is_empty() {
            let p = PathBuf::from(existing.split(',').next_back().unwrap_or(existing).trim());
            if p.exists() {
                p
            } else {
                std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."))
            }
        } else {
            std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."))
        };
        if candidate.is_dir() {
            candidate
        } else {
            candidate
                .parent()
                .map(Path::to_path_buf)
                .filter(|p| p.is_dir())
                .unwrap_or_else(|| PathBuf::from("."))
        }
    }

    pub fn open_file_picker(&mut self, target: FieldId) {
        let start = self.browse_start_dir(target);
        self.modal = Some(Modal::FilePicker(FilePicker::open(target, start)));
    }

    pub fn on_tick(&mut self) {
        if let ResultState::Running { tick, .. } = &mut self.result {
            *tick = tick.wrapping_add(1);
        }
        self.poll_job();
    }

    pub fn poll_job(&mut self) {
        let Some(rx) = self.active_job.as_ref() else {
            return;
        };
        match rx.try_recv() {
            Ok(Ok(outcome)) => {
                if let Some((stego_path, branch_opt)) = outcome.embed_output_hint {
                    self.extract_form
                        .carrier
                        .set(stego_path.to_string_lossy().into_owned());
                    self.extract_form.branch.set(branch_opt.unwrap_or_default());
                    if let Some(suggested) = suggest_extract_output(&stego_path) {
                        self.extract_form.output.set(suggested);
                    } else {
                        self.extract_form.output.clear();
                    }
                }
                self.extracted_preview = outcome.extracted_text_preview;
                self.show_extracted_preview = false;
                self.result = ResultState::Done {
                    is_error: false,
                    title: outcome.title,
                    lines: outcome.lines,
                    warnings: outcome.warnings,
                };
                self.result_scroll = 0;
                self.active_job = None;
            }
            Ok(Err(err)) => {
                self.extracted_preview = None;
                self.show_extracted_preview = false;
                self.result = ResultState::Done {
                    is_error: true,
                    title: "Operation failed".to_owned(),
                    lines: vec![err],
                    warnings: Vec::new(),
                };
                self.result_scroll = 0;
                self.active_job = None;
            }
            Err(std::sync::mpsc::TryRecvError::Empty) => {}
            Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                self.extracted_preview = None;
                self.show_extracted_preview = false;
                self.result = ResultState::Done {
                    is_error: true,
                    title: "Operation failed".to_owned(),
                    lines: vec!["worker thread exited unexpectedly".to_owned()],
                    warnings: Vec::new(),
                };
                self.active_job = None;
            }
        }
    }

    pub fn set_error(&mut self, msg: impl Into<String>) {
        self.extracted_preview = None;
        self.show_extracted_preview = false;
        self.result = ResultState::Done {
            is_error: true,
            title: "Check inputs".to_owned(),
            lines: vec![msg.into()],
            warnings: Vec::new(),
        };
        self.result_scroll = 0;
    }

    pub fn submit(&mut self) {
        if self.is_busy() {
            return;
        }
        self.extracted_preview = None;
        self.show_extracted_preview = false;
        let branch = non_empty_opt(self.active_form().branch.as_str());
        let req = match self.tab {
            Tab::Embed => {
                let carrier = self.embed_form.carrier.as_str().trim();
                let out = self.embed_form.output.as_str().trim();
                if carrier.is_empty() {
                    self.set_error("Cover file or Git repository path is required.");
                    return;
                }
                let payload_source = match self.payload_mode {
                    PayloadMode::File => {
                        let p = self.embed_form.payload.as_str().trim();
                        if p.is_empty() {
                            self.set_error("Payload file path is required.");
                            return;
                        }
                        PayloadSource::File(PathBuf::from(p))
                    }
                    PayloadMode::Message => {
                        if self.secret_message.is_empty() {
                            self.set_error("Type a secret message to hide (or switch Payload source to 'file').");
                            return;
                        }
                        let raw = self.secret_message.take();
                        PayloadSource::Inline(Zeroizing::new(raw.as_bytes().to_vec()))
                    }
                };
                if out.is_empty() {
                    self.set_error("Output file path or new Git branch name is required.");
                    return;
                }
                if self.passphrase.as_str() != self.confirm_passphrase.as_str() {
                    self.set_error("Passphrases do not match.");
                    return;
                }
                let pw = self.passphrase.take();
                self.confirm_passphrase.clear();
                JobRequest::Embed {
                    carrier_path: PathBuf::from(carrier),
                    payload_source,
                    out_path: PathBuf::from(out),
                    branch,
                    pdf_method: self.pdf_method,
                    format: self.format,
                    adaptive: self.adaptive,
                    force: self.overwrite,
                    passphrase: Passphrase::from_zeroizing(pw),
                }
            }
            Tab::Extract => {
                let carrier = self.extract_form.carrier.as_str().trim();
                let out = self.extract_form.output.as_str().trim();
                if carrier.is_empty() {
                    self.set_error("Stego file or Git repository path is required.");
                    return;
                }
                if out.is_empty() {
                    self.set_error("Output file path is required.");
                    return;
                }
                if carrier == out {
                    self.set_error("Output file must be different from the input stego file.");
                    return;
                }
                let pw = self.passphrase.take();
                self.confirm_passphrase.clear();
                JobRequest::Extract {
                    carrier_path: PathBuf::from(carrier),
                    out_path: PathBuf::from(out),
                    branch,
                    pdf_method: self.pdf_method,
                    format: self.format,
                    adaptive: self.adaptive,
                    force: self.overwrite,
                    passphrase: Passphrase::from_zeroizing(pw),
                }
            }
            Tab::Capacity => {
                let paths = split_paths(self.capacity_form.carrier.as_str());
                if paths.is_empty() {
                    self.set_error("Enter at least one carrier file or Git repository path.");
                    return;
                }
                JobRequest::Capacity {
                    carrier_paths: paths,
                    payload_path: non_empty_opt(self.capacity_form.payload.as_str())
                        .map(PathBuf::from),
                    branch,
                    pdf_method: self.pdf_method,
                    format: self.format,
                    adaptive: self.adaptive,
                }
            }
            Tab::Detect => {
                let paths = split_paths(self.detect_form.carrier.as_str());
                if paths.is_empty() {
                    self.set_error("Enter at least one file or Git repository path.");
                    return;
                }
                JobRequest::Detect {
                    paths,
                    branch,
                    format: self.format,
                }
            }
        };

        let label = match self.tab {
            Tab::Embed => "Embedding and encrypting payload...",
            Tab::Extract => "Extracting and decrypting payload...",
            Tab::Capacity => "Measuring carrier capacity...",
            Tab::Detect => "Running heuristic checks...",
        };
        self.result = ResultState::Running {
            label: label.to_owned(),
            tick: 0,
        };
        self.result_scroll = 0;
        self.active_job = Some(spawn_job(req));
    }

    fn edit_active_text(&mut self, field: FieldId, key: KeyEvent) {
        let is_ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
        let is_alt = key.modifiers.contains(KeyModifiers::ALT);
        macro_rules! apply_edit {
            ($inp:expr) => {
                match key.code {
                    KeyCode::Left => $inp.move_left(),
                    KeyCode::Right => $inp.move_right(),
                    KeyCode::Home => $inp.move_home(),
                    KeyCode::End => $inp.move_end(),
                    KeyCode::Backspace => $inp.backspace(),
                    KeyCode::Delete => $inp.delete(),
                    KeyCode::Char('u') if is_ctrl => $inp.clear(),
                    KeyCode::Char('w') if is_ctrl => $inp.delete_word_back(),
                    KeyCode::Char('a') if is_ctrl => $inp.move_home(),
                    KeyCode::Char('e') if is_ctrl => $inp.move_end(),
                    KeyCode::Char(c) if !is_ctrl && !is_alt => $inp.insert_char(c),
                    _ => {}
                }
            };
        }
        match field {
            FieldId::Carrier => apply_edit!(self.active_form_mut().carrier),
            FieldId::Payload => {
                if self.tab == Tab::Embed && self.payload_mode == PayloadMode::Message {
                    apply_edit!(self.secret_message);
                } else {
                    apply_edit!(self.active_form_mut().payload);
                }
            }
            FieldId::Output => apply_edit!(self.active_form_mut().output),
            FieldId::Branch => apply_edit!(self.active_form_mut().branch),
            FieldId::Passphrase => apply_edit!(self.passphrase),
            FieldId::ConfirmPassphrase => apply_edit!(self.confirm_passphrase),
            _ => {}
        }
        if matches!(field, FieldId::Carrier | FieldId::Branch) {
            self.refresh_cover_probe();
        }
    }

    fn activate_field(&mut self, field: FieldId, left: bool) {
        match field {
            FieldId::PayloadMode => self.payload_mode = self.payload_mode.toggle(),
            FieldId::Format => {
                self.format = self.format.next();
                self.refresh_cover_probe();
            }
            FieldId::Adaptive => {
                self.adaptive = !self.adaptive;
                self.refresh_cover_probe();
            }
            FieldId::PdfMethod => {
                self.pdf_method = if left {
                    self.pdf_method.prev()
                } else {
                    self.pdf_method.next()
                };
                self.refresh_cover_probe();
            }
            FieldId::Overwrite => self.overwrite = !self.overwrite,
            FieldId::RunButton => self.submit(),
            _ => {}
        }
    }

    pub fn handle_key(&mut self, key: KeyEvent) {
        if key.modifiers.contains(KeyModifiers::CONTROL)
            && matches!(key.code, KeyCode::Char('q') | KeyCode::Char('c'))
        {
            self.clear_secrets();
            self.should_quit = true;
            return;
        }

        if let Some(modal) = self.modal.take() {
            match modal {
                Modal::Help => {
                    if !matches!(
                        key.code,
                        KeyCode::Esc | KeyCode::Enter | KeyCode::F(1) | KeyCode::Char('?')
                    ) {
                        self.modal = Some(Modal::Help);
                    }
                }
                Modal::FilePicker(mut picker) => match key.code {
                    KeyCode::Esc => {
                        if !picker.filter.is_empty() {
                            picker.filter.clear();
                            picker.apply_filter();
                            self.modal = Some(Modal::FilePicker(picker));
                        }
                    }
                    KeyCode::Up => {
                        picker.move_up();
                        self.modal = Some(Modal::FilePicker(picker));
                    }
                    KeyCode::Down => {
                        picker.move_down();
                        self.modal = Some(Modal::FilePicker(picker));
                    }
                    KeyCode::Left => {
                        picker.go_parent();
                        self.modal = Some(Modal::FilePicker(picker));
                    }
                    KeyCode::Backspace => {
                        if !picker.filter.is_empty() {
                            picker.filter.pop();
                            picker.apply_filter();
                        } else {
                            picker.go_parent();
                        }
                        self.modal = Some(Modal::FilePicker(picker));
                    }
                    KeyCode::Char('a') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                        picker.toggle_hidden();
                        self.modal = Some(Modal::FilePicker(picker));
                    }
                    KeyCode::Char('h') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                        picker.go_home();
                        self.modal = Some(Modal::FilePicker(picker));
                    }
                    KeyCode::Char('d') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                        let chosen = picker.current_dir.to_string_lossy().into_owned();
                        self.apply_picked_path(picker.target, &chosen);
                    }
                    KeyCode::Char('~') if picker.filter.is_empty() => {
                        picker.go_home();
                        self.modal = Some(Modal::FilePicker(picker));
                    }
                    KeyCode::Char(' ') if picker.filter.is_empty() => {
                        let chosen = picker.current_dir.to_string_lossy().into_owned();
                        self.apply_picked_path(picker.target, &chosen);
                    }
                    KeyCode::Enter | KeyCode::Right => {
                        if let Some(entry) = picker.entries.get(picker.selected).cloned() {
                            if entry.is_parent {
                                picker.go_parent();
                                self.modal = Some(Modal::FilePicker(picker));
                            } else if entry.is_dir {
                                picker.current_dir = entry.path;
                                picker.filter.clear();
                                picker.reload();
                                self.modal = Some(Modal::FilePicker(picker));
                            } else if key.code == KeyCode::Enter {
                                let chosen = entry.path.to_string_lossy().into_owned();
                                self.apply_picked_path(picker.target, &chosen);
                            } else {
                                self.modal = Some(Modal::FilePicker(picker));
                            }
                        } else {
                            self.modal = Some(Modal::FilePicker(picker));
                        }
                    }
                    KeyCode::Char(c)
                        if !key.modifiers.contains(KeyModifiers::CONTROL)
                            && !key.modifiers.contains(KeyModifiers::ALT) =>
                    {
                        picker.filter.push(c);
                        picker.apply_filter();
                        self.modal = Some(Modal::FilePicker(picker));
                    }
                    _ => {
                        self.modal = Some(Modal::FilePicker(picker));
                    }
                },
            }
            return;
        }

        if key.code == KeyCode::F(1) {
            self.modal = Some(Modal::Help);
            return;
        }
        if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('r') {
            self.submit();
            return;
        }
        if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('p') {
            if self.extracted_preview.is_some() {
                self.show_extracted_preview = !self.show_extracted_preview;
            }
            return;
        }
        if key.modifiers.contains(KeyModifiers::ALT) {
            match key.code {
                KeyCode::Char('1') => return self.switch_tab(Tab::Embed),
                KeyCode::Char('2') => return self.switch_tab(Tab::Extract),
                KeyCode::Char('3') => return self.switch_tab(Tab::Capacity),
                KeyCode::Char('4') => return self.switch_tab(Tab::Detect),
                _ => {}
            }
        }

        match key.code {
            KeyCode::PageDown => {
                self.result_scroll = self.result_scroll.saturating_add(5);
                return;
            }
            KeyCode::PageUp => {
                self.result_scroll = self.result_scroll.saturating_sub(5);
                return;
            }
            _ => {}
        }

        let field = self.focused_field();
        let fields_len = self.current_fields().len();

        if (key.code == KeyCode::F(2)
            || (key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('o')))
            && field.is_path_field(self.payload_mode)
        {
            if self.external_finder.is_some() {
                self.pending_external_browse = Some(field);
            } else {
                self.open_file_picker(field);
            }
            return;
        }
        if key.code == KeyCode::F(3) && field.is_path_field(self.payload_mode) {
            self.open_file_picker(field);
            return;
        }

        match key.code {
            KeyCode::Tab | KeyCode::Down => {
                self.focus_idx = (self.focus_idx + 1) % fields_len;
                return;
            }
            KeyCode::BackTab | KeyCode::Up => {
                self.focus_idx = if self.focus_idx == 0 {
                    fields_len - 1
                } else {
                    self.focus_idx - 1
                };
                return;
            }
            _ => {}
        }

        if !field.is_text_input() {
            match key.code {
                KeyCode::Char('1') => return self.switch_tab(Tab::Embed),
                KeyCode::Char('2') => return self.switch_tab(Tab::Extract),
                KeyCode::Char('3') => return self.switch_tab(Tab::Capacity),
                KeyCode::Char('4') => return self.switch_tab(Tab::Detect),
                KeyCode::Char('?') => {
                    self.modal = Some(Modal::Help);
                    return;
                }
                KeyCode::Char('q') => {
                    self.clear_secrets();
                    self.should_quit = true;
                    return;
                }
                _ => {}
            }
        }

        match field {
            FieldId::PayloadMode
            | FieldId::Format
            | FieldId::Adaptive
            | FieldId::PdfMethod
            | FieldId::Overwrite
            | FieldId::RunButton => {
                if matches!(
                    key.code,
                    KeyCode::Char(' ') | KeyCode::Left | KeyCode::Right | KeyCode::Enter
                ) {
                    self.activate_field(field, key.code == KeyCode::Left);
                }
            }
            text_field => {
                if key.code == KeyCode::Enter {
                    if self.focus_idx + 1 < fields_len {
                        self.focus_idx += 1;
                    } else {
                        self.submit();
                    }
                } else {
                    self.edit_active_text(text_field, key);
                }
            }
        }
    }

    pub fn handle_mouse(&mut self, mouse: MouseEvent, regions: &UiRegions) {
        let col = mouse.column;
        let row = mouse.row;
        let in_rect = |r: Rect| {
            col >= r.x
                && col < r.x.saturating_add(r.width)
                && row >= r.y
                && row < r.y.saturating_add(r.height)
        };

        // Handle active FilePicker modal mouse events first
        if let Some(Modal::FilePicker(picker)) = &mut self.modal {
            if let Some(list_rect) = regions.picker_list
                && in_rect(list_rect)
            {
                match mouse.kind {
                    MouseEventKind::ScrollUp => picker.move_up(),
                    MouseEventKind::ScrollDown => picker.move_down(),
                    MouseEventKind::Down(MouseButton::Left) => {
                        let clicked = regions.picker_scroll_offset
                            + usize::from(row.saturating_sub(list_rect.y));
                        if clicked < picker.entries.len() {
                            if picker.selected == clicked {
                                let entry = picker.entries[clicked].clone();
                                let target = picker.target;
                                if entry.is_parent {
                                    picker.go_parent();
                                } else if entry.is_dir {
                                    picker.current_dir = entry.path;
                                    picker.filter.clear();
                                    picker.reload();
                                } else {
                                    let chosen = entry.path.to_string_lossy().into_owned();
                                    self.modal = None;
                                    self.apply_picked_path(target, &chosen);
                                }
                            } else {
                                picker.selected = clicked;
                            }
                        }
                    }
                    _ => {}
                }
            }
            return;
        }
        if self.modal.is_some() {
            return;
        }

        match mouse.kind {
            MouseEventKind::ScrollUp if in_rect(regions.result_area) => {
                self.result_scroll = self.result_scroll.saturating_sub(3);
            }
            MouseEventKind::ScrollDown if in_rect(regions.result_area) => {
                self.result_scroll = self.result_scroll.saturating_add(3);
            }
            MouseEventKind::Down(MouseButton::Left) => {
                if in_rect(regions.tab_bar) {
                    for &(x0, x1, tab) in &regions.tab_spans {
                        if col >= x0 && col < x1 {
                            self.switch_tab(tab);
                            return;
                        }
                    }
                }
                if in_rect(regions.form_area) {
                    let fields = self.current_fields();
                    for &(fy, field_id) in &regions.field_rows {
                        if row == fy
                            && let Some(idx) = fields.iter().position(|&f| f == field_id)
                        {
                            self.focus_idx = idx;
                            if !field_id.is_text_input() {
                                self.activate_field(field_id, false);
                            }
                            return;
                        }
                    }
                }
            }
            _ => {}
        }
    }

    pub fn apply_picked_path(&mut self, target: FieldId, chosen: &str) {
        let multi = matches!(self.tab, Tab::Capacity | Tab::Detect) && target == FieldId::Carrier;
        let tab = self.tab;
        match target {
            FieldId::Carrier => {
                let form = self.active_form_mut();
                if multi && !form.carrier.as_str().trim().is_empty() {
                    let mut next = form.carrier.as_str().to_owned();
                    if !next.trim_end().ends_with(',') {
                        next.push_str(", ");
                    }
                    next.push_str(chosen);
                    form.carrier.set(next);
                } else {
                    form.carrier.set(chosen);
                }
                // Auto-suggest output path when empty
                if self.active_form().output.is_empty() {
                    let p = Path::new(chosen);
                    let suggested = match tab {
                        Tab::Embed => suggest_embed_output(p),
                        Tab::Extract => suggest_extract_output(p),
                        _ => None,
                    };
                    if let Some(s) = suggested {
                        self.active_form_mut().output.set(s);
                    }
                }
                self.refresh_cover_probe();
            }
            FieldId::Payload => self.active_form_mut().payload.set(chosen),
            FieldId::Output => self.active_form_mut().output.set(chosen),
            _ => {}
        }
    }
}

fn non_empty_opt(s: &str) -> Option<String> {
    let trimmed = s.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_owned())
    }
}

fn split_paths(s: &str) -> Vec<PathBuf> {
    s.split(',')
        .map(str::trim)
        .filter(|part| !part.is_empty())
        .map(PathBuf::from)
        .collect()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use std::time::Duration;
    use tempfile::tempdir;

    fn press(code: KeyCode) -> KeyEvent {
        KeyEvent::new(code, KeyModifiers::NONE)
    }

    fn ctrl(c: char) -> KeyEvent {
        KeyEvent::new(KeyCode::Char(c), KeyModifiers::CONTROL)
    }

    fn alt(c: char) -> KeyEvent {
        KeyEvent::new(KeyCode::Char(c), KeyModifiers::ALT)
    }

    #[test]
    fn text_input_cursor_editing_and_utf8_safety() {
        let mut t = TextInput::default();
        for c in "hi/cat/dog".chars() {
            t.insert_char(c);
        }
        assert_eq!(t.as_str(), "hi/cat/dog");
        t.delete_word_back();
        assert_eq!(t.as_str(), "hi/cat/");
        t.move_home();
        t.insert_char('X');
        assert_eq!(t.as_str(), "Xhi/cat/");
        t.move_end();
        t.move_left();
        t.delete();
        assert_eq!(t.as_str(), "Xhi/cat");
        t.clear();
        assert!(t.is_empty());
    }

    #[test]
    fn suggest_output_paths_for_embed_and_extract() {
        assert_eq!(
            suggest_embed_output(Path::new("/tmp/photo.png")),
            Some("/tmp/photo_stego.png".to_owned())
        );
        assert_eq!(
            suggest_extract_output(Path::new("/tmp/photo_stego.png")),
            Some("/tmp/recovered.txt".to_owned())
        );
    }

    #[test]
    fn inline_secret_message_mode_zeroizes_on_submit() {
        let mut app = App::new();
        app.embed_form.carrier.set("cover.png");
        app.embed_form.output.set("out.png");
        app.payload_mode = PayloadMode::Message;
        for c in "top secret".chars() {
            app.secret_message.insert_char(c);
        }
        app.passphrase.insert_char('p');
        app.confirm_passphrase.insert_char('p');
        app.submit();
        assert!(app.secret_message.is_empty());
        assert!(app.passphrase.is_empty());
    }

    #[test]
    fn dynamic_fields_hide_irrelevant_options() {
        let mut app = App::new();
        app.cover_probe = CoverProbe {
            kind: CoverKind::ImageLsb,
            ..CoverProbe::default()
        };
        let img_fields = app.current_fields();
        assert!(img_fields.contains(&FieldId::Adaptive));
        assert!(!img_fields.contains(&FieldId::Branch));
        assert!(!img_fields.contains(&FieldId::PdfMethod));

        app.cover_probe = CoverProbe {
            kind: CoverKind::Pdf,
            ..CoverProbe::default()
        };
        let pdf_fields = app.current_fields();
        assert!(pdf_fields.contains(&FieldId::PdfMethod));
        assert!(!pdf_fields.contains(&FieldId::Adaptive));
        assert!(!pdf_fields.contains(&FieldId::Branch));
    }

    #[test]
    fn ctrl_p_toggles_extract_preview_and_tab_switch_clears_it() {
        let mut app = App::new();
        app.tab = Tab::Extract;
        app.extracted_preview = Some(Zeroizing::new("hello".to_owned()));
        assert!(!app.show_extracted_preview);

        app.handle_key(ctrl('p'));
        assert!(app.show_extracted_preview);

        app.switch_tab(Tab::Detect);
        assert!(app.extracted_preview.is_none());
        assert!(!app.show_extracted_preview);
    }

    #[test]
    fn mouse_click_tab_and_scroll_results() {
        let mut app = App::new();
        let regions = UiRegions {
            tab_bar: Rect::new(0, 0, 80, 3),
            tab_spans: vec![(1, 10, Tab::Embed), (12, 22, Tab::Extract)],
            result_area: Rect::new(40, 3, 40, 20),
            ..UiRegions::default()
        };

        app.handle_mouse(
            MouseEvent {
                kind: MouseEventKind::Down(MouseButton::Left),
                column: 15,
                row: 1,
                modifiers: KeyModifiers::NONE,
            },
            &regions,
        );
        assert_eq!(app.tab, Tab::Extract);

        app.handle_mouse(
            MouseEvent {
                kind: MouseEventKind::ScrollDown,
                column: 50,
                row: 10,
                modifiers: KeyModifiers::NONE,
            },
            &regions,
        );
        assert_eq!(app.result_scroll, 3);
    }

    #[test]
    fn typing_q_or_digits_in_text_input_does_not_quit_or_switch_tab() {
        let mut app = App::new();
        assert_eq!(app.tab, Tab::Embed);
        assert_eq!(app.focused_field(), FieldId::Carrier);

        app.handle_key(press(KeyCode::Char('q')));
        app.handle_key(press(KeyCode::Char('2')));
        assert!(!app.should_quit);
        assert_eq!(app.tab, Tab::Embed);
        assert_eq!(app.embed_form.carrier.as_str(), "q2");

        app.handle_key(alt('3'));
        assert_eq!(app.tab, Tab::Capacity);

        app.handle_key(ctrl('q'));
        assert!(app.should_quit);
    }

    #[test]
    fn validation_catches_missing_paths_and_mismatched_passphrases() {
        let mut app = App::new();
        app.submit();
        assert!(matches!(
            &app.result,
            ResultState::Done { is_error: true, lines, .. } if lines[0].contains("Cover")
        ));

        app.embed_form.carrier.set("a.png");
        app.embed_form.payload.set("p.bin");
        app.embed_form.output.set("out.png");
        app.passphrase.insert_char('1');
        app.confirm_passphrase.insert_char('2');
        app.submit();
        assert!(matches!(
            &app.result,
            ResultState::Done { is_error: true, lines, .. } if lines[0].contains("match")
        ));

        app.switch_tab(Tab::Extract);
        assert!(app.extract_form.carrier.is_empty());
        assert!(app.extract_form.output.is_empty());
        app.extract_form.carrier.set("same.png");
        app.extract_form.output.set("same.png");
        app.submit();
        assert!(matches!(
            &app.result,
            ResultState::Done { is_error: true, lines, .. } if lines[0].contains("different")
        ));
    }

    #[test]
    fn switch_tab_clears_passphrases() {
        let mut app = App::new();
        app.passphrase.insert_char('s');
        app.confirm_passphrase.insert_char('s');
        app.switch_tab(Tab::Extract);
        assert!(app.passphrase.is_empty());
        assert!(app.confirm_passphrase.is_empty());
    }

    #[test]
    fn file_picker_navigation_and_selection() {
        let dir = tempdir().unwrap();
        let sub = dir.path().join("subdir");
        std::fs::create_dir(&sub).unwrap();
        let file = sub.join("note.txt");
        std::fs::write(&file, b"hello world").unwrap();
        std::fs::write(sub.join(".hidden"), b"secret").unwrap();

        let mut app = App::new();
        app.modal = Some(Modal::FilePicker(FilePicker::open(
            FieldId::Carrier,
            dir.path().to_path_buf(),
        )));

        app.handle_key(press(KeyCode::Down));
        app.handle_key(press(KeyCode::Right));
        assert!(matches!(app.modal, Some(Modal::FilePicker(_))));

        if let Some(Modal::FilePicker(p)) = &app.modal {
            assert_eq!(p.current_dir, sub);
            assert!(p.entries[0].is_parent);
            assert_eq!(p.entries.len(), 2);
        } else {
            panic!("expected FilePicker");
        }

        app.handle_key(ctrl('a'));
        if let Some(Modal::FilePicker(p)) = &app.modal {
            assert!(p.show_hidden);
            assert!(p.entries.iter().any(|e| e.name == ".hidden"));
        } else {
            panic!("expected FilePicker");
        }

        app.handle_key(press(KeyCode::Char('n')));
        app.handle_key(press(KeyCode::Char('t')));
        if let Some(Modal::FilePicker(p)) = &app.modal {
            assert_eq!(p.entries.len(), 1);
            assert_eq!(p.entries[0].name, "note.txt");
        } else {
            panic!("expected FilePicker");
        }

        app.handle_key(press(KeyCode::Esc));
        assert!(matches!(app.modal, Some(Modal::FilePicker(_))));

        app.handle_key(press(KeyCode::Left));
        if let Some(Modal::FilePicker(p)) = &app.modal {
            assert_eq!(p.current_dir, dir.path());
        } else {
            panic!("expected FilePicker");
        }

        app.handle_key(press(KeyCode::Down));
        app.handle_key(press(KeyCode::Enter));
        app.handle_key(press(KeyCode::Char('n')));
        app.handle_key(press(KeyCode::Char('o')));
        app.handle_key(press(KeyCode::Enter));
        assert!(app.modal.is_none());
        assert_eq!(app.embed_form.carrier.as_str(), file.to_string_lossy());

        app.modal = Some(Modal::FilePicker(FilePicker::open(
            FieldId::Carrier,
            sub.clone(),
        )));
        app.handle_key(press(KeyCode::Char(' ')));
        assert_eq!(app.embed_form.carrier.as_str(), sub.to_string_lossy());

        app.embed_form.carrier.set("keep.png");
        app.modal = Some(Modal::FilePicker(FilePicker::open(FieldId::Carrier, sub)));
        app.handle_key(press(KeyCode::Esc));
        assert!(app.modal.is_none());
        assert_eq!(app.embed_form.carrier.as_str(), "keep.png");
    }

    #[test]
    fn f3_opens_builtin_picker_even_with_external_finder() {
        let mut app = App::new();
        app.external_finder = Some(ExternalFinder::Fzf);
        assert_eq!(app.focused_field(), FieldId::Carrier);

        app.handle_key(press(KeyCode::F(2)));
        assert_eq!(app.pending_external_browse, Some(FieldId::Carrier));
        app.pending_external_browse = None;

        app.handle_key(press(KeyCode::F(3)));
        assert!(app.pending_external_browse.is_none());
        assert!(matches!(app.modal, Some(Modal::FilePicker(_))));
    }

    #[test]
    fn background_capacity_and_detect_jobs_complete() {
        let dir = tempdir().unwrap();
        let text_file = dir.path().join("cover.txt");
        std::fs::write(&text_file, "hello world this is a simple cover text file").unwrap();

        let rx = spawn_job(JobRequest::Capacity {
            carrier_paths: vec![text_file.clone()],
            payload_path: None,
            branch: None,
            pdf_method: PdfMethodChoice::Metadata,
            format: FormatChoice::Auto,
            adaptive: false,
        });
        let outcome = rx.recv_timeout(Duration::from_secs(5)).unwrap().unwrap();
        assert!(outcome.title.contains("Capacity checked"));
        assert!(!outcome.lines.is_empty());

        let rx2 = spawn_job(JobRequest::Detect {
            paths: vec![text_file],
            branch: None,
            format: FormatChoice::Auto,
        });
        let outcome2 = rx2.recv_timeout(Duration::from_secs(5)).unwrap().unwrap();
        assert!(outcome2.title.contains("Detection finished"));
        assert!(outcome2.lines[0].contains("[LOW]"));
    }

    #[test]
    fn successful_embed_autofills_extract_source_and_suggests_output() {
        let mut app = App::new();
        let (tx, rx) = std::sync::mpsc::channel();
        tx.send(Ok(crate::tui::ops::JobOutcome {
            title: "Embedded".to_owned(),
            lines: vec![],
            warnings: vec![],
            embed_output_hint: Some((PathBuf::from("/tmp/stego.jpg"), None)),
            extracted_text_preview: None,
        }))
        .unwrap();
        app.active_job = Some(rx);
        app.poll_job();
        assert_eq!(app.extract_form.carrier.as_str(), "/tmp/stego.jpg");
        assert_eq!(app.extract_form.output.as_str(), "/tmp/recovered.txt");
    }
}
