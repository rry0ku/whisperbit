use std::path::{Path, PathBuf};
use std::sync::mpsc::Receiver;

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use whisperbit_core::Passphrase;
use zeroize::Zeroizing;

use crate::tui::finder::{ExternalFinder, detect_external_finder};
use crate::tui::ops::{FormatChoice, JobRequest, JobResult, PdfMethodChoice, spawn_job};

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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FieldId {
    Carrier,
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
    pub fn label(self, tab: Tab) -> &'static str {
        match (tab, self) {
            (Tab::Embed, FieldId::Carrier) => "Cover file / repo",
            (Tab::Extract, FieldId::Carrier) => "Stego file / repo",
            (Tab::Capacity, FieldId::Carrier) => "Files / repos (comma-separated)",
            (Tab::Detect, FieldId::Carrier) => "Files / repos (comma-separated)",
            (Tab::Embed, FieldId::Payload) => "Payload file",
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

    pub fn is_path_field(self) -> bool {
        matches!(self, FieldId::Carrier | FieldId::Payload | FieldId::Output)
    }

    pub fn placeholder(self, tab: Tab) -> &'static str {
        match (tab, self) {
            (Tab::Embed, FieldId::Carrier) => "e.g. photo.png, photo.jpg, song.wav, or repo/",
            (Tab::Embed, FieldId::Payload) => "e.g. secret.txt",
            (Tab::Embed, FieldId::Output) => "e.g. stego.png (new file) or new-branch",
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

    pub fn hint(self, tab: Tab) -> &'static str {
        match (tab, self) {
            (Tab::Embed, FieldId::Carrier) => {
                "Pick the normal file (PNG, BMP, JPG, WEBP, WAV, FLAC, MP3, TXT, PDF, QR) or Git repo that will hold your secret."
            }
            (Tab::Embed, FieldId::Payload) => {
                "Pick the secret file you want to hide (for a text message, save it in a .txt file first)."
            }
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
                "PNG/BMP only: concentrates ±1 changes in noisy textures using S-UNIWARD + STC (half capacity)."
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

pub fn fields_for_tab(tab: Tab) -> &'static [FieldId] {
    match tab {
        Tab::Embed => &[
            FieldId::Carrier,
            FieldId::Payload,
            FieldId::Output,
            FieldId::Branch,
            FieldId::Format,
            FieldId::Adaptive,
            FieldId::PdfMethod,
            FieldId::Overwrite,
            FieldId::Passphrase,
            FieldId::ConfirmPassphrase,
            FieldId::RunButton,
        ],
        Tab::Extract => &[
            FieldId::Carrier,
            FieldId::Output,
            FieldId::Branch,
            FieldId::Format,
            FieldId::Adaptive,
            FieldId::PdfMethod,
            FieldId::Overwrite,
            FieldId::Passphrase,
            FieldId::RunButton,
        ],
        Tab::Capacity => &[
            FieldId::Carrier,
            FieldId::Payload,
            FieldId::Branch,
            FieldId::Format,
            FieldId::Adaptive,
            FieldId::PdfMethod,
            FieldId::RunButton,
        ],
        Tab::Detect => &[
            FieldId::Carrier,
            FieldId::Branch,
            FieldId::Format,
            FieldId::RunButton,
        ],
    }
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
    pub carrier: String,
    pub payload: String,
    pub output: String,
    pub branch: String,
}

pub struct App {
    pub tab: Tab,
    pub focus_idx: usize,
    pub should_quit: bool,

    pub embed_form: TabForm,
    pub extract_form: TabForm,
    pub capacity_form: TabForm,
    pub detect_form: TabForm,
    pub format: FormatChoice,
    pub adaptive: bool,
    pub pdf_method: PdfMethodChoice,
    pub overwrite: bool,
    pub passphrase: Zeroizing<String>,
    pub confirm_passphrase: Zeroizing<String>,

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
            format: FormatChoice::Auto,
            adaptive: false,
            pdf_method: PdfMethodChoice::Metadata,
            overwrite: false,
            passphrase: Zeroizing::new(String::new()),
            confirm_passphrase: Zeroizing::new(String::new()),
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

    pub fn current_fields(&self) -> &'static [FieldId] {
        fields_for_tab(self.tab)
    }

    pub fn focused_field(&self) -> FieldId {
        let fields = self.current_fields();
        fields.get(self.focus_idx).copied().unwrap_or(fields[0])
    }

    pub fn switch_tab(&mut self, tab: Tab) {
        if self.tab != tab {
            self.clear_passphrases();
            self.tab = tab;
            self.focus_idx = 0;
        }
    }

    pub fn clear_passphrases(&mut self) {
        self.passphrase = Zeroizing::new(String::new());
        self.confirm_passphrase = Zeroizing::new(String::new());
    }

    pub fn is_busy(&self) -> bool {
        self.active_job.is_some()
    }

    pub fn field_text(&self, field: FieldId) -> &str {
        match field {
            FieldId::Carrier => &self.active_form().carrier,
            FieldId::Payload => &self.active_form().payload,
            FieldId::Output => &self.active_form().output,
            FieldId::Branch => &self.active_form().branch,
            FieldId::Passphrase => self.passphrase.as_str(),
            FieldId::ConfirmPassphrase => self.confirm_passphrase.as_str(),
            _ => "",
        }
    }

    fn field_text_mut(&mut self, field: FieldId) -> Option<&mut String> {
        match field {
            FieldId::Carrier => Some(&mut self.active_form_mut().carrier),
            FieldId::Payload => Some(&mut self.active_form_mut().payload),
            FieldId::Output => Some(&mut self.active_form_mut().output),
            FieldId::Branch => Some(&mut self.active_form_mut().branch),
            FieldId::Passphrase => Some(&mut *self.passphrase),
            FieldId::ConfirmPassphrase => Some(&mut *self.confirm_passphrase),
            _ => None,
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
                    self.extract_form.carrier = stego_path.to_string_lossy().into_owned();
                    self.extract_form.branch = branch_opt.unwrap_or_default();
                    self.extract_form.output.clear();
                }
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
        let branch = non_empty_opt(&self.active_form().branch);
        let req = match self.tab {
            Tab::Embed => {
                let carrier = self.embed_form.carrier.trim();
                let payload = self.embed_form.payload.trim();
                let out = self.embed_form.output.trim();
                if carrier.is_empty() {
                    self.set_error("Cover file or Git repository path is required.");
                    return;
                }
                if payload.is_empty() {
                    self.set_error("Payload file path is required.");
                    return;
                }
                if out.is_empty() {
                    self.set_error("Output file path or new Git branch name is required.");
                    return;
                }
                if self.passphrase.as_str() != self.confirm_passphrase.as_str() {
                    self.set_error("Passphrases do not match.");
                    return;
                }
                let pw = std::mem::replace(&mut self.passphrase, Zeroizing::new(String::new()));
                self.confirm_passphrase = Zeroizing::new(String::new());
                JobRequest::Embed {
                    carrier_path: PathBuf::from(carrier),
                    payload_path: PathBuf::from(payload),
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
                let carrier = self.extract_form.carrier.trim();
                let out = self.extract_form.output.trim();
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
                let pw = std::mem::replace(&mut self.passphrase, Zeroizing::new(String::new()));
                self.confirm_passphrase = Zeroizing::new(String::new());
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
                let paths = split_paths(&self.capacity_form.carrier);
                if paths.is_empty() {
                    self.set_error("Enter at least one carrier file or Git repository path.");
                    return;
                }
                JobRequest::Capacity {
                    carrier_paths: paths,
                    payload_path: non_empty_opt(&self.capacity_form.payload).map(PathBuf::from),
                    branch,
                    pdf_method: self.pdf_method,
                    format: self.format,
                    adaptive: self.adaptive,
                }
            }
            Tab::Detect => {
                let paths = split_paths(&self.detect_form.carrier);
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

    pub fn handle_key(&mut self, key: KeyEvent) {
        // Global quit shortcuts work everywhere
        if key.modifiers.contains(KeyModifiers::CONTROL)
            && matches!(key.code, KeyCode::Char('q') | KeyCode::Char('c'))
        {
            self.clear_passphrases();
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

        // Global non-modal shortcuts
        if key.code == KeyCode::F(1) {
            self.modal = Some(Modal::Help);
            return;
        }
        if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('r') {
            self.submit();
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

        // Result pane scroll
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

        // File browsing shortcuts on path fields:
        // F2/Ctrl+O prefers external fuzzy finder (fzf/sk) if installed, else built-in picker.
        // F3 always opens the built-in directory browser.
        if (key.code == KeyCode::F(2)
            || (key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('o')))
            && field.is_path_field()
        {
            if self.external_finder.is_some() {
                self.pending_external_browse = Some(field);
            } else {
                self.open_file_picker(field);
            }
            return;
        }
        if key.code == KeyCode::F(3) && field.is_path_field() {
            self.open_file_picker(field);
            return;
        }

        // Navigation between fields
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

        // Quick tab switch & help when NOT inside a text input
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
                    self.clear_passphrases();
                    self.should_quit = true;
                    return;
                }
                _ => {}
            }
        }

        // Field-specific editing and activation
        match field {
            FieldId::Format => {
                if matches!(
                    key.code,
                    KeyCode::Char(' ') | KeyCode::Left | KeyCode::Right | KeyCode::Enter
                ) {
                    self.format = self.format.next();
                }
            }
            FieldId::Adaptive => {
                if matches!(
                    key.code,
                    KeyCode::Char(' ') | KeyCode::Left | KeyCode::Right | KeyCode::Enter
                ) {
                    self.adaptive = !self.adaptive;
                }
            }
            FieldId::PdfMethod => match key.code {
                KeyCode::Char(' ') | KeyCode::Right | KeyCode::Enter => {
                    self.pdf_method = self.pdf_method.next();
                }
                KeyCode::Left => {
                    self.pdf_method = self.pdf_method.prev();
                }
                _ => {}
            },
            FieldId::Overwrite => {
                if matches!(
                    key.code,
                    KeyCode::Char(' ') | KeyCode::Left | KeyCode::Right | KeyCode::Enter
                ) {
                    self.overwrite = !self.overwrite;
                }
            }
            FieldId::RunButton => {
                if matches!(key.code, KeyCode::Enter | KeyCode::Char(' ')) {
                    self.submit();
                }
            }
            text_field => match key.code {
                KeyCode::Enter => {
                    if self.focus_idx + 1 < fields_len {
                        self.focus_idx += 1;
                    } else {
                        self.submit();
                    }
                }
                KeyCode::Backspace => {
                    if let Some(buf) = self.field_text_mut(text_field) {
                        buf.pop();
                    }
                }
                KeyCode::Char(c)
                    if !key.modifiers.contains(KeyModifiers::CONTROL)
                        && !key.modifiers.contains(KeyModifiers::ALT) =>
                {
                    if let Some(buf) = self.field_text_mut(text_field) {
                        buf.push(c);
                    }
                }
                _ => {}
            },
        }
    }

    pub fn apply_picked_path(&mut self, target: FieldId, chosen: &str) {
        let multi = matches!(self.tab, Tab::Capacity | Tab::Detect) && target == FieldId::Carrier;
        if let Some(buf) = self.field_text_mut(target) {
            if multi && !buf.trim().is_empty() {
                if !buf.trim_end().ends_with(',') {
                    buf.push_str(", ");
                }
                buf.push_str(chosen);
            } else {
                buf.clear();
                buf.push_str(chosen);
            }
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
    fn typing_q_or_digits_in_text_input_does_not_quit_or_switch_tab() {
        let mut app = App::new();
        assert_eq!(app.tab, Tab::Embed);
        assert_eq!(app.focused_field(), FieldId::Carrier);

        app.handle_key(press(KeyCode::Char('q')));
        app.handle_key(press(KeyCode::Char('2')));
        assert!(!app.should_quit);
        assert_eq!(app.tab, Tab::Embed);
        assert_eq!(app.embed_form.carrier, "q2");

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

        app.embed_form.carrier = "a.png".to_owned();
        app.embed_form.payload = "p.bin".to_owned();
        app.embed_form.output = "out.png".to_owned();
        app.passphrase = Zeroizing::new("one".to_owned());
        app.confirm_passphrase = Zeroizing::new("two".to_owned());
        app.submit();
        assert!(matches!(
            &app.result,
            ResultState::Done { is_error: true, lines, .. } if lines[0].contains("match")
        ));

        // Extract tab is isolated from Embed and rejects carrier == output
        app.switch_tab(Tab::Extract);
        assert!(app.extract_form.carrier.is_empty());
        assert!(app.extract_form.output.is_empty());
        app.extract_form.carrier = "same.png".to_owned();
        app.extract_form.output = "same.png".to_owned();
        app.submit();
        assert!(matches!(
            &app.result,
            ResultState::Done { is_error: true, lines, .. } if lines[0].contains("different")
        ));
    }

    #[test]
    fn switch_tab_clears_passphrases() {
        let mut app = App::new();
        app.passphrase = Zeroizing::new("secret".to_owned());
        app.confirm_passphrase = Zeroizing::new("secret".to_owned());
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

        // Entry 0 is `..` parent directory, entry 1 is `subdir`
        app.handle_key(press(KeyCode::Down));
        app.handle_key(press(KeyCode::Right));
        assert!(matches!(app.modal, Some(Modal::FilePicker(_))));

        // Hidden dotfile is excluded by default; entry 0 is `..`, entry 1 is `note.txt`
        if let Some(Modal::FilePicker(p)) = &app.modal {
            assert_eq!(p.current_dir, sub);
            assert!(p.entries[0].is_parent);
            assert_eq!(p.entries.len(), 2);
        } else {
            panic!("expected FilePicker");
        }

        // Ctrl+A reveals hidden dotfiles
        app.handle_key(ctrl('a'));
        if let Some(Modal::FilePicker(p)) = &app.modal {
            assert!(p.show_hidden);
            assert!(p.entries.iter().any(|e| e.name == ".hidden"));
        } else {
            panic!("expected FilePicker");
        }

        // Live fuzzy filtering narrows entries; Esc clears filter before closing modal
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

        // Left navigates back up to parent directory
        app.handle_key(press(KeyCode::Left));
        if let Some(Modal::FilePicker(p)) = &app.modal {
            assert_eq!(p.current_dir, dir.path());
        } else {
            panic!("expected FilePicker");
        }

        // Re-enter subdir and select note.txt
        app.handle_key(press(KeyCode::Down));
        app.handle_key(press(KeyCode::Enter));
        app.handle_key(press(KeyCode::Char('n')));
        app.handle_key(press(KeyCode::Char('o')));
        app.handle_key(press(KeyCode::Enter));
        assert!(app.modal.is_none());
        assert_eq!(app.embed_form.carrier, file.to_string_lossy());

        // Space picks current directory
        app.modal = Some(Modal::FilePicker(FilePicker::open(
            FieldId::Carrier,
            sub.clone(),
        )));
        app.handle_key(press(KeyCode::Char(' ')));
        assert_eq!(app.embed_form.carrier, sub.to_string_lossy());

        // Esc closes without modifying when filter is empty
        app.embed_form.carrier = "keep.png".to_owned();
        app.modal = Some(Modal::FilePicker(FilePicker::open(FieldId::Carrier, sub)));
        app.handle_key(press(KeyCode::Esc));
        assert!(app.modal.is_none());
        assert_eq!(app.embed_form.carrier, "keep.png");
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
    fn successful_embed_autofills_extract_source_and_clears_output() {
        let mut app = App::new();
        app.extract_form.output = "stale.txt".to_owned();
        let (tx, rx) = std::sync::mpsc::channel();
        tx.send(Ok(crate::tui::ops::JobOutcome {
            title: "Embedded".to_owned(),
            lines: vec![],
            warnings: vec![],
            embed_output_hint: Some((PathBuf::from("/tmp/stego.jpg"), None)),
        }))
        .unwrap();
        app.active_job = Some(rx);
        app.poll_job();
        assert_eq!(app.extract_form.carrier, "/tmp/stego.jpg");
        assert!(app.extract_form.output.is_empty());
    }
}
