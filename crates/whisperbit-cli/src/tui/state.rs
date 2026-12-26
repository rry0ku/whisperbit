use std::path::{Path, PathBuf};
use std::sync::mpsc::Receiver;

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use whisperbit_core::Passphrase;
use zeroize::Zeroizing;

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
}

pub fn fields_for_tab(tab: Tab) -> &'static [FieldId] {
    match tab {
        Tab::Embed => &[
            FieldId::Carrier,
            FieldId::Payload,
            FieldId::Output,
            FieldId::Branch,
            FieldId::Format,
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
    pub size: u64,
}

#[derive(Debug, Clone)]
pub struct FilePicker {
    pub target: FieldId,
    pub current_dir: PathBuf,
    pub entries: Vec<PickerEntry>,
    pub selected: usize,
    pub error: Option<String>,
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
            entries: Vec::new(),
            selected: 0,
            error: None,
        };
        picker.reload();
        picker
    }

    pub fn reload(&mut self) {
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
            let meta = item.metadata().ok();
            let is_dir = meta.as_ref().is_some_and(std::fs::Metadata::is_dir);
            let size = meta.map_or(0, |m| m.len());
            let entry = PickerEntry {
                path,
                name,
                is_dir,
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
        self.entries.extend(dirs);
        self.entries.extend(files);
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
            self.reload();
        }
    }
}

#[derive(Debug, Clone)]
pub enum Modal {
    FilePicker(FilePicker),
    Help,
}

pub struct App {
    pub tab: Tab,
    pub focus_idx: usize,
    pub should_quit: bool,

    pub carrier_input: String,
    pub payload_input: String,
    pub output_input: String,
    pub branch_input: String,
    pub format: FormatChoice,
    pub pdf_method: PdfMethodChoice,
    pub overwrite: bool,
    pub passphrase: Zeroizing<String>,
    pub confirm_passphrase: Zeroizing<String>,

    pub result: ResultState,
    pub result_scroll: usize,
    pub modal: Option<Modal>,
    pub active_job: Option<Receiver<JobResult>>,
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
            carrier_input: String::new(),
            payload_input: String::new(),
            output_input: String::new(),
            branch_input: String::new(),
            format: FormatChoice::Auto,
            pdf_method: PdfMethodChoice::Metadata,
            overwrite: false,
            passphrase: Zeroizing::new(String::new()),
            confirm_passphrase: Zeroizing::new(String::new()),
            result: ResultState::Idle,
            result_scroll: 0,
            modal: None,
            active_job: None,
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
            FieldId::Carrier => &self.carrier_input,
            FieldId::Payload => &self.payload_input,
            FieldId::Output => &self.output_input,
            FieldId::Branch => &self.branch_input,
            FieldId::Passphrase => self.passphrase.as_str(),
            FieldId::ConfirmPassphrase => self.confirm_passphrase.as_str(),
            _ => "",
        }
    }

    fn field_text_mut(&mut self, field: FieldId) -> Option<&mut String> {
        match field {
            FieldId::Carrier => Some(&mut self.carrier_input),
            FieldId::Payload => Some(&mut self.payload_input),
            FieldId::Output => Some(&mut self.output_input),
            FieldId::Branch => Some(&mut self.branch_input),
            FieldId::Passphrase => Some(&mut *self.passphrase),
            FieldId::ConfirmPassphrase => Some(&mut *self.confirm_passphrase),
            _ => None,
        }
    }

    pub fn open_file_picker(&mut self, target: FieldId) {
        let existing = self.field_text(target).trim();
        let start = if !existing.is_empty() {
            let p = PathBuf::from(existing.split(',').next_back().unwrap_or(existing).trim());
            if p.exists() {
                p
            } else {
                std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."))
            }
        } else {
            std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."))
        };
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
        let branch = non_empty_opt(&self.branch_input);
        let req = match self.tab {
            Tab::Embed => {
                let carrier = self.carrier_input.trim();
                let payload = self.payload_input.trim();
                let out = self.output_input.trim();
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
                    force: self.overwrite,
                    passphrase: Passphrase::from_zeroizing(pw),
                }
            }
            Tab::Extract => {
                let carrier = self.carrier_input.trim();
                let out = self.output_input.trim();
                if carrier.is_empty() {
                    self.set_error("Stego file or Git repository path is required.");
                    return;
                }
                if out.is_empty() {
                    self.set_error("Output file path is required.");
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
                    force: self.overwrite,
                    passphrase: Passphrase::from_zeroizing(pw),
                }
            }
            Tab::Capacity => {
                let paths = split_paths(&self.carrier_input);
                if paths.is_empty() {
                    self.set_error("Enter at least one carrier file or Git repository path.");
                    return;
                }
                JobRequest::Capacity {
                    carrier_paths: paths,
                    payload_path: non_empty_opt(&self.payload_input).map(PathBuf::from),
                    branch,
                    pdf_method: self.pdf_method,
                    format: self.format,
                }
            }
            Tab::Detect => {
                let paths = split_paths(&self.carrier_input);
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
                    KeyCode::Esc => {}
                    KeyCode::Up => {
                        picker.move_up();
                        self.modal = Some(Modal::FilePicker(picker));
                    }
                    KeyCode::Down => {
                        picker.move_down();
                        self.modal = Some(Modal::FilePicker(picker));
                    }
                    KeyCode::Backspace => {
                        picker.go_parent();
                        self.modal = Some(Modal::FilePicker(picker));
                    }
                    KeyCode::Char(' ') => {
                        let chosen = picker.current_dir.to_string_lossy().into_owned();
                        self.apply_picked_path(picker.target, &chosen);
                    }
                    KeyCode::Enter => {
                        if let Some(entry) = picker.entries.get(picker.selected).cloned() {
                            if entry.is_dir {
                                picker.current_dir = entry.path;
                                picker.reload();
                                self.modal = Some(Modal::FilePicker(picker));
                            } else {
                                let chosen = entry.path.to_string_lossy().into_owned();
                                self.apply_picked_path(picker.target, &chosen);
                            }
                        } else {
                            self.modal = Some(Modal::FilePicker(picker));
                        }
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

        // File picker shortcut on path fields
        if (key.code == KeyCode::F(2)
            || (key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('o')))
            && field.is_path_field()
        {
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

    fn apply_picked_path(&mut self, target: FieldId, chosen: &str) {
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
        assert_eq!(app.carrier_input, "q2");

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

        app.carrier_input = "a.png".to_owned();
        app.payload_input = "p.bin".to_owned();
        app.output_input = "out.png".to_owned();
        app.passphrase = Zeroizing::new("one".to_owned());
        app.confirm_passphrase = Zeroizing::new("two".to_owned());
        app.submit();
        assert!(matches!(
            &app.result,
            ResultState::Done { is_error: true, lines, .. } if lines[0].contains("match")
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

        let mut app = App::new();
        app.modal = Some(Modal::FilePicker(FilePicker::open(
            FieldId::Carrier,
            dir.path().to_path_buf(),
        )));

        // Enter subdir
        app.handle_key(press(KeyCode::Enter));
        assert!(matches!(app.modal, Some(Modal::FilePicker(_))));

        // Select note.txt
        app.handle_key(press(KeyCode::Enter));
        assert!(app.modal.is_none());
        assert_eq!(app.carrier_input, file.to_string_lossy());

        // Space picks current directory
        app.modal = Some(Modal::FilePicker(FilePicker::open(
            FieldId::Carrier,
            sub.clone(),
        )));
        app.handle_key(press(KeyCode::Char(' ')));
        assert_eq!(app.carrier_input, sub.to_string_lossy());

        // Esc closes without modifying
        app.carrier_input = "keep.png".to_owned();
        app.modal = Some(Modal::FilePicker(FilePicker::open(FieldId::Carrier, sub)));
        app.handle_key(press(KeyCode::Esc));
        assert!(app.modal.is_none());
        assert_eq!(app.carrier_input, "keep.png");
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
}
