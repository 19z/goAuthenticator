package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/charmbracelet/bubbles/textarea"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"
	"github.com/zalando/go-keyring"
	"golang.org/x/text/language"
)

const (
	appName         = "go-authenticator"
	indexKeyName    = "totp-index"
	secretKeyPrefix = "totp-secret:"
)

var asciiDigits = map[rune][7]string{
	'0': {
		" ### ",
		"#   #",
		"#  ##",
		"# # #",
		"##  #",
		"#   #",
		" ### ",
	},
	'1': {
		"  #  ",
		" ##  ",
		"# #  ",
		"  #  ",
		"  #  ",
		"  #  ",
		"#####",
	},
	'2': {
		" ### ",
		"#   #",
		"    #",
		"  ## ",
		" #   ",
		"#    ",
		"#####",
	},
	'3': {
		" ### ",
		"#   #",
		"    #",
		" ### ",
		"    #",
		"#   #",
		" ### ",
	},
	'4': {
		"#   #",
		"#   #",
		"#   #",
		"#####",
		"    #",
		"    #",
		"    #",
	},
	'5': {
		"#####",
		"#    ",
		"#    ",
		"#### ",
		"    #",
		"#   #",
		" ### ",
	},
	'6': {
		" ### ",
		"#   #",
		"#    ",
		"#### ",
		"#   #",
		"#   #",
		" ### ",
	},
	'7': {
		"#####",
		"    #",
		"   # ",
		"  #  ",
		" #   ",
		" #   ",
		" #   ",
	},
	'8': {
		" ### ",
		"#   #",
		"#   #",
		" ### ",
		"#   #",
		"#   #",
		" ### ",
	},
	'9': {
		" ### ",
		"#   #",
		"#   #",
		" ####",
		"    #",
		"#   #",
		" ### ",
	},
	' ': {
		"     ",
		"     ",
		"     ",
		"     ",
		"     ",
		"     ",
		"     ",
	},
}

type entry struct {
	ID        string        `json:"id"`
	Issuer    string        `json:"issuer"`
	Account   string        `json:"account"`
	Secret    string        `json:"secret"`
	Digits    otp.Digits    `json:"digits"`
	Period    uint          `json:"period"`
	Algorithm otp.Algorithm `json:"algorithm"`
}

type entryMeta struct {
	ID        string        `json:"id"`
	Issuer    string        `json:"issuer"`
	Account   string        `json:"account"`
	Digits    otp.Digits    `json:"digits"`
	Period    uint          `json:"period"`
	Algorithm otp.Algorithm `json:"algorithm"`
}

type entryStore struct{}

func newEntryStore() (*entryStore, error) { return &entryStore{}, nil }

type uiLanguage string

const (
	langZH uiLanguage = "zh"
	langEN uiLanguage = "en"
	langJA uiLanguage = "ja"
)

type dictionary map[string]string

var dictionaries = map[uiLanguage]dictionary{
	langZH: {
		"app_title":         "Google Authenticator",
		"unnamed_account":   "未命名账户",
		"no_entries":        "还没有密钥，按 a 添加一个。",
		"no_entries_detail": "系统凭据管理器中暂无 TOTP 密钥。",
		"remaining":         "剩余时间: %ds",
		"issuer":            "发行方: %s",
		"account":           "账户: %s",
		"help_list":         "up/down 选择  enter 查看  a 添加  d 删除  q 退出",
		"help_view":         "esc 返回  up/down 切换  a 添加  d 删除  q 退出",
		"add_title":         "添加新密钥",
		"add_hint":          "粘贴 `otpauth://totp/...` 链接后按 Enter 保存。",
		"cancel_hint":       "按 Esc 取消。",
		"delete_title":      "确认删除",
		"delete_target":     "将删除: %s",
		"delete_hint":       "按 y 确认，按 n 或 Esc 取消。",
		"status_saved":      "密钥已保存到系统凭据管理器",
		"status_deleted":    "已删除密钥",
		"err_empty":         "请粘贴 otpauth://totp/ 链接",
		"err_import":        "导入失败: %w",
		"err_duplicate":     "该密钥已存在",
		"err_save":          "保存到系统凭据库失败: %w",
		"err_delete":        "删除失败: %s",
		"err_code":          "验证码生成失败: %s",
		"err_open_store":    "无法打开系统凭据管理器: %v\n",
		"err_load_entries":  "无法读取已保存密钥: %v\n",
		"err_run":           "程序运行失败: %v\n",
	},
	langEN: {
		"app_title":         "Google Authenticator",
		"unnamed_account":   "Unnamed account",
		"no_entries":        "No secrets yet. Press a to add one.",
		"no_entries_detail": "No TOTP secrets are stored in the system keyring.",
		"remaining":         "Time remaining: %ds",
		"issuer":            "Issuer: %s",
		"account":           "Account: %s",
		"help_list":         "up/down select  enter open  a add  d delete  q quit",
		"help_view":         "esc back  up/down switch  a add  d delete  q quit",
		"add_title":         "Add a new secret",
		"add_hint":          "Paste an `otpauth://totp/...` link and press Enter to save.",
		"cancel_hint":       "Press Esc to cancel.",
		"delete_title":      "Confirm deletion",
		"delete_target":     "Delete: %s",
		"delete_hint":       "Press y to confirm, or n / Esc to cancel.",
		"status_saved":      "Secret saved to the system keyring",
		"status_deleted":    "Secret deleted",
		"err_empty":         "Please paste an otpauth://totp/ link",
		"err_import":        "Import failed: %w",
		"err_duplicate":     "This secret already exists",
		"err_save":          "Failed to save to the system keyring: %w",
		"err_delete":        "Delete failed: %s",
		"err_code":          "Failed to generate code: %s",
		"err_open_store":    "Unable to open the system keyring: %v\n",
		"err_load_entries":  "Unable to load saved secrets: %v\n",
		"err_run":           "Program failed: %v\n",
	},
	langJA: {
		"app_title":         "Google Authenticator",
		"unnamed_account":   "名前のないアカウント",
		"no_entries":        "まだシークレットがありません。a で追加できます。",
		"no_entries_detail": "システムキーチェーンに TOTP シークレットはありません。",
		"remaining":         "残り時間: %ds",
		"issuer":            "Issuer: %s",
		"account":           "Account: %s",
		"help_list":         "up/down 選択  enter 開く  a 追加  d 削除  q 終了",
		"help_view":         "esc 戻る  up/down 切替  a 追加  d 削除  q 終了",
		"add_title":         "新しいシークレットを追加",
		"add_hint":          "`otpauth://totp/...` リンクを貼り付けて Enter で保存します。",
		"cancel_hint":       "Esc でキャンセル。",
		"delete_title":      "削除の確認",
		"delete_target":     "%s を削除します",
		"delete_hint":       "y で確定、n または Esc でキャンセル。",
		"status_saved":      "シークレットをシステムキーチェーンに保存しました",
		"status_deleted":    "シークレットを削除しました",
		"err_empty":         "otpauth://totp/ リンクを貼り付けてください",
		"err_import":        "インポート失敗: %w",
		"err_duplicate":     "このシークレットは既に存在します",
		"err_save":          "システムキーチェーンへの保存に失敗しました: %w",
		"err_delete":        "削除に失敗しました: %s",
		"err_code":          "コード生成に失敗しました: %s",
		"err_open_store":    "システムキーチェーンを開けませんでした: %v\n",
		"err_load_entries":  "保存済みシークレットを読み込めませんでした: %v\n",
		"err_run":           "プログラムの実行に失敗しました: %v\n",
	},
}

func detectSystemLanguage() uiLanguage {
	candidates := []string{
		detectPlatformLocale(),
		os.Getenv("LC_ALL"),
		os.Getenv("LC_MESSAGES"),
		os.Getenv("LANG"),
		os.Getenv("LANGUAGE"),
	}

	for _, candidate := range candidates {
		if lang := normalizeLanguage(candidate); lang != "" {
			return lang
		}
	}

	return langEN
}

func normalizeLanguage(raw string) uiLanguage {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}

	cleaned := strings.Split(raw, ".")[0]
	cleaned = strings.ReplaceAll(cleaned, "_", "-")

	tag, err := language.Parse(cleaned)
	if err != nil {
		return ""
	}

	base, _ := tag.Base()
	switch base.String() {
	case "zh":
		return langZH
	case "ja":
		return langJA
	default:
		return langEN
	}
}

func (s *entryStore) load() ([]entry, error) {
	item, err := keyring.Get(appName, indexKeyName)
	if err != nil {
		if errors.Is(err, keyring.ErrNotFound) {
			return []entry{}, nil
		}
		return nil, err
	}

	var meta []entryMeta
	if err := json.Unmarshal([]byte(item), &meta); err != nil {
		return nil, err
	}

	entries := make([]entry, 0, len(meta))
	for _, item := range meta {
		secret, err := keyring.Get(appName, secretStorageKey(item.ID))
		if err != nil {
			return nil, fmt.Errorf("read secret for %s: %w", item.displayName(), err)
		}
		entries = append(entries, entry{
			ID:        item.ID,
			Issuer:    item.Issuer,
			Account:   item.Account,
			Secret:    secret,
			Digits:    item.Digits,
			Period:    item.Period,
			Algorithm: item.Algorithm,
		})
	}

	sort.Slice(entries, func(i, j int) bool {
		return strings.ToLower(entries[i].displayName()) < strings.ToLower(entries[j].displayName())
	})

	return entries, nil
}

func (s *entryStore) save(entries []entry) error {
	meta := make([]entryMeta, 0, len(entries))
	for _, item := range entries {
		if err := keyring.Set(appName, secretStorageKey(item.ID), item.Secret); err != nil {
			return err
		}
		meta = append(meta, entryMeta{
			ID:        item.ID,
			Issuer:    item.Issuer,
			Account:   item.Account,
			Digits:    item.Digits,
			Period:    item.Period,
			Algorithm: item.Algorithm,
		})
	}

	data, err := json.Marshal(meta)
	if err != nil {
		return err
	}

	return keyring.Set(appName, indexKeyName, string(data))
}

func (s *entryStore) deleteSecret(id string) error {
	err := keyring.Delete(appName, secretStorageKey(id))
	if errors.Is(err, keyring.ErrNotFound) {
		return nil
	}
	return err
}

func secretStorageKey(id string) string {
	return secretKeyPrefix + id
}

func (e entry) displayName() string {
	switch {
	case e.Issuer != "" && e.Account != "":
		return fmt.Sprintf("%s (%s)", e.Account, e.Issuer)
	case e.Account != "":
		return e.Account
	case e.Issuer != "":
		return e.Issuer
	default:
		return dictionaries[langEN]["unnamed_account"]
	}
}

func (e entry) subtitle() string {
	parts := make([]string, 0, 2)
	if e.Issuer != "" {
		parts = append(parts, e.Issuer)
	}
	if e.Account != "" {
		parts = append(parts, e.Account)
	}
	return strings.Join(parts, " / ")
}

func (e entry) currentCode(now time.Time) (string, int, error) {
	period := e.Period
	if period == 0 {
		period = 30
	}

	digits := e.Digits
	if digits == 0 {
		digits = otp.DigitsSix
	}

	algorithm := e.Algorithm
	if algorithm == 0 {
		algorithm = otp.AlgorithmSHA1
	}

	code, err := totp.GenerateCodeCustom(e.Secret, now, totp.ValidateOpts{
		Period:    period,
		Skew:      1,
		Digits:    digits,
		Algorithm: algorithm,
	})
	if err != nil {
		return "", 0, err
	}

	remaining := int(period - (uint(now.Unix()) % period))
	if remaining == 0 {
		remaining = int(period)
	}

	return formatCode(code), remaining, nil
}

func formatCode(code string) string {
	if len(code) == 6 {
		return code[:3] + " " + code[3:]
	}
	return code
}

func renderASCIICode(code string) string {
	lines := make([]string, 7)
	for row := range lines {
		var parts []string
		for _, ch := range code {
			pattern, ok := asciiDigits[ch]
			if !ok {
				pattern = asciiDigits[' ']
			}
			parts = append(parts, pattern[row])
		}
		lines[row] = strings.Join(parts, "  ")
	}
	return strings.Join(lines, "\n")
}

func parseOTPAUTH(raw string) (entry, error) {
	raw = strings.TrimSpace(raw)
	u, err := url.Parse(raw)
	if err != nil {
		return entry{}, fmt.Errorf("invalid URL: %w", err)
	}

	if u.Scheme != "otpauth" {
		return entry{}, fmt.Errorf("URL must start with otpauth://")
	}

	key, err := otp.NewKeyFromURL(raw)
	if err != nil {
		return entry{}, err
	}

	if key.Type() != "totp" {
		return entry{}, fmt.Errorf("only TOTP links are supported")
	}

	secret := key.Secret()
	if secret == "" {
		return entry{}, fmt.Errorf("secret is missing")
	}

	issuer := key.Issuer()
	account := key.AccountName()

	if account == "" {
		account = strings.TrimPrefix(u.Path, "/")
	}

	return entry{
		ID:        fmt.Sprintf("%d", time.Now().UnixNano()),
		Issuer:    issuer,
		Account:   account,
		Secret:    secret,
		Digits:    key.Digits(),
		Period:    uint(key.Period()),
		Algorithm: key.Algorithm(),
	}, nil
}

func (e entryMeta) displayName() string {
	return entry{
		ID:        e.ID,
		Issuer:    e.Issuer,
		Account:   e.Account,
		Digits:    e.Digits,
		Period:    e.Period,
		Algorithm: e.Algorithm,
	}.displayName()
}

type tickMsg time.Time

func tickCmd() tea.Cmd {
	return tea.Tick(time.Second, func(t time.Time) tea.Msg {
		return tickMsg(t)
	})
}

type mode int

const (
	modeList mode = iota
	modeAdd
	modeView
	modeConfirmDelete
)

type model struct {
	store       *entryStore
	entries     []entry
	selected    int
	width       int
	height      int
	mode        mode
	textarea    textarea.Model
	lang        uiLanguage
	errText     string
	statusText  string
	statusUntil time.Time
	quitting    bool
}

func newModel(store *entryStore, entries []entry, lang uiLanguage) model {
	ta := textarea.New()
	ta.Placeholder = "otpauth://totp/Issuer:account?secret=BASE32&issuer=Issuer"
	ta.Focus()
	ta.SetWidth(80)
	ta.SetHeight(4)
	ta.ShowLineNumbers = false
	ta.KeyMap.InsertNewline.SetEnabled(false)

	return model{
		store:    store,
		entries:  entries,
		textarea: ta,
		lang:     lang,
	}
}

func (m model) t(key string, args ...any) string {
	dict, ok := dictionaries[m.lang]
	if !ok {
		dict = dictionaries[langEN]
	}
	value, ok := dict[key]
	if !ok {
		value = dictionaries[langEN][key]
	}
	if len(args) == 0 {
		return value
	}
	return fmt.Sprintf(value, args...)
}

func (m model) Init() tea.Cmd {
	return tickCmd()
}

func (m model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width = msg.Width
		m.height = msg.Height
		return m, nil
	case tickMsg:
		if !m.statusUntil.IsZero() && time.Now().After(m.statusUntil) {
			m.statusText = ""
			m.statusUntil = time.Time{}
		}
		return m, tickCmd()
	case tea.KeyMsg:
		switch m.mode {
		case modeAdd:
			return m.updateAdd(msg)
		case modeView:
			return m.updateView(msg)
		case modeConfirmDelete:
			return m.updateDeleteConfirm(msg)
		default:
			return m.updateList(msg)
		}
	}

	return m, nil
}

func (m model) updateList(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch msg.String() {
	case "ctrl+c", "q":
		m.quitting = true
		return m, tea.Quit
	case "up", "k":
		if m.selected > 0 {
			m.selected--
		}
	case "down", "j":
		if m.selected < len(m.entries)-1 {
			m.selected++
		}
	case "a":
		m.mode = modeAdd
		m.textarea.SetValue("")
		m.textarea.Focus()
		m.errText = ""
	case "enter":
		if len(m.entries) > 0 {
			m.mode = modeView
			m.errText = ""
		}
	case "d":
		if len(m.entries) > 0 {
			m.mode = modeConfirmDelete
			m.errText = ""
		}
	}

	return m, nil
}

func (m model) updateView(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch msg.String() {
	case "ctrl+c", "q":
		m.quitting = true
		return m, tea.Quit
	case "esc", "backspace":
		m.mode = modeList
	case "a":
		m.mode = modeAdd
		m.textarea.SetValue("")
		m.textarea.Focus()
		m.errText = ""
	case "d":
		if len(m.entries) > 0 {
			m.mode = modeConfirmDelete
		}
	case "up", "k":
		if m.selected > 0 {
			m.selected--
		}
	case "down", "j":
		if m.selected < len(m.entries)-1 {
			m.selected++
		}
	}

	return m, nil
}

func (m model) updateDeleteConfirm(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch msg.String() {
	case "y":
		if len(m.entries) == 0 {
			m.mode = modeList
			return m, nil
		}
		deleted := m.entries[m.selected]
		m.entries = append(m.entries[:m.selected], m.entries[m.selected+1:]...)
		if err := m.store.deleteSecret(deleted.ID); err != nil {
			m.errText = m.t("err_delete", err.Error())
			m.mode = modeList
			return m, nil
		}
		if err := m.store.save(m.entries); err != nil {
			m.errText = m.t("err_delete", err.Error())
		} else {
			m.setStatus(m.t("status_deleted"))
			m.errText = ""
		}
		if m.selected >= len(m.entries) && m.selected > 0 {
			m.selected--
		}
		m.mode = modeList
	case "n", "esc":
		m.mode = modeList
	}

	return m, nil
}

func (m model) updateAdd(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch msg.String() {
	case "ctrl+c", "q":
		m.quitting = true
		return m, tea.Quit
	case "esc":
		m.mode = modeList
		m.errText = ""
		m.textarea.Blur()
		return m, nil
	case "enter":
		if err := m.addEntryFromInput(); err != nil {
			m.errText = err.Error()
			return m, nil
		}
		m.mode = modeList
		m.textarea.Blur()
		return m, nil
	}

	var cmd tea.Cmd
	m.textarea, cmd = m.textarea.Update(msg)
	return m, cmd
}

func (m *model) addEntryFromInput() error {
	raw := strings.TrimSpace(m.textarea.Value())
	if raw == "" {
		return fmt.Errorf(m.t("err_empty"))
	}

	newEntry, err := parseOTPAUTH(raw)
	if err != nil {
		return fmt.Errorf(m.t("err_import"), err)
	}

	for _, existing := range m.entries {
		if existing.Issuer == newEntry.Issuer && existing.Account == newEntry.Account && existing.Secret == newEntry.Secret {
			return fmt.Errorf(m.t("err_duplicate"))
		}
	}

	m.entries = append(m.entries, newEntry)
	sort.Slice(m.entries, func(i, j int) bool {
		return strings.ToLower(m.entries[i].displayName()) < strings.ToLower(m.entries[j].displayName())
	})

	if err := m.store.save(m.entries); err != nil {
		return fmt.Errorf(m.t("err_save"), err)
	}

	for i, saved := range m.entries {
		if saved.ID == newEntry.ID {
			m.selected = i
			break
		}
	}

	m.textarea.SetValue("")
	m.errText = ""
	m.setStatus(m.t("status_saved"))
	return nil
}

func (m *model) setStatus(text string) {
	m.statusText = text
	m.statusUntil = time.Now().Add(4 * time.Second)
}

func (m model) View() string {
	if m.quitting {
		return ""
	}

	if m.width == 0 {
		m.width = 100
	}
	if m.height == 0 {
		m.height = 30
	}

	switch m.mode {
	case modeAdd:
		return m.renderAdd()
	case modeView:
		return m.renderView()
	case modeConfirmDelete:
		return m.renderDeleteConfirm()
	default:
		return m.renderList()
	}
}

var (
	titleStyle    = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("86"))
	panelStyle    = lipgloss.NewStyle().Border(lipgloss.RoundedBorder()).Padding(1, 2)
	selectedStyle = lipgloss.NewStyle().Foreground(lipgloss.Color("230")).Background(lipgloss.Color("62")).Bold(true)
	mutedStyle    = lipgloss.NewStyle().Foreground(lipgloss.Color("244"))
	errorStyle    = lipgloss.NewStyle().Foreground(lipgloss.Color("203")).Bold(true)
	statusStyle   = lipgloss.NewStyle().Foreground(lipgloss.Color("42")).Bold(true)
	codeStyle     = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("229")).Background(lipgloss.Color("57")).Padding(1, 2)
	helpStyle     = lipgloss.NewStyle().Foreground(lipgloss.Color("246"))
	dangerStyle   = lipgloss.NewStyle().Foreground(lipgloss.Color("210")).Bold(true)
)

func (m model) renderList() string {
	leftWidth := max(28, m.width/3)
	rightWidth := max(36, m.width-leftWidth-6)

	var items []string
	if len(m.entries) == 0 {
		items = append(items, mutedStyle.Render(m.t("no_entries")))
	} else {
		for i, item := range m.entries {
			line := item.displayName()
			subtitle := item.subtitle()
			if subtitle != "" && subtitle != line {
				line += "\n" + mutedStyle.Render(subtitle)
			}
			if i == m.selected {
				items = append(items, selectedStyle.Width(leftWidth-8).Render(line))
			} else {
				items = append(items, lipgloss.NewStyle().Width(leftWidth-8).Render(line))
			}
		}
	}

	left := panelStyle.Width(leftWidth).Render(
		titleStyle.Render(m.t("app_title")) + "\n\n" +
			strings.Join(items, "\n\n"),
	)

	right := panelStyle.Width(rightWidth).Render(m.renderSelectedSummary(rightWidth - 6))
	footer := m.renderFooter()

	return lipgloss.JoinVertical(lipgloss.Left,
		lipgloss.JoinHorizontal(lipgloss.Top, left, right),
		"",
		footer,
	)
}

func (m model) renderSelectedSummary(width int) string {
	if len(m.entries) == 0 {
		return mutedStyle.Render(m.t("no_entries_detail"))
	}

	item := m.entries[m.selected]
	code, remaining, err := item.currentCode(time.Now())
	if err != nil {
		return errorStyle.Render(m.t("err_code", err.Error()))
	}

	progress := progressBar(width-10, remaining, int(item.Period))
	if item.Period == 0 {
		progress = progressBar(width-10, remaining, 30)
	}

	body := []string{
		titleStyle.Render(item.displayName()),
		"",
		codeStyle.Render(renderASCIICode(code)),
		"",
		m.t("remaining", remaining),
		progress,
	}

	if item.Issuer != "" {
		body = append(body, "", m.t("issuer", item.Issuer))
	}
	if item.Account != "" {
		body = append(body, m.t("account", item.Account))
	}

	return strings.Join(body, "\n")
}

func (m model) renderView() string {
	if len(m.entries) == 0 {
		m.mode = modeList
		return m.renderList()
	}

	item := m.entries[m.selected]
	code, remaining, err := item.currentCode(time.Now())
	if err != nil {
		return panelStyle.Render(errorStyle.Render(m.t("err_code", err.Error())))
	}

	period := int(item.Period)
	if period == 0 {
		period = 30
	}

	lines := []string{
		titleStyle.Render(item.displayName()),
		"",
		codeStyle.Render(renderASCIICode(code)),
		"",
		m.t("remaining", remaining),
		progressBar(max(24, m.width/2), remaining, period),
		"",
		helpStyle.Render(m.t("help_view")),
	}

	if item.Issuer != "" || item.Account != "" {
		lines = append(lines, "")
		if item.Issuer != "" {
			lines = append(lines, m.t("issuer", item.Issuer))
		}
		if item.Account != "" {
			lines = append(lines, m.t("account", item.Account))
		}
	}

	return panelStyle.
		Width(max(50, m.width-8)).
		Render(strings.Join(lines, "\n"))
}

func (m model) renderAdd() string {
	m.textarea.SetWidth(max(40, m.width-16))
	lines := []string{
		titleStyle.Render(m.t("add_title")),
		"",
		m.t("add_hint"),
		m.t("cancel_hint"),
		"",
		panelStyle.Width(max(40, m.width-12)).Render(m.textarea.View()),
	}

	if m.errText != "" {
		lines = append(lines, "", errorStyle.Render(m.errText))
	}

	return strings.Join(lines, "\n")
}

func (m model) renderDeleteConfirm() string {
	if len(m.entries) == 0 {
		return m.renderList()
	}

	item := m.entries[m.selected]
	return panelStyle.Render(strings.Join([]string{
		dangerStyle.Render(m.t("delete_title")),
		"",
		m.t("delete_target", item.displayName()),
		"",
		m.t("delete_hint"),
	}, "\n"))
}

func (m model) renderFooter() string {
	lines := []string{
		helpStyle.Render(m.t("help_list")),
	}

	if m.statusText != "" {
		lines = append(lines, statusStyle.Render(m.statusText))
	}
	if m.errText != "" && m.mode != modeAdd {
		lines = append(lines, errorStyle.Render(m.errText))
	}

	return strings.Join(lines, "\n")
}

func progressBar(width, remaining, period int) string {
	if width < 10 {
		width = 10
	}
	if period <= 0 {
		period = 30
	}

	used := period - remaining
	if used < 0 {
		used = 0
	}
	filled := used * width / period
	if filled > width {
		filled = width
	}

	return "[" + strings.Repeat("=", filled) + strings.Repeat(" ", width-filled) + "]"
}

func max(a, b int) int {
	if a > b {
		return a
	}
	return b
}

func main() {
	lang := detectSystemLanguage()
	store, err := newEntryStore()
	if err != nil {
		fmt.Fprintf(os.Stderr, dictionaries[lang]["err_open_store"], err)
		os.Exit(1)
	}

	entries, err := store.load()
	if err != nil {
		fmt.Fprintf(os.Stderr, dictionaries[lang]["err_load_entries"], err)
		os.Exit(1)
	}

	p := tea.NewProgram(newModel(store, entries, lang), tea.WithAltScreen())

	if _, err := p.Run(); err != nil {
		fmt.Fprintf(os.Stderr, dictionaries[lang]["err_run"], err)
		os.Exit(1)
	}
}
