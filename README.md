# goAuthenticator

A terminal-based Google Authenticator (TOTP) tool written in Go, which saves keys to the system credential manager/keystore via `go-keyring`.

## Features

- TUI interface, supports list browsing, viewing, adding, and deleting keys.
- Supports quick import by pasting `otpauth://totp/...` links.
- Keys are saved to the system keyring, not plaintext files.
- CAPTCHAs are displayed using large ASCII numbers.
- Automatically recognizes the system language and switches to Chinese, English, or Japanese.
- Automatically reverts to the English interface when other languages ​​are present.

## Dependencies

- Go 1.24+
- Supports system keyring.
- Windows: Credential Manager
- macOS: Keychain
- Linux: Secret Service / Keyring

## Local Run

```bash
go run .
```

## Local Build

```bash
go build .
```

## Usage Instructions

After startup, you can use the following keyboard shortcuts:

- `up` / `down`: Select a key
- `enter`: View the current key CAPTCHA
- `a`: Add a new key
- `d`: Delete the current key
- `esc`: Return
- `q`: Exit

To add a key, simply paste a link similar to the following and press `Enter`:

``text
otpauth://totp/Example:alice@example.com?secret=JBSWY3DPEHPK3PXP&issuer=Example
```

## Storage Method

The program saves the data to the system credential manager:

- Each TOTP secret is saved separately
- Metadata indexes are also saved in the keyring
- Plaintext key files are not generated in the project directory

