# CipherPad - Personal Encrypted Vault PWA
**CipherPad** is a zero-knowledge, offline-first personal encrypted vault Progressive Web App (PWA) made using JavaScript (along with HTML, Tailwind CSS, IndexedDB, and the Web Crypto API) that lets you securely store notes, passwords, and private photos locally on your device.

## Features

- **Zero-Knowledge Local Encryption:** Uses the native Web Crypto API (`PBKDF2` + `AES-GCM 256-bit`) to encrypt all data client-side before storing it in browser `IndexedDB`.
- **Master PIN & Passphrase Lock:** Supports a 4–6 digit PIN keypad or alphanumeric passphrase, quick manual lock, and configurable inactivity auto-lock timer.
- **24-Character Recovery Key Protection:** Generates a downloadable `cipherpad-recovery-key.txt` during setup (`SHA-256` hashed) and invalidates older keys whenever a new key is generated.
- **Hardened Multi-Step Vault Reset:** Protected on both the lock screen and inside Settings—requires the latest Recovery Key, typing `DELETE ALL DATA`, a 5-second safety countdown, and automatically downloads an emergency `.json` backup before wiping.
- **Secure Notes:** Create, edit, pin, tag, copy, and search encrypted notes.
- **Password Manager & Generator:** Store categorized logins with show/hide masking, one-click username/password copy, live strength meter, and a customizable strong password generator.
- **Private Photo Vault:** Drag-and-drop or batch import photos into encrypted `IndexedDB` storage with thumbnail previews, a zoomable fullscreen lightbox, and one-click export.
- **Encrypted Trash:** Deleted notes, passwords, and photos remain encrypted for 30 days, can be restored, and are purged after the retention period when the vault unlocks.
- **Air-Gapped QR Transfer:** Share notes and passwords in a static QR code; larger photos use an animated QR sequence collected automatically by the receiver. Photos are downscaled to 1080px and compressed as WebP, with JPEG fallback for browsers without WebP encoding. Each transfer uses a fresh salt and IV. QR generation and camera scanning libraries are cached by the PWA service worker after they have been fetched once.
- **Photo Albums & Privacy:** Create, rename, delete, and filter encrypted photo albums; move existing files between albums; keep photo thumbnails blurred until explicitly revealed. Full-resolution files are loaded into temporary object URLs for the lightbox and revoked when it closes or the vault locks.
- **Portable Encrypted Backups:** Export and restore your entire encrypted vault via `.json` backup files.
- **Responsive Progressive Web App (PWA):** Mobile-first responsive layout with custom SVG favicon and standalone home-screen installation support on iOS, Android, and desktop.