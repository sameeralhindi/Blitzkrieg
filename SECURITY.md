# Security

## Reporting a problem
Please report security problems privately through GitHub: **Security > Report a vulnerability** on this repository. Do not open a public issue. You will get an answer within a week.

## Checking a download
Every release is built by GitHub Actions from the code in this repository, not on anyone's PC.

- **Checksum:** each release lists the SHA-256 of `Blitzkrieg-windows.zip`. In PowerShell: `Get-FileHash .\Blitzkrieg-windows.zip`
- **Build proof:** each release zip carries a signed GitHub attestation that links it to the exact commit and build. With the GitHub CLI: `gh attestation verify Blitzkrieg-windows.zip --repo sameeralhindi/Blitzkrieg`

## What Blitzkrieg does on your PC
- Listens on port 8800, by default only for this PC. Other PCs can connect only if you turn that on in Settings.
- Stores hosts, ping history, logs and accounts in `blitzkrieg.db` next to the exe. Passwords are stored salted and hashed (PBKDF2).
- Sends data out only for the alerts you set up (e-mail, Telegram, webhooks) and the update check.
- Needs no admin rights.
