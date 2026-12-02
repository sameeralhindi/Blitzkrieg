# Security

## Reporting a problem
Please report security problems privately through GitHub: **Security > Report a vulnerability** on this repository. Do not open a public issue. You will get an answer within a week.

## Checking a download
Every release is built by GitHub Actions from the code in this repository, not on anyone's PC.

- **Checksum:** each release lists the SHA-256 of `Blitzkrieg-windows.zip`. In PowerShell: `Get-FileHash .\Blitzkrieg-windows.zip`
- **Build proof:** each release zip carries a signed GitHub attestation that links it to the exact commit and build. With the GitHub CLI: `gh attestation verify Blitzkrieg-windows.zip --repo sameeralhindi/Blitzkrieg`

## What Blitzkrieg does on your PC
- Serves its web page on port 8800 over HTTPS, so coworkers on your network can open it. Everyone must sign in; the first account is the admin. To allow only this PC, set Settings > Network and safety > Listen to this PC only.
- Stores hosts, ping history, logs and accounts in `blitzkrieg.db` next to the exe. Passwords are stored salted and hashed (PBKDF2).
- Sends data out only for the alerts you set up (e-mail, Telegram, webhooks) and the update check.
- Needs no admin rights.
