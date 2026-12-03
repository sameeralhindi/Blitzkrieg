# Blitzkrieg

<p align="center"><img src="logo-readme.png" alt="Blitzkrieg" width="420"></p>

<p align="center"><b>Free, open-source ping and uptime monitor for network teams.</b><br>Know the moment a switch, router, server or branch link drops, and for how long.</p>

<p align="center">
<a href="../../releases/latest"><img src="https://img.shields.io/github/v/release/sameeralhindi/Blitzkrieg?label=download" alt="Latest release"></a>
<a href="../../releases"><img src="https://img.shields.io/github/downloads/sameeralhindi/Blitzkrieg/total" alt="Downloads"></a>
<a href="LICENSE"><img src="https://img.shields.io/github/license/sameeralhindi/Blitzkrieg" alt="MIT License"></a>
<a href="../../stargazers"><img src="https://img.shields.io/github/stars/sameeralhindi/Blitzkrieg?style=social" alt="Stars"></a>
</p>

### Highlights
- **Alert rules that match how your team works:** "tell the NOC on Telegram if any branch is down for 5 minutes, e-mail the manager after 30, push to my phone every 10 minutes until it's back". Per host, per group or everything, with repeats and back-up messages. E-mail, Telegram, Teams, Slack, Discord and phone push (ntfy).
- **Latency heatmap:** every hour of the last 7 or 30 days on one grid, so "it's always slow at 9 am" or "it drops every night" jumps out.
- **Outage ranking and uptime %:** which links dropped the most packets, how many outages, the longest one, and uptime per host and per group for 24 h, 7 or 30 days.
- **Public status page:** a read-only page you can share with users or management. It shows names only, never IP addresses.
- **More than ping:** also checks TCP ports and websites (HTTP/HTTPS status and response time).
- **One exe, or Docker:** runs from a single Windows exe with a tray icon, or as a container on Linux or a NAS. Your data stays on your machine.
- **Built in the open:** every release is built by GitHub Actions from this code, with checksums and a signed build attestation you can verify.

### Also included
Live dashboard with groups, response time, packet loss and history · ping log and statistics charts · popup and sound alarms · daily e-mail report · IP range scanner · CSV import and export · search · right-click continuous ping in a terminal · team accounts (admin and viewer) with HTTPS · dark mode · works on a phone.

Same job as Ping Assist Pro, free and open source (MIT License). If Blitzkrieg helps your team, a star helps others find it.

## Screenshots
![Main window: hosts in groups, live ping, history and statistics](screenshots/main.png)
![Dark theme](screenshots/main-dark.png)
![Dashboard: hosts ranked by dropped packets](screenshots/disruptions.png)

## Install (Windows, the easy way)
1. Download `Blitzkrieg-windows.zip` from the [latest release](../../releases/latest) and unzip it anywhere permanent, for example `C:\Blitzkrieg`.
2. Double-click `install-startup.bat` once. It starts Blitzkrieg, puts a shortcut on your desktop, and makes it start automatically every time you log in (a shortcut in your Startup folder).
3. Blitzkrieg lives in the system tray (bottom right, next to the clock). Right-click the icon: Open, or Quit. Closing the browser tab does not stop monitoring.

No Python needed. Everything you add (hosts, groups, settings, history) is saved in `blitzkrieg.db` next to the exe and survives restarts. Back up that one file.

## Coworkers
Do not give each coworker their own copy, they would each ping separately. Run one Blitzkrieg (your PC, or better a PC that stays on), and send them the `Blitzkrieg on <PCNAME>.url` file that install-startup.bat makes: it opens your monitor in their browser. They need port 8800 open in your Windows Firewall:
```
netsh advfirewall firewall add rule name="Blitzkrieg" dir=in action=allow protocol=TCP localport=8800 profile=domain,private remoteip=localsubnet
```
Add yourself as admin in Settings > Users so they can view but not edit.

## From source (any OS, needs Python 3.8+)
`python server.py` then open http://localhost:8800. Windows: `start.bat`. Rebuild the exe with `build.bat`.

## Run with Docker
```
docker run -d --name blitzkrieg -p 8800:8800 -v blitzkrieg-data:/data ghcr.io/sameeralhindi/blitzkrieg:latest
```
or `docker compose up -d` in this folder (builds the image from the `Dockerfile`). On first start the container creates the admin account: set `BLITZKRIEG_ADMIN_USER` and `BLITZKRIEG_ADMIN_PASSWORD` (8+ characters) with `-e`, or read the generated password from `docker logs blitzkrieg`. Then open https://localhost:8800 (self-signed certificate) and sign in. Everything (database, certificates, keys) lives in the `/data` volume, set by the `BLITZKRIEG_DATA` environment variable: back it up. The image runs as a non-root user and pings with the container's `ping`. Notes: the container only sees the networks Docker gives it (on Linux, `network_mode: host` reaches your LAN directly); the Windows-only parts (tray, continuous ping window, startup installer) are not used.

## Security
- **Sign-in:** passwords are stored salted and hashed (PBKDF2). New passwords need 8+ characters. 5 wrong passwords from one computer lock it out for 15 minutes. Sessions last 7 days and end on sign-out, password change or account removal.
- **First run:** until the first admin account exists, only the Blitzkrieg PC itself can change anything. Other computers can only look. (Docker creates the first admin at start, see above.)
- **Web protection:** requests addressed to a foreign host name are refused (blocks DNS rebinding). Cross-site requests are refused. Standard security headers are set (no framing, strict content policy).
- **Updates:** an update pulled from another PC is installed only if it is signed with the same **update key** (Updates dialog). Without a key nothing installs automatically. Manual install needs an admin.
- **Network:** Settings > Network and safety > "Only this PC" makes Blitzkrieg reachable from this PC only. The firewall rule above only allows your local network.
- **HTTPS (on by default):** on first start Blitzkrieg makes its own small certificate authority for this PC and issues the website certificate from it (renewed automatically, including when the PC's name or address changes). Everything is served over https://, so sign-ins cannot be read on the network, and old http:// links are redirected. The first time, Windows asks "Do you want to install this certificate?": click Yes, and the app window opens with no warning from then on. Other computers show a "not private" warning until they trust the authority, once: Settings > Network and safety > Download this PC's certificate, open it, Install Certificate, Current User, Trusted Root Certification Authorities, Yes. They never need to do it again for this PC. To use your company's certificate instead, put it next to Blitzkrieg.exe as `blitzkrieg.crt` and `blitzkrieg.key` (PEM). HTTPS can be switched off in Settings.
- **Files:** install-startup.bat locks the app folder to your Windows account, so other users of the PC cannot read the database (which holds the SMTP password and Telegram token) or replace the exe.

## Reliability
- Each host is pinged on its own schedule. A dead host waiting on its timeout never delays the others.
- Alerts (e-mail, Telegram) are saved first and retried until delivered, oldest first. When many hosts change at once they go out as one digest per channel. Delivery problems appear in Activity and the status bar.
- If this PC loses its own network (its gateway stops answering), client alarms are held and a red banner says so, instead of flagging every client as down.
- After sleep, wake or a freeze, alarms are held for 20 seconds while the network comes back. Blitzkrieg keeps the PC from sleeping while it runs (on a laptop, closing the lid can still sleep it: set "When I close the lid: Do nothing" in Windows power settings).
- If monitoring stalls, the page shows MONITOR STALLED and Blitzkrieg sends its own alert.
- Windows notifications and sound come from the tray app, so alarms show even with no browser open.

## Users and login
Settings > Users. With no users, anyone on the network has full access (fine on day one). Add yourself as **admin** first: from then on the dashboard shows a login page and every viewer must sign in.

- **admin**: everything.
- **viewer**: can look at everything (hosts, graphs, logs, reports) but cannot change anything. Editing buttons are hidden for them.

Each user can change their own password (Settings > My password). Admins can reset anyone's password or change their role, and delete users (not themselves). Changing someone's password or role logs them out. Restarting Blitzkrieg logs everyone out. Logins, failed logins, logoffs and every change show in the Activity tab with the user name.

Upgrading from an older build that had the single "admin password": that password becomes the user "admin" automatically.

## Public status page
Settings > Network and safety > Public status page (admin, off by default). When on, `/status` needs no login and shows each group with host names only (never addresses), up or down now, and 30 daily uptime cells per host. Pick groups to show, or leave empty for all. It refreshes every minute, follows light/dark, and is cached for 30 seconds.

## Webhook alerts
Alerts > Webhooks: one http(s) URL per line (up to 10). Every alert that goes to Telegram (hosts with Telegram ticked, and the daily report) is also posted to each URL, saved first and retried like the other channels. Slack (hooks.slack.com), Discord and Microsoft Teams / Power Automate URLs get their own format; any other URL receives JSON `{text, host, kind, ts, app}`. Send test posts to all of them. Only admins can see the URLs, since anyone holding one can post to the channel.

## Alert rules
Alerts > Alert rules (admin only). The E-mail and Telegram ticks on a host still alert at once; rules add delayed or targeted alerts. Each rule picks the hosts (all, one group, one host), the channel (e-mail, Telegram, webhooks, or phone push through ntfy), who gets it (e-mail addresses, a Telegram chat id, or an ntfy topic URL such as https://ntfy.sh/my-topic; empty e-mail or chat id means the global one), how long the host must be down first (0, 1, 2, 3, 4, 5, 10, 15, 20, 30, 45, 60, 120 or any 0-1440 minutes), whether to repeat every 5, 10, 15, 30 or 60 minutes while still down, and whether to say when it is back up (only if that rule's down alert went out). Messages say how long the host has been down. Rules are checked about every 15 seconds, what was sent is kept in the database so a restart never repeats or skips an alert, and delivery uses the same saved, retried outbox as the other channels. Send test checks a rule's channel. For phones, install the free ntfy app, subscribe to a topic with a hard-to-guess name and put its URL in the rule; DOWN alerts use high priority.

## Telegram alerts
1. In Telegram, talk to @BotFather, send /newbot, copy the token.
2. Open a chat with your new bot (or add it to a group) and send it any message.
3. Open https://api.telegram.org/bot<TOKEN>/getUpdates in a browser and read "chat":{"id": ...}. Group ids are negative.
4. Alerts > Telegram: paste token and chat id, Send test Telegram.
5. Tick Telegram on each host that should alert (or set it in the CSV). The daily report goes to Telegram too.

## Bulk import
Hosts > Import CSV: choose a file or paste. Columns, header optional: `name,address,group,interval,timeout,size,fails` (also accepted: ttl, fails_clear, alert_tray, alert_sound, alert_email, alert_telegram, enabled, check, port, url, insecure). Only address is required, a bare list of IPs works. Hosts that are already monitored (same address, check, port and URL) are skipped.

**TCP and HTTP(S) checks.** Each host has a Check: Ping (default), TCP port (connect to address:port within the timeout; RTT is the connect time) or HTTP(S) (GET the URL, up when the status is below 400, RTT is the time to the response headers; redirects are not followed). HTTPS certificates are verified unless you tick Ignore certificate errors on that host. Alarms, history and stats work the same for all checks. Hosts > Export list gives you the whole list back as CSV in the same format.

## Use
1. Add host, or Scan range (`192.168.1.1-254` or `10.0.0.0/24`) and press Add next to each device.
2. Click a host: Ping log, Statistics (graph, min/avg/max/std dev/jitter, 1h/6h/24h/7d), Alarm log.
3. Alerts: SMTP and Telegram. Settings: daily report hour, history retention, users (see Users and login).

Dark mode: the View > Dark button, remembered per browser. Light is the default.
Phones: below 800 px wide the toolbar scrolls sideways, the group/host tree becomes a drawer behind the Hosts button, the host column stays pinned while the table scrolls, and dialogs, tabs and buttons resize for touch.

Toolbar also has Export CSV (ping log of the selected host for the selected range).

Latency heatmap: in Ping statistics, the Heatmap button shows the last 7 or 30 days (rows) by hour of day (columns), coloured by average RTT; cells with lost packets are outlined red, blank cells have no data, hover shows day, hour, average and loss. API: `/api/heatmap?id=&days=7|30&tz=` (tz = browser offset in minutes, as JS `getTimezoneOffset()`).

Dashboard (Logs and statistics > Dashboard, `/dashboard`): Events (what went down and came back), Down now, and Disruptions: hosts ranked by lost pings (packet drops) for the last hour, 6 h, today, 7 or 30 days or one day, top 10/20/50/100 or any number up to 500, with sent, lost, loss %, outages, longest outage and last drop. Uptime tab: uptime % per host for 24 h, 7 d or 30 d (from the alarm log, counted from the host's first ping), with group averages, downtime and outages; sortable. The daily report shows the same uptime next to the reply rate. API: `/api/uptime?days=1|7|30[&grp=]`.

Right-click a host, a group, a log row or empty space for a context menu (edit, enable/disable, delete, continuous ping (opens a ping window on the PC you are using; other PCs need a one-time setup file from the menu), copy address, open in browser, enable/disable whole group, copy table, theme, and so on).

Keyboard: arrows move, Insert add, F2 edit, Delete, F5 refresh, 1 to 6 switch the bottom tabs (Activity, Alarm log, Ping log, Ping statistics, Scan, Report).

## Performance
On Windows it pings through the system ICMP API, no ping.exe processes: 100 hosts at 1 s interval is fine. The page polls one endpoint every 2 s and updates cells in place, so nothing flickers; a slow answer is never stacked with another request. Graphs are bucketed server-side, so 7 days is 600 points. History older than "Keep ping history" days is pruned.

## Email alarms and daily report
Settings > E-mail. Then "Send test mail": it saves first and shows the exact error if it fails. A mail error also shows in red in the status bar.

| Provider | Server | Port | User | Password |
|---|---|---|---|---|
| Gmail / Google Workspace | smtp.gmail.com | 587 | your address | an App Password (Google Account > Security > 2-Step Verification > App passwords), not your normal password |
| Microsoft 365 / Outlook | smtp.office365.com | 587 | your address | your password, or an app password if MFA is on; the admin may need to enable "Authenticated SMTP" for the mailbox |
| Company mail server (Exchange relay, Postfix) | ask IT for the relay host | 25 or 587 | often blank (IP allow-listed) | blank |

Port 465 uses SSL, anything else uses STARTTLS when the server offers it. "To" accepts several addresses separated by commas. Alarm emails go out per host only if "E-mail" is ticked on that host. The daily report goes to the same list at the hour set in Settings.

## Feature map (Ping Assist Pro -> Blitzkrieg)
| Ping Assist Pro | Blitzkrieg |
|---|---|
| Ribbon: Start/Stop, Hosts, Logs, Notifications, Service | Same groups in the top bar |
| Group tree with checkboxes | Left tree, checkbox enables/disables a host, groups collapse |
| Grid: Host, Ping Response bar, Min/Avg/Max, Lost %, Duration | Same columns, plus Address, 40-ping history strip, Sent, Lost, Interval, Timeout, TTL, Down since, Alerts |
| Per-host ping options: packet size, TTL, timeout, interval, attempts before alarm ON / OFF | Host dialog |
| Alarm notifications: sound, tray, e-mail (LAN broadcast) | Popup (browser + desktop notification), sound, e-mail. Global Sound/Popup toggles in the bar. LAN broadcast not implemented (msg.exe is gone on modern Windows) |
| Scanner: IP range, timeout, skip hosts already in list | Scanner tab |
| Alarm log, Ping log, Ping statistics, Event log (Activity) | Bottom tabs; date picker shows a single day, or 1h/6h/24h/7d |
| Ping statistics chart per hour (min/avg/max/lost) | RTT graph with min/max band plus hourly table |
| Print / print preview | Print button (browser print, bottom pane only) |
| Scheduled e-mail status report | Daily report at a set hour, Report tab shows it |
| Windows service, remote monitor, users/passwords | Starts with Windows via a Startup shortcut, lives in the tray; UI is a web page reachable from any PC; admin/viewer accounts gate edits |
| Export | Export CSV of the selected host's ping log for the selected range |

## Files
- `Blitzkrieg.exe` the app (built from `launcher.py` + `server.py` + `index.html` by `build.bat`), `install-startup.bat` / `uninstall-startup.bat`
- `server.py` backend and ping loop, `index.html` UI, `launcher.py` tray + window, `logo.png` (badge), `logo-64.png` (tray icon), `logo-full.png` (badge + wordmark), `favicon.ico`, `start.bat` / `start.sh` run from source
- `blitzkrieg.db` created on first run: hosts, pings, alarms, settings. Back this up.
- `test_server.py` self-check: `python test_server.py` prints ALL OK

## Terms and credits
Created by Sameer Alhindi & Mohammad Wahaj. Copyright (c) 2026 Sameer Alhindi. Released under the [MIT License](LICENSE).

Terms and Conditions: open `/terms` on any Blitzkrieg (linked from the sign-in page, the dashboard footer and Service > About). In short: provided as is, without warranty; only for networks and devices you are authorized to monitor; your data stays on the PC running it except the e-mail and Telegram alerts you configure.
