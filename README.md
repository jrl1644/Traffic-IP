# Traffic-IP

**Version 26.12.25-44** (versions are `YY.MM.DD-revision` and shown at the bottom of the page next to the author name; earlier releases used `MM.DD.YY-revision`)

Tracks IP-based devices at street intersections: searchable inventory, address pools with automatic IP assignment, a managed Device list, user accounts with roles, and live updates between everyone using it.

This version runs on its own server: no claude.ai account is needed. It has **no external dependencies**: only Node.js, and the data is kept in a single file on a Docker volume.

---

## Quick start

You need Docker (Docker Desktop on Windows/Mac, or Docker Engine on Linux).

The included `docker-compose.yml` builds the app **directly from this GitHub repo**, so on a server you only need that one file:

```bash
mkdir traffic-ip && cd traffic-ip
curl -O https://raw.githubusercontent.com/jrl1644/Traffic-IP/main/docker-compose.yml
docker compose up -d --build
```

(Or clone the whole repo and run `docker compose up -d --build` in it. It still builds from GitHub.)

Open **http://localhost:8187** (or `http://<server-ip>:8187` from another computer).

The first time, you'll be asked to **create the owner account**. The owner is always an Admin and can't be deleted or disabled.

Stop it with `docker compose down`. Your data stays in the `traffic-ip-data` volume.

### Without Compose

```bash
docker build -t traffic-ip .
docker run -d --name traffic-ip -p 8187:8187 \
  -v traffic-ip-data:/data --restart unless-stopped traffic-ip
```

### Without Docker

Node.js 22.5 or newer (it has SQLite built in): `node --disable-warning=ExperimentalWarning server.js` (data goes to `./data`).

---

## Settings (environment variables)

| Variable | Default | What it does |
|---|---|---|
| `PORT` | `8187` | Port inside the container. |
| `DATA_DIR` | `/data` | Where the database and backups are kept. |
| `ADMIN_USERNAME` / `ADMIN_PASSWORD` | — | Create the owner account at first start instead of in the browser. Only used when no accounts exist yet; remove them afterwards. |
| `ADMIN_NAME` | `Administrator` | Display name for that owner account. |
| `TRUST_PROXY` | `false` | Set to `true` only when the app is behind your own reverse proxy, so sign-in limits use each person's real address instead of the proxy's (taken from the last `X-Forwarded-For` entry, the one your proxy adds). Leave it off otherwise. |
| `COOKIE_SECURE` | `auto` | `auto` marks the sign-in cookie Secure on HTTPS visits (including through a reverse proxy that sends `X-Forwarded-Proto: https`) and not on plain-HTTP visits on your own network. `true` forces Secure, which breaks sign-in over plain HTTP; `false` never sets it. |
| `SESSION_DAYS` | `14` | How long a sign-in lasts. |
| `PING_CONCURRENCY` | `16` | How many devices the Ping check pings at the same time. |
| `CHANGELOG_DAYS` | `365` | How many days Admin → Logs keeps entries. |
| `MAX_UPLOAD_MB` | `50` | Largest photo or file that can be attached to an intersection. |
| `TZ` | — | Time zone for log timestamps. |

---

## Phones and desktop

The app detects the device it runs on. iPhones and other phones (and any window narrower than about 760px) get a touch layout: larger buttons, intersection cards with their actions underneath, and forms as full-screen sheets with the buttons always in reach. Desktops keep the full layout.

## Accounts, roles and privileges

New accounts get a temporary password from an admin. The first time someone signs in with it, they must choose their own password before they can use the app. The same happens after an admin resets someone's password.

Open **⚙ → Admin** (Admins only). Everything that used to be a header button — Admin, Account, Device list, Address pools, + Add intersection and Theme — is in the **⚙ gear menu** at the top right.

- **Accounts & roles:** create accounts with a temporary password, set each person's role, reset passwords, and disable or delete accounts. Disabling or deleting someone signs them out straight away.
- **Role privileges:** tick what **Technicians** and **Viewers** may do (add/edit/remove devices and intersections, manage the Device list and address pools). Admins can always do everything.
- **Settings → Backup & Restore:** download all data as one `.json` file, or restore a backup (replaces all data; type RESTORE to confirm). **Reset database** gives a clean start: it deletes all intersections, devices, address pools and the Device list, and clears the custom icon and settings (type RESET to confirm). Accounts and role privileges are kept. A copy of the deleted data is saved in `/data/backups/before-reset-….json`. User accounts and passwords aren't included and aren't changed. Before a restore, the server saves a copy of the replaced data in `/data/backups/before-restore-….json`. Backups from the claude.ai version of the app can be restored here too.
- **Settings → Customization:** until a custom icon is uploaded, the app's default icon is shown in the header, on the sign-in screen and on printouts. Upload your organization's logo or a photo (PNG, JPG, SVG or WebP). It's resized and cropped automatically to fill the top-left corner of the header, shown on the sign-in screen, and used as the app's icon for browser tabs, bookmarks and iPhone/Android **Add to Home Screen** (a built-in Traffic-IP icon is used until you upload one). **Banner color** sets the color of the bar across the top (and the sign-in screen): pick a preset or any color; text switches to dark on light colors.

Everyone can use **⚙ → Account** to change their own password or sign out.

**Roles are enforced by the server.** Someone without permission can't make a change even by bypassing the screens. The server also refuses duplicate IP addresses (devices may share an IP, on separate ports, only at one cellular intersection), even when two people save at the same moment.

---

## Ping check

**Admin → Settings → Ping check** turns on reachability checks. The server pings every device's IP at the interval you choose, and each intersection bar shows a circle:

- 🟢 **Green:** all devices replied
- 🟡 **Yellow:** some didn't reply (hover to see which)
- 🔴 **Red:** none replied
- ⚪ **Grey:** the check is off, or the intersection has no devices

Results update live for everyone and aren't stored. **Check now** runs a check straight away.

The pings come from the server, so devices must be reachable from wherever the container runs. The image includes `ping`, and Docker normally allows it without extra permissions. If Settings says the server **isn't allowed to send pings**, either:

- add this to the service in `docker-compose.yml`:
  ```yaml
      sysctls:
        net.ipv4.ping_group_range: "0 2147483647"
  ```
- or, with Docker older than 20.10, add `cap_add: [NET_RAW]` and `user: root`.

Optional settings: `PING_CONCURRENCY` (default `16`) is how many devices are pinged at once.

While the ping check is on and intersections are listed (after a search, or Show all), a legend above the list explains the circles and shows how many intersections are in each state (all reply, some don't, none reply) and when the last check ran. Click **Some don't** or **None reply** to list just the devices that aren't answering, already opened; click it again (or **Show everything**) to go back.
Each device in an opened intersection has its own circle left of its name (green answers, red doesn't, grey nothing to check); hover it for the reply time.

## Data and backups

- Everything lives in a SQLite database, `/data/traffic-ip.sqlite` (in the `traffic-ip-data` volume). Each change is saved the moment it's made; a crash or power cut can't leave it half-written.
- Device IPs are indexed, so the duplicate-IP check stays instant even with hundreds of thousands of devices.
- **Upgrading from an older version** (which used `/data/db.json`): on first start the old file is imported automatically, including accounts and sign-ins, and kept as `/data/db.json.imported`.
- Photos and files attached to intersections are kept in `/data/files` (same volume). The downloadable backup lists them but doesn't contain the files themselves — keep a copy of the volume, or of `/data/files`, too.
- Each time the server starts, it saves a copy of the database to `/data/backups/` and keeps the last 20 copies.
- Admins can download or restore a full backup from **Admin → Settings → Backup & Restore**. Before a restore or a reset, the current data is saved to `/data/backups/before-restore-….json` or `before-reset-….json`.

Copy the backups off the server (keep at least one copy somewhere other than this machine):

```bash
docker cp traffic-ip:/data/backups ./traffic-ip-backups
```

Put a server copy back: stop the container, replace `/data/traffic-ip.sqlite` with the copy, and start it again.

```bash
docker compose down
docker run --rm -v traffic-ip_traffic-ip-data:/data -v "$PWD":/in alpine \
  sh -c 'rm -f /data/traffic-ip.sqlite-wal /data/traffic-ip.sqlite-shm && cp /in/db-YYYY-MM-DD....sqlite /data/traffic-ip.sqlite'
docker compose up -d
```

(The volume name may differ. `docker volume ls` shows it.)

## Logs

**Admin → Logs** lists every sign-in (successful and failed, with the address and browser, e.g. "Safari on iPhone") and sign-out, and every change: devices, intersections, address pools, the Device list, settings, restores and accounts (created, role changed, disabled, password reset, deleted). Each entry shows who made it, when, and what changed (for example *IP: 10.20.0.4 → 10.20.0.9*); open an entry to see the full before and after. Search by device, IP, street or username, or show only changes or only sign-ins. Entries are kept for `CHANGELOG_DAYS` days (default 365). Only admins can see it. Uploaded icons aren't copied into the log.

---

## Security

- Passwords are stored as salted scrypt hashes. Sign-in tokens are random, kept in an HttpOnly cookie, and stored in the database only as hashes.
- Wrong-password attempts are limited every 10 minutes: 10 per username from one address, 50 per address, and 50 per username from all addresses. Sign-in takes the same time whether or not a username exists.
- Live updates stop as soon as a sign-in ends: signing out, an expired session, a password reset, or a disabled or deleted account.
- Each Docker build applies the latest Alpine security updates. Rebuild regularly (`docker compose build --pull --no-cache && docker compose up -d`) to pick up Node.js and Alpine security fixes.
- Every change and every sign-in (including failed attempts) is recorded in Admin → Logs.
- Roles are checked by the server on every change, duplicate IPs are refused by the server (except devices on separate ports at one cellular intersection), and requests that don't come from the app itself are rejected.
- Pages are sent with a strict Content-Security-Policy and other protective headers.
- **First start:** whoever opens the app first creates the owner account. Do that (or set `ADMIN_USERNAME`/`ADMIN_PASSWORD`) **before** making the app reachable by others.
- Use HTTPS through a reverse proxy for anything beyond your local network. With the default `COOKIE_SECURE=auto`, the sign-in cookie is marked Secure on those HTTPS visits.

## Using it over the internet / HTTPS

The container serves plain HTTP. For access beyond your local network, put it behind a reverse proxy that adds HTTPS (Caddy, nginx, Traefik, or your existing one) and set `TRUST_PROXY=true`. Leave `COOKIE_SECURE` at `auto`: the sign-in cookie is marked Secure on HTTPS visits, while plain-HTTP visits on your own network keep working. The proxy must send `X-Forwarded-Proto` (Caddy, Traefik and Nginx Proxy Manager do this already; with plain nginx add `proxy_set_header X-Forwarded-Proto $scheme;` and `proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;`).

Example with Caddy (automatic certificates):

```
inventory.example.com {
    reverse_proxy localhost:8187
}
```

Live updates use Server-Sent Events on `/api/events`. If your proxy buffers responses, turn buffering off for that path (nginx: `proxy_buffering off;`).

---

## Updating

```bash
docker compose up -d --build
```

This rebuilds from the latest `main` on GitHub. Your data in the volume is kept.

To run **local changes** instead (e.g. you edited the files), build from the folder: `docker build -t traffic-ip:latest . && docker compose up -d`, or change `context:` in `docker-compose.yml` to `.`.

To pin a specific version, change `#main` in `docker-compose.yml` to a tag or commit, e.g. `#ff3e500`.

## Notes

- **Search first:** the list stays empty until you search. The one **Search** box finds intersections by street (either order, any spelling — "i5 at sr14") and also searches everything else: IP address, device, type, MAC, Intersection ID, ATMS Station ID, notes and custom fields (matching devices are listed under their intersection); a start panel shows how many intersections and devices there are, with **Show all intersections** if you want the full list. Intersections you add or change are listed under it for the rest of the session.
- **Photos & files:** every intersection bar has a **📎 Files** button (with a count) that shows its photos — tap one for a full-screen viewer — and its documents and other files, which open or download. Anyone who can add devices or edit intersections can upload (drag and drop, choose files, or take a photo on a phone); admins and the uploader can delete. Files are stored in `/data/files`; the size limit is `MAX_UPLOAD_MB` (default 50).
- **Intersection layout diagrams:** **🚦 Layout** on an intersection opens a step-by-step wizard: legs (any number, any direction), north and the cabinet (tap a corner, then drag it to the exact spot), approach and exit lanes, NEMA signal phases (filled in from the main street), and detector channels per lane (stop bar in blue, advance in red). The drawing is kept with the intersection, can be printed (also as part of an intersection printout), and is saved as a picture in Files labeled as a detector layout, so it's on phones with offline access. With GPS set, **Fill from OpenStreetMap** looks up the road directions and, where mapped, the lanes from OpenStreetMap's public Overpass service (this sends the intersection's coordinates to overpass-api.de); **Satellite view** opens Google Maps to check.
- **Copy layouts:** in the layout window, **⧉ Copy** → **Copy from…** loads another intersection's layout (everything, including detector channels) to adjust and save, and **Copy to…** saves this layout to the intersections you tick. Street names are never copied: each leg gets the matching street of the intersection it's copied to (a shared street keeps its name; a leg that can't be matched is left unnamed).
- **Notifications (ready for later):** the installed app asks once — on the first tap after opening it from the home screen — whether Traffic-IP may send notifications, and signs the device up if allowed. Nothing is sent yet; this is so future alerts work without reinstalling. **⚙ → Account → Notifications on this device** turns them off/on per device and sends a test. Web Push is built in (no extra packages); the server makes its own keys on first use and keeps them in the database. Optional `PUSH_CONTACT` sets the contact URL or `mailto:` sent to push services.
- **First run on a phone:** after the first sign-in (and the look picker), a one-time screen suggests installing the app and lists why — opens like an app, Face ID unlock for offline access, works without cell service, notifications — with the install steps. **Got it** dismisses it for good on that device.
- **Pull down to refresh:** in the installed app, pull down from the top and let go when the circle turns blue to reload. (Browsers keep their own pull-to-refresh.)
- **Install app:** on a phone or tablet, the **Install** button in the banner (also ⚙ → **📲 Install app**) installs Traffic-IP (Android) or shows the Add to Home Screen steps (iPhone/iPad). It is hidden on desktop and once the app is installed.
- **Last synced:** the bottom of the page shows when the app last heard from the server, and whether that worked. While connected it updates about every 25 seconds (a heartbeat), and after each load, save or live update. If the connection drops or the server fails, it turns red and says when the last successful sync was; Traffic-IP keeps retrying and turns green again once it's back.
- **Device ports:** type an IP with a port, like `10.20.0.15:8080`, when the device doesn't use the default port 80. The port shows after the IP (and is copied, searched and printed with it). With no port the default 80 is used and only the IP shows; if you type `:80`, it's kept and shown. Tick **Port** under Columns to show ports in a column of their own.
- **Cellular intersections:** tick **Cellular connection** when adding or editing an intersection whose devices share one IP (a cellular modem), each on its own port. The bar shows a 📶 Cellular badge. Adding a device there fills in the site's IP with the next free port. Sharing an IP is allowed only between devices at the same cellular intersection — anywhere else each device needs its own IP (the server enforces this too). Address pools and the ping check use the IP alone; a shared IP counts once in a pool, and cellular devices aren't flagged as outside their pool. Imports can mark intersections with a **Cellular** column (yes/no).
- **Import from Excel:** **Admin → Settings → Import** reads an Excel workbook (.xlsx) or CSV file — one device per row — matches its columns to the app's fields (guessed from the headings), shows a preview with any rows that will be skipped and why, then adds the devices and any new intersections. A device whose IP and port are already in the app is skipped (or, if you choose, updates the existing device); rows without an IP get the next free IP from their pool. An IP can include a port (`10.20.0.15:8080`), or put it in a **Device port** column. **Download a template** gives a ready-made sheet.
- **Custom device fields:** admins open **Add device** (or Edit) and click **⚙ Custom fields…** to add extra fields (text, number, date or dropdown, optionally required) to the Add/Edit device form. Each one can be shown as a column, printed and searched.
- **Help:** **⚙ → Help** has short topics for technicians: photos, offline access, map locations, naming and fixes. It also opens without a connection. The text is in `app-source.html` (`#helpScrim`).
- **Dark mode:** **⚙ → Theme** switches between Light and Dark. Until someone picks, the app starts in whichever the phone or computer uses. The first time someone signs in on a device, they're asked which they prefer. The choice is remembered on each device.
- **Print:** click **Print** on an intersection bar for a clean page with your icon and the intersection as its heading. Tick which intersection details and device columns to print; your choices are remembered.
- Street-sign fonts load from Google Fonts when the browser is online. Without internet access the app works the same, using the system font.
- **📍 Map** and **Pick on map** open Google Maps in the browser, which needs internet access.
- **Offline access (optional, per device):** **⚙ → Account → Offline access → Turn on**. The app then asks for Face ID each time it opens (and after 15 minutes in the background), and opens without a connection, view only.
  - Kept on the device, encrypted: the inventory and files labeled **Detector layout**. Other photos and files are not kept. A file whose name contains "detector-layout" gets the label when uploaded; anyone who can edit intersections can set or remove it in **📎 Files**.
  - **📷 Take photo** opens a camera inside the app (needs HTTPS and camera permission; otherwise the phone's own camera is used) and collects several photos before saving: take more, remove any, then **Save**. With offline access on, unsaved ones survive closing the app.
  - On iPhone, save the passkey in **Passwords**: one saved in Chrome can't be used without a connection, so the app refuses it.
  - iPhones don't let a web app upload in the background, so waiting photos go up when the app is next opened. **Account → Show waiting photos on the app icon** adds a count as a reminder.
  - Photos can be added offline. They wait on the device, encrypted, and upload when the app is open and connected. If the intersection was renamed or removed meanwhile, the app asks where the photo goes.
  - The key comes from a passkey (WebAuthn PRF) and is never stored. The phone, not the app, decides how to unlock: Face ID where it's set up, with the phone's passcode as its fallback. A web app can't require one method. Devices without PRF support can't turn it on. It needs HTTPS.
  - Signing out removes everything. Disabling an account or ending its session removes the saved copy the next time that device connects, not before.
- `build.py` regenerates `public/index.html` from the app source if you change it.
