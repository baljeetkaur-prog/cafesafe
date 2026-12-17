# CafeSafe (self-hosted)

Staff log in with their name and a 4-6 digit PIN. Admins also see the Inspection pack, Excel export, delete buttons and Staff logins.

## Run it
1. Install Node 18+ (nodejs.org).
2. In this folder: `npm install` then `npm start` (the Owner PIN is then 124578, or set your own with `ADMIN_PIN=your-pin npm start`) (Windows PowerShell: `$env:ADMIN_PIN="your-pin"; npm start`).
3. Open http://localhost:3000. Log in as "Owner", go to **Staff logins** and add your team.
4. On the same Wi-Fi, staff open `http://<this-computer's-IP>:3000` on their phones.

## Put it online
Any host that runs Node and has a persistent disk works (Render, Railway, Fly.io, a small VPS). Set `DATA_DIR` to the disk's mount path, `ADMIN_PIN` to your PIN, and use the platform's HTTPS address. Without a persistent disk the records are lost on every redeploy.

## Data and backups
Everything is in one file: `data/db.json` (or `$DATA_DIR/db.json`). Copy it regularly as your backup.
