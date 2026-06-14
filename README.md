# REN Gateway

Professional VLESS over WebSocket tunnel with modern admin panel.

## Features

- VLESS over WebSocket (TLS 443)
- Auto-detect domain for configs
- Professional dark panel (3x-ui style)
- Language switcher (EN/FA)
- QR code for configs
- Traffic limits per link
- Traffic charts

## Deploy to Render

1. Fork this repository
2. Go to [render.com](https://render.com) → New → Web Service
3. Connect your GitHub repo
4. Set build command: `pip install -r requirements.txt`
5. Set start command: `python main.py`
6. Add env var: `ADMIN_PASSWORD` = your password
7. Deploy

## Environment Variables

| Variable | Default | Description |
|----------|---------|-------------|
| `PORT` | 8000 | Server port |
| `ADMIN_PASSWORD` | admin | Panel password |
| `SECRET_KEY` | random | Session security |

## Usage

1. Login at your Render URL
2. Default link is auto-created
3. Copy link or scan QR code
4. Import to v2rayNG / NekoBox / Streisand

## Panel Pages

- Dashboard: Stats and default config
- Inbounds: Manage links
- Traffic: Charts and stats
- Security: Change password
- Errors: Error logs
- Settings: System info
