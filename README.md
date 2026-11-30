# WireQire

A FastAPI web service for generating and managing WireGuard VPN peer configurations. Create, manage, and distribute WireGuard configs through a mobile-friendly web interface with QR codes and macOS .mobileconfig support.

![License](https://img.shields.io/badge/license-MIT-blue.svg)
![Python](https://img.shields.io/badge/python-3.8+-green.svg)

## Features

- **One-Click Peer Creation** - Generate new WireGuard peer configurations instantly
- **QR Code Generation** - Scan-ready QR codes for WireGuard mobile apps
- **Live Status Monitoring** - See which peers are currently connected
- **Data Transfer Stats** - Track upload/download for each peer
- **Enable/Disable Peers** - Toggle peer access without deleting
- **Mobile-Responsive UI** - Card-based design works great on phones
- **HTTPS Ready** - Nginx reverse proxy configuration included
- **Users and Roles** - Sign in on the page; admins add normal or admin users from the dashboard
- **Own Peers Only** - Normal users see and manage only the peers they created; admins see all
- **Brute-Force Protection** - 5 wrong passwords block the address for 60 minutes

## Screenshot

![WireQire Web Interface](scr.png)

## Requirements

- Ubuntu 20.04+ / Debian 11+ (or compatible Linux)
- Python 3.8+
- WireGuard installed and configured
- Root access (for WireGuard commands)
- Nginx (for HTTPS reverse proxy)

---

## Quick Installation

```bash
# 1. Extract the archive
unzip wireqire.zip
cd wireqire

# 2. Run setup script (as root)
sudo bash setup.sh
```

The setup script will:
1. Install dependencies (Python, WireGuard tools, qrencode, Nginx)
2. Create Python virtual environment
3. Auto-detect WireGuard configuration
4. Create the first admin user
5. Setup systemd service
6. Configure Nginx with SSL (Let's Encrypt)

---

## Manual Installation

### Step 1: Install System Dependencies

```bash
sudo apt update
sudo apt install -y python3 python3-pip python3-venv wireguard-tools qrencode nginx certbot python3-certbot-nginx
```

### Step 2: Setup Application

```bash
# Create installation directory
sudo mkdir -p /opt/wireqire
sudo cp -r ./* /opt/wireqire/
cd /opt/wireqire

# Create virtual environment
python3 -m venv venv
source venv/bin/activate

# Install Python dependencies
pip install -r requirements.txt
```

### Step 3: Configure WireGuard Server

If WireGuard is not yet configured:

```bash
# Generate server keys
sudo mkdir -p /etc/wireguard
wg genkey | sudo tee /etc/wireguard/privatekey | wg pubkey | sudo tee /etc/wireguard/publickey
sudo chmod 600 /etc/wireguard/privatekey

# Get your main network interface
ip route | grep default | awk '{print $5}'  # e.g., eth0

# Create server config
sudo nano /etc/wireguard/wg0.conf
```

Paste this (replace `eth0` with your interface and add your private key):

```ini
[Interface]
Address = 10.10.0.1/24
ListenPort = 51820
PrivateKey = YOUR_PRIVATE_KEY_HERE

PostUp = iptables -A FORWARD -i %i -j ACCEPT; iptables -t nat -A POSTROUTING -o eth0 -j MASQUERADE
PostDown = iptables -D FORWARD -i %i -j ACCEPT; iptables -t nat -D POSTROUTING -o eth0 -j MASQUERADE
```

Enable IP forwarding and start WireGuard:

```bash
echo "net.ipv4.ip_forward=1" | sudo tee -a /etc/sysctl.conf
sudo sysctl -p
sudo systemctl enable wg-quick@wg0
sudo systemctl start wg-quick@wg0
```

### Step 4: Configure Environment

```bash
cp .env.example .env
nano .env
```

**Required settings:**

```env
WG_SERVER_PUBLIC_KEY=your_wireguard_public_key
WG_SERVER_ENDPOINT=your.domain.com:51820
```

Get your public key:

```bash
sudo cat /etc/wireguard/publickey
```

### Step 5: Create the First Admin

```bash
cd /opt/wireqire
sudo venv/bin/python -m app.cli add-user admin --admin   # asks for the password
```

More users are added from the dashboard (see [User Management](#user-management)).

### Step 6: Setup Systemd Service

```bash
sudo cp wireqire.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable wireqire
sudo systemctl start wireqire
```

### Step 7: Configure Nginx (HTTPS)

WireQire signs users in itself, so nginx needs no password file.

```bash
# Create HTTP config first
sudo tee /etc/nginx/sites-available/wireqire << 'EOF'
server {
    listen 80;
    server_name your.domain.com;
    
    location / {
        proxy_pass http://127.0.0.1:6000;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
    }
}
EOF

# Enable site
sudo ln -sf /etc/nginx/sites-available/wireqire /etc/nginx/sites-enabled/

# Test and reload
sudo nginx -t && sudo systemctl reload nginx

# Setup SSL
sudo certbot --nginx -d your.domain.com
```

---

## User Management

Sign in on the page. There are two roles:

| Role | Can do |
|------|--------|
| **Admin** | Every peer (with its owner shown on the card), and the **Users** button next to **New**: add normal or admin users, make a user an admin or a normal user, set passwords, delete users |
| **Normal user** | Only the peers they created: add, view the QR code and config, enable/disable, delete |

Everyone can change their own password and sign out with the account button (their name) in the header.
Deleting a user also deletes their peers and removes them from WireGuard. The last admin can't be
demoted or deleted, and nobody can delete themselves. Peers from before user accounts have no owner:
only admins see them.

### Brute-force protection

After 5 wrong passwords from one address, sign-in from that address is blocked for 60 minutes, even
with the right password. A successful sign-in resets the count. Both numbers are in `.env`
(`LOGIN_MAX_ATTEMPTS`, `LOGIN_BLOCK_MINUTES`). Failed sign-ins and blocks are logged:

```bash
sudo journalctl -u wireqire | grep -E "Sign-in failed|Blocked"
```

### From the shell

Run from the install directory:

```bash
cd /opt/wireqire
sudo venv/bin/python -m app.cli list-users
sudo venv/bin/python -m app.cli add-user alice            # normal user; asks for the password
sudo venv/bin/python -m app.cli add-user bob --admin      # admin
sudo venv/bin/python -m app.cli passwd alice              # signs alice out everywhere
sudo venv/bin/python -m app.cli set-role alice admin      # or: user
sudo venv/bin/python -m app.cli del-user alice            # also deletes alice's peers
sudo venv/bin/python -m app.cli unblock                   # lift all sign-in blocks (or: unblock 203.0.113.7)
```

---

## Configuration Reference

| Variable | Description | Default |
|----------|-------------|---------|
| `WG_INTERFACE` | WireGuard interface name | `wg0` |
| `WG_SERVER_PUBLIC_KEY` | Server's public key | **Required** |
| `WG_SERVER_ENDPOINT` | Server hostname:port | **Required** |
| `WG_DNS` | DNS servers for clients | `1.1.1.1, 1.0.0.1` |
| `WG_ALLOWED_IPS` | Routed IPs for clients | `0.0.0.0/0, ::/0` |
| `WG_SUBNET` | First 3 octets of client range | `10.10.0` |
| `WG_START_IP` | Starting client IP (.X) | `10` |
| `DATABASE_URL` | SQLite database path | `sqlite:///./wireguard_peers.db` |
| `APP_PORT` | API listen port | `6000` |
| `SESSION_DAYS` | How long a sign-in lasts | `7` |
| `LOGIN_MAX_ATTEMPTS` | Wrong passwords before an address is blocked | `5` |
| `LOGIN_BLOCK_MINUTES` | How long the block lasts | `60` |

---

## API Endpoints

| Method | Endpoint | Description |
|--------|----------|-------------|
| `GET` | `/` | Web UI (the sign-in modal when signed out) |
| `POST` | `/api/login` | Sign in: `{"username", "password"}`, sets the session cookie |
| `POST` | `/api/logout` | Sign out |
| `GET` | `/api/me` | The signed-in user |
| `POST` | `/api/me/password` | Change own password: `{"current_password", "new_password"}` |
| `GET` | `/api/users` | List users (admins) |
| `POST` | `/api/users` | Add a user: `{"username", "password", "role": "user" or "admin"}` (admins) |
| `PATCH` | `/api/users/{id}` | Change `role` and/or `password` (admins) |
| `DELETE` | `/api/users/{id}` | Delete a user and their peers (admins) |
| `GET` | `/api/peers` | List peers with stats (admins: all; users: own) |
| `POST` | `/api/peers` | Create new peer |
| `GET` | `/api/peers/{id}` | Get peer details + QR code |
| `DELETE` | `/api/peers/{id}` | Delete peer |
| `POST` | `/api/peers/{id}/toggle` | Enable/disable peer |
| `GET` | `/api/stats` | Live connection stats |
| `GET` | `/health` | Health check (no sign-in needed) |

Everything except `/`, `/api/login` and `/health` needs a signed-in session.

---

## Service Commands

```bash
# Start service
sudo systemctl start wireqire

# Stop service
sudo systemctl stop wireqire

# Restart service
sudo systemctl restart wireqire

# View status
sudo systemctl status wireqire

# View logs
sudo journalctl -u wireqire -f

# View last 50 log lines
sudo journalctl -u wireqire -n 50 --no-pager
```

---

## Troubleshooting

### Locked Out

If an address is blocked after wrong passwords, wait 60 minutes or lift the block:

```bash
cd /opt/wireqire && sudo venv/bin/python -m app.cli unblock
```

Forgotten admin password: `sudo venv/bin/python -m app.cli passwd admin`.

### Database Upgrades

New columns and tables are added automatically when the service starts.

### Peers Not Connecting

```bash
# Check WireGuard status
sudo wg show

# Check if peer was added
sudo wg show wg0 peers

# Check firewall
sudo ufw status
sudo ufw allow 51820/udp
```

### Service Won't Start

```bash
# Check logs
sudo journalctl -u wireqire -n 50

# Common issues:
# - Missing WG_SERVER_PUBLIC_KEY in .env
# - WireGuard not running
# - Port 6000 already in use
```

### Online Status Not Updating

- WireGuard shows a peer as "online" if the last handshake was within ~2 minutes
- When a peer disconnects, it takes up to 2 minutes for status to change
- Use the refresh button or wait for auto-refresh (every 15 seconds)

---

## Firewall Setup

```bash
sudo ufw allow 51820/udp  # WireGuard
sudo ufw allow 443/tcp    # HTTPS
sudo ufw allow 80/tcp     # HTTP (for Let's Encrypt)
sudo ufw enable
```

---

## Security Notes

1. **Always use HTTPS** - QR codes contain private keys!
2. **Use strong passwords** - Wrong guesses are blocked after 5 tries, but only per address
3. **Limit access** - Consider IP whitelisting in Nginx
4. **Regular backups** - Backup the SQLite database
5. **Keep updated** - Update system packages regularly

---

## License

MIT License - feel free to use and modify.

---

## Files Structure

```
wireqire/
├── app/
│   ├── __init__.py
│   ├── main.py              # FastAPI application
│   ├── cli.py               # User administration from the shell
│   ├── templates/
│   │   └── index.html       # Web UI template
│   └── static/
├── nginx/
│   └── wireqire.conf
├── requirements.txt
├── setup.sh                 # Automated setup script
├── setup-wireguard-server.sh # WireGuard server setup
├── wireqire.service
├── .env.example
└── README.md
```
