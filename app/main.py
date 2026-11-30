"""
WireQire - WireGuard VPN Manager
Generates and manages WireGuard VPN access QR codes
"""

import os
import subprocess
import secrets
import hashlib
import hmac
import io
import base64
import math
import re
import uuid
import plistlib
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Optional, Dict
from urllib.parse import urlparse

from fastapi import FastAPI, HTTPException, Depends, Request, Form
from fastapi.responses import HTMLResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from sqlalchemy import create_engine, Column, Integer, String, DateTime, Text, BigInteger
from sqlalchemy.ext.declarative import declarative_base
from sqlalchemy.orm import sessionmaker, Session
import qrcode
from pydantic import BaseModel


# Configuration
class Config:
    WG_INTERFACE = os.getenv("WG_INTERFACE", "wg0")
    WG_SERVER_PUBLIC_KEY = os.getenv("WG_SERVER_PUBLIC_KEY", "")
    WG_SERVER_ENDPOINT = os.getenv("WG_SERVER_ENDPOINT", "vpn.example.com:51820")
    WG_DNS = os.getenv("WG_DNS", "1.1.1.1, 1.0.0.1")
    WG_ALLOWED_IPS = os.getenv("WG_ALLOWED_IPS", "0.0.0.0/0, ::/0")
    WG_SUBNET = os.getenv("WG_SUBNET", "10.10.0")
    WG_START_IP = int(os.getenv("WG_START_IP", "10"))
    DATABASE_URL = os.getenv("DATABASE_URL", "sqlite:///./wireguard_peers.db")
    APP_HOST = os.getenv("APP_HOST", "127.0.0.1")
    APP_PORT = int(os.getenv("APP_PORT", "6000"))
    # Sign-in
    SESSION_DAYS = int(os.getenv("SESSION_DAYS", "7"))
    LOGIN_MAX_ATTEMPTS = int(os.getenv("LOGIN_MAX_ATTEMPTS", "5"))
    LOGIN_BLOCK_MINUTES = int(os.getenv("LOGIN_BLOCK_MINUTES", "60"))

config = Config()

# Database setup
engine = create_engine(config.DATABASE_URL, connect_args={"check_same_thread": False})
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()


class Peer(Base):
    __tablename__ = "peers"
    
    id = Column(Integer, primary_key=True, index=True)
    name = Column(String(100), nullable=True)
    public_key = Column(String(64), unique=True, index=True)
    private_key = Column(String(64))
    preshared_key = Column(String(64), nullable=True)
    ip_address = Column(String(20), unique=True)
    created_at = Column(DateTime, default=datetime.utcnow)
    last_used = Column(DateTime, nullable=True)
    usage_count = Column(Integer, default=0)
    is_active = Column(Integer, default=1)
    config_text = Column(Text)
    # Stats tracking
    total_rx = Column(BigInteger, default=0)  # Total received bytes
    total_tx = Column(BigInteger, default=0)  # Total sent bytes
    last_handshake = Column(DateTime, nullable=True)
    # The user who created the peer (NULL for peers from before user accounts: admins only)
    owner_id = Column(Integer, nullable=True, index=True)


class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    username = Column(String(64), unique=True, index=True, nullable=False)
    password_hash = Column(String(255), nullable=False)
    role = Column(String(16), nullable=False, default="user")  # "admin" or "user"
    created_at = Column(DateTime, default=datetime.utcnow)


class LoginSession(Base):
    __tablename__ = "sessions"

    token_hash = Column(String(64), primary_key=True)  # sha256 of the cookie value
    user_id = Column(Integer, index=True, nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow)
    expires_at = Column(DateTime, nullable=False)


class LoginFailure(Base):
    __tablename__ = "login_failures"

    ip = Column(String(64), primary_key=True)
    count = Column(Integer, default=0)
    first_failed_at = Column(DateTime, nullable=True)
    blocked_until = Column(DateTime, nullable=True)


Base.metadata.create_all(bind=engine)


def migrate_db():
    """Add columns that create_all() does not add to an existing SQLite table."""
    if not config.DATABASE_URL.startswith("sqlite"):
        return
    with engine.begin() as conn:
        cols = {row[1] for row in conn.exec_driver_sql("PRAGMA table_info(peers)")}
        for name, ddl in (
            ("total_rx", "BIGINT DEFAULT 0"),
            ("total_tx", "BIGINT DEFAULT 0"),
            ("last_handshake", "DATETIME"),
            ("owner_id", "INTEGER"),
        ):
            if name not in cols:
                conn.exec_driver_sql(f"ALTER TABLE peers ADD COLUMN {name} {ddl}")


migrate_db()


# FastAPI app (no /docs, /redoc or /openapi.json: they would be public)
app = FastAPI(title="WireQire", version="1.2.0", docs_url=None, redoc_url=None, openapi_url=None)

templates_dir = Path(__file__).parent / "templates"
templates_dir.mkdir(exist_ok=True)
templates = Jinja2Templates(directory=str(templates_dir))

static_dir = Path(__file__).parent / "static"
static_dir.mkdir(exist_ok=True)
app.mount("/static", StaticFiles(directory=str(static_dir)), name="static")


@app.middleware("http")
async def refuse_cross_origin_writes(request: Request, call_next):
    """The session cookie is SameSite=Lax; also refuse writes whose Origin is another site."""
    if request.method not in ("GET", "HEAD", "OPTIONS"):
        origin = request.headers.get("origin")
        host = urlparse("//" + request.headers.get("host", "")).hostname
        if origin and urlparse(origin).hostname != host:
            return JSONResponse({"detail": "Cross-site request refused"}, status_code=403)
    return await call_next(request)


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def utcnow() -> datetime:
    """Naive UTC, as stored in the database."""
    return datetime.now(timezone.utc).replace(tzinfo=None)


# Users and sign-in
SESSION_COOKIE = "wireqire_session"
ROLES = ("admin", "user")
USERNAME_RE = re.compile(r"^[a-z0-9][a-z0-9._@-]{0,63}$")
MIN_PASSWORD_LENGTH = 8


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    n, r, p = 2 ** 14, 8, 1
    key = hashlib.scrypt(password.encode(), salt=salt, n=n, r=r, p=p, dklen=32)
    return f"scrypt${n}${r}${p}${base64.b64encode(salt).decode()}${base64.b64encode(key).decode()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        algo, n, r, p, salt, key = stored.split("$")
        if algo != "scrypt":
            return False
        key = base64.b64decode(key)
        calc = hashlib.scrypt(password.encode(), salt=base64.b64decode(salt),
                              n=int(n), r=int(r), p=int(p), dklen=len(key))
        return hmac.compare_digest(calc, key)
    except Exception:
        return False


# Checked against when the username does not exist, so both cases take the same time
_DUMMY_HASH = hash_password(secrets.token_hex(16))


def normalize_username(username: str) -> str:
    return (username or "").strip().lower()


def validate_username(username: str) -> str:
    username = normalize_username(username)
    if not USERNAME_RE.match(username):
        raise ValueError("Username: 1-64 characters, letters, digits and . _ @ - (starting with a letter or digit)")
    return username


def validate_password(password: str) -> str:
    if len(password or "") < MIN_PASSWORD_LENGTH:
        raise ValueError(f"Password must be at least {MIN_PASSWORD_LENGTH} characters")
    if len(password) > 256:
        raise ValueError("Password is too long")
    return password


def validate_role(role: str) -> str:
    if role not in ROLES:
        raise ValueError("Role must be 'admin' or 'user'")
    return role


def admin_count(db: Session) -> int:
    return db.query(User).filter(User.role == "admin").count()


def create_user(db: Session, username: str, password: str, role: str = "user") -> User:
    username = validate_username(username)
    validate_password(password)
    validate_role(role)
    if db.query(User).filter(User.username == username).first():
        raise ValueError(f"User '{username}' already exists")
    user = User(username=username, password_hash=hash_password(password), role=role)
    db.add(user)
    db.commit()
    db.refresh(user)
    return user


def end_sessions(db: Session, user_id: int, keep_token_hash: Optional[str] = None):
    q = db.query(LoginSession).filter(LoginSession.user_id == user_id)
    if keep_token_hash:
        q = q.filter(LoginSession.token_hash != keep_token_hash)
    q.delete(synchronize_session=False)


def set_password(db: Session, user: User, password: str, keep_token_hash: Optional[str] = None):
    validate_password(password)
    user.password_hash = hash_password(password)
    end_sessions(db, user.id, keep_token_hash)  # sign out everywhere else
    db.commit()


def delete_user(db: Session, user: User) -> int:
    """Delete a user, their sessions and their peers. Returns the number of peers removed."""
    peers = db.query(Peer).filter(Peer.owner_id == user.id).all()
    for peer in peers:
        remove_peer_from_wireguard(peer.public_key)
        db.delete(peer)
    end_sessions(db, user.id)
    db.delete(user)
    db.commit()
    return len(peers)


def token_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def client_ip(request: Request) -> str:
    # uvicorn's proxy-headers handling takes the address nginx saw from X-Forwarded-For
    return request.client.host if request.client else "unknown"


def get_current_user(request: Request, db: Session = Depends(get_db)) -> Optional[User]:
    token = request.cookies.get(SESSION_COOKIE)
    if not token:
        return None
    session = db.get(LoginSession, token_hash(token))
    if not session or session.expires_at < utcnow():
        return None
    return db.get(User, session.user_id)


def require_user(user: Optional[User] = Depends(get_current_user)) -> User:
    if not user:
        raise HTTPException(status_code=401, detail="Not signed in")
    return user


def require_admin(user: User = Depends(require_user)) -> User:
    if user.role != "admin":
        raise HTTPException(status_code=403, detail="Admins only")
    return user


def visible_peers(db: Session, user: User):
    """Admins see every peer, other users only their own."""
    q = db.query(Peer)
    if user.role != "admin":
        q = q.filter(Peer.owner_id == user.id)
    return q


def get_peer_for(db: Session, peer_id: int, user: User) -> Peer:
    peer = visible_peers(db, user).filter(Peer.id == peer_id).first()
    if not peer:
        raise HTTPException(status_code=404, detail="Peer not found")
    return peer


def get_wireguard_stats() -> Dict[str, dict]:
    """Get current WireGuard peer stats from wg show"""
    stats = {}
    try:
        result = subprocess.run(
            ["wg", "show", config.WG_INTERFACE, "dump"],
            capture_output=True,
            text=True,
            timeout=5
        )
        
        if result.returncode != 0:
            return stats
        
        lines = result.stdout.strip().split('\n')
        # Skip first line (interface info)
        for line in lines[1:]:
            parts = line.split('\t')
            if len(parts) >= 8:
                public_key = parts[0]
                # parts: pubkey, psk, endpoint, allowed-ips, latest-handshake, rx, tx, keepalive
                latest_handshake = int(parts[4]) if parts[4] != '0' else 0
                rx_bytes = int(parts[5]) if parts[5] else 0
                tx_bytes = int(parts[6]) if parts[6] else 0
                
                stats[public_key] = {
                    'latest_handshake': datetime.fromtimestamp(latest_handshake) if latest_handshake else None,
                    'rx_bytes': rx_bytes,
                    'tx_bytes': tx_bytes,
                    'is_connected': latest_handshake > 0 and (datetime.now().timestamp() - latest_handshake) < 130  # ~2 min
                }
    except Exception as e:
        print(f"Error getting WireGuard stats: {e}")
    
    return stats


def format_bytes(bytes_val: int) -> str:
    """Format bytes to human readable"""
    if bytes_val < 1024:
        return f"{bytes_val} B"
    elif bytes_val < 1024 * 1024:
        return f"{bytes_val / 1024:.1f} KB"
    elif bytes_val < 1024 * 1024 * 1024:
        return f"{bytes_val / (1024 * 1024):.1f} MB"
    else:
        return f"{bytes_val / (1024 * 1024 * 1024):.2f} GB"


def time_ago(dt: datetime) -> str:
    """Format datetime as time ago string"""
    if not dt:
        return "Never"
    
    now = datetime.now()
    diff = now - dt
    
    if diff.total_seconds() < 60:
        return "Just now"
    elif diff.total_seconds() < 3600:
        mins = int(diff.total_seconds() / 60)
        return f"{mins}m ago"
    elif diff.total_seconds() < 86400:
        hours = int(diff.total_seconds() / 3600)
        return f"{hours}h ago"
    elif diff.days < 7:
        return f"{diff.days}d ago"
    else:
        return dt.strftime("%b %d")


def generate_wireguard_keys() -> tuple[str, str]:
    try:
        private_key = subprocess.run(
            ["wg", "genkey"], capture_output=True, text=True, check=True
        ).stdout.strip()
        public_key = subprocess.run(
            ["wg", "pubkey"], input=private_key, capture_output=True, text=True, check=True
        ).stdout.strip()
        return private_key, public_key
    except FileNotFoundError:
        raise HTTPException(status_code=500, detail="WireGuard tools not installed")
    except subprocess.CalledProcessError as e:
        raise HTTPException(status_code=500, detail=f"Key generation failed: {e}")


def generate_preshared_key() -> str:
    try:
        return subprocess.run(
            ["wg", "genpsk"], capture_output=True, text=True, check=True
        ).stdout.strip()
    except:
        return base64.b64encode(secrets.token_bytes(32)).decode()


def get_next_ip(db: Session) -> str:
    last_peer = db.query(Peer).order_by(Peer.id.desc()).first()
    if last_peer:
        last_octet = int(last_peer.ip_address.split('.')[-1].split('/')[0])
        next_octet = last_octet + 1
    else:
        next_octet = config.WG_START_IP
    
    if next_octet > 254:
        raise HTTPException(status_code=500, detail="IP address pool exhausted")
    
    return f"{config.WG_SUBNET}.{next_octet}/32"


def create_client_config(private_key: str, ip_address: str, preshared_key: Optional[str] = None) -> str:
    config_lines = [
        "[Interface]",
        f"PrivateKey = {private_key}",
        f"Address = {ip_address}",
        f"DNS = {config.WG_DNS}",
        "",
        "[Peer]",
        f"PublicKey = {config.WG_SERVER_PUBLIC_KEY}",
        f"AllowedIPs = {config.WG_ALLOWED_IPS}",
        f"Endpoint = {config.WG_SERVER_ENDPOINT}",
        "PersistentKeepalive = 25"
    ]
    if preshared_key:
        config_lines.insert(-1, f"PresharedKey = {preshared_key}")
    return "\n".join(config_lines)


def create_mobileconfig(peer) -> bytes:
    """Generate Apple .mobileconfig profile for WireGuard VPN"""
    wg_config = {
        "Interface": {
            "PrivateKey": peer.private_key,
            "Address": peer.ip_address,
            "DNS": [d.strip() for d in config.WG_DNS.split(",")],
        },
        "Peers": [
            {
                "PublicKey": config.WG_SERVER_PUBLIC_KEY,
                "AllowedIPs": [a.strip() for a in config.WG_ALLOWED_IPS.split(",")],
                "Endpoint": config.WG_SERVER_ENDPOINT,
                "PersistentKeepalive": 25,
            }
        ],
    }
    if peer.preshared_key:
        wg_config["Peers"][0]["PresharedKey"] = peer.preshared_key

    # Build the INI-style config string that the WireGuard profile payload expects
    conf_lines = [
        "[Interface]",
        f"PrivateKey = {wg_config['Interface']['PrivateKey']}",
        f"Address = {wg_config['Interface']['Address']}",
        f"DNS = {', '.join(wg_config['Interface']['DNS'])}",
        "",
        "[Peer]",
        f"PublicKey = {wg_config['Peers'][0]['PublicKey']}",
        f"AllowedIPs = {', '.join(wg_config['Peers'][0]['AllowedIPs'])}",
        f"Endpoint = {wg_config['Peers'][0]['Endpoint']}",
        f"PersistentKeepalive = {wg_config['Peers'][0]['PersistentKeepalive']}",
    ]
    if peer.preshared_key:
        conf_lines.insert(-1, f"PresharedKey = {peer.preshared_key}")

    tunnel_name = peer.name or f"WireGuard-{peer.id}"

    vpn_payload = {
        "PayloadType": "com.wireguard.ios",
        "PayloadIdentifier": f"com.wireguard.ios.conf.{peer.id}",
        "PayloadUUID": str(uuid.uuid5(uuid.NAMESPACE_DNS, f"wg-peer-{peer.id}")),
        "PayloadDisplayName": tunnel_name,
        "PayloadVersion": 1,
        "WgQuickConfig": "\n".join(conf_lines),
    }

    profile = {
        "PayloadType": "Configuration",
        "PayloadIdentifier": f"com.wireguard.ios.profile.{peer.id}",
        "PayloadUUID": str(uuid.uuid5(uuid.NAMESPACE_DNS, f"wg-profile-{peer.id}")),
        "PayloadDisplayName": f"WireGuard VPN - {tunnel_name}",
        "PayloadDescription": f"WireGuard VPN configuration for {tunnel_name}",
        "PayloadOrganization": "WireGuard",
        "PayloadVersion": 1,
        "PayloadContent": [vpn_payload],
    }

    return plistlib.dumps(profile, fmt=plistlib.FMT_XML)


def add_peer_to_wireguard(public_key: str, ip_address: str, preshared_key: Optional[str] = None):
    try:
        cmd = ["wg", "set", config.WG_INTERFACE, "peer", public_key, "allowed-ips", ip_address]
        if preshared_key:
            cmd.extend(["preshared-key", "/dev/stdin"])
            subprocess.run(cmd, input=preshared_key, text=True, check=True, capture_output=True)
        else:
            subprocess.run(cmd, check=True, capture_output=True)
        subprocess.run(["wg-quick", "save", config.WG_INTERFACE], capture_output=True)
        return True
    except Exception as e:
        print(f"Warning: Could not add peer: {e}")
        return False


def remove_peer_from_wireguard(public_key: str):
    try:
        subprocess.run(
            ["wg", "set", config.WG_INTERFACE, "peer", public_key, "remove"],
            check=True, capture_output=True
        )
        subprocess.run(["wg-quick", "save", config.WG_INTERFACE], capture_output=True)
        return True
    except Exception as e:
        print(f"Warning: Could not remove peer: {e}")
        return False


def generate_qr_code(config_text: str) -> str:
    qr = qrcode.QRCode(version=1, error_correction=qrcode.constants.ERROR_CORRECT_L, box_size=10, border=4)
    qr.add_data(config_text)
    qr.make(fit=True)
    img = qr.make_image(fill_color="black", back_color="white")
    buffer = io.BytesIO()
    img.save(buffer, format="PNG")
    buffer.seek(0)
    return base64.b64encode(buffer.getvalue()).decode()


# Routes
@app.get("/", response_class=HTMLResponse)
async def index(request: Request, db: Session = Depends(get_db),
                user: Optional[User] = Depends(get_current_user)):
    if not user:
        # Only the sign-in modal: no peer data before signing in
        return templates.TemplateResponse(request, "index.html", {"user": None, "peers": []})

    peers = visible_peers(db, user).order_by(Peer.created_at.desc()).all()
    wg_stats = get_wireguard_stats()
    usernames = {u.id: u.username for u in db.query(User).all()} if user.role == "admin" else {}
    
    # Enrich peers with live stats
    connected_count = 0
    peers_data = []
    
    for peer in peers:
        stats = wg_stats.get(peer.public_key, {})
        is_connected = stats.get('is_connected', False)
        
        if is_connected:
            connected_count += 1
        
        # Update last_handshake in DB if we have new data
        if stats.get('latest_handshake'):
            peer.last_handshake = stats['latest_handshake']
        
        peer_data = {
            'id': peer.id,
            'name': peer.name,
            'ip_address': peer.ip_address,
            'created_at': peer.created_at,
            'last_used': peer.last_used,
            'usage_count': peer.usage_count,
            'is_active': peer.is_active,
            'public_key': peer.public_key,
            'owner': usernames.get(peer.owner_id),
            # Live stats
            'is_connected': is_connected,
            'last_handshake': stats.get('latest_handshake') or peer.last_handshake,
            'last_handshake_ago': time_ago(stats.get('latest_handshake') or peer.last_handshake),
            'rx_bytes': stats.get('rx_bytes', 0),
            'tx_bytes': stats.get('tx_bytes', 0),
            'rx_formatted': format_bytes(stats.get('rx_bytes', 0)),
            'tx_formatted': format_bytes(stats.get('tx_bytes', 0)),
            'total_transfer': format_bytes(stats.get('rx_bytes', 0) + stats.get('tx_bytes', 0))
        }
        peers_data.append(peer_data)
    
    db.commit()
    
    return templates.TemplateResponse(request, "index.html", {
        "user": {"id": user.id, "username": user.username, "role": user.role},
        "peers": peers_data,
        "connected_count": connected_count,
        "server_configured": bool(config.WG_SERVER_PUBLIC_KEY),
        "now": datetime.now().strftime("%H:%M:%S")
    })


# Sign-in
class LoginRequest(BaseModel):
    username: str
    password: str


def _minutes_left(until: datetime, now: datetime) -> int:
    return max(1, math.ceil((until - now).total_seconds() / 60))


@app.post("/api/login")
async def login(body: LoginRequest, request: Request, db: Session = Depends(get_db)):
    ip = client_ip(request)
    now = utcnow()
    block = timedelta(minutes=config.LOGIN_BLOCK_MINUTES)

    failure = db.get(LoginFailure, ip)
    if failure and failure.blocked_until and failure.blocked_until > now:
        raise HTTPException(
            status_code=429,
            detail=f"Too many failed attempts. Try again in {_minutes_left(failure.blocked_until, now)} min.")

    username = normalize_username(body.username)
    user = db.query(User).filter(User.username == username).first()
    password_ok = verify_password(body.password, user.password_hash if user else _DUMMY_HASH)

    if not (user and password_ok):
        # Count failures per address; the count starts over after a block or a quiet window
        if (not failure or failure.blocked_until
                or not failure.first_failed_at or now - failure.first_failed_at > block):
            if not failure:
                failure = LoginFailure(ip=ip)
                db.add(failure)
            failure.count = 0
            failure.first_failed_at = now
            failure.blocked_until = None
        failure.count += 1
        left = config.LOGIN_MAX_ATTEMPTS - failure.count
        print(f"Sign-in failed for '{username}' from {ip} ({failure.count}/{config.LOGIN_MAX_ATTEMPTS})", flush=True)
        if left <= 0:
            failure.blocked_until = now + block
            db.commit()
            print(f"Blocked {ip} for {config.LOGIN_BLOCK_MINUTES} min", flush=True)
            raise HTTPException(
                status_code=429,
                detail=f"Too many failed attempts. Try again in {config.LOGIN_BLOCK_MINUTES} min.")
        db.commit()
        raise HTTPException(
            status_code=401,
            detail=f"Wrong username or password. {left} attempt{'s' if left != 1 else ''} left.")

    if failure:
        db.delete(failure)
    token = secrets.token_urlsafe(32)
    db.add(LoginSession(token_hash=token_hash(token), user_id=user.id,
                        expires_at=now + timedelta(days=config.SESSION_DAYS)))
    db.query(LoginSession).filter(LoginSession.expires_at < now).delete(synchronize_session=False)
    db.commit()

    response = JSONResponse({"username": user.username, "role": user.role})
    response.set_cookie(
        SESSION_COOKIE, token,
        max_age=config.SESSION_DAYS * 86400,
        httponly=True, samesite="lax", path="/",
        secure=request.url.scheme == "https",
    )
    return response


@app.post("/api/logout")
async def logout(request: Request, db: Session = Depends(get_db)):
    token = request.cookies.get(SESSION_COOKIE)
    if token:
        db.query(LoginSession).filter(LoginSession.token_hash == token_hash(token)).delete(synchronize_session=False)
        db.commit()
    response = JSONResponse({"message": "Signed out"})
    response.delete_cookie(SESSION_COOKIE, path="/")
    return response


@app.get("/api/me")
async def me(user: User = Depends(require_user)):
    return {"id": user.id, "username": user.username, "role": user.role}


class PasswordChange(BaseModel):
    current_password: str
    new_password: str


@app.post("/api/me/password")
async def change_own_password(body: PasswordChange, request: Request,
                              user: User = Depends(require_user), db: Session = Depends(get_db)):
    if not verify_password(body.current_password, user.password_hash):
        raise HTTPException(status_code=400, detail="Current password is wrong")
    try:
        set_password(db, user, body.new_password,
                     keep_token_hash=token_hash(request.cookies.get(SESSION_COOKIE, "")))
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    return {"message": "Password changed"}


# User management (admins)
class UserCreate(BaseModel):
    username: str
    password: str
    role: str = "user"


class UserUpdate(BaseModel):
    role: Optional[str] = None
    password: Optional[str] = None


def user_json(u: User, peer_count: int = 0) -> dict:
    return {
        "id": u.id,
        "username": u.username,
        "role": u.role,
        "created_at": u.created_at.isoformat() if u.created_at else None,
        "peer_count": peer_count,
    }


@app.get("/api/users")
async def list_users(admin: User = Depends(require_admin), db: Session = Depends(get_db)):
    counts: Dict[int, int] = {}
    for (owner_id,) in db.query(Peer.owner_id).all():
        counts[owner_id] = counts.get(owner_id, 0) + 1
    users = db.query(User).order_by(User.username).all()
    return [user_json(u, counts.get(u.id, 0)) for u in users]


@app.post("/api/users")
async def add_user(body: UserCreate, admin: User = Depends(require_admin), db: Session = Depends(get_db)):
    try:
        user = create_user(db, body.username, body.password, body.role)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    return user_json(user)


@app.patch("/api/users/{user_id}")
async def update_user(user_id: int, body: UserUpdate, request: Request,
                      admin: User = Depends(require_admin), db: Session = Depends(get_db)):
    user = db.get(User, user_id)
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    try:
        if body.role is not None and body.role != user.role:
            validate_role(body.role)
            if user.role == "admin" and admin_count(db) <= 1:
                raise ValueError("Keep at least one admin")
            user.role = body.role
        if body.password is not None:
            keep = token_hash(request.cookies.get(SESSION_COOKIE, "")) if user.id == admin.id else None
            set_password(db, user, body.password, keep_token_hash=keep)
    except ValueError as e:
        db.rollback()
        raise HTTPException(status_code=400, detail=str(e))
    db.commit()
    return user_json(user, db.query(Peer).filter(Peer.owner_id == user.id).count())


@app.delete("/api/users/{user_id}")
async def remove_user(user_id: int, admin: User = Depends(require_admin), db: Session = Depends(get_db)):
    user = db.get(User, user_id)
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    if user.id == admin.id:
        raise HTTPException(status_code=400, detail="You can't delete yourself")
    if user.role == "admin" and admin_count(db) <= 1:
        raise HTTPException(status_code=400, detail="Keep at least one admin")
    removed = delete_user(db, user)
    return {"message": f"User deleted with {removed} peer{'s' if removed != 1 else ''}"}


# Peers
@app.post("/api/peers")
async def create_peer(
    name: Optional[str] = Form(None),
    use_preshared_key: bool = Form(True),
    user: User = Depends(require_user),
    db: Session = Depends(get_db)
):
    if not config.WG_SERVER_PUBLIC_KEY:
        raise HTTPException(status_code=400, detail="Server not configured")
    
    private_key, public_key = generate_wireguard_keys()
    preshared_key = generate_preshared_key() if use_preshared_key else None
    ip_address = get_next_ip(db)
    config_text = create_client_config(private_key, ip_address, preshared_key)
    
    peer = Peer(
        name=name or f"Peer-{datetime.now().strftime('%Y%m%d-%H%M%S')}",
        public_key=public_key,
        private_key=private_key,
        preshared_key=preshared_key,
        ip_address=ip_address,
        config_text=config_text,
        owner_id=user.id
    )
    
    db.add(peer)
    db.commit()
    db.refresh(peer)
    
    add_peer_to_wireguard(public_key, ip_address, preshared_key)
    
    return {"id": peer.id, "name": peer.name, "ip_address": peer.ip_address}


@app.get("/api/peers")
async def list_peers(user: User = Depends(require_user), db: Session = Depends(get_db)):
    peers = visible_peers(db, user).order_by(Peer.created_at.desc()).all()
    wg_stats = get_wireguard_stats()
    
    result = []
    for p in peers:
        stats = wg_stats.get(p.public_key, {})
        result.append({
            "id": p.id,
            "name": p.name,
            "ip_address": p.ip_address,
            "owner_id": p.owner_id,
            "created_at": p.created_at.isoformat(),
            "last_used": p.last_used.isoformat() if p.last_used else None,
            "usage_count": p.usage_count,
            "is_active": bool(p.is_active),
            "is_connected": stats.get('is_connected', False),
            "last_handshake": stats.get('latest_handshake').isoformat() if stats.get('latest_handshake') else None,
            "rx_bytes": stats.get('rx_bytes', 0),
            "tx_bytes": stats.get('tx_bytes', 0)
        })
    return result


@app.get("/api/peers/{peer_id}")
async def get_peer(peer_id: int, user: User = Depends(require_user), db: Session = Depends(get_db)):
    peer = get_peer_for(db, peer_id, user)
    
    peer.last_used = datetime.utcnow()
    peer.usage_count += 1
    db.commit()
    
    wg_stats = get_wireguard_stats()
    stats = wg_stats.get(peer.public_key, {})
    
    return {
        "id": peer.id,
        "name": peer.name,
        "ip_address": peer.ip_address,
        "created_at": peer.created_at.isoformat(),
        "last_used": peer.last_used.isoformat() if peer.last_used else None,
        "usage_count": peer.usage_count,
        "is_active": bool(peer.is_active),
        "qr_code": generate_qr_code(peer.config_text),
        "config": peer.config_text,
        "is_connected": stats.get('is_connected', False),
        "last_handshake": stats.get('latest_handshake').isoformat() if stats.get('latest_handshake') else None,
        "rx_bytes": stats.get('rx_bytes', 0),
        "tx_bytes": stats.get('tx_bytes', 0),
        "rx_formatted": format_bytes(stats.get('rx_bytes', 0)),
        "tx_formatted": format_bytes(stats.get('tx_bytes', 0))
    }


@app.get("/api/peers/{peer_id}/mobileconfig")
async def get_peer_mobileconfig(peer_id: int, user: User = Depends(require_user), db: Session = Depends(get_db)):
    peer = get_peer_for(db, peer_id, user)

    mobileconfig_data = create_mobileconfig(peer)
    filename = f"{peer.name or f'peer-{peer.id}'}.mobileconfig"

    return Response(
        content=mobileconfig_data,
        media_type="application/x-apple-aspen-config",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@app.delete("/api/peers/{peer_id}")
async def delete_peer(peer_id: int, user: User = Depends(require_user), db: Session = Depends(get_db)):
    peer = get_peer_for(db, peer_id, user)
    
    remove_peer_from_wireguard(peer.public_key)
    db.delete(peer)
    db.commit()
    
    return {"message": "Peer deleted"}


@app.post("/api/peers/{peer_id}/toggle")
async def toggle_peer(peer_id: int, user: User = Depends(require_user), db: Session = Depends(get_db)):
    peer = get_peer_for(db, peer_id, user)
    
    if peer.is_active:
        remove_peer_from_wireguard(peer.public_key)
        peer.is_active = 0
    else:
        add_peer_to_wireguard(peer.public_key, peer.ip_address, peer.preshared_key)
        peer.is_active = 1
    
    db.commit()
    return {"is_active": bool(peer.is_active)}


@app.get("/api/stats")
async def get_stats(user: User = Depends(require_user), db: Session = Depends(get_db)):
    """Get live WireGuard stats"""
    peers = visible_peers(db, user).all()
    wg_stats = get_wireguard_stats()
    
    connected = []
    for peer in peers:
        stats = wg_stats.get(peer.public_key, {})
        if stats.get('is_connected'):
            connected.append({
                'id': peer.id,
                'name': peer.name,
                'ip_address': peer.ip_address,
                'rx_formatted': format_bytes(stats.get('rx_bytes', 0)),
                'tx_formatted': format_bytes(stats.get('tx_bytes', 0)),
                'last_handshake_ago': time_ago(stats.get('latest_handshake'))
            })
    
    return {
        'connected_count': len(connected),
        'connected_peers': connected,
        'total_peers': len(peers)
    }


@app.get("/health")
async def health_check():
    return {"status": "healthy", "timestamp": datetime.utcnow().isoformat()}


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host=config.APP_HOST, port=config.APP_PORT)
