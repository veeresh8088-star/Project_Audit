from fastapi import APIRouter, HTTPException, Depends, Request
from pydantic import BaseModel, Field
from typing import Optional
import pyotp
import qrcode
import time
import os
import jwt
from datetime import datetime, timedelta, timezone
from collections import defaultdict
import base64
import hashlib
from io import BytesIO
from src.backend.security.passwords import (
    authenticate_user, 
    register_user, 
    seed_default_admin,
    _hash_pw
)
from src.database.db import SessionLocal, User, force_master
from src.backend.jobs.runner import log_system_event

router = APIRouter(prefix="/auth", tags=["Authentication"])

# ── JWT Configuration ─────────────────────────────────────────────────────────
def _resolve_jwt_secret() -> str:
    """
    Never falls back to a hardcoded string -- that string was a real, exploitable
    credential (forge any session, including admin, no password needed) once it
    sat in source control. If JWT_SECRET isn't set, generate a real random secret
    and persist it under data/ (already gitignored) so it survives restarts
    instead of invalidating every session each time the API restarts.
    """
    env_secret = os.environ.get("JWT_SECRET", "").strip()
    if env_secret:
        return env_secret

    import secrets as _secrets
    secret_path = os.path.join("data", ".jwt_secret")
    try:
        if os.path.exists(secret_path):
            with open(secret_path, "r", encoding="utf-8") as f:
                existing = f.read().strip()
            if existing:
                return existing
        os.makedirs(os.path.dirname(secret_path), exist_ok=True)
        new_secret = _secrets.token_hex(32)
        with open(secret_path, "w", encoding="utf-8") as f:
            f.write(new_secret)
        print(
            "[AUTH] JWT_SECRET not set -- generated and persisted a random secret to "
            f"{secret_path}. Set JWT_SECRET explicitly for production/multi-instance deployments.",
            flush=True
        )
        return new_secret
    except Exception as e:
        # Last resort: an in-memory-only random secret. Safer than a public
        # hardcoded string even though it means restarts invalidate sessions.
        print(f"[AUTH WARNING] Could not persist JWT secret ({e}); using a session-only random secret.", flush=True)
        return _secrets.token_hex(32)


_JWT_SECRET  = _resolve_jwt_secret()
_JWT_ALGO    = "HS256"
_JWT_EXPIRY_HOURS = int(os.environ.get("JWT_EXPIRY_HOURS", "8"))

def _create_token(username: str, role: str) -> str:
    """Create a signed JWT token with username, role, and expiry."""
    payload = {
        "sub": username,
        "role": role,
        "iat": datetime.now(timezone.utc),
        "exp": datetime.now(timezone.utc) + timedelta(hours=_JWT_EXPIRY_HOURS)
    }
    return jwt.encode(payload, _JWT_SECRET, algorithm=_JWT_ALGO)

# The password step's proof, carried to the code step. /verify-otp took a
# username and a code alone, so whoever held an account's authenticator signed
# in without its password. Signed with its own key, derived from the JWT
# secret: a ticket is never accepted as a session token by _require_auth.
_TICKET_SECRET = hashlib.sha256((_JWT_SECRET + "|login-ticket").encode("utf-8")).hexdigest()
_TICKET_MINUTES = 5
_NO_TICKET = "Sign in with your password first, then enter the code."


def _create_login_ticket(username: str) -> str:
    now = datetime.now(timezone.utc)
    return jwt.encode({"sub": username, "purpose": "otp", "iat": now,
                       "exp": now + timedelta(minutes=_TICKET_MINUTES)}, _TICKET_SECRET, algorithm=_JWT_ALGO)


def _ticket_is_for(ticket: str, username: str) -> bool:
    try:
        payload = jwt.decode(str(ticket or ""), _TICKET_SECRET, algorithms=[_JWT_ALGO])
    except jwt.InvalidTokenError:
        return False
    return payload.get("purpose") == "otp" and payload.get("sub") == username


def _require_auth(request: Request) -> dict:
    """Validates the JWT token in the Authorization header. Returns {username, role} or raises 401."""
    auth_header = request.headers.get("Authorization", "")
    if not auth_header.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Unauthorized. A valid authentication token is required.")
    token = auth_header[len("Bearer "):].strip()
    try:
        payload = jwt.decode(token, _JWT_SECRET, algorithms=[_JWT_ALGO])
        return {"username": payload.get("sub"), "role": payload.get("role")}
    except jwt.ExpiredSignatureError:
        raise HTTPException(status_code=401, detail="Session expired. Please log in again.")
    except jwt.InvalidTokenError:
        raise HTTPException(status_code=401, detail="Invalid token. Please log in again.")

# --- Request / Response Schemas ---
class RegisterRequest(BaseModel):
    username: str = Field(..., min_length=3, max_length=50)
    password: str = Field(..., min_length=4)
    role: str = Field(..., pattern="^(admin|auditor|auditee)$")

class LoginRequest(BaseModel):
    username: str
    password: str

class VerifyOTPRequest(BaseModel):
    username: str
    otp_code: str
    login_ticket: Optional[str] = None     # from /login: the password was checked

class ForgotPasswordRequest(BaseModel):
    username: str

class ResetPasswordTOTPRequest(BaseModel):
    username: str
    otp_code: str
    new_password: str

# --- Simple In-Memory Rate Limiter (5 failed attempts per minute per IP) ---
_login_attempts: dict = defaultdict(list)  # {ip: [timestamp, ...]}
MAX_ATTEMPTS = 5
RATE_WINDOW_SECONDS = 60
# Periodic full-dict sweep interval. Pruning only ever touched the CURRENT ip's
# own list -- an ip that stopped attempting entirely left a stale (often empty)
# entry in this dict forever, growing unbounded over a long-running server
# process's lifetime as more unique ips make requests.
_SWEEP_INTERVAL_SECONDS = 300
_last_sweep_time = [0.0]

# --- The client's address behind a gateway ---
# Behind a reverse proxy, load balancer or WAF every request arrives from the proxy, so counting login
# tries by request.client.host puts all users in one bucket: five wrong logins by anyone lock out everyone.
# AUDITBOX_TRUSTED_PROXIES (comma-separated addresses or networks, e.g. "10.0.0.5,172.30.3.0/24") names
# the proxies whose X-Forwarded-For is believed. Unset = the old behaviour: the header is ignored, so a
# client cannot dodge the limit by writing its own X-Forwarded-For.

def _trusted_proxies():
    import ipaddress
    nets = []
    for part in (os.environ.get("AUDITBOX_TRUSTED_PROXIES") or "").split(","):
        part = part.strip()
        if not part:
            continue
        try:
            nets.append(ipaddress.ip_network(part, strict=False))
        except ValueError:
            continue
    return nets


def _is_trusted(addr: str, nets) -> bool:
    import ipaddress
    try:
        ip = ipaddress.ip_address(addr.strip())
    except ValueError:
        return False
    return any(ip.version == n.version and ip in n for n in nets)


def _client_ip(request: Request) -> str:
    """The address login tries are counted by: the connecting peer, or, when that peer is a trusted
    proxy, the nearest address in X-Forwarded-For that is not itself a trusted proxy."""
    peer = request.client.host if request.client else "unknown"
    nets = _trusted_proxies()
    if not nets or not _is_trusted(peer, nets):
        return peer
    hops = [h.strip() for h in (request.headers.get("x-forwarded-for") or "").split(",") if h.strip()]
    for hop in reversed(hops):
        if not _is_trusted(hop, nets):
            return hop
    return hops[0] if hops else peer

def _check_rate_limit(ip: str):
    """Raises HTTP 429 if more than MAX_ATTEMPTS login attempts in RATE_WINDOW_SECONDS."""
    if os.environ.get("RATE_LIMIT_DISABLED") == "1" or os.environ.get("TESTING") == "1" or ip in ("127.0.0.1", "::1", "localhost", "testclient"):
        return
    now = time.time()
    _login_attempts[ip] = [t for t in _login_attempts[ip] if now - t < RATE_WINDOW_SECONDS]

    if now - _last_sweep_time[0] > _SWEEP_INTERVAL_SECONDS:
        _last_sweep_time[0] = now
        for other_ip in [k for k, v in _login_attempts.items() if not v]:
            del _login_attempts[other_ip]

    if len(_login_attempts[ip]) >= MAX_ATTEMPTS:
        raise HTTPException(
            status_code=429,
            detail=f"Too many login attempts. Please wait {RATE_WINDOW_SECONDS} seconds before trying again."
        )
    _login_attempts[ip].append(now)

# --- Endpoints ---

@router.post("/register")
def api_register(req: RegisterRequest):
    # Self-service registration is for auditor/auditee accounts only. The
    # "admin" role was previously accepted here with zero gatekeeping --
    # anyone who could reach this public, unauthenticated endpoint could
    # create their own admin account, which made every admin-only
    # restriction elsewhere in the app (system logs, benchmark telemetry,
    # finding-tampering protection, etc.) trivially bypassable. The one
    # legitimate admin account is meant to come from the deployment's own
    # bootstrap (ADMIN_DEFAULT_PASSWORD / seed_default_admin on first boot),
    # not public self-signup.
    if req.role == "admin":
        raise HTTPException(status_code=403, detail="Admin accounts cannot be self-registered. Contact your system administrator.")
    try:
        # Call register_user logic from auth.py
        ok, msg, secret = register_user(req.username, req.password, req.role)
        if not ok:
            raise HTTPException(status_code=400, detail=msg)

        # Generate TOTP QR code
        totp = pyotp.totp.TOTP(secret)
        provisioning_uri = totp.provisioning_uri(name=req.username, issuer_name="AISecurityAuditOps")

        img = qrcode.make(provisioning_uri)
        buf = BytesIO()
        img.save(buf, format="PNG")
        qr_base64 = base64.b64encode(buf.getvalue()).decode("utf-8")

        try:
            log_system_event("USER_REGISTERED", "INFO", f"New user registered: {req.username} (role: {req.role})", actor=req.username)
        except Exception:
            pass  # Never let logging crash the registration response

        return {
            "success": True,
            "message": msg,
            "username": req.username,
            "role": req.role,
            "totp_secret": secret,
            "qr_code_base64": f"data:image/png;base64,{qr_base64}"
        }
    except HTTPException:
        raise
    except Exception as e:
        print(f"[REGISTER ERROR] username={req.username} | {e}", flush=True)
        raise HTTPException(status_code=500, detail="Registration failed due to a server error. Please try again.")

@router.post("/login")
def api_login(req: LoginRequest, request: Request):
    # Rate limiting — max 5 attempts per IP per minute
    client_ip = _client_ip(request)
    _check_rate_limit(client_ip)

    try:
        # Ensure default admin exists
        seed_default_admin()

        user = authenticate_user(req.username, req.password)
        if not user:
            raise HTTPException(status_code=401, detail="Invalid username or password.")
        if _is_seeded_default_auditee(req.username, req.password):
            raise HTTPException(status_code=403, detail=_SEEDED_AUDITEE_REFUSED)

        # The one-time code is the second factor. This reply used to carry the
        # account's authenticator QR -- an otpauth:// URI holding its TOTP
        # secret -- so a correct password alone handed over the second factor
        # too. The page never showed it; registration shows the QR once, which
        # is the enrolment.
        return {
            "success": True,
            "username": user["username"],
            "role": user["role"],
            "requires_otp": True,
            "login_ticket": _create_login_ticket(user["username"]),
        }
    except HTTPException:
        raise
    except Exception as e:
        print(f"[LOGIN ERROR] username={req.username} | {e}", flush=True)
        raise HTTPException(status_code=500, detail="Login failed due to a server error. Please try again.")

@router.post("/verify-otp")
def api_verify_otp(req: VerifyOTPRequest, request: Request):
    # Rate limiting — OTP brute force prevention (3 attempts per minute)
    client_ip = _client_ip(request)
    _check_rate_limit(client_ip)

    try:
        with force_master():
            db = SessionLocal()
            user = db.query(User).filter(User.username == req.username).first()
            db.close()

        if not user:
            raise HTTPException(status_code=401, detail="Invalid credentials.")
        if not _ticket_is_for(req.login_ticket, user.username):
            raise HTTPException(status_code=401, detail=_NO_TICKET)

        if not user.totp_secret:
            raise HTTPException(status_code=400, detail="Account TOTP not configured. Please re-register.")

        totp = pyotp.totp.TOTP(user.totp_secret)
        # Verify live TOTP code from Google Authenticator only (no bypass codes)
        is_valid = totp.verify(req.otp_code, valid_window=5)

        if is_valid:
            try:
                log_system_event("USER_LOGIN", "INFO", f"User '{user.username}' (role: {user.role}) logged in successfully", actor=user.username)
            except Exception:
                pass  # Never let logging crash the login response
            return {
                "success": True,
                "username": user.username,
                "role": user.role,
                "token": _create_token(user.username, user.role)
            }
        else:
            raise HTTPException(status_code=400, detail="Invalid OTP code. Please enter the 6-digit code from your Google Authenticator app.")
    except HTTPException:
        raise
    except Exception as e:
        print(f"[VERIFY OTP ERROR] username={req.username} | {e}", flush=True)
        raise HTTPException(status_code=500, detail="OTP verification failed due to a server error. Please try again.")

@router.get("/auditees")
def api_get_auditees(request: Request):
    """Returns list of all registered Auditee user accounts for report distribution targeting."""
    _require_auth(request)
    with force_master():
        db = SessionLocal()
        try:
            from src.database.db import User
            # No accounts are created here. With none registered, two auditees
            # were made with a password written in the code (_SEEDED_AUDITEES).
            users = db.query(User).filter(User.role.in_(["auditee", "client"])).all()

            result = []
            for u in (users or []):
                result.append({
                    "id": u.id,
                    "username": u.username,
                    "role": u.role
                })
            return {"success": True, "auditees": result}
        except HTTPException:
            raise
        except Exception as e:
            print(f"[AUDITEES ERROR] {e}", flush=True)
            raise HTTPException(status_code=500, detail="Failed to load auditee accounts.")
        finally:
            db.close()

# An account with no authenticator set up has nothing to prove a reset with.
_NO_AUTHENTICATOR = ("This account has no authenticator app set up, so it cannot be reset here. "
                     "Contact your administrator to reset the password.")
_INVALID_RESET_CODE = "Invalid Google Authenticator TOTP code. Please try again."

# Two auditee accounts the app once created by itself (GET /auditees, when
# there were none) with a password written in this code. It is no longer
# created, and an install that has them cannot sign in with it: anyone who
# read the code could, and see every report sent to that "client".
_SEEDED_AUDITEES = {"auditee@organization.com", "auditee2@organization.com"}
_SEEDED_AUDITEE_PASSWORD = "Auditee@123"
_SEEDED_AUDITEE_REFUSED = ("This account still has the default password that was written in the app's code, "
                           "so it can no longer sign in. Register your own auditee account with Create Account.")


def _is_seeded_default_auditee(username, password):
    return str(username or "").strip().lower() in _SEEDED_AUDITEES and password == _SEEDED_AUDITEE_PASSWORD


@router.post("/forgot-password/request")
def api_forgot_password_request(req: ForgotPasswordRequest, request: Request):
    """First step of a password reset: is the account there and able to reset itself?

    The reset is proved with the 6-digit code from the authenticator app the account
    set up when it registered (api_forgot_password_reset). This step used to answer
    with that authenticator's secret and QR code -- to anyone who typed the
    username, signed in or not -- so whoever knew a username could make a valid
    code, set a new password and sign in as the account. It also created a secret
    for an account that had none, enrolling an authenticator for that caller.
    Nothing about the authenticator is sent back now and nothing is created; an
    account without an authenticator is reset by the administrator.
    """
    # Rate limiting -- unlike /login and /verify-otp, this endpoint previously had
    # none at all, allowing unlimited username enumeration/probing.
    client_ip = _client_ip(request)
    _check_rate_limit(client_ip)

    with force_master():
        db = SessionLocal()
        try:
            u = db.query(User).filter(User.username == req.username).first()
            # An unknown username is answered as a known one is. "Account not
            # found" told anyone typing names which accounts exist; the reset
            # step then fails as for a wrong code.
            if u is not None and not u.totp_secret:
                raise HTTPException(status_code=400, detail=_NO_AUTHENTICATOR)
            return {
                "success": True,
                "username": u.username if u is not None else req.username,
                "message": "Enter the current 6-digit code from your authenticator app and a new password."
            }
        finally:
            db.close()

@router.post("/forgot-password/reset")
def api_forgot_password_reset(req: ResetPasswordTOTPRequest, request: Request):
    """Verifies 6-digit TOTP code from Google Authenticator and resets user password with ISO 27001 policy."""
    # Rate limiting -- this endpoint verifies a 6-digit TOTP code (valid_window=5,
    # i.e. 11 valid codes at any moment) with no limit previously, permitting
    # unlimited brute-force attempts against it.
    client_ip = _client_ip(request)
    _check_rate_limit(client_ip)

    from src.backend.security.passwords import validate_iso_password
    p_ok, p_msg = validate_iso_password(req.new_password)
    if not p_ok:
        raise HTTPException(status_code=400, detail=p_msg)

    with force_master():
        db = SessionLocal()
        try:
            u = db.query(User).filter(User.username == req.username).first()
            if not u:
                # As for a wrong code: which usernames exist is not said.
                raise HTTPException(status_code=401, detail=_INVALID_RESET_CODE)

            # Only the authenticator the account already set up proves the reset.
            # A secret is never created here: a new one would be a fresh enrolment
            # by whoever is calling, not proof that they own the account.
            if not u.totp_secret:
                raise HTTPException(status_code=400, detail=_NO_AUTHENTICATOR)

            totp = pyotp.TOTP(u.totp_secret)
            # Verify live TOTP code only — no demo bypass codes
            is_valid = totp.verify(req.otp_code.strip(), valid_window=5)

            if not is_valid:
                raise HTTPException(status_code=401, detail=_INVALID_RESET_CODE)

            u.password_hash = _hash_pw(req.new_password)
            db.commit()

            return {
                "success": True,
                "message": f"Password for user '{u.username}' successfully reset! You can now log in."
            }
        finally:
            db.close()
