# unio_full_backend.py
import os
import uuid
import shutil
import asyncio
import secrets
from datetime import datetime, timedelta
from typing import Optional, List, Dict, Any

import requests
from passlib.context import CryptContext
from jose import jwt, JWTError
from fastapi import (
    FastAPI, Depends, HTTPException, Query, UploadFile, File, Form,
    WebSocket, WebSocketDisconnect
)
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from fastapi.responses import FileResponse
from pydantic import BaseModel

# -------------------- CONFIG --------------------
SECRET_KEY = os.environ.get("UNIO_SECRET", "CHANGE_THIS_SECRET")
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 60
REFRESH_TOKEN_EXPIRE_DAYS = 7

GOOGLE_TOKEN_INFO_URL = "https://oauth2.googleapis.com/tokeninfo"
MICROSOFT_GRAPH_ME_URL = "https://graph.microsoft.com/v1.0/me"

UPLOAD_DIR = "uploads"
os.makedirs(UPLOAD_DIR, exist_ok=True)

# bcrypt max length protection
MAX_BCRYPT_LENGTH = 72

# STUN placeholder. For production, add TURN server details.
DEFAULT_ICE_SERVERS = [{"urls": ["stun:stun.l.google.com:19302"]}]

# -------------------- APP & SECURITY --------------------
app = FastAPI(title="UNIO Full Backend (Host-controlled + Signaling)", version="1.0.0")
security = HTTPBearer()
pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")

# -------------------- IN-MEMORY STORAGE (replace with DB in prod) --------------------
users_db: Dict[str, Dict[str, Any]] = {}
refresh_tokens_db: Dict[str, str] = {}
meetings_db: Dict[str, Dict[str, Any]] = {}
chat_db: Dict[str, List[Dict[str, Any]]] = {}
notifications_db: Dict[str, List[Dict[str, Any]]] = {}
files_db: Dict[str, Dict[str, Any]] = {}

# WebSocket connections per meeting: { meeting_id: { client_id: websocket } }
ws_connections: Dict[str, Dict[str, WebSocket]] = {}
ws_lock = asyncio.Lock()

# -------------------- SCHEMAS --------------------
class User(BaseModel):
    username: str
    password: str
    email: Optional[str] = None

class TokenResp(BaseModel):
    access_token: str
    refresh_token: str
    token_type: str = "bearer"

class RefreshTokenRequest(BaseModel):
    refresh_token: str

class GoogleAuthRequest(BaseModel):
    id_token: str

class MicrosoftAuthRequest(BaseModel):
    access_token: str
    provider: str  # must be "microsoft"

class MeetingOut(BaseModel):
    meeting_id: str
    meeting_link: str
    host: str
    participants: List[str]
    title: Optional[str] = None
    scheduled_at: Optional[str] = None
    created_at: Optional[str] = None

class CreateMeetingReq(BaseModel):
    title: Optional[str] = None
    scheduled_at: Optional[str] = None

class UpdateMeetingReq(BaseModel):
    title: Optional[str] = None
    scheduled_at: Optional[str] = None

class JoinMeetingReq(BaseModel):
    meeting_link: str

class UserProfile(BaseModel):
    username: str
    email: Optional[str] = None

class UpdateProfileReq(BaseModel):
    username: Optional[str] = None
    password: Optional[str] = None
    email: Optional[str] = None

class NotificationOut(BaseModel):
    id: str
    recipient: str
    message: str
    timestamp: str

class SendNotificationReq(BaseModel):
    recipient: str
    message: str

# -------------------- HELPERS --------------------
def hash_password(password: str) -> str:
    return pwd_context.hash(password[:MAX_BCRYPT_LENGTH])

def verify_password(plain_password: str, hashed_password: str) -> bool:
    return pwd_context.verify(plain_password[:MAX_BCRYPT_LENGTH], hashed_password)

def create_access_token(data: dict, minutes: int = ACCESS_TOKEN_EXPIRE_MINUTES) -> str:
    to_encode = data.copy()
    expire = datetime.utcnow() + timedelta(minutes=minutes)
    to_encode.update({"exp": expire, "type": "access"})
    return jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)

def create_refresh_token(data: dict, days: int = REFRESH_TOKEN_EXPIRE_DAYS) -> str:
    to_encode = data.copy()
    expire = datetime.utcnow() + timedelta(days=days)
    to_encode.update({"exp": expire, "type": "refresh"})
    return jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)

def decode_jwt(token: str) -> dict:
    return jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])

def get_current_user(creds: HTTPAuthorizationCredentials = Depends(security)) -> str:
    token = creds.credentials
    try:
        payload = decode_jwt(token)
        if payload.get("type") != "access":
            raise HTTPException(status_code=401, detail="Invalid token type")
        username = payload.get("sub")
        if not username or username not in users_db:
            raise HTTPException(status_code=401, detail="Invalid authentication")
        return username
    except JWTError:
        raise HTTPException(status_code=401, detail="Invalid token")

# -------------------- AUTHENTICATION --------------------
@app.post("/auth/signup")
def signup(user: User):
    if user.username in users_db:
        raise HTTPException(status_code=400, detail="User already exists")
    users_db[user.username] = {
        "username": user.username,
        "hashed_password": hash_password(user.password),
        "email": user.email
    }
    return {"msg": "User created successfully"}

@app.post("/auth/login", response_model=TokenResp)
def login(user: User):
    row = users_db.get(user.username)
    if not row or not verify_password(user.password, row["hashed_password"]):
        raise HTTPException(status_code=401, detail="Invalid credentials")
    access = create_access_token({"sub": user.username})
    refresh = create_refresh_token({"sub": user.username})
    refresh_tokens_db[user.username] = refresh
    return TokenResp(access_token=access, refresh_token=refresh)

@app.post("/auth/logout")
def logout_user(current_user: str = Depends(get_current_user)):
    refresh_tokens_db.pop(current_user, None)
    return {"msg": f"User '{current_user}' logged out successfully."}

@app.post("/auth/refresh", response_model=TokenResp)
def refresh_token(req: RefreshTokenRequest):
    try:
        payload = decode_jwt(req.refresh_token)
        if payload.get("type") != "refresh":
            raise HTTPException(status_code=401, detail="Invalid token type")
        username = payload.get("sub")
        if not username or username not in users_db:
            raise HTTPException(status_code=401, detail="Invalid authentication")
        if refresh_tokens_db.get(username) != req.refresh_token:
            raise HTTPException(status_code=401, detail="Invalid refresh token")
        access = create_access_token({"sub": username})
        refresh = create_refresh_token({"sub": username})
        refresh_tokens_db[username] = refresh
        return TokenResp(access_token=access, refresh_token=refresh)
    except JWTError:
        raise HTTPException(status_code=401, detail="Invalid token")

@app.post("/auth/google", response_model=TokenResp)
def google_login(req: GoogleAuthRequest):
    # Validate id_token with Google
    try:
        resp = requests.get(GOOGLE_TOKEN_INFO_URL, params={"id_token": req.id_token}, timeout=5)
        if resp.status_code != 200:
            raise HTTPException(status_code=401, detail="Invalid Google ID token")
        data = resp.json()
        email = data.get("email")
        name = data.get("name") or (email.split("@")[0] if email else str(uuid.uuid4()))
        if name not in users_db:
            users_db[name] = {"username": name, "hashed_password": hash_password(secrets.token_urlsafe(32)), "email": email}
        access = create_access_token({"sub": name})
        refresh = create_refresh_token({"sub": name})
        refresh_tokens_db[name] = refresh
        return TokenResp(access_token=access, refresh_token=refresh)
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))

@app.post("/auth/microsoft", response_model=TokenResp)
def microsoft_login(req: MicrosoftAuthRequest):
    if req.provider.lower() != "microsoft":
        raise HTTPException(status_code=400, detail="Invalid provider")
    try:
        headers = {"Authorization": f"Bearer {req.access_token}"}
        resp = requests.get(MICROSOFT_GRAPH_ME_URL, headers=headers, timeout=5)
        if resp.status_code != 200:
            raise HTTPException(status_code=401, detail="Invalid Microsoft access token")
        data = resp.json()
        email = data.get("mail") or data.get("userPrincipalName")
        name = data.get("displayName") or (email.split("@")[0] if email else str(uuid.uuid4()))
        if name not in users_db:
            users_db[name] = {"username": name, "hashed_password": hash_password(secrets.token_urlsafe(32)), "email": email}
        access = create_access_token({"sub": name})
        refresh = create_refresh_token({"sub": name})
        refresh_tokens_db[name] = refresh
        return TokenResp(access_token=access, refresh_token=refresh)
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"Microsoft login failed: {str(e)}")

# -------------------- USER PROFILE --------------------
@app.get("/users", response_model=List[UserProfile])
def list_users(search: Optional[str] = Query(None), current_user: str = Depends(get_current_user)):
    out = []
    for u in users_db.values():
        if search:
            if search.lower() in u["username"].lower() or (u.get("email") and search.lower() in u["email"].lower()):
                out.append({"username": u["username"], "email": u.get("email")})
        else:
            out.append({"username": u["username"], "email": u.get("email")})
    return out

@app.get("/me", response_model=UserProfile)
def get_profile(current_user: str = Depends(get_current_user)):
    u = users_db.get(current_user)
    if not u:
        raise HTTPException(status_code=404, detail="User not found")
    return {"username": u["username"], "email": u.get("email")}

@app.put("/me", response_model=UserProfile)
def update_profile(req: UpdateProfileReq, current_user: str = Depends(get_current_user)):
    u = users_db.get(current_user)
    if not u:
        raise HTTPException(status_code=404, detail="User not found")
    # username change => move entry (beware of token mismatch afterward)
    if req.username:
        if req.username != current_user and req.username in users_db:
            raise HTTPException(status_code=400, detail="Username already exists")
        users_db[req.username] = users_db.pop(current_user)
        u = users_db[req.username]
        # move refresh token if exists
        if current_user in refresh_tokens_db:
            refresh_tokens_db[req.username] = refresh_tokens_db.pop(current_user)
        current_user = req.username
        u["username"] = req.username
    if req.password:
        u["hashed_password"] = hash_password(req.password)
    if req.email is not None:
        u["email"] = req.email
    return {"username": u["username"], "email": u.get("email")}

@app.delete("/me")
def delete_profile(current_user: str = Depends(get_current_user)):
    users_db.pop(current_user, None)
    refresh_tokens_db.pop(current_user, None)
    # remove from meetings, clear host if necessary
    for m in meetings_db.values():
        if current_user in m.get("participants", []):
            m["participants"].remove(current_user)
        if m.get("host") == current_user:
            m["host"] = None
    return {"msg": f"User '{current_user}' deleted successfully"}

# -------------------- MEETINGS (host-controlled) --------------------
@app.post("/meetings", response_model=MeetingOut)
def create_meeting(req: CreateMeetingReq, current_user: str = Depends(get_current_user)):
    meeting_id = str(uuid.uuid4())[:8]
    meeting_link = f"http://localhost:8000/meet/{meeting_id}"
    meetings_db[meeting_id] = {
        "meeting_id": meeting_id,
        "host": current_user,
        "participants": [current_user],
        "meeting_link": meeting_link,
        "title": req.title,
        "scheduled_at": req.scheduled_at,
        "created_at": datetime.utcnow().isoformat(),
        "ice_servers": DEFAULT_ICE_SERVERS,
        "history": [{"action": "created", "user": current_user, "at": datetime.utcnow().isoformat()}]
    }
    chat_db[meeting_id] = []
    return MeetingOut(
        meeting_id=meeting_id,
        meeting_link=meeting_link,
        host=current_user,
        participants=[current_user],
        title=req.title,
        scheduled_at=req.scheduled_at,
        created_at=meetings_db[meeting_id]["created_at"]
    )

@app.get("/meetings", response_model=List[MeetingOut])
def list_meetings(current_user: str = Depends(get_current_user)):
    out = []
    for m in meetings_db.values():
        if current_user in m.get("participants", []):
            out.append(MeetingOut(
                meeting_id=m["meeting_id"],
                meeting_link=m["meeting_link"],
                host=m.get("host"),
                participants=m.get("participants", []),
                title=m.get("title"),
                scheduled_at=m.get("scheduled_at"),
                created_at=m.get("created_at")
            ))
    return out

@app.get("/meetings/{meeting_id}")
def get_meeting(meeting_id: str, current_user: str = Depends(get_current_user)):
    m = meetings_db.get(meeting_id)
    if not m:
        raise HTTPException(status_code=404, detail="Meeting not found")
    if current_user not in m.get("participants", []):
        raise HTTPException(status_code=403, detail="Not a participant")
    return {
        "meeting_id": meeting_id,
        "host": m.get("host"),
        "participants": m.get("participants", []),
        "meeting_link": m.get("meeting_link"),
        "chat_messages": chat_db.get(meeting_id, []),
        "title": m.get("title"),
        "scheduled_at": m.get("scheduled_at"),
        "history": m.get("history", []),
        "ice_servers": m.get("ice_servers", DEFAULT_ICE_SERVERS)
    }

@app.put("/meetings/{meeting_id}")
def update_meeting(meeting_id: str, req: UpdateMeetingReq, current_user: str = Depends(get_current_user)):
    m = meetings_db.get(meeting_id)
    if not m:
        raise HTTPException(status_code=404, detail="Meeting not found")
    if m.get("host") != current_user:
        raise HTTPException(status_code=403, detail="Only host can update meeting")
    if req.title is not None:
        m["title"] = req.title
    if req.scheduled_at is not None:
        m["scheduled_at"] = req.scheduled_at
    m.setdefault("history", []).append({"action": "updated", "user": current_user, "at": datetime.utcnow().isoformat()})
    return {"msg": "Meeting updated", "meeting": m}

@app.delete("/meetings/{meeting_id}")
async def delete_meeting(meeting_id: str, current_user: str = Depends(get_current_user)):
    m = meetings_db.get(meeting_id)
    if not m:
        raise HTTPException(status_code=404, detail="Meeting not found")
    if m.get("host") != current_user:
        raise HTTPException(status_code=403, detail="Only host can delete meeting")
    meetings_db.pop(meeting_id)
    chat_db.pop(meeting_id, None)

    # disconnect websockets if any
    async def _cleanup_ws(mid: str):
        async with ws_lock:
            conns = ws_connections.pop(mid, {})
            for ws in list(conns.values()):
                try:
                    await ws.close()
                except Exception:
                    pass

    # schedule cleanup on running loop
    asyncio.create_task(_cleanup_ws(meeting_id))
    return {"msg": "Meeting deleted"}

@app.post("/meetings/invite")
def invite_meeting(meeting_id: str = Form(...), users: List[str] = Form(...), current_user: str = Depends(get_current_user)):
    m = meetings_db.get(meeting_id)
    if not m:
        raise HTTPException(status_code=404, detail="Meeting not found")
    if m.get("host") != current_user:
        raise HTTPException(status_code=403, detail="Only host can invite participants")
    invited = []
    for u in users:
        if u in users_db and u not in m.get("participants", []):
            m["participants"].append(u)
            invited.append(u)
            m.setdefault("history", []).append({"action": "invited", "by": current_user, "target": u, "at": datetime.utcnow().isoformat()})
            notifications_db.setdefault(u, []).append({
                "id": str(uuid.uuid4()),
                "recipient": u,
                "message": f"You were invited to meeting {meeting_id}",
                "timestamp": datetime.utcnow().isoformat()
            })
    return {"msg": f"Invited users: {invited}", "meeting": m}

@app.get("/meetings/history")
def meeting_history(current_user: str = Depends(get_current_user)):
    hist = []
    for mid, m in meetings_db.items():
        if current_user in m.get("participants", []):
            hist.append({"meeting_id": mid, "meeting_link": m.get("meeting_link"), "host": m.get("host"), "title": m.get("title")})
    return hist

@app.post("/join_meeting")
def join_meeting(req: JoinMeetingReq, current_user: str = Depends(get_current_user)):
    meeting = next((m for m in meetings_db.values() if m.get("meeting_link") == req.meeting_link), None)
    if not meeting:
        raise HTTPException(status_code=404, detail="Meeting not found")
    if current_user not in meeting.get("participants", []):
        meeting["participants"].append(current_user)
        meeting.setdefault("history", []).append({"action": "joined", "user": current_user, "at": datetime.utcnow().isoformat()})
    return {"msg": f"{current_user} joined {req.meeting_link}"}

# -------------------- CHAT & FILES --------------------
# Converted to async to ensure create_task runs with a running event loop
@app.post("/chat/send")
async def send_chat(meeting_id: str = Form(...), message: str = Form(...), current_user: str = Depends(get_current_user)):
    m = meetings_db.get(meeting_id)
    if not m:
        raise HTTPException(status_code=404, detail="Meeting not found")
    if current_user not in m.get("participants", []):
        raise HTTPException(status_code=403, detail="Not a participant")
    entry = {"id": str(uuid.uuid4()), "user": current_user, "message": message, "timestamp": datetime.utcnow().isoformat()}
    chat_db.setdefault(meeting_id, []).append(entry)
    # notify participants optionally
    for p in m.get("participants", []):
        notifications_db.setdefault(p, []).append({
            "id": str(uuid.uuid4()),
            "recipient": p,
            "message": f"New chat in {meeting_id} from {current_user}",
            "timestamp": datetime.utcnow().isoformat()
        })
    # broadcast via websockets if present
    asyncio.create_task(_broadcast_to_meeting(meeting_id, {"type": "chat", "payload": entry}))
    return {"msg": "Message sent", "chat": entry}

@app.get("/chat/messages/{meeting_id}")
def get_chat_messages(meeting_id: str, current_user: str = Depends(get_current_user)):
    m = meetings_db.get(meeting_id)
    if not m:
        raise HTTPException(status_code=404, detail="Meeting not found")
    if current_user not in m.get("participants", []):
        raise HTTPException(status_code=403, detail="Not a participant")
    return chat_db.get(meeting_id, [])

@app.post("/file/upload")
async def upload_file(meeting_id: str = Form(...), file: UploadFile = File(...), current_user: str = Depends(get_current_user)):
    m = meetings_db.get(meeting_id)
    if not m:
        raise HTTPException(status_code=404, detail="Meeting not found")
    if current_user not in m.get("participants", []):
        raise HTTPException(status_code=403, detail="Not a participant")
    file_id = str(uuid.uuid4())
    stored = f"{file_id}_{file.filename}"
    path = os.path.join(UPLOAD_DIR, stored)

    # Use UploadFile's async read
    content = await file.read()
    with open(path, "wb") as f:
        f.write(content)

    files_db[file_id] = {"id": file_id, "meeting_id": meeting_id, "uploader": current_user, "filename": file.filename, "stored": stored, "uploaded_at": datetime.utcnow().isoformat()}
    m.setdefault("history", []).append({"action": "file_uploaded", "user": current_user, "file_id": file_id, "at": datetime.utcnow().isoformat()})
    # notify participants and broadcast
    for p in m.get("participants", []):
        notifications_db.setdefault(p, []).append({
            "id": str(uuid.uuid4()),
            "recipient": p,
            "message": f"New file in meeting {meeting_id}: {file.filename}",
            "timestamp": datetime.utcnow().isoformat()
        })
    asyncio.create_task(_broadcast_to_meeting(meeting_id, {"type": "file_uploaded", "payload": {"file_id": file_id, "filename": file.filename, "uploader": current_user}}))
    return {"msg": "File uploaded", "file_id": file_id}

@app.get("/file/download/{file_id}")
def download_file(file_id: str, current_user: str = Depends(get_current_user)):
    meta = files_db.get(file_id)
    if not meta:
        raise HTTPException(status_code=404, detail="File not found")
    m = meetings_db.get(meta["meeting_id"])
    if m and current_user not in m.get("participants", []):
        raise HTTPException(status_code=403, detail="Not a participant")
    path = os.path.join(UPLOAD_DIR, meta["stored"])
    if not os.path.exists(path):
        raise HTTPException(status_code=404, detail="File missing")
    return FileResponse(path, filename=meta["filename"], media_type="application/octet-stream")

# -------------------- NOTIFICATIONS --------------------
@app.post("/notifications/send")
def send_notification(req: SendNotificationReq, current_user: str = Depends(get_current_user)):
    if req.recipient not in users_db:
        raise HTTPException(status_code=404, detail="Recipient not found")
    note = {"id": str(uuid.uuid4()), "recipient": req.recipient, "message": req.message, "timestamp": datetime.utcnow().isoformat(), "from": current_user}
    notifications_db.setdefault(req.recipient, []).append(note)
    return {"msg": "Notification sent", "notification": note}

@app.get("/notifications", response_model=List[NotificationOut])
def get_notifications(current_user: str = Depends(get_current_user)):
    return notifications_db.get(current_user, [])

# -------------------- WEBSOCKET SIGNALING --------------------
async def _broadcast_to_meeting(meeting_id: str, message: dict):
    async with ws_lock:
        conns = ws_connections.get(meeting_id, {}).copy()
    for client_id, ws in conns.items():
        try:
            await ws.send_json(message)
        except Exception:
            # ignore send errors; disconnect will handle cleanup
            pass

@app.websocket("/ws/{meeting_id}")
async def websocket_signaling(websocket: WebSocket, meeting_id: str):
    await websocket.accept()
    client_id = None
    username = None
    try:
        # Expect first message to be join with token and optional client_id
        init = await websocket.receive_json()
        # expected format: {"type":"join", "token":"...", "client_id":"..."}
        if init.get("type") != "join" or not init.get("token"):
            await websocket.send_json({"type": "error", "message": "Authentication required (send join with token)"})
            await websocket.close()
            return
        token = init.get("token")
        try:
            payload = decode_jwt(token)
            if payload.get("type") != "access":
                raise JWTError()
            username = payload.get("sub")
            if not username or username not in users_db:
                raise JWTError()
        except JWTError:
            await websocket.send_json({"type": "error", "message": "Invalid token"})
            await websocket.close()
            return
        m = meetings_db.get(meeting_id)
        if not m:
            await websocket.send_json({"type": "error", "message": "Meeting not found"})
            await websocket.close()
            return
        if username not in m.get("participants", []):
            await websocket.send_json({"type": "error", "message": "Not a participant"})
            await websocket.close()
            return
        client_id = init.get("client_id") or str(uuid.uuid4())
        async with ws_lock:
            ws_connections.setdefault(meeting_id, {})[client_id] = websocket
        # announce join
        await _broadcast_to_meeting(meeting_id, {"type": "participant-joined", "client_id": client_id, "username": username})
        # main loop
        while True:
            payload = await websocket.receive_json()
            t = payload.get("type")
            if t in ("offer", "answer", "ice"):
                target = payload.get("target_client_id")
                msg = {"type": t, "from": client_id, "payload": payload.get("payload")}
                if target:
                    async with ws_lock:
                        target_ws = ws_connections.get(meeting_id, {}).get(target)
                    if target_ws:
                        await target_ws.send_json(msg)
                else:
                    await _broadcast_to_meeting(meeting_id, msg)
            elif t == "chat":
                # broadcast chat via websocket and save
                chat_msg = {"id": str(uuid.uuid4()), "user": username, "message": payload.get("message"), "timestamp": datetime.utcnow().isoformat()}
                chat_db.setdefault(meeting_id, []).append(chat_msg)
                await _broadcast_to_meeting(meeting_id, {"type": "chat", "payload": chat_msg})
            elif t == "leave":
                break
            else:
                # unknown type: broadcast raw signal
                await _broadcast_to_meeting(meeting_id, {"type": "signal", "from": client_id, "payload": payload})
    except WebSocketDisconnect:
        pass
    finally:
        # cleanup
        if client_id:
            async with ws_lock:
                conns = ws_connections.get(meeting_id, {})
                if client_id in conns:
                    conns.pop(client_id, None)

        # notify others
        try:
            await _broadcast_to_meeting(meeting_id, {"type": "participant-left", "client_id": client_id, "username": username})
        except Exception:
            pass

        try:
            await websocket.close()
        except Exception:
            pass

# -------------------- HEALTH --------------------
@app.get("/health")
def health():
    return {"status": "ok", "time": datetime.utcnow().isoformat()}

# -------------------- STARTUP SAMPLE DATA (optional) --------------------
@app.on_event("startup")
def startup_event():
    # Add small demo users
    if "alice" not in users_db:
        users_db["alice"] = {"username": "alice", "hashed_password": hash_password("alicepass"), "email": "alice@example.com"}
    if "bob" not in users_db:
        users_db["bob"] = {"username": "bob", "hashed_password": hash_password("bobpass"), "email": "bob@example.com"}
    # Optionally create a sample meeting
    if not meetings_db:
        mid = str(uuid.uuid4())[:8]
        meetings_db[mid] = {
            "meeting_id": mid,
            "host": "alice",
            "participants": ["alice", "bob"],
            "meeting_link": f"http://localhost:8000/meet/{mid}",
            "title": "Sample Meeting",
            "scheduled_at": None,
            "created_at": datetime.utcnow().isoformat(),
            "ice_servers": DEFAULT_ICE_SERVERS,
            "history": [{"action": "created", "user": "alice", "at": datetime.utcnow().isoformat()}]
        }
        chat_db[mid] = []

# -------------------- NOTES --------------------
# - This is an in-memory demo. Replace users_db/meetings_db/... with a database (Postgres/SQLite) for persistent storage.
# - Use env variable for SECRET_KEY in production.
# - Add TURN (coturn) and inject credentials into ice_servers for real-world NAT traversal.
# - For horizontal scaling, use Redis (or other) for pub/sub of signaling messages and to store connection metadata.
# - Implement file size limits, virus scanning, and authentication checks for uploaded files in production.
