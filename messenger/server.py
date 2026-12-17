"""Concurrent central server; authenticated identities are bound to connections."""
import argparse
import logging
import socket
import threading
from pathlib import Path
from . import protocol as p
from .database import Database, valid_user, stamp
from .settings import load, server_tls

LOG = logging.getLogger(__name__)

class Session:
    def __init__(self, sock):
        self.sock = sock
        self.lock = threading.Lock()
        self.user = None
        self.failures = 0

    def send(self, msg):
        # Serialize complete frames to prevent concurrent writers interleaving bytes.
        with self.lock:
            p.send(self.sock, msg)

class Server:
    def __init__(self, cfg):
        self.cfg = cfg
        self.db = Database(cfg["database"])
        self.tls = server_tls(cfg)
        self.online = {}
        self.connections = set()
        self.lock = threading.RLock()
        self.slots = threading.BoundedSemaphore(32)
        self.stop = threading.Event()
        self.ready = threading.Event()
        self.listener = None

    def serve(self):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
            self.listener = listener
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            listener.bind((self.cfg["host"], self.cfg["port"]))
            listener.listen(32)
            listener.settimeout(.5)
            self.address = listener.getsockname()
            self.ready.set()
            LOG.info("Listening on %s; TLS=%s",self.address,bool(self.tls))
            while not self.stop.is_set():
                try:
                    sock, address = listener.accept()
                except socket.timeout:
                    continue
                except OSError:
                    if self.stop.is_set():
                        break
                    raise
                if not self.slots.acquire(blocking=False):
                    sock.close()
                    continue
                with self.lock:
                    self.connections.add(sock)
                threading.Thread(target=self.handle,args=(sock,address),daemon=True).start()

    def shutdown(self):
        self.stop.set()
        with self.lock:
            for sock in list(self.connections):
                try:
                    sock.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
                sock.close()

    def handle(self, raw, address):
        sock = raw
        session = None
        try:
            raw.settimeout(120)
            if self.tls:
                sock = self.tls.wrap_socket(raw, server_side=True)
                with self.lock:
                    self.connections.discard(raw)
                    self.connections.add(sock)
            session = Session(sock)
            while not self.stop.is_set():
                request = p.receive(sock)
                rid = request.get("id")
                if not isinstance(rid, str) or len(rid)>64:
                    raise p.ProtocolError("Missing request ID")
                try:
                    data = self.dispatch(session, request)
                    session.send({"type":"response","id":rid,"ok":True,**data})
                except (ValueError, TypeError) as exc:
                    session.send({"type":"response","id":rid,"ok":False,"error":str(exc)})
                    if session.failures >= 5:
                        break
        except (EOFError, OSError, p.ProtocolError):
            LOG.info("Disconnected %s",address)
        except Exception:
            LOG.exception("Unexpected session failure")
        finally:
            with self.lock:
                if session and session.user and self.online.get(session.user) is session:
                    del self.online[session.user]
                self.connections.discard(raw)
                self.connections.discard(sock)
            sock.close()
            self.slots.release()

    def deliver(self, peer, event):
        with self.lock:
            target = self.online.get(peer)
        if target:
            try:
                target.send(event)
                return True
            except (OSError,p.ProtocolError):
                LOG.warning("Delivery failed")
        return False

    def dispatch(self, s, r):
        action = r.get("action")
        if action == "ping":
            return {"message":"pong"}
        if action in ("register","login"):
            if s.user:
                raise ValueError("Already authenticated")
            name,password = r.get("username"),r.get("password")
            if action == "register":
                self.db.register(name,password)
                LOG.info("Registration completed")
                return {"message":"Registered; please sign in"}
            if not self.db.authenticate(name,password):
                s.failures += 1
                raise ValueError("Invalid credentials")
            with self.lock:
                if name in self.online:
                    raise ValueError("Account already connected")
                self.online[name] = s
                s.user = name
            s.failures = 0
            LOG.info("Authenticated session")
            return {"username":name}
        if not s.user:
            raise ValueError("Authentication required")
        if action == "contacts":
            with self.lock:
                online = set(self.online)
            return {"contacts":[{"username":n,"online":n in online} for n in self.db.contacts(s.user)]}
        peer = r.get("peer")
        if not valid_user(peer) or peer == s.user or not self.db.exists(peer):
            raise ValueError("Unknown recipient")
        if action in ("add_contact","remove_contact"):
            self.db.contact(s.user,peer,action=="add_contact")
            return {"message":"Contact updated"}
        if action == "history":
            return {"messages":self.db.history(s.user,peer)}
        if action == "text":
            body = r.get("text")
            if not isinstance(body,str) or not body.strip() or len(body)>p.MAX_TEXT:
                raise ValueError("Enter 1–4000 characters")
            msg = self.db.store(s.user,peer,body)
            delivered = self.deliver(peer,{"type":"text",**msg})
            return {"message":msg,"forwarded":delivered}
        if action == "file":
            name = p.safe_name(r.get("name"))
            data = p.decode_file(r.get("data"))
            forwarded = self.deliver(peer,{"type":"file","sender":s.user,"name":name,"data":r["data"],"size":len(data),"created":stamp()})
            if not forwarded:
                raise ValueError("Recipient offline or unavailable; file not stored")
            return {"message":"File forwarded"}
        raise ValueError("Unknown action")

def main():
    args = argparse.ArgumentParser()
    args.add_argument("--config",default="config.json")
    cfg = load(args.parse_args().config)
    Path(cfg["log_file"]).parent.mkdir(parents=True,exist_ok=True)
    logging.basicConfig(level=logging.INFO,format="%(asctime)s %(levelname)s %(message)s",handlers=[logging.FileHandler(cfg["log_file"],encoding="utf-8"),logging.StreamHandler()])
    server = Server(cfg)
    try:
        server.serve()
    except KeyboardInterrupt:
        LOG.info("Stopping")
    finally:
        server.shutdown()

if __name__ == "__main__":
    main()
