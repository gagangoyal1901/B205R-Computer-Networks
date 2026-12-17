"""Reusable asynchronous network client; GUI never reads directly from sockets."""
import socket
import threading
import uuid
import queue
from . import protocol as p
from .settings import client_tls

class Client:
    def __init__(self,cfg):
        self.sock = socket.create_connection((cfg["host"],cfg["port"]),timeout=5)
        try:
            tls = client_tls(cfg)
            if tls:
                self.sock = tls.wrap_socket(self.sock,server_hostname=cfg["server_name"])
            self.sock.settimeout(None)
        except Exception:
            self.sock.close()
            raise
        self.events = queue.Queue()
        self.outgoing = queue.Queue(maxsize=32)
        self.closed = threading.Event()
        threading.Thread(target=self.read,daemon=True).start()
        threading.Thread(target=self.write,daemon=True).start()

    def request(self,action,**fields):
        if self.closed.is_set():
            raise OSError("Disconnected")
        rid = uuid.uuid4().hex
        self.outgoing.put_nowait({"id":rid,"action":action,**fields})
        return rid

    def read(self):
        try:
            while not self.closed.is_set():
                self.events.put(p.receive(self.sock))
        except (OSError,EOFError,p.ProtocolError):
            self.events.put({"type":"disconnect"})
        finally:
            self.close()

    def write(self):
        try:
            while not self.closed.is_set():
                try:
                    obj = self.outgoing.get(timeout=.5)
                except queue.Empty:
                    continue
                p.send(self.sock,obj)
        except (OSError,p.ProtocolError):
            self.events.put({"type":"disconnect"})
            self.close()

    def close(self):
        self.closed.set()
        try:
            self.sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        self.sock.close()
