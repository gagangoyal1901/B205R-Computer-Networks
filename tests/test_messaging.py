"""Loopback integration tests: real TCP, temporary database, two users."""
import base64
import socket
import struct
import tempfile
import threading
import unittest
from pathlib import Path
from messenger import protocol as p
from messenger.server import Server
from messenger.client import Client

class ProtocolTests(unittest.TestCase):
    def test_frame_fragmentation(self):
        a,b=socket.socketpair()
        try:
            payload=b'{"type":"test"}'
            frame=struct.pack("!I",len(payload))+payload
            for byte in frame:
                a.sendall(bytes([byte]))
            self.assertEqual(p.receive(b),{"type":"test"})
        finally:
            a.close(); b.close()

    def test_oversized_frame(self):
        a,b=socket.socketpair()
        try:
            a.sendall(struct.pack("!I",p.MAX_FRAME+1))
            with self.assertRaises(p.ProtocolError):
                p.receive(b)
        finally:
            a.close(); b.close()

    def test_file_validation(self):
        self.assertEqual(p.decode_file("aGVsbG8="),b"hello")
        for name in ("../bad","..","C:bad","a/b"):
            with self.assertRaises(ValueError):
                p.safe_name(name)
        with self.assertRaises(ValueError):
            p.decode_file("not base64!")

class MessagingTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.cfg={"host":"127.0.0.1","port":0,"database":str(Path(self.tmp.name)/"test.db"),"tls":False}
        self.server=Server(self.cfg)
        self.thread=threading.Thread(target=self.server.serve,daemon=True)
        self.thread.start()
        self.assertTrue(self.server.ready.wait(3))
        self.cfg["port"]=self.server.address[1]
        self.a=Client(self.cfg)
        self.b=Client(self.cfg)

    def tearDown(self):
        self.a.close(); self.b.close()
        self.server.shutdown()
        self.thread.join(3)
        self.tmp.cleanup()

    def request(self,c,action,**kw):
        rid=c.request(action,**kw)
        response=c.events.get(timeout=5)
        self.assertEqual(response.get("id"),rid)
        return response

    def test_full_workflow(self):
        def req(c,action,**kw):
            r=self.request(c,action,**kw)
            self.assertTrue(r["ok"],r)
            return r
        self.assertFalse(self.request(self.a,"contacts")["ok"])
        for c,user in [(self.a,"alice"),(self.b,"bob")]:
            req(c,"register",username=user,password="testpass123")
        self.assertFalse(self.request(self.a,"login",username="alice",password="wrongpass")["ok"])
        req(self.a,"login",username="alice",password="testpass123")
        req(self.b,"login",username="bob",password="testpass123")
        req(self.a,"add_contact",peer="bob")
        self.assertEqual(req(self.a,"contacts")["contacts"],[{"username":"bob","online":True}])
        sent=req(self.a,"text",peer="bob",text="Hello ✓",sender="forged")
        self.assertEqual(sent["message"]["sender"],"alice")
        self.assertTrue(sent["forwarded"])
        received=self.b.events.get(timeout=5)
        self.assertEqual(received["text"],"Hello ✓")
        self.assertEqual(received["sender"],"alice")
        self.assertEqual(req(self.b,"history",peer="alice")["messages"][0]["text"],"Hello ✓")
        encoded=base64.b64encode(b"file contents").decode()
        req(self.b,"file",peer="alice",name="sample.txt",data=encoded)
        self.assertEqual(p.decode_file(self.a.events.get(timeout=5)["data"]),b"file contents")
        # A small PNG signature payload proves binary preservation as well.
        binary=b"\x89PNG\r\n\x1a\n\x00\xff"
        req(self.a,"file",peer="bob",name="sample.png",data=base64.b64encode(binary).decode())
        self.assertEqual(p.decode_file(self.b.events.get(timeout=5)["data"]),binary)
        req(self.a,"remove_contact",peer="bob")
        self.assertEqual(req(self.a,"contacts")["contacts"],[])
        self.b.close()
        # Wait for the server to observe TCP closure before exercising offline behavior.
        import time
        for _ in range(100):
            with self.server.lock:
                if "bob" not in self.server.online:
                    break
            time.sleep(.02)
        self.assertFalse(req(self.a,"text",peer="bob",text="Offline message")["forwarded"])
        self.assertFalse(self.request(self.a,"file",peer="bob",name="sample.txt",data=encoded)["ok"])
        self.assertEqual(len(req(self.a,"history",peer="bob")["messages"]),2)

if __name__=="__main__":
    unittest.main()
