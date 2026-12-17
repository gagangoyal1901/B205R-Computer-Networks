"""Tkinter demonstration client with contacts, history, and file sharing."""
import argparse
import tkinter as tk
from tkinter import ttk, messagebox, filedialog
from pathlib import Path
import queue
from .client import Client
from .settings import load
from .protocol import encode_file,decode_file,safe_name

class App:
    def __init__(self,root,cfg):
        self.root=root
        self.cfg=cfg
        self.client=None
        self.user=None
        self.pending={}
        self.peer=tk.StringVar()
        self.status=tk.StringVar(value="Connect to the server")
        root.title("LinkDesk Messenger")
        root.geometry("840x600")
        root.minsize(650,450)
        root.protocol("WM_DELETE_WINDOW",self.close)
        frame=ttk.Frame(root,padding=16)
        frame.pack(fill="both",expand=True)
        ttk.Label(frame,text="LinkDesk Messenger",font=("Arial",20,"bold")).pack(anchor="w")
        self.auth=ttk.Frame(frame)
        self.auth.pack(fill="x",pady=12)
        ttk.Label(self.auth,text="Username").grid(row=0,column=0)
        self.name=ttk.Entry(self.auth,width=18)
        self.name.grid(row=0,column=1,padx=5)
        ttk.Label(self.auth,text="Password").grid(row=0,column=2)
        self.password=ttk.Entry(self.auth,show="*",width=18)
        self.password.grid(row=0,column=3,padx=5)
        for i,(label,action) in enumerate([("Register","register"),("Sign in","login")]):
            ttk.Button(self.auth,text=label,command=lambda a=action:self.authenticate(a)).grid(row=0,column=i+4,padx=3)
        self.body=ttk.Frame(frame)
        left=ttk.Frame(self.body,padding=(0,0,12,0))
        left.pack(side="left",fill="y")
        ttk.Label(left,text="Contacts").pack(anchor="w")
        self.contacts=tk.Listbox(left,width=25,height=15)
        self.contacts.pack(fill="y",expand=True,pady=5)
        self.contacts.bind("<<ListboxSelect>>",self.select_contact)
        ttk.Button(left,text="Refresh",command=self.refresh).pack(fill="x")
        right=ttk.Frame(self.body)
        right.pack(side="left",fill="both",expand=True)
        top=ttk.Frame(right)
        top.pack(fill="x")
        ttk.Label(top,text="Recipient").pack(side="left")
        ttk.Entry(top,textvariable=self.peer,width=17).pack(side="left",padx=5)
        for label,callback in [("Add",lambda:self.contact(True)),("Remove",lambda:self.contact(False)),("History",self.history)]:
            ttk.Button(top,text=label,command=callback).pack(side="left",padx=2)
        self.chat=tk.Text(right,state="disabled",wrap="word",height=15)
        self.chat.pack(fill="both",expand=True,pady=8)
        self.entry=ttk.Entry(right)
        self.entry.pack(fill="x")
        self.entry.bind("<Return>",lambda _:self.send_text())
        buttons=ttk.Frame(right)
        buttons.pack(fill="x",pady=4)
        ttk.Button(buttons,text="Send text",command=self.send_text).pack(side="left")
        ttk.Button(buttons,text="Send photo / file",command=self.send_file).pack(side="left",padx=5)
        ttk.Button(buttons,text="Disconnect",command=self.disconnect).pack(side="right")
        ttk.Label(frame,textvariable=self.status).pack(side="bottom",anchor="w",pady=6)
        root.after(80,self.poll)
        root.after(30000,self.keepalive)

    def connect(self):
        if self.client is None or self.client.closed.is_set():
            self.client=Client(self.cfg)
        return self.client

    def req(self,action,callback=None,**fields):
        try:
            rid=self.connect().request(action,**fields)
            self.pending[rid]=callback
        except (OSError,ValueError,queue.Full) as exc:
            messagebox.showerror("Connection",str(exc))

    def authenticate(self,action):
        def done(r):
            if action=="register":
                self.status.set(r["message"])
            else:
                self.user=r["username"]
                self.auth.pack_forget()
                self.body.pack(fill="both",expand=True)
                self.status.set("Signed in as "+self.user)
                self.refresh()
        self.req(action,done,username=self.name.get(),password=self.password.get())

    def append(self,text,clear=False):
        self.chat.configure(state="normal")
        if clear:
            self.chat.delete("1.0","end")
        self.chat.insert("end",text+"\n")
        self.chat.see("end")
        self.chat.configure(state="disabled")

    def display(self,m):
        self.append(f'{m["created"]} | {m["sender"]} → {m["recipient"]}: {m["text"]}')

    def refresh(self):
        def done(r):
            self.contacts.delete(0,"end")
            for c in r["contacts"]:
                self.contacts.insert("end",c["username"]+(" (online)" if c["online"] else " (offline)"))
        self.req("contacts",done)

    def select_contact(self,event):
        selected=self.contacts.curselection()
        if selected:
            self.peer.set(self.contacts.get(selected[0]).split(" ")[0])
            self.history()

    def contact(self,add):
        self.req("add_contact" if add else "remove_contact",lambda _:self.refresh(),peer=self.peer.get())

    def history(self):
        peer=self.peer.get()
        def done(r):
            if peer!=self.peer.get():
                return
            self.append("Conversation with "+peer,clear=True)
            for m in r["messages"]:
                self.display(m)
        self.req("history",done,peer=peer)

    def send_text(self):
        text=self.entry.get()
        if not text.strip():
            return
        self.entry.delete(0,"end")
        def done(r):
            self.display(r["message"])
            self.status.set("Forwarded to recipient" if r["forwarded"] else "Saved; available in history")
        self.req("text",done,peer=self.peer.get(),text=text)

    def send_file(self):
        path=filedialog.askopenfilename()
        if not path:
            return
        try:
            name,data=encode_file(path)
            self.status.set("Sending file…")
            self.req("file",lambda r:self.status.set(r["message"]),peer=self.peer.get(),name=name,data=data)
        except (OSError,ValueError) as exc:
            messagebox.showerror("File",str(exc))

    def receive_file(self,m):
        try:
            name=safe_name(m["name"])
            data=decode_file(m["data"])
            self.append(f'File from {m["sender"]}: {name} ({len(data)} bytes)')
            if messagebox.askyesno("Incoming file",f'Save {name} from {m["sender"]}? Only accept files you trust.'):
                path=filedialog.asksaveasfilename(initialfile=name)
                if path:
                    Path(path).write_bytes(data)
                    self.status.set("File saved")
        except (ValueError,OSError) as exc:
            messagebox.showerror("File",str(exc))

    def poll(self):
        if self.client:
            while True:
                try:
                    m=self.client.events.get_nowait()
                except queue.Empty:
                    break
                kind=m.get("type")
                if kind=="response":
                    cb=self.pending.pop(m["id"],None)
                    if not m["ok"]:
                        self.status.set(m["error"])
                        messagebox.showerror("Request failed",m["error"])
                    elif cb:
                        cb(m)
                elif kind=="text":
                    self.display(m)
                elif kind=="file":
                    self.receive_file(m)
                elif kind=="disconnect":
                    self.disconnect()
                    break
        self.root.after(80,self.poll)

    def keepalive(self):
        if self.client and not self.client.closed.is_set():
            self.req("ping")
            if self.user:
                self.refresh()
        self.root.after(30000,self.keepalive)

    def disconnect(self):
        if self.client:
            self.client.close()
        self.client=None
        self.user=None
        self.pending.clear()
        self.body.pack_forget()
        self.auth.pack(fill="x",pady=12)
        self.append("",clear=True)
        self.status.set("Disconnected")

    def close(self):
        if self.client:
            self.client.close()
        self.root.destroy()

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("--config",default="config.json")
    cfg=load(parser.parse_args().config)
    root=tk.Tk()
    App(root,cfg)
    root.mainloop()

if __name__=="__main__":
    main()
