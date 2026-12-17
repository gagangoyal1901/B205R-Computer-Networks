# LinkDesk — Python Network Messaging Project

A client–server networking coursework reference implementation. The messaging
application uses TCP, a framed application protocol, SQLite, and a Tkinter GUI.
Task 2 includes an offline Wireshark/TShark analysis utility and a firewall
policy worksheet. No university capture was supplied, so Task 2 findings are
not claimed or fabricated.

## Quick start (Windows)

1. Extract this ZIP into a normal writable folder. Install Python 3.10+ with
   PATH and Tcl/Tk support. No pip packages are needed for the messaging app.
2. In the extracted project folder double-click **start_server.bat**.
3. Double-click **start_client.bat** twice to open two independent GUI clients.
4. Register alice and bob in separate windows, using different demonstration
   passwords of at least eight characters. Then sign in.
5. In Alice's Recipient field enter bob, click Add, and send a text message.
   Bob can add alice to his contacts in the same way.
6. Select Send photo / file and choose a harmless local sample. Bob can accept
   and save it. Files are forwarded only when the peer is online.
7. Use History to retrieve the latest 100 persisted messages. Contacts display
   the status recorded when Refresh is pressed (also refreshed periodically).
8. Disconnect both clients and stop the server with Ctrl+C.

Equivalent terminal commands, each in the project root:

    python -m messenger.server
    python -m messenger.gui
    python -m messenger.gui

Run automated verification:

    python -m unittest discover -v

## Documentation

- [Technical design and protocol analysis](docs/technical_documentation.md)
- [Demo and verification guide](docs/demo_guide.md)
- [Actual automated test results](docs/test_results.txt)
- [Capture analysis instructions and report worksheet](wireshark/README.md)
- [Provisional firewall policy](wireshark/firewall_policy.csv)

## Configuration and security

The default is loopback TCP on port 5050. This is a local teaching demo,
not an Internet-hosted service. Credentials and content traverse the default
loopback connection without transport encryption; the database contains
plaintext message bodies and salted password hashes. Do not use real secrets.
For an authorized LAN deployment, enable TLS using a server certificate,
private key, and trusted CA file; set the client configuration host and
certificate hostname to the correct server. Never disable certificate
verification. TLS code is included but it was not exercised in the automated
test run. Use the same default config for local demos.

Data and logs are generated at runtime in storage/ and logs/. Do not commit
either, private keys, or any packet captures. Text stored in history can be
read by a local administrator. The server permits authenticated users to send
messages to registered peers, including peers not yet added as contacts.
There is no end-to-end encryption, moderation, or production authentication
rate limiter. Transfers are binary-safe, limited to 5 MiB, not persisted,
not scanned, and require the recipient to choose whether and where to save.

The default listener is IPv4. Use a separate configuration file via
--config path for custom deployment. The server limits concurrent sessions
to 32; idle sessions time out after 120 seconds, and the GUI sends keepalives.
The password hashes use PBKDF2-HMAC-SHA256 with per-user random salts.
Never expose this teaching implementation to an untrusted network.

## GitHub submission

Create an empty repository in your own GitHub account. In this project
directory run:

    git init
    git add .
    git commit -m "Initial networking coursework project"
    git branch -M main
    git remote add origin <your-repository-url>
    git push -u origin main

Replace the placeholder with the real repository URL. Review the files first
and grant the tutor access (public repository only if permitted; otherwise
invite their account). No repository was created by this package.
