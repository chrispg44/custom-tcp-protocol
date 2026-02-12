# Custom TCP Protocol

A **secure and reliable transport protocol** implemented in C over UDP.  
This project re-creates key features of TCP—connection setup, acknowledgments, retransmission, and window control—while integrating a cryptographic handshake for authentication and confidentiality.

---

## Overview

`custom-tcp-protocol` is a user-space networking project that simulates the behavior of TCP on top of UDP sockets.  
It combines:
- **Transport reliability** (like TCP)
- **Security** (like TLS)
- **Modular design** separating transport, I/O, and cryptography

This project demonstrates how core Internet transport and security protocols work internally.

---

## Features

- **Reliable transport**  
  Implements packet sequencing, acknowledgments, retransmissions, and a sliding window over UDP.

- **Secure handshake**  
  Nonce-based mutual authentication with Elliptic Curve Diffie–Hellman (ECDH) key exchange and HMAC verification.

- **Encrypted communication**  
  Data exchanged after the handshake is protected using shared keys derived during the session setup.

- **Modular architecture**  
  Clean separation between:
  - `transport.c`: reliable data delivery  
  - `sec.c` / `security.c`: handshake and cryptography  
  - `client.c` / `server.c`: application-level endpoints  
  - `io.c`: input/output abstraction  

---

