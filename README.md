# mitm_relay — SOCKS Wrapper for Windows

A small compatibility wrapper and README for **jrmdev/mitm_relay** that makes the tool easy to use from Windows with proxy-redirection tools that only understand **SOCKS** (for example: Proxifier, ProxyInject). This fork does **not** change the original mitm_relay logic — it adds a lightweight SOCKS5 listener that accepts redirected connections from Windows apps and forwards them into mitm_relay relays so Burp (or any HTTP interception proxy) can inspect the traffic.

> Upstream: [https://github.com/jrmdev/mitm_relay](https://github.com/jrmdev/mitm_relay)

---

## Why this wrapper

`mitm_relay` is a great hack to MiTM arbitrary TCP/UDP protocols by wrapping messages inside HTTP POSTs and forwarding them to an HTTP interception proxy (Burp). Many Windows-only thick-client apps cannot be configured to use an HTTP proxy directly, and popular Windows proxy-redirection tools (Proxifier, ProxyInject) only redirect to SOCKS proxies. This wrapper fills that gap by exposing a local SOCKS5 endpoint that those tools can redirect to.


## What changed / what’s included

* `mitm_relay_socks.py` — a tiny SOCKS5 server that forwards incoming connections to mitm_relay relay ports. Works for both TCP (main use-case) and basic UDP tunneling if required.
* `README-windows.md` — usage notes and examples for Windows + Proxifier / ProxyInject.
* Minor helper script `start_all.bat` — convenience batch file to launch mitm_relay + socks wrapper on Windows (optional).

The core `mitm_relay.py` is left intact and compatible with the upstream project. This wrapper simply lets Windows apps talk to mitm_relay via SOCKS.

---

## Quick start (typical workflow)

1. Install prerequisites (on your workstation):

   * Python 3.8+
   * Burp Suite (or any HTTP interception proxy) running and listening on an HTTP proxy port (default: `127.0.0.1:8080`).

2. Start mitm_relay_socks.py  and create a relay

   ```bash
   # -l 0.0.0.0 listen on all interfaces
   # -p 127.0.0.1:8080  your burpsuite proxy config
   # -r <protocol>:<local_port>:<target_host>:<target_port>
   # proto — tcp or udp (protocol to relay).
   # local_port — the port on the local machine where mitm_relay will listen for the client's redirected traffic. (Clients connect to this port.)
   # target_host — the remote server hostname or IP that the client really intends to reach.
   # target_port — the remote server port (the service port on target_host).

   # Example:
   python mitm_relay_socks.py -l 0.0.0.0 -p 127.0.0.1:8080 -r tcp:12345:192.168.28.131:8083 -S 127.0.0.1:12345
   ```

 


5. Intercept in Burp:

   * mitm_relay will wrap traffic into HTTP POST requests which Burp will intercept. Look for URLs containing `CLIENT_REQUEST` and `SERVER_RESPONSE` (same behavior as upstream).
---

