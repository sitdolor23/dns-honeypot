# DNS Honeypot

A small UDP DNS honeypot written in Python with [dnslib](https://github.com/paulc/dnslib). It serves a fake internal zone (`corp.local`) so anything probing for internal hostnames gets plausible answers, and logs every query as a JSON line.

## What it does

- Listens on UDP port 53 and parses each query (malformed packets are logged and dropped).
- Answers names in the fake zone (`admin`, `db01`, `vpn`, plus a `flag` TXT record) from `dns_honeypot/zone.py`.
- Forwards everything else to an upstream resolver and relays the real answer.
- Logs every query, malformed packet and failed forward to a JSON file.

## Structure

- `main.py` - entry point
- `dns_honeypot/config.py` - listen address and port, log path, upstream resolver
- `dns_honeypot/server.py` - receive, answer or forward, reply
- `dns_honeypot/zone.py` - the fake zone
- `dns_honeypot/logger.py` - JSON event logging

## Running it

```
pip install -r requirements.txt
sudo python main.py        # port 53 needs privileges
```

Set `DNS_UPSTREAM` to choose the upstream resolver (default `1.1.1.1`). The log path in `config.py` points at a mounted drive; change it for your machine.

## Security warning

Forwarding unknown names upstream turns the honeypot into an **open DNS forwarder** when it is reachable from the internet, which can be abused for reflection attacks. Only expose it on a trusted network, or change it to return `NXDOMAIN`/`REFUSED` for names outside the zone.

## License

MIT, see `LICENSE`.
