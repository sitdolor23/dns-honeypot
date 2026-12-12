import os

LOG_FILE = "/mnt/honeypot-logs/dns_honeypot.json" #usb-mounted
# Where queries that are not in the fake zone are forwarded (set DNS_UPSTREAM to your own resolver).
UPSTREAM_DNS = (os.environ.get("DNS_UPSTREAM", "1.1.1.1"), 53)
LISTEN_PORT = 53
LISTEN_HOST = "0.0.0.0"
