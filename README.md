# L7Proxy

A layer-7 HTTP reverse proxy and firewall. It inspects requests and applies allow/deny rules by path, method, headers, source IP, and rate limits.

## Quick start

```bash
l7proxy --backend http://127.0.0.1:9000 --listen 127.0.0.1:8080 --rules rules.json
```

## Limits

- HTTP only; no TLS termination yet
- Simple token-bucket rate limiting