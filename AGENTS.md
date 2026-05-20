# gowireshark-server Agent Rules

`gowireshark-server` is the HTTP and realtime-capture service layer. Keep Agent prompt assets and IDE-specific configuration out of this repository.

## Boundaries

- Own HTTP APIs, uploads, auth, offline session management, live capture sessions, export behavior, and deployment files.
- Use `gowireshark` for dissection and `gocapture` for realtime packet sources.
- Do not add RAG, Zeek analysis, Trae/Codex prompt rules, or MCP adapter logic here.

## Engineering Rules

- Keep offline session reuse explicit and safe under concurrent requests.
- Do not hide mutable live-capture state behind stateless load balancing unless sticky routing or external state is implemented.
- Keep generated binaries, local pcaps, image archives, and IDE files out of git.

## Validation

Run before handing off server changes:

```bash
go test ./...
```
