# LogLens – Simplified Security Log Analysis

LogLens is a lightweight security log analysis project. It parses Apache/Nginx web server logs, detects suspicious request patterns using a configurable signature library, and presents analysis through a web interface.

## Source code

The complete project is currently inside:

`LogLens_Source_Reviewed/LogLens/`

Key components:
- `backend/parser/log_parser.py` – web server log parsing
- `backend/detector/signatures.json` – detection signatures
- `backend/detector/threat_detector.py` – threat detection
- `frontend/` – React/Vite user interface
- `tests/` – backend tests and benchmark scripts

See the project README at [LogLens/README.md](LogLens_Source_Reviewed/LogLens/README.md) for setup and usage instructions.

## Deployment

A public live deployment is not available yet. The hosted application link will be added after deployment and verification.
