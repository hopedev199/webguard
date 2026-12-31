# webguard

Lightweight web vulnerability scanner for authorized testing, built for Termux and Linux.
Sister tool to apiguard: https://github.com/hopedev199/apiguard

## Features
- Crawler for links and forms
- Reflected XSS (GET and POST form)
- Error-based SQL injection (GET and POST form)
- IDOR check on numeric IDs, with sensitive-data filter
- Exposed files: /.env, /.git/config, /backup.zip
- Missing security headers, deduplicated
- Authenticated scanning with --cookie
- JSON report

## Install
    git clone https://github.com/hopedev199/webguard.git
    cd webguard
    pip install -r requirements.txt

## Usage
    python3 webguard.py https://example.com
    python3 webguard.py http://127.0.0.1:5000 --cookie "session=alice123" -o report.json
    python3 webguard.py --help

## Test it yourself
    pip install flask
    python3 examples/vuln_app.py &
    python3 webguard.py http://127.0.0.1:5000 --cookie "session=alice123"
Expected: 14 findings, 11 HIGH including IDOR, XSS, SQLi, exposed .env

    python3 examples/secure_app.py &
    python3 webguard.py http://127.0.0.1:5001 --cookie "session=alice123"
Expected: 0 findings

## Legal
Only scan websites you own or have explicit permission to test, such as bug bounty programs in scope.

## License
MIT
