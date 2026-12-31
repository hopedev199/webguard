# webguard

Lightweight web vulnerability scanner for authorized testing, built for Termux and Linux.
Sister tools: apiguard https://github.com/hopedev199/apiguard and sec7 https://github.com/hopedev199/sec7


## Demo output

Vulnerable example app:
    [*] Scanning http://127.0.0.1:5000
    [HIGH] Exposed file: /.env
          http://127.0.0.1:5000/.env
    [HIGH] Possible IDOR in ?id=
          http://127.0.0.1:5000/dashboard?id=2
          id=1: 'Alice private balance $500' | id=2: 'Bob private balance $9000'
    [HIGH] Possible XSS in form field 'name'
          http://127.0.0.1:5000/comment
    [HIGH] Possible SQL Injection in ?id=
          http://127.0.0.1:5000/product?id=1%27
    [HIGH] Possible Reflected XSS in ?q=
          http://127.0.0.1:5000/search?q=phone
    [HIGH] Possible Open Redirect in ?next=
          http://127.0.0.1:5000/redirect?next=https%3A%2F%2Fevil.example.com%2F
          Location: https://evil.example.com/
    [+] Done. Visited 7 pages, 15 findings

Secure example app:
    [*] Scanning http://127.0.0.1:5001
    [+] Done. Visited 7 pages, 0 findings

If webguard helps you, please star the repo.

## Features
- Crawler for links and forms
- Reflected XSS (GET and POST form)
- Error-based SQL injection (GET and POST form)
- IDOR check on numeric IDs, with sensitive-data filter
- Open redirect check on redirect parameters (next, url, return, etc.)
- Exposed files: /.env, /.git/config, /backup.zip
- Missing security headers, deduplicated
- Authenticated scanning with --cookie
- JSON report

## Install
    pip install webguard
    webguard https://example.com

Or from source:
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
Expected: 15 findings, 12 HIGH including IDOR, XSS, SQLi, open redirect, exposed .env

    python3 examples/secure_app.py &
    python3 webguard.py http://127.0.0.1:5001 --cookie "session=alice123"
Expected: 0 findings

## Legal
Only scan websites you own or have explicit permission to test, such as bug bounty programs in scope.

## License
MIT
