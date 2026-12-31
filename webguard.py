def main():
    import requests, sys, json, argparse
    from urllib.parse import urljoin, urlparse, parse_qs, urlencode, urlunparse
    from bs4 import BeautifulSoup

    parser = argparse.ArgumentParser(description="Mini web vulnerability scanner - authorized testing only")
    parser.add_argument("target", help="Target URL, e.g. http://127.0.0.1:5000")
    parser.add_argument("--output", "-o", default="report.json", help="Report file (default: report.json)")
    parser.add_argument("--cookie", help='Cookie header, e.g. "session=abc123"')
    parser.add_argument("--max-pages", type=int, default=50, help="Max pages to crawl (default: 50)")
    args = parser.parse_args()
    target = args.target.rstrip("/")
    session = requests.Session()
    session.headers.update({"User-Agent": "MyScanner/4.0 (authorized testing)"})
    if args.cookie:
        for part in args.cookie.split(";"):
            if "=" in part:
                k, v = part.split("=", 1)
                session.cookies.set(k.strip(), v.strip(), domain=urlparse(target).hostname)
    visited, to_visit, findings = set(), [target], []
    seen_headers = set()

    def report(sev, title, url, proof=""):
        print(f"[{sev}] {title}\n      {url}\n      {proof}")
        findings.append({'severity': sev, 'title': title, 'url': url, 'proof': proof})

    def check_headers(url, r):
        for name in ["Content-Security-Policy", "X-Frame-Options", "Strict-Transport-Security"]:
            if name not in r.headers and name not in seen_headers:
                seen_headers.add(name)
                report("LOW", f"Missing header: {name}", url)

    def check_exposed(base):
        for path in ["/.env", "/.git/config", "/backup.zip"]:
            url = base + path
            try:
                r = session.get(url, timeout=8)
                if r.status_code == 200 and len(r.text) > 10:
                    if path == "/.env" and "=" not in r.text: continue
                    if path == "/.git/config" and "[core]" not in r.text: continue
                    report("HIGH", f"Exposed file: {path}", url, r.text[:100].replace("\n", " "))
            except Exception: pass

    def make_url(parsed, qs, param, value):
        q = qs.copy(); q[param] = [str(value)]
        return urlunparse(parsed._replace(query=urlencode(q, doseq=True)))

    def test_params(url):
        parsed = urlparse(url)
        qs = parse_qs(parsed.query)
        for param, values in qs.items():
            original = values[0]

            # XSS
            payload = '"><svg onload=alert(1)>xss7test9'
            u = make_url(parsed, qs, param, payload)
            try:
                if payload in session.get(u, timeout=8).text:
                    report("HIGH", f"Possible Reflected XSS in ?{param}=", u, "Payload reflected unescaped")
            except Exception: pass

            # SQLi
            u = make_url(parsed, qs, param, original + "'")
            try:
                r = session.get(u, timeout=8)
                if any(e in r.text.lower() for e in ["sql syntax", "mysql", "ora-", "postgresql", "sqlite"]):
                    report("HIGH", f"Possible SQL Injection in ?{param}=", u, "Database error returned")
            except Exception: pass

            # Open redirect - only redirect-like params
            if param.lower() in ["next","url","redirect","return","continue","goto","dest","destination","returnurl","return_url"]:
                try:
                    evil = "https://evil.example.com/"
                    u = make_url(parsed, qs, param, evil)
                    r = session.get(u, timeout=8, allow_redirects=False)
                    loc = r.headers.get("Location","")
                    if r.status_code in [301,302,303,307,308] and loc.startswith(evil):
                        report("HIGH", f"Possible Open Redirect in ?{param}=", u, f"Location: {loc}")
                except Exception: pass

            # IDOR - only for numeric id-like params
            if original.isdigit() and param.lower() in ["id", "user_id", "uid", "account", "order"]:
                try:
                    base_r = session.get(url, timeout=8)
                    for test_id in [int(original)+1, int(original)+2]:
                        u = make_url(parsed, qs, param, test_id)
                        r = session.get(u, timeout=8)
                        sensitive = any(w in r.text.lower() for w in ["@", "balance", "private", "admin", "password", "token", "address"])
                        sensitive_path = any(w in parsed.path.lower() for w in ["user", "dashboard", "account", "order", "profile", "invoice"])
                        if r.status_code == 200 and r.text != base_r.text and len(r.text) > 5 and (sensitive or sensitive_path):
                            report("HIGH", f"Possible IDOR in ?{param}=", u,
                                   f"id={original}: {base_r.text[:60]!r} | id={test_id}: {r.text[:60]!r}")
                except Exception: pass


    def test_forms(url, soup):
        for form in soup.find_all("form"):
            action = urljoin(url, form.get("action") or url)
            method = (form.get("method") or "get").lower()
            inputs = {}
            for i in form.find_all("input"):
                if i.get("name") and i.get("type") != "submit":
                    inputs[i["name"]] = i.get("value") or "test"
            if not inputs:
                continue
            print(f"    [FORM] {method.upper()} {action} inputs={list(inputs)}")
            for field in inputs:
                payload = '"><svg onload=alert(1)>xss7test9'
                data = inputs.copy(); data[field] = payload
                try:
                    r = session.post(action, data=data, timeout=8) if method == "post" else session.get(action, params=data, timeout=8)
                    if payload in r.text:
                        report("HIGH", f"Possible XSS in form field '{field}'", action, f"{method.upper()} {field} reflected")
                except Exception:
                    pass
                data = inputs.copy(); data[field] = inputs[field] + "'"
                try:
                    r = session.post(action, data=data, timeout=8) if method == "post" else session.get(action, params=data, timeout=8)
                    if any(e in r.text.lower() for e in ["sql syntax", "mysql", "ora-"]):
                        report("HIGH", f"Possible SQLi in form field '{field}'", action, "Database error returned")
                except Exception:
                    pass

    print(f"[*] Scanning {target}\n")
    check_exposed(target)

    while to_visit and len(visited) < args.max_pages:
        url = to_visit.pop()
        if url in visited: continue
        visited.add(url)
        try: r = session.get(url, timeout=8)
        except Exception as e: print(f"[!] {url} {e}"); continue
        print(f"[*] {r.status_code} {url}")
        check_headers(url, r)
        test_params(url)
        if "text/html" in r.headers.get("Content-Type", ""):
            soup = BeautifulSoup(r.text, "html.parser")
            test_forms(url, soup)
            for a in soup.find_all("a", href=True):
                link = urljoin(url, a["href"]).split("#")[0]
                if urlparse(link).netloc == urlparse(target).netloc and link not in visited:
                    to_visit.append(link)

    print(f"\n[+] Done. Visited {len(visited)} pages, {len(findings)} findings")
    with open(args.output, "w") as f: json.dump({"target": target, "findings": findings}, f, indent=2)
    print(f"[+] Saved {args.output}")


if __name__ == "__main__":
    main()
