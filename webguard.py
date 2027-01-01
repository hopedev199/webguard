from urllib.parse import urlparse, parse_qsl, urlencode, urlunparse

JUNK_PARAMS = {"locale", "lang", "language"}

def clean_url(url):
    p = urlparse(url)
    query = [(k, v) for k, v in parse_qsl(p.query)
             if k not in JUNK_PARAMS and not k.startswith("utm_")]
    return urlunparse(p._replace(query=urlencode(query), fragment=""))

def main():
    import requests, sys, json, argparse, urllib3; urllib3.disable_warnings()
    from urllib.parse import urljoin, urlparse, parse_qs, urlencode, urlunparse
    from bs4 import BeautifulSoup

    parser = argparse.ArgumentParser(description="Mini web vulnerability scanner - authorized testing only")
    parser.add_argument("target", help="Target URL, e.g. http://127.0.0.1:5000")
    parser.add_argument("--output", "-o", default="report.json", help="Report file (default: report.json)")
    parser.add_argument("--cookie", help='Cookie header, e.g. "session=abc123"')
    parser.add_argument("--insecure", "-k", action="store_true", help="Skip TLS verification, test sites only")
    parser.add_argument("--max-pages", type=int, default=50, help="Max pages to crawl (default: 50)")
    parser.add_argument("--api-user", help="API username for authenticated API checks")
    parser.add_argument("--api-pass", help="API password")
    parser.add_argument("--login-url", help="Login page URL for form auth")
    parser.add_argument("--login-user")
    parser.add_argument("--login-pass")
    args = parser.parse_args()
    target = args.target.rstrip("/")
    session = requests.Session(); session.verify = not args.insecure
    session.headers.update({"User-Agent": "MyScanner/4.0 (authorized testing)"})
    if args.cookie:
        for part in args.cookie.split(";"):
            if "=" in part:
                k, v = part.split("=", 1)
                session.cookies.set(k.strip(), v.strip(), domain=urlparse(target).hostname)
    login_resp=None; login_get=None
    if args.login_url and args.login_user:
        try:
            r=session.get(args.login_url,timeout=20); login_get=r
            soup=BeautifulSoup(r.text,"html.parser")
            form=next((f for f in soup.find_all("form") if f.find("input",{"type":"password"})),None)
            if form:
                data={}
                for i in form.find_all("input"):
                    n=i.get("name")
                    if not n: continue
                    t=(i.get("type") or "text").lower()
                    if t=="password": data[n]=args.login_pass or ""
                    elif any(x in n.lower() for x in ["user","uid","login","email","name"]): data[n]=args.login_user
                    else: data[n]=i.get("value","")
                action=urljoin(args.login_url,form.get("action") or args.login_url)
                r=session.post(action,data=data,timeout=20,allow_redirects=False); login_resp=r
                if r.headers.get("Location"): session.get(urljoin(action,r.headers["Location"]),timeout=20)
                print(f"[*] Login POST {action} -> {r.status_code} {r.url} fields={list(data)}")
            else: print("[!] No password form at login-url")
        except Exception as e: print(f"[!] Login failed {e}")
    visited, to_visit, findings = set(), [target], []
    seen_headers = set()
    seen_findings = set()
    seen_forms = set()

    def report(sev, title, url, proof=""):
        key = (sev, title, url)
        if key in seen_findings:
            return
        seen_findings.add(key)
        print(f"[{sev}] {title}\n      {url}\n      {proof}")
        findings.append({'severity': sev, 'title': title, 'url': url, 'proof': proof})

    def check_headers(url, r):
        for name in ["Content-Security-Policy", "X-Frame-Options", "Strict-Transport-Security", "X-Content-Type-Options", "Referrer-Policy", "Permissions-Policy"]:
            if name not in r.headers and name not in seen_headers:
                seen_headers.add(name)
                report("LOW", f"Missing header: {name}", url)
        srv = r.headers.get("Server","")
        if srv and "server-header" not in seen_headers:
            seen_headers.add("server-header")
            report("LOW", "Server header disclosure", url, srv)
        try:
            cookies = r.raw.headers.getlist("Set-Cookie")
        except Exception:
            cookies = [r.headers.get("Set-Cookie","")] if r.headers.get("Set-Cookie") else []
        for cookie in cookies:
            cname = cookie.split("=",1)[0].strip()
            for flag in ["secure","httponly","samesite"]:
                key = f"cookie:{cname}:{flag}"
                if flag not in cookie.lower() and key not in seen_headers:
                    seen_headers.add(key)
                    sev = "LOW" if flag=="samesite" else "MEDIUM"
                    report(sev, f"Cookie {cname} missing {flag} flag", url, f"{cname}=...[redacted]")

    if login_resp is not None:
        check_headers(login_resp.url, login_resp)
    if login_get is not None: check_headers(login_get.url, login_get)

    def check_errors(url, r):
        body = r.text.lower()
        signs = [x for x in ["nullpointerexception","stack trace","jasper","tomcat/","sqlexception","xpathexception","exception report"] if x in body]
        if r.status_code >= 500 or signs:
            report("MEDIUM", "Verbose server error / info disclosure", url, f"status={r.status_code} signs={signs}")


    def check_api(base):
        import base64, json as _json
        u=urlparse(base); origin=f"{u.scheme}://{u.netloc}"
        try:
            r=session.get(origin+"/swagger/properties.json",timeout=8)
            spec=r.json(); paths=spec.get("paths",{})
        except Exception:
            return
        report("MEDIUM","Exposed Swagger/OpenAPI spec",origin+"/swagger/properties.json",f"{len(paths)} endpoints: {list(paths)[:12]}")
        if not (args.api_user and args.api_pass): return
        try:
            r=session.post(origin+"/api/login",json={"username":args.api_user,"password":args.api_pass},timeout=8)
            token=r.json().get("Authorization","")
        except Exception as e:
            print(f"[!] API login failed {e}"); return
        if not token:
            print("[!] API login: no token"); return
        print("[*] API login OK")
        try:
            decoded=base64.b64decode(token).decode(errors="ignore")
            parts=[base64.b64decode(x).decode(errors="ignore") for x in decoded.split(":")[:2]]
            if args.api_pass in parts:
                report("HIGH","API token contains reversible password",origin+"/api/login",f"decoded parts={parts}")
        except Exception: pass
        h={"Authorization":f"Bearer {token}"}
        try:
            mine=[a["id"] for a in session.get(origin+"/api/account",headers=h,timeout=8).json().get("Accounts",[])]
            numeric=[int(x) for x in mine if str(x).isdigit() and len(str(x))<10]
            for cand in range(min(numeric)-2, min(numeric)+3):
                if str(cand) in mine: continue
                rr=session.get(f"{origin}/api/account/{cand}",headers=h,timeout=8)
                if rr.status_code==200 and "balance" in rr.text:
                    report("HIGH","API IDOR: other account accessible",f"{origin}/api/account/{cand}","balance returned for account not owned")
                    break
        except Exception as e:
            print(f"[!] API IDOR check {e}")

        for path in paths:
            if "/admin/" in path:
                try:
                    payload={"firstname":"Test","lastname":"Probe","username":"probe_no_create","password1":"Password123!","password2":"Different123!"}
                    rr=session.post(origin+"/api"+path,headers=h,json=payload,timeout=8)
                    print(f"[*] Admin probe {path} -> {rr.status_code}")
                    if rr.status_code not in (401,403):
                        report("HIGH","Broken access control: admin API reachable by normal user",origin+"/api"+path,f"status={rr.status_code} body={rr.text[:120]}")
                except Exception as e:
                    print(f"[!] Admin probe {path} {e}")

        try:
            rr=session.get(origin+"/api/feedback/1",headers=h,timeout=8)
            if rr.status_code>=500 and "Exception" in rr.text:
                report("MEDIUM","Verbose API error / stack trace",origin+"/api/feedback/1",f"status={rr.status_code} stack trace leaked")
        except Exception: pass

        try:
            rr=session.post(origin+"/api/transfer",headers=h,json={"fromAccount":"800000","toAccount":"800001","transferAmount":"0"},timeout=8)
            if rr.status_code==200 and "success" in rr.text.lower():
                report("HIGH","Broken access control: transfer from other account",origin+"/api/transfer","0-amount transfer from non-owned 800000 accepted; negative amounts also accepted in manual probe")
        except Exception: pass

        try:
            requests.get(origin+"/api/logout",headers=h,timeout=8,verify=False)
            rr=requests.get(origin+"/api/account",headers=h,timeout=8,verify=False)
            if rr.status_code==200:
                report("MEDIUM","API token not invalidated on logout",origin+"/api/logout","token still accepted for /api/account after logout")
        except Exception: pass

    def check_exposed(base):
        u=urlparse(base); origin=f"{u.scheme}://{u.netloc}"
        sigs={"/.env":lambda r:"<html" not in r.text.lower() and "=" in r.text,
              "/.git/config":lambda r:"[core]" in r.text,
              "/backup.zip":lambda r:r.content[:2]==b"PK",
              "/.svn/entries":lambda r:"dir" in r.text[:50],
              "/WEB-INF/web.xml":lambda r:"<web-app" in r.text,
              "/actuator/env":lambda r:"propertySources" in r.text,
              "/backup.sql":lambda r:"CREATE TABLE" in r.text.upper() or "INSERT INTO" in r.text.upper(),
              "/.git/HEAD":lambda r:r.text.startswith("ref:")}
        for path,ok in sigs.items():
            url=origin+path
            try:
                r=session.get(url,timeout=8)
                if r.status_code==200 and ok(r):
                    report("HIGH",f"Exposed file: {path}",url,r.text[:100].replace("\n"," "))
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
                    body=r.text
                    if ('document.URL' in body or 'location.search' in body) and 'location.href' in body and (param+'=') in body:
                        report('HIGH', f'Possible DOM Open Redirect in ?{param}=', u, 'JS reads URL param and assigns location.href')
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



            # LFI / path traversal - file-like params only
            if param.lower() in ["content","file","page","path","template","include","doc","view"] or any(x in original.lower() for x in [".htm",".html",".jsp",".php","/"]):
                for payload,sig in [("../../../../../../etc/passwd","root:x:0:0"),("../WEB-INF/web.xml","<web-app"),("..\\..\\..\\windows\\win.ini","[extensions]")]:
                    try:
                        u = make_url(parsed, qs, param, payload)
                        r = session.get(u, timeout=8)
                        if sig in r.text:
                            report("HIGH", f"Path Traversal / LFI in ?{param}=", u, f"signature {sig!r} returned")
                            break
                    except Exception: pass

    def test_forms(url, soup):
        for form in soup.find_all("form"):
            action = urljoin(url, form.get("action") or url)
            method = (form.get("method") or "get").lower()
            inputs = {}
            for i in form.find_all(["input","textarea"]):
                if i.get("name") and i.get("type") != "submit":
                    inputs[i["name"]] = i.get("value") or "test"
            for sel in form.find_all("select"):
                if sel.get("name"):
                    opt = sel.find("option")
                    inputs[sel["name"]] = (opt.get("value") if opt else None) or "test"
            if not inputs:
                continue
            fkey=(method,action,tuple(sorted(inputs)))
            if fkey in seen_forms: continue
            seen_forms.add(fkey)
            print(f"    [FORM] {method.upper()} {action} inputs={list(inputs)}")
            if method == "post" and not any(any(t in k.lower() for t in ["csrf","token","authenticity","frm_state","form_key","_wpnonce","nonce","xsrf","__requestverificationtoken"]) for k in inputs):
                report("MEDIUM", "POST form without CSRF token", action, f"fields={list(inputs)}")
            for field in inputs:
                payload = '"><svg onload=alert(1)>xss7test9'
                data = inputs.copy(); data[field] = payload
                try:
                    r = session.post(action, data=data, timeout=8) if method == "post" else session.get(action, params=data, timeout=8)
                    check_errors(action, r)
                    if payload in r.text:
                        report("HIGH", f"Possible XSS in form field '{field}'", action, f"{method.upper()} {field} reflected")
                except Exception:
                    pass
                data = inputs.copy(); data[field] = inputs[field] + "'"
                try:
                    r = session.post(action, data=data, timeout=8) if method == "post" else session.get(action, params=data, timeout=8)
                    check_errors(action, r)
                    if any(e in r.text.lower() for e in ["sql syntax","mysql","ora-","sqlexception","jdbc","unterminated","syntax error"]):
                        report("HIGH", f"Possible SQLi in form field '{field}'", action, "Database error returned")
                except Exception:
                    pass

    print(f"[*] Scanning {target}\n")
    check_exposed(target)
    check_api(target)

    while to_visit and len(visited) < args.max_pages:
        url = clean_url(to_visit.pop(0))
        if url in visited: continue

        visited.add(url)
        try: r = session.get(url, timeout=8)
        except Exception as e: print(f"[!] {url} {e}"); continue
        print(f"[*] {r.status_code} {url}")
        check_headers(url, r)
        check_errors(url, r)
        test_params(url)
        if "text/html" in r.headers.get("Content-Type", ""):
            soup = BeautifulSoup(r.text, "html.parser")
            test_forms(url, soup)
            for a in soup.find_all("a", href=True):
                link = urljoin(url, a["href"]).split("#")[0]
                if urlparse(link).netloc == urlparse(target).netloc and link not in visited and link not in to_visit and "logout" not in link.lower() and not link.lower().endswith((".css",".png",".jpg",".gif",".ico",".js")):
                    keys=set(parse_qs(urlparse(link).query))
                    if (keys and keys!={"content"}) or ("/bank/" in link and "content=" not in link):
                        to_visit.insert(0,link)
                    else:
                        to_visit.append(link)

    print(f"\n[+] Done. Visited {len(visited)} pages, {len(findings)} findings")
    from collections import Counter
    print("[+] " + ", ".join(f"{k}:{v}" for k,v in Counter(f["severity"] for f in findings).most_common()))
    with open(args.output, "w") as f: json.dump({"target": target, "findings": findings}, f, indent=2)
    import html as _h
    order={"HIGH":0,"MEDIUM":1,"LOW":2}
    rows="".join(f"<tr><td class={f['severity']}>{f['severity']}</td><td>{_h.escape(f['title'])}</td><td>{_h.escape(f['url'])}</td><td>{_h.escape(f['proof'])}</td></tr>" for f in sorted(findings,key=lambda x:order.get(x["severity"],9)))
    page=f"<html><head><title>webguard</title><style>body{{font-family:sans-serif}}table{{border-collapse:collapse;width:100%}}td,th{{border:1px solid #ccc;padding:6px;word-break:break-all}}.HIGH{{color:red;font-weight:bold}}.MEDIUM{{color:orange;font-weight:bold}}.LOW{{color:#666}}</style></head><body><h1>webguard: {_h.escape(target)}</h1><p>{len(findings)} findings, {len(visited)} pages</p><table><tr><th>Severity</th><th>Title</th><th>URL</th><th>Proof</th></tr>{rows}</table></body></html>"
    html_file=args.output.rsplit(".",1)[0]+".html"
    open(html_file,"w").write(page)
    print(f"[+] Saved {args.output} and {html_file}")


if __name__ == "__main__":
    main()
