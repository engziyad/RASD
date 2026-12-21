import http.client
import json
import os
import re
import sys
import time
import urllib.parse

import websocket

WEB_HOST, WEB_PORT = "127.0.0.1", 8001
RETURN_TO = "/en-US/app/search/search"
PW = os.environ.get("SPLUNK_PASSWORD", "")
if not PW:
    print("NO_PW")
    sys.exit(1)


def web(method, path, body=None, cookie=""):
    c = http.client.HTTPConnection(WEB_HOST, WEB_PORT, timeout=15)
    h = {}
    if body is not None:
        h["Content-Type"] = "application/x-www-form-urlencoded"
    if cookie:
        h["Cookie"] = cookie
    c.request(method, path, body, h)
    r = c.getresponse()
    data = r.read().decode("utf-8", "replace")
    return r.status, data, (r.msg.get_all("Set-Cookie") or [])


def cookie_val(setc, name):
    for h in setc:
        m = re.match(r"\s*" + re.escape(name) + r"=([^;]+)", h)
        if m:
            return m.group(1)
    return None


st, body, setc = web("GET", "/en-US/account/login?return_to=" + urllib.parse.quote(RETURN_TO))
cval_cookie = cookie_val(setc, "cval") or ""
m = re.search(r'name=["\']cval["\'][^>]*value=["\']([^"\']+)', body) or re.search(r'cval["\']?\s*[:=]\s*["\']([0-9a-f]{8,})', body)
form_cval = m.group(1) if m else cval_cookie

payload = urllib.parse.urlencode({
    "username": "admin", "password": PW, "cval": form_cval,
    "set_has_logged_in": "false", "return_to": RETURN_TO,
})
st2, body2, setc2 = web("POST", "/en-US/account/login", payload, cookie="cval=" + cval_cookie)
jar = {}
for h in setc2:
    mm = re.match(r"\s*([^=;]+)=([^;]+)", h)
    if mm:
        jar[mm.group(1).strip()] = mm.group(2)
print("LOGIN_STATUS", st2, "COOKIES", sorted(jar.keys()))
if not any("splunkd" in k for k in jar):
    print("LOGIN_FAILED")
    sys.exit(2)

conn = http.client.HTTPConnection("127.0.0.1", 9222, timeout=5)
conn.request("GET", "/json")
tabs = [t for t in json.loads(conn.getresponse().read()) if t.get("type") == "page"]
if not tabs:
    print("NO_PAGE")
    sys.exit(3)
ws = websocket.create_connection(tabs[0]["webSocketDebuggerUrl"], timeout=30)
_mid = [0]


def cdp(method, params=None):
    _mid[0] += 1
    i = _mid[0]
    ws.send(json.dumps({"id": i, "method": method, "params": params or {}}))
    while True:
        msg = json.loads(ws.recv())
        if msg.get("id") == i:
            return msg


cdp("Network.enable")
for name, val in jar.items():
    cdp("Network.setCookie", {"name": name, "value": val, "domain": "127.0.0.1", "path": "/"})
cdp("Page.enable")
cdp("Page.navigate", {"url": "http://127.0.0.1:8001" + RETURN_TO})
time.sleep(9)
present = cdp("Runtime.evaluate", {"expression": "!!document.querySelector('.ace_editor')", "returnByValue": True})
print("EDITOR_PRESENT", present.get("result", {}).get("result", {}).get("value"))
ws.close()
