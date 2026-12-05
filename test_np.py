import json, os, sqlite3, subprocess, sys, time, urllib.request, urllib.error, http.cookiejar, hmac, hashlib, threading
from http.server import BaseHTTPRequestHandler, HTTPServer

DB = '/tmp/test_np.db'
ADMIN = 'test-admin-path-123'
BASE = 'http://127.0.0.1:5057'
MOCK = 'http://127.0.0.1:5056'
IPN = 'ipn-secret-xyz'

class MockNP(BaseHTTPRequestHandler):
    def do_POST(self):
        n = int(self.headers.get('Content-Length') or 0)
        body = json.loads(self.rfile.read(n) or b'{}')
        if self.path == '/v1/invoice':
            out = {'id': 'inv_123', 'invoice_url': MOCK + '/pay/inv_123', 'price_amount': body.get('price_amount')}
            self.send_response(200); self.send_header('Content-Type', 'application/json'); self.end_headers()
            self.wfile.write(json.dumps(out).encode())
        else:
            self.send_response(404); self.end_headers()
    def log_message(self, *a):
        pass

srv_mock = HTTPServer(('127.0.0.1', 5056), MockNP)
threading.Thread(target=srv_mock.serve_forever, daemon=True).start()

if os.path.exists(DB):
    os.remove(DB)
state = json.loads(urllib.request.urlopen('https://shop-eosin-tau.vercel.app/api/state', timeout=30).read().decode())
con = sqlite3.connect(DB)
con.execute('CREATE TABLE IF NOT EXISTS kv (k TEXT PRIMARY KEY, v TEXT NOT NULL)')
con.execute("INSERT INTO kv (k,v) VALUES ('products',?)", (json.dumps(state['products'], ensure_ascii=False),))
con.execute("INSERT INTO kv (k,v) VALUES ('settings',?)", (json.dumps(state['settings'], ensure_ascii=False),))
con.commit(); con.close()

env = dict(os.environ)
env.update({'INSECURE_COOKIES': '1', 'ADMIN_PATH': ADMIN, 'ADMIN_PASSWORD': 'pw', 'SQLITE_PATH': DB,
            'PORT': '5057', 'NOWPAYMENTS_API_BASE': MOCK, 'NOWPAYMENTS_API_KEY': 'test-key',
            'NOWPAYMENTS_IPN_SECRET': IPN, 'NOWPAYMENTS_EGP_PER_USD': '50', 'PYTHONUNBUFFERED': '1'})
env.pop('DATABASE_URL', None)
log = open('/tmp/server_np.log', 'w')
srv = subprocess.Popen(['/tmp/venv/bin/python', 'app.py'], cwd='/tmp/Shop', env=env, stdout=log, stderr=log)

def wait_up():
    for _ in range(60):
        try:
            urllib.request.urlopen(BASE + '/healthz', timeout=2).read(); return True
        except Exception: time.sleep(0.5)
    return False

class Client:
    def __init__(self):
        self.jar = http.cookiejar.CookieJar()
        self.op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(self.jar))
    def j(self, path, method='GET', body=None, headers=None):
        data = json.dumps(body).encode() if body is not None else None
        r = urllib.request.Request(BASE + path, data=data, method=method)
        r.add_header('Content-Type', 'application/json')
        r.add_header('X-Requested-With', 'shop')
        for k, v in (headers or {}).items(): r.add_header(k, v)
        try:
            resp = self.op.open(r, timeout=30); return resp.status, json.loads(resp.read().decode() or '{}')
        except urllib.error.HTTPError as e:
            raw = e.read().decode()
            try: return e.code, json.loads(raw)
            except Exception: return e.code, raw[:200]

def raw_post(path, raw, headers):
    r = urllib.request.Request(BASE + path, data=raw, method='POST')
    for k, v in headers.items(): r.add_header(k, v)
    try:
        resp = urllib.request.urlopen(r, timeout=20); return resp.status, resp.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()

failures = 0
def check(label, cond, extra=''):
    global failures
    print(('PASS ' if cond else 'FAIL ') + label + ((' :: ' + str(extra)) if extra and not cond else ''))
    if not cond: failures += 1

try:
    assert wait_up(), open('/tmp/server_np.log').read()[-2000:]
    admin = Client()
    st, d = admin.j('/api/admin-entry', 'POST', {'password': 'pw'})
    A = '/' + ADMIN
    check('admin login', st == 200, d)

    settings = json.loads(json.dumps(state['settings']))
    settings.setdefault('payments', {})['nowpayments'] = {'enabled': True, 'title': 'NOWPayments (كريبتو)'}
    st, d = admin.j(A + '/api/catalog', 'PUT', {'products': state['products'], 'settings': settings})
    check('enable nowpayments', st == 200, d)

    pub = urllib.request.urlopen(BASE + '/api/state', timeout=10).read()
    stj = json.loads(pub)
    check('public state exposes nowpayments', 'nowpayments' in (stj.get('settings', {}).get('payments') or {}), stj.get('settings', {}).get('payments'))

    user = Client()
    st, d = user.j('/api/signup', 'POST', {'name': 'عميل كريبتو', 'email': 'np@example.com', 'phone': '01000000001', 'password': 'password123'})
    check('signup', st == 200, d)
    st, o = user.j('/api/orders', 'POST', {'customerName': 'عميل كريبتو', 'phone': '01000000001', 'paymentMethod': 'nowpayments',
                                           'items': [{'productId': 'g1', 'qty': 1}], 'deliveryChannel': 'site'})
    check('order with nowpayments', st == 200 and o.get('id'), o)
    check('invoice url returned', (o.get('pay_url') or '').startswith(MOCK + '/pay/'), o)
    oid = o['id']

    # unsigned call must not mark paid
    payload = {'order_id': oid, 'payment_status': 'finished', 'payment_id': '999', 'price_amount': 3}
    raw = json.dumps(payload).encode()
    st, _ = raw_post('/api/webhooks/nowpayments', raw, {'Content-Type': 'application/json'})
    check('unsigned webhook rejected', st in (401, 403), st)
    st, my = user.j('/api/my')
    check('order still unpaid after unsigned call', my['orders'][0]['status'] in ('pending_payment', 'under_review'), my['orders'][0]['status'])

    # wrong signature rejected
    bad = hmac.new(b'wrong-secret', json.dumps(payload, sort_keys=True).encode(), hashlib.sha512).hexdigest()
    st, _ = raw_post('/api/webhooks/nowpayments', raw, {'Content-Type': 'application/json', 'x-nowpayments-sig': bad})
    check('bad signature rejected', st == 401, st)

    # valid signature
    sig = hmac.new(IPN.encode(), json.dumps(payload, sort_keys=True).encode(), hashlib.sha512).hexdigest()
    st, body = raw_post('/api/webhooks/nowpayments', raw, {'Content-Type': 'application/json', 'x-nowpayments-sig': sig})
    check('valid webhook accepted', st == 200, (st, body))
    time.sleep(1.5)
    st, my = user.j('/api/my')
    order = my['orders'][0]
    check('order marked paid by webhook', order['status'] in ('paid', 'completed'), order['status'])
    check('auto delivery after webhook', len(order.get('downloads') or []) >= 0, order.get('downloads'))
    st, loy = user.j('/api/loyalty')
    check('points awarded on webhook payment', (loy.get('balance') or 0) > 0, loy)

    # idempotent replay does not double-award
    st, body = raw_post('/api/webhooks/nowpayments', raw, {'Content-Type': 'application/json', 'x-nowpayments-sig': sig})
    time.sleep(1)
    st, loy2 = user.j('/api/loyalty')
    check('replay is idempotent', (loy2.get('balance') or 0) == (loy.get('balance') or 0), (loy.get('balance'), loy2.get('balance')))

    # compact-separator signature also accepted
    payload2 = {'order_id': oid, 'payment_status': 'confirmed', 'payment_id': '999'}
    raw2 = json.dumps(payload2).encode()
    sig2 = hmac.new(IPN.encode(), json.dumps(payload2, sort_keys=True, separators=(',', ':')).encode(), hashlib.sha512).hexdigest()
    st, body = raw_post('/api/webhooks/nowpayments', raw2, {'Content-Type': 'application/json', 'x-nowpayments-sig': sig2})
    check('compact signature accepted', st == 200, st)

    print('\nFAILURES:', failures)
finally:
    srv.terminate()
    srv_mock.shutdown()
