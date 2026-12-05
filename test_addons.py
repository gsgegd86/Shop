import json, os, re, sqlite3, subprocess, sys, time, urllib.request, urllib.error, http.cookiejar, base64

BASE = 'http://127.0.0.1:5055'
DB = '/tmp/test.db'
ADMIN = 'test-admin-path-123'

# --- fetch live catalog to seed a realistic store ---
state = json.loads(urllib.request.urlopen('https://shop-eosin-tau.vercel.app/api/state', timeout=30).read().decode())
products = state['products']
settings = state['settings']

if os.path.exists(DB):
    os.remove(DB)
con = sqlite3.connect(DB)
con.execute('CREATE TABLE IF NOT EXISTS kv (k TEXT PRIMARY KEY, v TEXT NOT NULL)')
con.execute("INSERT INTO kv (k,v) VALUES ('products',?)", (json.dumps(products, ensure_ascii=False),))
con.execute("INSERT INTO kv (k,v) VALUES ('settings',?)", (json.dumps(settings, ensure_ascii=False),))
con.commit(); con.close()

env = dict(os.environ)
env.update({'INSECURE_COOKIES': '1', 'ADMIN_PATH': ADMIN, 'ADMIN_PASSWORD': 'pw',
            'SQLITE_PATH': DB, 'PORT': '5055', 'PYTHONUNBUFFERED': '1'})
env.pop('DATABASE_URL', None)
log = open('/tmp/server.log', 'w')
srv = subprocess.Popen(['/tmp/venv/bin/python', 'app.py'], cwd='/tmp/Shop', env=env, stdout=log, stderr=log)

def wait_up():
    for _ in range(60):
        try:
            urllib.request.urlopen(BASE + '/healthz', timeout=2).read()
            return True
        except Exception:
            time.sleep(0.5)
    return False

class Client:
    def __init__(self):
        self.jar = http.cookiejar.CookieJar()
        self.op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(self.jar))
    def req(self, path, method='GET', body=None, headers=None):
        data = json.dumps(body).encode() if body is not None else None
        r = urllib.request.Request(BASE + path, data=data, method=method)
        r.add_header('Content-Type', 'application/json')
        r.add_header('X-Requested-With', 'shop')
        for k, v in (headers or {}).items():
            r.add_header(k, v)
        try:
            resp = self.op.open(r, timeout=30)
            raw = resp.read()
            return resp.status, raw
        except urllib.error.HTTPError as e:
            return e.code, e.read()
    def j(self, path, method='GET', body=None):
        st, raw = self.req(path, method, body)
        try:
            return st, json.loads(raw.decode())
        except Exception:
            return st, raw[:300]

def check(label, cond, extra=''):
    print(('PASS ' if cond else 'FAIL ') + label + ((' :: ' + str(extra)) if extra and not cond else ''))
    if not cond:
        global failures
        failures += 1

failures = 0
try:
    if not wait_up():
        print('SERVER DID NOT START')
        print(open('/tmp/server.log').read()[-3000:])
        sys.exit(1)

    admin = Client()
    st, d = admin.j('/api/admin-entry', 'POST', {'password': 'pw'})
    check('admin login', st == 200 and d.get('url', '').strip('/') == ADMIN, d)
    A = '/' + ADMIN

    # add a secret code to product s1 so digital delivery has something to deliver
    prods = json.loads(json.dumps(products))
    for p in prods:
        if p['id'] == 's1':
            p['secretLink'] = 'https://example.com/secret-code-DEMO-123'
    st, d = admin.j(A + '/api/catalog', 'PUT', {'products': prods, 'settings': settings})
    check('catalog save', st == 200, d)

    # --- 1. quantity rule + bundle + coupon ---
    st, d = admin.j(A + '/api/qty-rules', 'POST', {'scope': 'category', 'target': 'سكريبتات وملفات', 'minQty': 2, 'percent': 10})
    check('create qty rule', st == 200, d)
    st, d = admin.j(A + '/api/bundles', 'POST', {'name': 'باقة المبتدئين', 'price': 1100,
                                             'items': [{'productId': 's1', 'qty': 1}, {'productId': 's2', 'qty': 1}]})
    check('create bundle', st == 200, d)
    st, d = admin.j(A + '/api/coupons', 'POST', {'code': 'TEST10', 'percent': 10, 'cap': 100, 'limit': 5,
                                             'start': time.strftime('%Y-%m-%d'), 'end': time.strftime('%Y-%m-%d', time.gmtime(time.time() + 5 * 86400))})
    check('create coupon', st == 200, d)

    # --- 2. buyer ---
    user = Client()
    st, d = user.j('/api/signup', 'POST', {'name': 'عميل تجربة', 'email': 'test@example.com', 'phone': '01000000000', 'password': 'password123'})
    check('signup', st == 200, d)

    items = [{'productId': 's1', 'qty': 2}, {'productId': 's2', 'qty': 1}]
    st, q = user.j('/api/cart/quote', 'POST', {'items': items, 'coupon': 'TEST10', 'points': 0})
    check('quote ok', st == 200 and q.get('ok'), q)
    pr = q.get('pricing', {})
    check('qty discount applied (2 x 750 @10% = 150)', pr.get('qtyDiscount') == 150.0, pr)
    check('bundle applied (750+550-1100=200)', pr.get('bundleDiscount') == 200.0, pr)
    check('coupon capped at 100', (pr.get('coupon') or {}).get('amount') == 100.0, pr)
    check('quote total', pr.get('total') == 1600.0, pr)

    st, o = user.j('/api/orders', 'POST', {'customerName': 'عميل تجربة', 'phone': '01000000000', 'address': '', 'governorate': '',
                                           'paymentMethod': 'vodafone', 'items': items, 'coupon': 'TEST10', 'points': 0,
                                           'deliveryChannel': 'site'})
    check('create order', st == 200 and o.get('id'), o)
    oid = o.get('id')
    check('order total matches quote', o.get('total') == pr.get('total'), (o.get('total'), pr.get('total')))

    # proof
    st, d = user.j('/api/orders/%s/receipt' % oid, 'POST', {'sender': '01000000000', 'note': 'تحويل فودافون كاش', 'txn': 'TX-123'})
    check('upload proof', st == 200, d)

    st, d = admin.j(A + '/api/orders/%s' % oid, 'PUT', {'status': 'paid'})
    check('confirm paid', st == 200, d)
    order = d.get('order', {})
    check('auto delivery links', len(order.get('downloads') or []) >= 1, order.get('downloads'))
    check('email status reported', order.get('deliveryEmail') in ('disabled', 'sent', 'failed'), order.get('deliveryEmail'))
    check('points earned', (order.get('pointsEarned') or 0) > 0, order.get('pointsEarned'))

    st, my = user.j('/api/my')
    ords = my.get('orders') or []
    check('order visible with downloads', ords and ords[0].get('downloads'), ords[:1])
    tok = ords[0]['downloads'][0]['token'] if ords and ords[0].get('downloads') else ''
    st, raw = user.req('/dl/' + tok)
    check('download page works', st == 200 and b'example.com' in raw, st)

    st, loy = user.j('/api/loyalty')
    bal = loy.get('balance') or 0
    check('loyalty balance > 0', bal > 0, loy)

    # --- 3. earn more points, then redeem them ---
    st, o2 = user.j('/api/orders', 'POST', {'customerName': 'عميل تجربة', 'phone': '01000000000', 'paymentMethod': 'vodafone',
                                            'items': [{'productId': 'c2', 'qty': 1}], 'deliveryChannel': 'site'})
    check('second order', st == 200, o2)
    st, d = admin.j(A + '/api/orders/%s' % o2['id'], 'PUT', {'status': 'paid'})
    check('second order paid', st == 200, d)
    st, loy = user.j('/api/loyalty')
    bal2 = loy.get('balance') or 0
    check('points accumulated over 100', bal2 >= 100, loy)
    st, q2 = user.j('/api/cart/quote', 'POST', {'items': [{'productId': 'g1', 'qty': 1}], 'coupon': '', 'points': bal2})
    check('points quote', st == 200 and (q2['pricing']['points']['used'] or 0) > 0, q2.get('pricing'))
    check('points reduce total', q2['pricing']['total'] < q2['pricing']['subtotal'], q2['pricing'])
    st, o3 = user.j('/api/orders', 'POST', {'customerName': 'عميل تجربة', 'phone': '01000000000', 'paymentMethod': 'vodafone',
                                            'items': [{'productId': 'g1', 'qty': 1}], 'points': bal2, 'deliveryChannel': 'site'})
    check('order with points', st == 200, o3)
    st, loy2 = user.j('/api/loyalty')
    check('points deducted', (loy2.get('balance') or 0) < bal2, loy2)

    # --- 4. abandoned cart + recovery ---
    st, d = user.j('/api/cart', 'POST', {'items': [{'productId': 'c1', 'qty': 1}, {'productId': 'c2', 'qty': 2}]})
    check('cart saved', st == 200, d)
    st, d = admin.j(A + '/api/carts')
    carts = d.get('carts') or []
    check('admin sees cart', len(carts) == 1 and carts[0].get('total', 0) > 0, carts)
    uid = carts[0]['uid'] if carts else ''
    st, rec = admin.j(A + '/api/carts/%s/recover' % uid, 'POST', {'percent': 5})
    check('recovery message', st == 200 and 'سلة مشترياتك' in (rec.get('message') or ''), rec)
    check('recovery link has cart param', '/?cart=' in (rec.get('link') or ''), rec.get('link'))
    check('recovery coupon created', (rec.get('coupon') or '').startswith('BACK-'), rec.get('coupon'))
    # the recovery link must rebuild the cart
    st, raw = urllib.request.urlopen(rec['link'].replace('https://shop-eosin-tau.vercel.app', BASE), timeout=20).read(), None
    st2, q3 = user.j('/api/cart/quote', 'POST', {'items': [{'productId': 'c1', 'qty': 1}, {'productId': 'c2', 'qty': 2}], 'coupon': rec.get('coupon'), 'points': 0})
    check('recovery coupon valid', q3.get('ok') and (q3['pricing']['coupon']['amount'] or 0) > 0, q3.get('couponError'))

    # --- 5. admin data endpoints ---
    st, d = admin.j(A + '/api/addons')
    check('addons endpoint', st == 200 and d.get('coupons') and d.get('deliveries'), list(d.keys()) if isinstance(d, dict) else d)

    print('\nFAILURES:', failures)
finally:
    srv.terminate()
    try:
        srv.wait(timeout=5)
    except Exception:
        srv.kill()
