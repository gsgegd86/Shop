import base64, binascii, hmac, json, os, secrets, sqlite3, time, threading
from collections import defaultdict
from werkzeug.security import generate_password_hash, check_password_hash
from flask import Flask, render_template, request, jsonify, session, abort, redirect, make_response, Response

app = Flask(__name__)
app.config.update(
    SECRET_KEY=os.environ.get('SECRET_KEY') or secrets.token_hex(32),
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE='Strict',
    SESSION_COOKIE_SECURE=os.environ.get('INSECURE_COOKIES') != '1',
    MAX_CONTENT_LENGTH=25 * 1024 * 1024,
    PERMANENT_SESSION_LIFETIME=60 * 60 * 12,
)
ADMIN_PATH = (os.environ.get('ADMIN_PATH') or '').strip('/ ')
ADMIN_PASSWORD = os.environ.get('ADMIN_PASSWORD') or ''
DATABASE_URL = os.environ.get('DATABASE_URL') or ''
PG = DATABASE_URL.startswith('postgres')
ADMIN_ENABLED = bool(ADMIN_PATH and ADMIN_PASSWORD and len(ADMIN_PATH) >= 12)
import re as _re
_lock = threading.Lock()
MAX_FILE_BYTES = 15 * 1024 * 1024  # decoded size limit for any uploaded file

STATUS_LABELS = {
    'pending_payment': 'بانتظار الدفع',
    'under_review': 'قيد مراجعة الدفع',
    'paid': 'تم قبول الدفع',
    'in_progress': 'قيد التنفيذ',
    'shipped': 'تم الشحن',
    'delivered': 'تم التسليم',
    'completed': 'مكتمل',
    'rejected': 'مرفوض',
    'cancelled': 'ملغي',
    'pending': 'قيد المراجعة',
    'accepted': 'مقبول',
}

# ---------------- database (Postgres on Vercel/Neon, SQLite for local tests) ----------------
def db():
    if PG:
        import psycopg2
        return psycopg2.connect(DATABASE_URL)
    c = sqlite3.connect(os.environ.get('SQLITE_PATH', 'local.db'))
    return c

def q(sql):
    return sql.replace('?', '%s') if PG else sql

def run(sql, args=(), fetch=None):
    con = db()
    try:
        cur = con.cursor()
        cur.execute(q(sql), args)
        out = cur.fetchall() if fetch == 'all' else (cur.fetchone() if fetch == 'one' else None)
        con.commit()
        return out
    finally:
        con.close()

def init_db():
    run('CREATE TABLE IF NOT EXISTS kv (k TEXT PRIMARY KEY, v TEXT NOT NULL)')
    run('CREATE TABLE IF NOT EXISTS orders (id TEXT PRIMARY KEY, data TEXT NOT NULL, created DOUBLE PRECISION NOT NULL)')
    run('CREATE TABLE IF NOT EXISTS users (id TEXT PRIMARY KEY, email TEXT UNIQUE NOT NULL, data TEXT NOT NULL, created DOUBLE PRECISION NOT NULL)')
    run('CREATE TABLE IF NOT EXISTS attempts (k TEXT NOT NULL, t DOUBLE PRECISION NOT NULL)')
    run('CREATE TABLE IF NOT EXISTS files (id TEXT PRIMARY KEY, name TEXT NOT NULL, mime TEXT NOT NULL, size INTEGER NOT NULL, blob TEXT NOT NULL, kind TEXT NOT NULL, created DOUBLE PRECISION NOT NULL)')
    run('CREATE TABLE IF NOT EXISTS notifs (id TEXT PRIMARY KEY, uid TEXT NOT NULL, data TEXT NOT NULL, created DOUBLE PRECISION NOT NULL)')
    run('CREATE TABLE IF NOT EXISTS dl_tokens (token TEXT PRIMARY KEY, order_id TEXT NOT NULL, product_id TEXT, exp DOUBLE PRECISION NOT NULL, uses INTEGER NOT NULL DEFAULT 0)')

def kv_get(k):
    r = run('SELECT v FROM kv WHERE k=?', (k,), 'one')
    return json.loads(r[0]) if r else None

def kv_set(k, v):
    run('INSERT INTO kv (k, v) VALUES (?, ?) ON CONFLICT (k) DO UPDATE SET v=excluded.v', (k, json.dumps(v, ensure_ascii=False)))

def all_orders():
    rows = run('SELECT data FROM orders ORDER BY created DESC', (), 'all')
    return [json.loads(r[0]) for r in rows]

def get_order(oid):
    r = run('SELECT data FROM orders WHERE id=?', (oid,), 'one')
    return json.loads(r[0]) if r else None

def save_order(o):
    run('UPDATE orders SET data=? WHERE id=?', (json.dumps(o, ensure_ascii=False), o['id']))

def add_notif(uid, title, body='', order_id=None):
    nid = 'N-' + secrets.token_hex(8)
    data = {'title': title, 'body': body, 'orderId': order_id, 'read': False, 'ts': time.time()}
    run('INSERT INTO notifs (id, uid, data, created) VALUES (?, ?, ?, ?)', (nid, uid, json.dumps(data, ensure_ascii=False), time.time()))

def user_notifs(uid):
    rows = run('SELECT id, data FROM notifs WHERE uid=? ORDER BY created DESC LIMIT 50', (uid,), 'all')
    out = []
    for rid, d in rows:
        n = json.loads(d); n['id'] = rid; out.append(n)
    return out

def save_file(name, mime, raw, kind):
    fid = 'F-' + secrets.token_hex(8)
    run('INSERT INTO files (id, name, mime, size, blob, kind, created) VALUES (?, ?, ?, ?, ?, ?, ?)',
        (fid, name[:120], mime[:80], len(raw), base64.b64encode(raw).decode(), kind, time.time()))
    return fid

def get_file(fid):
    r = run('SELECT name, mime, size, blob FROM files WHERE id=?', (fid,), 'one')
    if not r: return None
    return {'name': r[0], 'mime': r[1], 'size': r[2], 'raw': base64.b64decode(r[3])}

def parse_data_url(s, allow_any=False):
    """Decode a data URL -> (mime, raw) or (None, None)."""
    if not isinstance(s, str) or not s.startswith('data:'):
        return None, None
    try:
        head, b64 = s.split(',', 1)
        mime = head[5:].split(';')[0] or 'application/octet-stream'
        raw = base64.b64decode(b64)
    except (ValueError, binascii.Error):
        return None, None
    ok_mime = mime.startswith('image/') or (allow_any and mime in ('application/pdf', 'application/zip', 'application/x-zip-compressed', 'text/plain', 'application/octet-stream'))
    if not ok_mime or len(raw) > MAX_FILE_BYTES or not raw:
        return None, None
    return mime, raw

def issue_tokens(order):
    """Create expiring download tokens for every digital item in an approved order."""
    products = {p['id']: p for p in (kv_get('products') or [])}
    dls = order.setdefault('downloads', [])
    for it in order.get('items', []):
        p = products.get(it.get('productId'))
        if not p or p.get('type', 'physical') != 'digital':
            continue
        if any(d.get('productId') == p['id'] for d in dls):
            continue
        if not (p.get('files') or p.get('secretLink')):
            continue
        tok = secrets.token_urlsafe(24)
        exp = time.time() + 30 * 86400
        run('INSERT INTO dl_tokens (token, order_id, product_id, exp, uses) VALUES (?, ?, ?, ?, 0)',
            (tok, order['id'], p['id'], exp))
        dls.append({'token': tok, 'productId': p['id'], 'name': p['name'], 'exp': exp})
    return dls

def public_order(o):
    """Order shape safe to show its owner."""
    dls = []
    for d in o.get('downloads', []):
        dls.append({'token': d['token'], 'productId': d['productId'], 'name': d['name'], 'exp': d['exp']})
    files = [{'fileId': f.get('fileId'), 'name': f.get('name')} for f in o.get('deliveryFiles', [])]
    return {
        'id': o['id'], 'items': o.get('items', []), 'total': o.get('total', 0),
        'shipping': o.get('shipping', 0), 'status': o.get('status'), 'statusLabel': STATUS_LABELS.get(o.get('status'), o.get('status')),
        'history': o.get('history', []), 'createdAt': o.get('createdAt'),
        'paymentMethod': o.get('paymentMethod'), 'hasReceipt': bool(o.get('receipt')),
        'paymentNote': o.get('paymentNote', ''), 'deliveryNote': o.get('deliveryNote', ''),
        'serviceNotes': o.get('serviceNotes', ''), 'hasBrief': bool(o.get('brief')),
        'downloads': dls, 'deliveryFiles': files,
        'kind': o.get('kind', 'physical'),
    }

init_db()

# ---------------- helpers ----------------
hits = defaultdict(list)
def limited(key, n, window):
    now = time.time()
    try:
        run('DELETE FROM attempts WHERE t < ?', (now - 86400,))
        r = run('SELECT COUNT(*) FROM attempts WHERE k=? AND t>?', (key, now - window), 'one')
        if r and r[0] >= n:
            return True
        run('INSERT INTO attempts (k, t) VALUES (?, ?)', (key, now))
        return False
    except Exception:
        pass
    with _lock:
        hits[key] = [t for t in hits[key] if now - t < window]
        if len(hits[key]) >= n:
            return True
        hits[key].append(now)
    return False

def ip():
    return (request.headers.get('X-Forwarded-For', request.remote_addr or '').split(',')[0]).strip()

def current_user():
    uid = session.get('uid')
    if not uid: return None
    r = run('SELECT data FROM users WHERE id=?', (uid,), 'one')
    if not r:
        session.pop('uid', None); return None
    u = json.loads(r[0]); u['id'] = uid
    return u

def public_user(u):
    return {'id': u.get('id'), 'name': u['name'], 'email': u['email'], 'phone': u.get('phone', ''), 'address': u.get('address', '')} if u else None

def public_settings(s):
    """Settings as served to visitors (payment details are what buyers must see)."""
    return s

def boot_json(extra=None):
    d = {'settings': public_settings(kv_get('settings')), 'products': kv_get('products'), 'user': public_user(current_user())}
    if extra: d.update(extra)
    return json.dumps(d, ensure_ascii=False).replace('<', '\\u003c').replace('>', '\\u003e').replace('&', '\\u0026')

@app.after_request
def headers(r):
    r.headers['X-Content-Type-Options'] = 'nosniff'
    r.headers['Referrer-Policy'] = 'same-origin'
    r.headers['X-Frame-Options'] = 'SAMEORIGIN'
    if request.path.startswith('/api') or request.path.startswith('/dl') or (ADMIN_PATH and request.path.startswith('/' + ADMIN_PATH)):
        r.headers['Cache-Control'] = 'no-store'
        r.headers['X-Robots-Tag'] = 'noindex, nofollow'
    return r

def clean(s, n):
    return str(s or '').strip()[:n]

# ---------------- public ----------------
@app.get('/')
def shop():
    return render_template('shop.html', boot=boot_json())

@app.get('/my')
def my_page():
    if not current_user():
        return redirect('/login?next=/my')
    return render_template('my.html', boot=boot_json())

def safe_next(n):
    n = n or '/'
    return n if n.startswith('/') and not n.startswith('//') and '\\' not in n else '/'

@app.get('/login')
def login_page():
    if current_user(): return redirect(safe_next(request.args.get('next')))
    return render_template('account.html', mode='login', next=safe_next(request.args.get('next')))

@app.get('/signup')
def signup_page():
    if current_user(): return redirect(safe_next(request.args.get('next')))
    return render_template('account.html', mode='signup', next=safe_next(request.args.get('next')))

@app.post('/api/signup')
def api_signup():
    if limited('signup:' + ip(), 10, 3600):
        return jsonify(error='محاولات كثيرة، حاول لاحقاً'), 429
    d = request.get_json(silent=True) or {}
    name, email, phone = clean(d.get('name'), 80), clean(d.get('email'), 120).lower(), clean(d.get('phone'), 30)
    pw = str(d.get('password') or '')
    if len(name) < 2: return jsonify(error='اكتب اسمك'), 400
    if not _re.match(r'^[^@\s]+@[^@\s]+\.[^@\s]+$', email): return jsonify(error='البريد الإلكتروني غير صحيح'), 400
    if len(_re.sub(r'\D', '', phone)) < 8: return jsonify(error='رقم الهاتف غير صحيح'), 400
    if len(pw) < 8 or len(pw) > 200: return jsonify(error='كلمة المرور لازم تكون 8 أحرف على الأقل'), 400
    if run('SELECT 1 FROM users WHERE email=?', (email,), 'one'):
        return jsonify(error='البريد ده مسجل بالفعل، سجّل دخول'), 409
    uid = 'U-' + secrets.token_hex(6)
    data = {'name': name, 'email': email, 'phone': phone, 'address': '', 'pw': generate_password_hash(pw, method='pbkdf2:sha256'), 'createdAt': time.strftime('%Y-%m-%d %H:%M', time.gmtime(time.time() + 2 * 3600))}
    try:
        run('INSERT INTO users (id, email, data, created) VALUES (?, ?, ?, ?)', (uid, email, json.dumps(data, ensure_ascii=False), time.time()))
    except Exception:
        return jsonify(error='البريد ده مسجل بالفعل، سجّل دخول'), 409
    session['uid'] = uid; session.permanent = True
    return jsonify(ok=True)

@app.post('/api/login')
def api_login():
    d = request.get_json(silent=True) or {}
    email = clean(d.get('email'), 120).lower()
    if limited('ulogin:' + ip(), 15, 900) or limited('ulogin:' + email, 8, 900):
        return jsonify(error='محاولات كثيرة، انتظر 15 دقيقة'), 429
    r = run('SELECT id, data FROM users WHERE email=?', (email,), 'one')
    ok = False
    if r:
        ok = check_password_hash(json.loads(r[1]).get('pw', ''), str(d.get('password') or ''))
    if not ok:
        time.sleep(1)
        return jsonify(error='البريد أو كلمة المرور غير صحيحة'), 401
    session['uid'] = r[0]; session.permanent = True
    return jsonify(ok=True)

@app.post('/api/logout')
def api_logout():
    session.pop('uid', None)
    return jsonify(ok=True)

@app.post('/api/admin-entry')
def admin_entry():
    if not ADMIN_ENABLED: abort(404)
    if request.headers.get('X-Requested-With') != 'shop': abort(403)
    if limited('login:' + ip(), 8, 900):
        return jsonify(error='محاولات كثيرة، انتظر 15 دقيقة'), 429
    pw = str((request.get_json(silent=True) or {}).get('password') or '')
    if hmac.compare_digest(pw.encode(), ADMIN_PASSWORD.encode()):
        session['admin'] = True; session.permanent = True
        return jsonify(url='/' + ADMIN_PATH + '/')
    time.sleep(1)
    return jsonify(error='كلمة المرور غير صحيحة'), 401

@app.post('/api/rate')
def rate_product():
    if limited('rate:' + ip(), 30, 3600):
        return jsonify(error='محاولات كثيرة، حاول لاحقاً'), 429
    user = current_user()
    if not user:
        return jsonify(error='سجّل دخول الأول عشان تقيّم', login=True), 401
    d = request.get_json(silent=True) or {}
    pid = clean(d.get('productId'), 80)
    try:
        stars = int(d.get('stars'))
    except Exception:
        stars = 0
    if stars < 1 or stars > 5:
        return jsonify(error='التقييم من 1 إلى 5 نجوم'), 400
    products = kv_get('products') or []
    p = next((x for x in products if x.get('id') == pid), None)
    if not p:
        return jsonify(error='المنتج غير موجود'), 404
    ratings = p.setdefault('ratings', [])
    uid = user['id']
    for r in ratings:
        if r.get('userId') == uid:
            r['stars'] = stars; r['name'] = user['name']; r['ts'] = time.time()
            break
    else:
        ratings.append({'userId': uid, 'name': user['name'], 'stars': stars, 'ts': time.time()})
    kv_set('products', products)
    cnt = len(ratings)
    avg = round(sum(int(r.get('stars', 0)) for r in ratings) / cnt, 1)
    return jsonify(ok=True, avg=avg, count=cnt)

@app.get('/api/state')
def state():
    return jsonify({'settings': public_settings(kv_get('settings')), 'products': kv_get('products'), 'user': public_user(current_user())})

@app.get('/healthz')
def health():
    return 'ok'

@app.get('/robots.txt')
def robots():
    return 'User-agent: *\nAllow: /\n', 200, {'Content-Type': 'text/plain'}

# ---------------- checkout & orders (buyer) ----------------
def payment_methods():
    s = kv_get('settings') or {}
    pm = s.get('payments') or {}
    out = {}
    for key in ('vodafone', 'instapay', 'crypto'):
        m = pm.get(key) or {}
        if m.get('enabled'):
            out[key] = m
    return out

@app.post('/api/orders')
def create_order():
    if limited('order:' + ip(), 20, 3600):
        return jsonify(error='طلبات كثيرة، حاول لاحقاً'), 429
    user = current_user()
    if not user:
        return jsonify(error='لازم تسجل دخول الأول عشان تشتري', login=True), 401
    d = request.get_json(silent=True) or {}
    name, phone = clean(d.get('customerName'), 120), clean(d.get('phone'), 30)
    addr, gov = clean(d.get('address'), 400), clean(d.get('governorate'), 60)
    method = clean(d.get('paymentMethod'), 30)
    notes = clean(d.get('serviceNotes'), 1000)
    if not name or not phone:
        return jsonify(error='يرجى إدخال الاسم والهاتف'), 400
    catalog = {p['id']: p for p in (kv_get('products') or [])}
    items, total, kinds = [], 0, set()
    for it in (d.get('items') or [])[:50]:
        p = catalog.get(it.get('productId'))
        try: qty = int(it.get('qty'))
        except Exception: continue
        if not p or qty < 1 or qty > 99: continue
        ptype = p.get('type') or 'physical'
        if ptype not in ('digital', 'service', 'physical'):
            ptype = 'physical'
        items.append({'productId': p['id'], 'name': p['name'], 'price': p['price'], 'qty': qty, 'type': ptype})
        total += p['price'] * qty
        kinds.add(ptype)
    if not items:
        return jsonify(error='السلة فارغة أو المنتجات غير متاحة'), 400
    has_physical = 'physical' in kinds
    if has_physical and not addr:
        return jsonify(error='يرجى إدخال العنوان لتوصيل المنتجات المادية'), 400
    methods = payment_methods()
    if not methods:
        return jsonify(error='الدفع غير متاح حالياً، حاول لاحقاً'), 400
    if method not in methods:
        return jsonify(error='اختار طريقة دفع صحيحة'), 400
    settings = kv_get('settings') or {}
    ship_cfg = settings.get('shipping') or {}
    shipping = 0
    if has_physical and ship_cfg.get('enabled', True):
        try: shipping = max(0, int(ship_cfg.get('flat') or 0))
        except Exception: shipping = 0
    kind = 'mixed'
    if kinds == {'digital'}: kind = 'digital'
    elif kinds == {'service'}: kind = 'service'
    elif kinds == {'physical'}: kind = 'physical'
    for _ in range(10):
        oid = 'ORD-' + str(secrets.randbelow(900000) + 100000)
        if not run('SELECT 1 FROM orders WHERE id=?', (oid,), 'one'): break
    now = time.time()
    stamp = time.strftime('%Y-%m-%d %H:%M', time.gmtime(now + 2 * 3600))
    order = {
        'id': oid, 'customerName': name, 'phone': phone, 'address': addr, 'governorate': gov,
        'items': items, 'total': total + shipping, 'shipping': shipping, 'kind': kind,
        'paymentMethod': method, 'serviceNotes': notes,
        'status': 'pending_payment', 'history': [{'status': 'pending_payment', 'ts': now, 'note': ''}],
        'createdAt': stamp, 'userId': user['id'], 'email': user['email'],
    }
    run('INSERT INTO orders (id, data, created) VALUES (?, ?, ?)', (oid, json.dumps(order, ensure_ascii=False), now))
    try:
        user.pop('id', None); user['address'] = addr; user['phone'] = phone
        run('UPDATE users SET data=? WHERE email=?', (json.dumps(user, ensure_ascii=False), user['email']))
    except Exception: pass
    return jsonify(id=oid, total=total + shipping, shipping=shipping)

def own_order(oid):
    user = current_user()
    if not user: return None, None
    o = get_order(oid)
    if not o or o.get('userId') != user['id']: return user, None
    return user, o

@app.get('/api/my')
def api_my():
    user = current_user()
    if not user:
        return jsonify(error='unauthorized', login=True), 401
    rows = run('SELECT data FROM orders WHERE data LIKE ? ORDER BY created DESC LIMIT 100', ('%' + user['id'] + '%',), 'all')
    orders = []
    for r in rows:
        o = json.loads(r[0])
        if o.get('userId') == user['id']:
            orders.append(public_order(o))
    return jsonify(orders=orders, notifs=user_notifs(user['id']), methods=payment_methods())

@app.post('/api/notifs/read')
def notifs_read():
    user = current_user()
    if not user: return jsonify(error='unauthorized'), 401
    for rid, d in run('SELECT id, data FROM notifs WHERE uid=?', (user['id'],), 'all'):
        n = json.loads(d)
        if not n.get('read'):
            n['read'] = True
            run('UPDATE notifs SET data=? WHERE id=?', (json.dumps(n, ensure_ascii=False), rid))
    return jsonify(ok=True)

@app.post('/api/orders/<oid>/receipt')
def upload_receipt(oid):
    if limited('receipt:' + ip(), 20, 3600):
        return jsonify(error='محاولات كثيرة، حاول لاحقاً'), 429
    user, o = own_order(oid)
    if not user: return jsonify(error='unauthorized', login=True), 401
    if not o: return jsonify(error='الطلب غير موجود'), 404
    if o.get('status') not in ('pending_payment', 'rejected', 'under_review'):
        return jsonify(error='لا يمكن رفع إيصال لهذا الطلب الآن'), 400
    d = request.get_json(silent=True) or {}
    mime, raw = parse_data_url(d.get('image'))
    if not raw:
        return jsonify(error='ارفع صورة الإيصال (حجم أقل من 15 ميجا)'), 400
    fid = save_file('receipt-' + oid + '.jpg', mime, raw, 'receipt')
    o['receipt'] = {'fileId': fid, 'sender': clean(d.get('sender'), 120), 'txn': clean(d.get('txn'), 200), 'ts': time.time()}
    o['status'] = 'under_review'
    o.setdefault('history', []).append({'status': 'under_review', 'ts': time.time(), 'note': 'تم رفع إيصال الدفع'})
    save_order(o)
    return jsonify(ok=True)

@app.post('/api/orders/<oid>/brief')
def upload_brief(oid):
    if limited('brief:' + ip(), 20, 3600):
        return jsonify(error='محاولات كثيرة، حاول لاحقاً'), 429
    user, o = own_order(oid)
    if not user: return jsonify(error='unauthorized', login=True), 401
    if not o: return jsonify(error='الطلب غير موجود'), 404
    d = request.get_json(silent=True) or {}
    notes = clean(d.get('notes'), 1000)
    if notes:
        o['serviceNotes'] = notes
    fname = clean(d.get('name'), 120) or 'brief'
    if d.get('file'):
        mime, raw = parse_data_url(d.get('file'), allow_any=True)
        if not raw:
            return jsonify(error='الملف غير مدعوم أو أكبر من 15 ميجا'), 400
        fid = save_file('brief-' + oid + '-' + fname, mime, raw, 'brief')
        o['brief'] = {'fileId': fid, 'name': fname, 'ts': time.time()}
    save_order(o)
    return jsonify(ok=True)

@app.post('/api/orders/<oid>/cancel')
def cancel_order(oid):
    user, o = own_order(oid)
    if not user: return jsonify(error='unauthorized', login=True), 401
    if not o: return jsonify(error='الطلب غير موجود'), 404
    if o.get('status') != 'pending_payment':
        return jsonify(error='لا يمكن إلغاء الطلب بعد بدء المراجعة'), 400
    o['status'] = 'cancelled'
    o.setdefault('history', []).append({'status': 'cancelled', 'ts': time.time(), 'note': 'ألغاه العميل'})
    save_order(o)
    return jsonify(ok=True)

# ---------------- secure digital delivery ----------------
DL_PAGE = '''<!DOCTYPE html><html lang="ar" dir="rtl"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>تحميل مشترياتك</title><script src="https://cdn.tailwindcss.com"></script>
<link rel="preconnect" href="https://fonts.googleapis.com"><link href="https://fonts.googleapis.com/css2?family=Cairo:wght@400;700;900&display=swap" rel="stylesheet">
<style>body{font-family:'Cairo',sans-serif}</style></head>
<body class="bg-zinc-950 text-white min-h-screen flex items-center justify-center p-4">
<div class="w-full max-w-md bg-zinc-900 border border-zinc-800 rounded-3xl p-6 space-y-4">
<div class="text-center space-y-1"><div class="text-3xl">📦</div><h1 class="font-black text-lg">__TITLE__</h1>
<p class="text-xs text-zinc-400">رابط خاص بك — لا تشاركه مع أحد. صالح حتى __EXP__</p></div>
__BODY__
</div></body></html>'''

@app.get('/dl/<token>')
def download_page(token):
    if limited('dl:' + ip(), 60, 3600):
        return 'محاولات كثيرة، حاول لاحقاً', 429
    r = run('SELECT order_id, product_id, exp, uses FROM dl_tokens WHERE token=?', (clean(token, 120),), 'one')
    if not r or r[2] < time.time():
        abort(404)
    order_id, pid, exp, uses = r
    o = get_order(order_id)
    if not o or o.get('status') not in ('paid', 'in_progress', 'shipped', 'delivered', 'completed'):
        abort(404)
    products = {p['id']: p for p in (kv_get('products') or [])}
    p = products.get(pid) or {}

    def hesc(x):
        return str(x or '').replace('&', '&amp;').replace('<', '&lt;').replace('>', '&gt;').replace('"', '&quot;')

    title = hesc(p.get('name', 'مشترياتك'))
    parts = []
    for f in (p.get('files') or []):
        parts.append('<a href="/dl/%s/f/%s" class="block w-full text-center bg-rose-600 hover:bg-rose-500 rounded-2xl py-3 font-black text-sm transition-colors">⬇️ تحميل %s</a>' % (token, f.get('fileId'), hesc(f.get('name', 'الملف'))))
    if p.get('secretLink'):
        safe = hesc(p['secretLink'])
        parts.append('<div class="bg-zinc-800 rounded-2xl p-4 space-y-2"><p class="text-xs text-zinc-400 font-bold">رابطك الخاص:</p>'
                     '<a href="%s" target="_blank" rel="noopener" class="block break-all text-emerald-400 font-bold text-sm underline">%s</a></div>'
                     % (safe, safe))
    dn = o.get('deliveryNote')
    if dn:
        parts.append('<p class="text-xs text-zinc-300 bg-zinc-800 rounded-2xl p-3">%s</p>' % hesc(dn))
    if not parts:
        parts.append('<p class="text-center text-sm text-zinc-400">لا توجد ملفات مرفقة بعد، تواصل مع الدعم.</p>')
    exp_s = time.strftime('%Y-%m-%d', time.gmtime(exp + 2 * 3600))
    page = DL_PAGE.replace('__TITLE__', title).replace('__EXP__', exp_s).replace('__BODY__', '\n'.join(parts))
    return Response(page, content_type='text/html; charset=utf-8')

@app.get('/dl/<token>/f/<fid>')
def download_file(token, fid):
    if limited('dl:' + ip(), 60, 3600):
        return 'محاولات كثيرة، حاول لاحقاً', 429
    r = run('SELECT order_id, product_id, exp, uses FROM dl_tokens WHERE token=?', (clean(token, 120),), 'one')
    if not r or r[2] < time.time():
        abort(404)
    order_id, pid, exp, uses = r
    o = get_order(order_id)
    if not o or o.get('status') not in ('paid', 'in_progress', 'shipped', 'delivered', 'completed'):
        abort(404)
    products = {p['id']: p for p in (kv_get('products') or [])}
    p = products.get(pid) or {}
    match = next((f for f in (p.get('files') or []) if f.get('fileId') == fid), None)
    if not match:
        abort(404)
    if uses >= 60:
        return 'انتهت عدد مرات التحميل المتاحة، تواصل مع الدعم', 410
    run('UPDATE dl_tokens SET uses=? WHERE token=?', (uses + 1, token))
    f = get_file(fid)
    if not f: abort(404)
    return Response(f['raw'], content_type=f['mime'], headers={
        'Content-Disposition': 'attachment; filename*=UTF-8\'\'%s' % (match.get('name') or f['name']).replace('%', '%25').replace('"', '')
    })

# ---------------- hidden admin ----------------
def authed():
    return session.get('admin') is True

def need_admin():
    if not ADMIN_ENABLED: abort(404)
    if not authed(): return jsonify(error='unauthorized'), 401
    if request.method != 'GET' and request.headers.get('X-Requested-With') != 'shop': abort(403)
    return None

if ADMIN_ENABLED:
    base = '/' + ADMIN_PATH

    @app.get(base)
    @app.get(base + '/')
    def admin_page():
        if not authed():
            return render_template('login.html', base=base, error=request.args.get('e'))
        return render_template('admin.html', base=base, boot=boot_json({'orders': all_orders()}))

    @app.post(base + '/login')
    def admin_login():
        k = 'login:' + ip()
        if limited(k, 8, 900):
            return 'محاولات كثيرة، انتظر 15 دقيقة', 429
        pw = request.form.get('password', '')
        if hmac.compare_digest(pw.encode(), ADMIN_PASSWORD.encode()):
            session.clear(); session.permanent = True; session['admin'] = True
            hits.pop(k, None)
            r = make_response('', 303); r.headers['Location'] = base + '/'; return r
        time.sleep(1)
        r = make_response('', 303); r.headers['Location'] = base + '/?e=1'; return r

    @app.post(base + '/logout')
    def admin_logout():
        session.clear(); return jsonify(ok=True)

    @app.get(base + '/api/orders')
    def a_orders():
        e = need_admin()
        return e or jsonify(orders=all_orders())

    @app.put(base + '/api/catalog')
    def a_catalog():
        e = need_admin()
        if e: return e
        d = request.get_json(silent=True) or {}
        if not isinstance(d.get('products'), list) or not isinstance(d.get('settings'), dict):
            return jsonify(error='bad data'), 400
        kv_set('settings', d['settings']); kv_set('products', d['products'])
        return jsonify(ok=True)

    @app.put(base + '/api/orders/<oid>')
    def a_order_put(oid):
        e = need_admin()
        if e: return e
        o = get_order(oid)
        if not o: return jsonify(error='not found'), 404
        d = request.get_json(silent=True) or {}
        st = d.get('status')
        note = clean(d.get('note'), 400)
        changed = False
        if st in STATUS_LABELS and st != o.get('status'):
            o['status'] = st
            o.setdefault('history', []).append({'status': st, 'ts': time.time(), 'note': note})
            changed = True
        for k, n in (('customerName', 120), ('phone', 30), ('address', 400)):
            if k in d: o[k] = clean(d[k], n)
        if 'deliveryNote' in d:
            o['deliveryNote'] = clean(d.get('deliveryNote'), 600)
        if changed:
            uid = o.get('userId')
            if uid:
                label = STATUS_LABELS.get(st, st)
                body = note or ''
                add_notif(uid, 'تحديث طلبك %s: %s' % (o['id'], label), body, o['id'])
            if st == 'paid':
                issue_tokens(o)
                kinds = {it.get('type') for it in o.get('items', [])}
                if kinds and kinds <= {'digital'}:
                    o['status'] = 'completed'
                    o.setdefault('history', []).append({'status': 'completed', 'ts': time.time(), 'note': 'تم التسليم الرقمي تلقائياً'})
        save_order(o)
        return jsonify(ok=True, order=public_order(o) | {'receipt': o.get('receipt'), 'brief': o.get('brief'), 'deliveryFiles': o.get('deliveryFiles', [])})

    @app.post(base + '/api/orders/<oid>/deliver-file')
    def a_order_deliver_file(oid):
        e = need_admin()
        if e: return e
        o = get_order(oid)
        if not o: return jsonify(error='not found'), 404
        d = request.get_json(silent=True) or {}
        mime, raw = parse_data_url(d.get('file'), allow_any=True)
        if not raw:
            return jsonify(error='الملف غير مدعوم أو أكبر من 15 ميجا'), 400
        fname = clean(d.get('name'), 120) or 'delivery'
        fid = save_file('delivery-' + oid + '-' + fname, mime, raw, 'delivery')
        o.setdefault('deliveryFiles', []).append({'fileId': fid, 'name': fname, 'ts': time.time()})
        save_order(o)
        return jsonify(ok=True, fileId=fid)

    @app.get(base + '/api/orders/<oid>/file/<fid>')
    def a_order_file(oid, fid):
        e = need_admin()
        if e: return e
        o = get_order(oid)
        if not o: abort(404)
        allowed = {f.get('fileId') for f in o.get('deliveryFiles', [])}
        if o.get('receipt', {}).get('fileId'): allowed.add(o['receipt']['fileId'])
        if o.get('brief', {}).get('fileId'): allowed.add(o['brief']['fileId'])
        if fid not in allowed: abort(404)
        f = get_file(fid)
        if not f: abort(404)
        return Response(f['raw'], content_type=f['mime'])

    @app.get(base + '/api/files')
    def a_files():
        e = need_admin()
        if e: return e
        rows = run("SELECT id, name, mime, size, created FROM files WHERE kind='product' ORDER BY created DESC", (), 'all')
        return jsonify(files=[{'id': r[0], 'name': r[1], 'mime': r[2], 'size': r[3], 'created': r[4]} for r in rows])

    @app.post(base + '/api/files')
    def a_file_up():
        e = need_admin()
        if e: return e
        if limited('fup:' + ip(), 40, 3600):
            return jsonify(error='محاولات كثيرة، حاول لاحقاً'), 429
        d = request.get_json(silent=True) or {}
        mime, raw = parse_data_url(d.get('file'), allow_any=True)
        if not raw:
            return jsonify(error='الملف غير مدعوم أو أكبر من 15 ميجا'), 400
        fname = clean(d.get('name'), 120) or 'file'
        fid = save_file(fname, mime, raw, 'product')
        return jsonify(ok=True, id=fid, name=fname, size=len(raw))

    @app.get(base + '/api/files/<fid>/raw')
    def a_file_raw(fid):
        e = need_admin()
        if e: return e
        f = get_file(fid)
        if not f: abort(404)
        return Response(f['raw'], content_type=f['mime'], headers={'Content-Disposition': 'inline; filename=f'})

    @app.delete(base + '/api/files/<fid>')
    def a_file_del(fid):
        e = need_admin()
        if e: return e
        products = kv_get('products') or []
        for p in products:
            p['files'] = [f for f in (p.get('files') or []) if f.get('fileId') != fid]
        kv_set('products', products)
        run('DELETE FROM files WHERE id=?', (fid,))
        return jsonify(ok=True)

    @app.get(base + '/api/users')
    def a_users():
        e = need_admin()
        if e: return e
        counts = {}
        for o in all_orders():
            c = counts.setdefault(o.get('userId'), [0, 0]); c[0] += 1; c[1] += o.get('total', 0)
        out = []
        for uid, data, created in run('SELECT id, data, created FROM users ORDER BY created DESC', (), 'all'):
            u = json.loads(data); u.pop('pw', None)
            c = counts.get(uid, [0, 0])
            out.append({'id': uid, 'name': u['name'], 'email': u['email'], 'phone': u.get('phone', ''), 'address': u.get('address', ''), 'createdAt': u.get('createdAt', ''), 'orders': c[0], 'spent': c[1]})
        return jsonify(users=out)

    @app.delete(base + '/api/users/<uid>')
    def a_user_del(uid):
        e = need_admin()
        if e: return e
        run('DELETE FROM users WHERE id=?', (uid,))
        return jsonify(ok=True)

    @app.delete(base + '/api/orders/<oid>')
    def a_order_del(oid):
        e = need_admin()
        if e: return e
        run('DELETE FROM orders WHERE id=?', (oid,))
        return jsonify(ok=True)

if __name__ == '__main__':
    app.run(port=int(os.environ.get('PORT', 8000)))
