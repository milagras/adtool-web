"""ADTool Web — базовые операции с Active Directory через браузер.

Каждый админ входит своей доменной учёткой, все действия в AD выполняются
под его правами (сервисной учётки нет). Пароль хранится только в памяти
процесса на время сессии.
"""
import io
import json
import os
import re
import secrets
import uuid
import socket
import ssl
import struct
import subprocess
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import TimeoutError as FutTimeout
from datetime import datetime, timedelta, timezone
from functools import wraps

from flask import Flask, g, jsonify, request, send_file, send_from_directory
from ldap3 import (BASE, MODIFY_ADD, MODIFY_DELETE, MODIFY_REPLACE, NONE, SIMPLE,
                   SUBTREE, Connection, Server, Tls)
from ldap3.core.exceptions import (LDAPBindError, LDAPException,
                                   LDAPInvalidCredentialsResult,
                                   LDAPOperationResult)
from ldap3.utils.conv import escape_filter_chars as esc
from ldap3.utils.dn import escape_rdn

# ---------------------------------------------------------------- настройки


def env(name, default=''):
    return os.environ.get(name, default).strip()


def env_bool(name, default):
    v = env(name)
    return default if v == '' else v.lower() in ('1', 'true', 'yes', 'on')


TLS_VERIFY = env_bool('LDAP_TLS_VERIFY', False)
CA_FILE = env('LDAP_CA_FILE')
SESSION_TTL = int(env('SESSION_MINUTES') or 30) * 60
DATA_DIR = env('DATA_DIR') or '/var/lib/adtool'
AUDIT_FILE = os.path.join(DATA_DIR, 'audit.log')
CONFIG_FILE = os.path.join(DATA_DIR, 'config.json')
COOKIE_SECURE = env_bool('COOKIE_SECURE', True)

# Подключение к домену: из .env, поверх — из data/config.json (его пишет веб-мастер).
# Меняется на лету через apply_config(), поэтому это глобальные переменные модуля.
LDAP_SERVERS, LDAP_DOMAIN, BASE_DN, USE_SSL, LDAP_PORT, TLS = [], '', '', True, 636, None
ALLOWED_GROUP, ORG_NAME, TITLE, CONFIGURED, CONFIG_SOURCE = '', '', 'ADTool', False, ''


def make_tls(use_ssl):
    if not use_ssl:
        return None
    return Tls(validate=ssl.CERT_REQUIRED if TLS_VERIFY else ssl.CERT_NONE,
               ca_certs_file=CA_FILE if CA_FILE and os.path.exists(CA_FILE) else None)


def apply_config(c, source):
    global LDAP_SERVERS, LDAP_DOMAIN, BASE_DN, USE_SSL, LDAP_PORT, TLS
    global ALLOWED_GROUP, ORG_NAME, TITLE, CONFIGURED, CONFIG_SOURCE
    LDAP_SERVERS = [x.strip() for x in c.get('servers', []) if x.strip()]
    LDAP_DOMAIN = (c.get('domain') or '').strip().lower()
    BASE_DN = c.get('base_dn') or ','.join('DC=' + p for p in LDAP_DOMAIN.split('.') if p)
    USE_SSL = bool(c.get('use_ssl', True))
    LDAP_PORT = int(c.get('port') or (636 if USE_SSL else 389))
    TLS = make_tls(USE_SSL)
    ALLOWED_GROUP = (c.get('group') or '').strip()
    ORG_NAME = (c.get('org') or '').strip()
    TITLE = f'ADTool-{ORG_NAME}' if ORG_NAME else 'ADTool'
    CONFIGURED = bool(LDAP_SERVERS and LDAP_DOMAIN)
    CONFIG_SOURCE = source if CONFIGURED else ''


def load_config():
    c = {'servers': env('LDAP_SERVER').split(','), 'domain': env('LDAP_DOMAIN'), 'base_dn': env('LDAP_BASE_DN'),
         'use_ssl': env_bool('LDAP_USE_SSL', True), 'port': env('LDAP_PORT'),
         'group': env('ALLOWED_GROUP'), 'org': env('ORG_NAME')}
    src = '.env'
    try:
        with open(CONFIG_FILE, encoding='utf-8') as f:
            data = json.load(f)
        if data.get('reset'):  # привязка сброшена — домен из .env игнорируется до прохождения мастера
            c.update(servers=[], domain='', base_dn='', port='', org=data.get('org', c['org']))
            src = ''
        else:
            c.update(data)
            if data.get('domain'):
                src = 'веб-мастер (data/config.json)'
    except (OSError, ValueError):
        pass
    apply_config(c, src)


def save_config(c):
    os.makedirs(DATA_DIR, exist_ok=True)
    tmp = CONFIG_FILE + '.tmp'
    with open(tmp, 'w', encoding='utf-8') as f:
        json.dump(c, f, ensure_ascii=False, indent=1)
    os.chmod(tmp, 0o600)
    os.replace(tmp, CONFIG_FILE)

FIRED_OU = env('FIRED_OU') or 'Уволенные'   # имя OU или её полный DN
DISABLED_OU = env('DISABLED_OU') or 'Отключенные'


def parse_extra_attrs(v):
    """EXTRA_USER_ATTRS=attr:Подпись,attr2:Подпись2 — свои атрибуты схемы как колонки пользователей."""
    out = []
    for part in v.split(','):
        if ':' in part:
            a, lab = part.split(':', 1)
            if a.strip() and lab.strip():
                out.append((a.strip(), lab.strip()))
        elif part.strip():
            out.append((part.strip(), part.strip()))
    return out


EXTRA_ATTRS = parse_extra_attrs(env('EXTRA_USER_ATTRS'))
# «только люди»: учётка должна иметь хотя бы один из этих атрибутов (пусто — проверка отключена)
PEOPLE_REQUIRE = [x.strip() for x in env('PEOPLE_REQUIRE_ATTRS').split(',') if x.strip()]

load_config()

# ------------------------------------------------------------------- LDAP


def _server(host, use_ssl=None, port=None):
    use_ssl = USE_SSL if use_ssl is None else use_ssl
    port = port or (LDAP_PORT if use_ssl == USE_SSL else (636 if use_ssl else 389))
    return Server(host, port=port, use_ssl=use_ssl, tls=TLS if use_ssl == USE_SSL else make_tls(use_ssl),
                  get_info=NONE, connect_timeout=5)


def bind_name(login, domain=None):
    return login if ('@' in login or '\\' in login) else f'{login}@{domain or LDAP_DOMAIN}'


def ldap_connect(login, password, host=None, servers=None, domain=None, use_ssl=None):
    """Подключение к первому доступному DC. При ошибке — текст причины по каждому DC.
    servers/domain/use_ssl — для мастера настройки (другой домен, ещё не сохранённый)."""
    if not password:
        raise LDAPBindError('Пустой пароль')
    errors = []
    for h in ([host] if host else (servers or LDAP_SERVERS)):
        c = Connection(_server(h, use_ssl), user=bind_name(login, domain), password=password,
                       authentication=SIMPLE, raise_exceptions=True, receive_timeout=20,
                       auto_referrals=False)
        try:
            c.open()
        except LDAPException as e:
            errors.append(f'{h}: {e}')
            continue
        if not c.bind():
            raise LDAPBindError('Неверный логин или пароль')
        return c
    raise LDAPException('; '.join(errors) or 'не задан LDAP_SERVER')


class Entry:
    """Обёртка над raw_attributes: всё декодируем сами, без схемы."""

    def __init__(self, e):
        self.dn = e.get('dn', '')
        self.r = {k.lower(): v for k, v in (e.get('raw_attributes') or {}).items()}

    def s(self, k):
        v = self.r.get(k.lower())
        return v[0].decode('utf-8', 'replace') if v else ''

    def m(self, k):
        return [x.decode('utf-8', 'replace') for x in self.r.get(k.lower(), [])]

    def i(self, k):
        try:
            return int(self.s(k))
        except ValueError:
            return 0

    def b(self, k):
        v = self.r.get(k.lower())
        return v[0] if v else b''

    def ft(self, k):
        return from_ft(self.i(k))

    def gt(self, k):
        v = self.s(k)
        try:
            return datetime.strptime(v[:14], '%Y%m%d%H%M%S').replace(tzinfo=timezone.utc).astimezone()
        except ValueError:
            return None

    def has_range(self, k):
        return any(x.startswith(k.lower() + ';range=') for x in self.r)


def search(conn, flt, attrs, base=None, limit=0):
    out = []
    for e in conn.extend.standard.paged_search(base or BASE_DN, flt, search_scope=SUBTREE,
                                               attributes=attrs, paged_size=500, generator=True):
        if e.get('type') != 'searchResEntry':
            continue
        out.append(Entry(e))
        if limit and len(out) >= limit:
            break
    return out


def read(conn, dn, attrs):
    conn.search(dn, '(objectClass=*)', search_scope=BASE, attributes=attrs)
    for e in conn.response:
        if e.get('type') == 'searchResEntry':
            return Entry(e)
    raise ValueError('Объект не найден')


def replace(conn, dn, attr, value):
    conn.modify(dn, {attr: [(MODIFY_REPLACE, [str(value)])]})


# ---------------------------------------------------------------- утилиты

EPOCH = datetime(1601, 1, 1, tzinfo=timezone.utc)
NEVER = 0x7FFFFFFFFFFFFFFF
CHAIN = '1.2.840.113556.1.4.1941'
F_USER = '(objectCategory=person)(objectClass=user)'
F_COMP = '(objectCategory=computer)'
F_ENABLED = '(!(userAccountControl:1.2.840.113556.1.4.803:=2))'
F_DISABLED = '(userAccountControl:1.2.840.113556.1.4.803:=2)'
UAC_DISABLED, UAC_DONT_EXPIRE, UF_LOCKOUT = 0x2, 0x10000, 0x10


def from_ft(v):
    if not v or v <= 0 or v >= NEVER:
        return None
    try:
        return (EPOCH + timedelta(microseconds=v // 10)).astimezone()
    except OverflowError:
        return None


def to_ft(dt):
    return int((dt - EPOCH).total_seconds() * 10_000_000)


def now_ft(days=0):
    return to_ft(datetime.now(timezone.utc) + timedelta(days=days))


def fmt(dt):
    return dt.strftime('%Y-%m-%d %H:%M') if dt else ''


def sid_str(b):
    if not b or len(b) < 8:
        return ''
    cnt = b[1]
    subs = struct.unpack('<' + 'I' * cnt, b[8:8 + 4 * cnt])
    return f'S-{b[0]}-{int.from_bytes(b[2:8], "big")}' + ''.join(f'-{x}' for x in subs)


def split_dn(dn):
    return re.split(r'(?<!\\),', dn)


def rdn_val(r):
    return re.sub(r'\\(.)', r'\1', r.split('=', 1)[1] if '=' in r else r)


def cn_of(dn):
    return rdn_val(split_dn(dn)[0]) if dn else ''


def ou_path(dn):
    parts = [p for p in split_dn(dn)[1:] if not p.upper().startswith('DC=')]
    return '/'.join(rdn_val(p) for p in reversed(parts))


def status(a):
    if a.i('userAccountControl') & UAC_DISABLED:
        return 'отключена', 'dis'
    if a.i('msDS-User-Account-Control-Computed') & UF_LOCKOUT:
        return 'ЗАБЛОКИРОВАНА', 'lock'
    return 'активна', ''


def pwd_exp(a):
    if a.i('userAccountControl') & UAC_DONT_EXPIRE:
        return 'бессрочный'
    raw = a.s('msDS-UserPasswordExpiryTimeComputed')
    if raw == '':
        return ''
    v = int(raw)
    if v == 0:
        return 'сменить при входе'
    return 'бессрочный' if v >= NEVER else fmt(from_ft(v))


def group_kind(gt):
    scope = 'универсальная' if gt & 8 else 'локальная' if gt & 4 else 'глобальная' if gt & 2 else '?'
    return scope, ('безопасность' if gt & 0x80000000 else 'рассылка')


TYPES = {'user': 'пользователь', 'computer': 'компьютер', 'group': 'группа',
         'foreignSecurityPrincipal': 'внешний', 'contact': 'контакт',
         'msDS-GroupManagedServiceAccount': 'gMSA'}


def obj_type(a):
    oc = a.m('objectClass')
    return TYPES.get(oc[-1], oc[-1]) if oc else ''


def resolve(conn, name):
    n = esc(name.strip())
    res = search(conn, f'(|(sAMAccountName={n})(sAMAccountName={n}$)(userPrincipalName={n})(cn={n}))',
                 ['cn'], limit=1)
    if not res:
        raise ValueError(f'Не найден: {name}')
    return res[0].dn


def group_dn(conn, name):
    if name.upper().startswith('CN='):
        return name
    n = esc(name)
    res = search(conn, f'(&(objectClass=group)(|(cn={n})(sAMAccountName={n})))', ['cn'], limit=1)
    if not res:
        raise ValueError(f'Группа {name} не найдена')
    return res[0].dn


def ldap_err(e):
    if isinstance(e, LDAPOperationResult):
        msgs = {'insufficientAccessRights': 'Недостаточно прав',
                'constraintViolation': 'Нарушение ограничений (пароль не по политике?)',
                'unwillingToPerform': 'Сервер отказал (пароль не по политике / нужен LDAPS)',
                'entryAlreadyExists': 'Уже состоит в группе',
                'noSuchObject': 'Объект не найден',
                'invalidCredentials': 'Неверный логин или пароль'}
        return f'{msgs.get(e.description, e.description)}: {e.message}'.strip(': ')
    return str(e)


# --------------------------------------------------------- сессии и аудит

SESS, FAILS = {}, {}
LOCK = threading.Lock()
os.makedirs(DATA_DIR, exist_ok=True)


def audit(action, user=None, ip=None):
    line = f'{datetime.now():%Y-%m-%d %H:%M:%S}\t{user or g.s["user"]}\t{ip or request.remote_addr}\t{action}\n'
    with LOCK:
        with open(AUDIT_FILE, 'a', encoding='utf-8') as f:
            f.write(line)


def get_session():
    tok = request.cookies.get('adt', '')
    now = time.time()
    with LOCK:
        for k in [k for k, v in SESS.items() if v['exp'] < now]:
            del SESS[k]
        s = SESS.get(tok)
        if s:
            s['exp'] = now + SESSION_TTL
        return s


def drop_session():
    with LOCK:
        SESS.pop(request.cookies.get('adt', ''), None)


app = Flask(__name__, static_folder='static', static_url_path='/static')
app.json.sort_keys = False  # порядок колонок как в коде, а не по алфавиту


@app.after_request
def headers(resp):
    resp.headers['X-Frame-Options'] = 'DENY'
    resp.headers['X-Content-Type-Options'] = 'nosniff'
    resp.headers['Referrer-Policy'] = 'no-referrer'
    resp.headers['Content-Security-Policy'] = "default-src 'self'; img-src 'self' data:"
    if request.path.startswith('/api/'):
        resp.headers['Cache-Control'] = 'no-store'
    return resp


def api(rule, post=False):
    def deco(f):
        @wraps(f)
        def wrapper(*a, **kw):
            if not CONFIGURED:
                return jsonify(error='Домен не настроен', setup=True), 503
            s = get_session()
            if not s:
                return jsonify(error='Требуется вход'), 401
            if post and request.headers.get('X-CSRF-Token') != s['csrf']:
                return jsonify(error='Неверный CSRF-токен, обновите страницу'), 403
            g.s = s
            try:
                g.conn = ldap_connect(s['login'], s['pwd'])
            except (LDAPBindError, LDAPInvalidCredentialsResult):
                drop_session()
                return jsonify(error='Пароль изменён или учётка заблокирована — войдите снова'), 401
            except LDAPException as e:
                return jsonify(error=f'Нет связи с DC: {e}'), 502
            try:
                return jsonify(f(*a, **kw))
            except (LDAPException, ValueError, KeyError) as e:
                return jsonify(error=ldap_err(e)), 400
            finally:
                try:
                    g.conn.unbind()
                except Exception:
                    pass
        app.add_url_rule(rule, f.__name__, wrapper, methods=['POST'] if post else ['GET'])
        return wrapper
    return deco


def body():
    return request.get_json(silent=True) or {}


def need(k):
    v = body().get(k)
    if v in (None, '', []):
        raise ValueError(f'Не передан параметр {k}')
    return v


def arg(k):
    v = request.args.get(k, '').strip()
    if not v:
        raise ValueError(f'Не передан параметр {k}')
    return v


# ------------------------------------------------------------- вход/выход


@app.get('/')
def index():
    return send_from_directory(app.static_folder, 'index.html')


@app.get('/favicon')
@app.get('/favicon.ico')
def favicon():
    # своя иконка: положить favicon.ico / .png / .svg в папку data
    for name in ('favicon.ico', 'favicon.png', 'favicon.svg'):
        p = os.path.join(DATA_DIR, name)
        if os.path.isfile(p):
            return send_file(p, max_age=3600)
    return send_from_directory(app.static_folder, 'favicon.svg', max_age=3600)


@app.post('/api/login')
def login():
    ip = request.remote_addr
    now = time.time()
    with LOCK:
        FAILS[ip] = [t for t in FAILS.get(ip, []) if now - t < 600]
        if len(FAILS[ip]) >= 8:
            return jsonify(error='Слишком много попыток, подождите 10 минут'), 429
    if not CONFIGURED:
        return jsonify(error='Домен не настроен', setup=True), 503
    b = body()
    lg, pwd = (b.get('login') or '').strip(), b.get('password') or ''
    if not lg or not pwd:
        return jsonify(error='Введите логин и пароль'), 400
    try:
        c = ldap_connect(lg, pwd)
    except (LDAPBindError, LDAPInvalidCredentialsResult):
        with LOCK:
            FAILS[ip].append(now)
        audit('Неудачный вход', lg, ip)
        return jsonify(error='Неверный логин или пароль'), 403
    except LDAPException as e:
        return jsonify(error=f'Нет связи с контроллером домена: {e}'), 502
    try:
        sam = lg.split('\\')[-1].split('@')[0]
        res = search(c, f'(&{F_USER}(|(sAMAccountName={esc(sam)})(userPrincipalName={esc(lg)})))',
                     ['sAMAccountName', 'displayName', 'cn'], limit=1)
        if not res:
            return jsonify(error='Учётка не найдена в домене'), 403
        u = res[0]
        if ALLOWED_GROUP:
            c.search(u.dn, f'(memberOf:{CHAIN}:={esc(group_dn(c, ALLOWED_GROUP))})',
                     search_scope=BASE, attributes=['cn'])
            if not any(e.get('type') == 'searchResEntry' for e in c.response):
                audit('Вход запрещён (нет в группе)', u.s('sAMAccountName'), ip)
                return jsonify(error=f'Нет доступа: вы не в группе {ALLOWED_GROUP}'), 403
        da = is_domain_admin(c, u.dn, BASE_DN)
    except Exception as e:
        return jsonify(error=ldap_err(e)), 500
    finally:
        c.unbind()
    audit('Вход', u.s('sAMAccountName'), ip)
    return login_response(u, lg, pwd, da)


def login_response(u, lg, pwd, da):
    tok = secrets.token_urlsafe(32)
    with LOCK:
        SESS[tok] = {'login': lg, 'pwd': pwd, 'user': u.s('sAMAccountName'),
                     'name': u.s('displayName') or u.s('cn'), 'csrf': secrets.token_urlsafe(24),
                     'exp': time.time() + SESSION_TTL, 'da': da}
    resp = jsonify(ok=True)
    resp.set_cookie('adt', tok, httponly=True, secure=COOKIE_SECURE, samesite='Strict', path='/')
    return resp


def is_domain_admin(conn, user_dn, base_dn):
    """Состоит ли (в т.ч. через вложенные группы) в Domain Admins / Enterprise Admins / Administrators."""
    dsid = sid_str(read(conn, base_dn, ['objectSid']).b('objectSid'))
    for sid in (f'{dsid}-512', f'{dsid}-519', 'S-1-5-32-544'):
        grp = search(conn, f'(&(objectClass=group)(objectSid={sid}))', ['cn'], base=base_dn, limit=1)
        if not grp:
            continue
        conn.search(user_dn, f'(memberOf:{CHAIN}:={esc(grp[0].dn)})', search_scope=BASE, attributes=['cn'])
        if any(e.get('type') == 'searchResEntry' for e in conn.response):
            return True
    return False


# ------------------------------------------------- мастер подключения к домену

def guess_domain():
    try:
        with open('/etc/resolv.conf', encoding='ascii', errors='ignore') as f:
            for ln in f:
                p = ln.split()
                if len(p) > 1 and p[0] in ('search', 'domain'):
                    return p[1].lower()
    except OSError:
        pass
    fq = socket.getfqdn()
    return fq.split('.', 1)[1].lower() if '.' in fq else ''


def discover_dcs(domain):
    """Контроллеры домена через DNS (SRV), с проверкой LDAPS/LDAP и временем отклика."""
    names = []
    try:
        import dns.resolver
        ans = dns.resolver.resolve(f'_ldap._tcp.dc._msdcs.{domain}', 'SRV', lifetime=5)
        names = sorted({str(r.target).rstrip('.').lower() for r in ans})
    except Exception:
        pass
    if not names:  # запасной путь: A-записи самого домена = IP контроллеров
        for ip in resolve_ip(domain):
            try:
                names.append(socket.gethostbyaddr(ip)[0].lower())
            except OSError:
                names.append(ip)

    def probe(name):
        ips = resolve_ip(name)
        r = {'host': name, 'ip': ips[0] if ips else '', 'ldaps': False, 'ldap': False, 'ms': None, 'near': False}
        if not ips:
            return r
        t0 = time.time()
        r['ldaps'] = port_open(ips[0], 636)
        if r['ldaps']:
            r['ms'] = int((time.time() - t0) * 1000)
        r['ldap'] = r['ldaps'] or port_open(ips[0], 389)
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sk:
                sk.connect((ips[0], 53))
                r['near'] = sk.getsockname()[0].rsplit('.', 1)[0] == ips[0].rsplit('.', 1)[0]
        except OSError:
            pass
        return r

    with ThreadPoolExecutor(8) as ex:
        dcs = list(ex.map(probe, names))
    return sorted(dcs, key=lambda d: (not d['ldaps'], not d['ldap'], not d['near'], d['ms'] or 9999, d['host']))


def setup_guard():
    """Первичная настройка — без входа; смена домена — только администратору домена."""
    if not CONFIGURED:
        return None
    s = get_session()
    if not s:
        return (jsonify(error='Требуется вход'), 401)
    if request.method == 'POST' and request.headers.get('X-CSRF-Token') != s['csrf']:
        return (jsonify(error='Неверный CSRF-токен, обновите страницу'), 403)
    if not s.get('da'):
        return (jsonify(error='Менять домен может только администратор домена'), 403)
    return None


@app.get('/api/setup/guess')
def setup_guess():
    bad = setup_guard()
    if bad:
        return bad
    return jsonify(domain=guess_domain() if not CONFIGURED else LDAP_DOMAIN,
                   group=ALLOWED_GROUP or 'ADTool-Users', org=ORG_NAME, configured=CONFIGURED,
                   fired_ou=FIRED_OU, disabled_ou=DISABLED_OU)


@app.post('/api/setup/discover')
def setup_discover():
    bad = setup_guard()
    if bad:
        return bad
    domain = (body().get('domain') or '').strip().lower().rstrip('.')
    if not re.fullmatch(r'[a-z0-9-]+(\.[a-z0-9-]+)+', domain):
        return jsonify(error='Введите DNS-имя домена, например corp.local'), 400
    dcs = discover_dcs(domain)
    if not dcs:
        return jsonify(error=f'Контроллеры домена {domain} не найдены в DNS. Сервер смотрит в DNS домена?'), 404
    return jsonify(domain=domain, dcs=dcs)


@app.post('/api/setup/apply')
def setup_apply():
    """Проверить учётку администратора нового домена, при необходимости создать группу и OU, сохранить."""
    bad = setup_guard()
    if bad:
        return bad
    ip, now = request.remote_addr, time.time()
    with LOCK:
        FAILS[ip] = [t for t in FAILS.get(ip, []) if now - t < 600]
        if len(FAILS[ip]) >= 8:
            return jsonify(error='Слишком много попыток, подождите 10 минут'), 429
    b = body()
    domain = (b.get('domain') or '').strip().lower()
    servers = [x.strip() for x in (b.get('servers') or []) if isinstance(x, str) and x.strip()]
    use_ssl = bool(b.get('use_ssl', True))
    lg, pwd = (b.get('login') or '').strip(), b.get('password') or ''
    group, org = (b.get('group') or '').strip(), (b.get('org') or '').strip()
    if not domain or not servers:
        return jsonify(error='Выберите хотя бы один контроллер'), 400
    if not lg or not pwd:
        return jsonify(error='Введите логин и пароль администратора домена'), 400
    base = ','.join('DC=' + p for p in domain.split('.'))
    try:
        c = ldap_connect(lg, pwd, servers=servers, domain=domain, use_ssl=use_ssl)
    except (LDAPBindError, LDAPInvalidCredentialsResult):
        with LOCK:
            FAILS[ip].append(now)
        audit(f'Мастер: неверный пароль для {domain}', lg, ip)
        return jsonify(error='Неверный логин или пароль'), 403
    except LDAPException as e:
        return jsonify(error=f'Нет связи с контроллерами: {e}'), 502
    notes = []
    try:
        sam = lg.split('\\')[-1].split('@')[0]
        res = search(c, f'(&{F_USER}(|(sAMAccountName={esc(sam)})(userPrincipalName={esc(lg)})))',
                     ['sAMAccountName', 'displayName', 'cn'], base=base, limit=1)
        if not res:
            return jsonify(error='Учётка не найдена в этом домене'), 403
        u = res[0]
        if not is_domain_admin(c, u.dn, base):
            audit(f'Мастер: {domain} — не администратор домена', u.s('sAMAccountName'), ip)
            return jsonify(error='Подключить сайт к домену может только администратор домена (Domain Admins)'), 403
        if group:
            found = search(c, f'(&(objectClass=group)(|(cn={esc(group)})(sAMAccountName={esc(group)})))',
                           ['cn'], base=base, limit=1)
            if found:
                gdn = found[0].dn
            elif b.get('create_group'):
                gdn = f'CN={escape_rdn(group)},CN=Users,{base}'
                c.add(gdn, ['top', 'group'], {'sAMAccountName': group, 'groupType': '-2147483646',
                                               'description': 'Доступ к ADTool Web'})
                notes.append(f'создана группа {group}')
            else:
                return jsonify(error=f'Группа {group} не найдена. Отметьте «создать группу» или очистите поле'), 400
            if b.get('create_group'):
                try:
                    c.modify(gdn, {'member': [(MODIFY_ADD, [u.dn])]})
                    notes.append(f'{u.s("sAMAccountName")} добавлен в {group}')
                except LDAPOperationResult as e:
                    if e.description != 'entryAlreadyExists':
                        raise
        if b.get('create_ous'):
            for name in (FIRED_OU, DISABLED_OU):
                if name.upper().startswith('OU='):
                    continue
                if not search(c, f'(&(objectClass=organizationalUnit)(ou={esc(name)}))', ['ou'], base=base, limit=1):
                    c.add(f'OU={escape_rdn(name)},{base}', 'organizationalUnit')
                    notes.append(f'создана OU {name}')
    except LDAPException as e:
        return jsonify(error=ldap_err(e)), 400
    finally:
        c.unbind()

    switching = CONFIGURED
    old = LDAP_DOMAIN
    cfg = {'domain': domain, 'servers': servers, 'base_dn': '', 'use_ssl': use_ssl, 'port': '',
           'group': group, 'org': org}
    save_config(cfg)
    apply_config(cfg, 'веб-мастер (data/config.json)')
    audit(('Смена домена ' + old + ' → ' if switching else 'Первичная настройка: ') + domain +
          f' (DC: {", ".join(servers)})' + ('; ' + '; '.join(notes) if notes else ''), u.s('sAMAccountName'), ip)
    if switching:
        with LOCK:
            SESS.clear()  # все выходят и входят заново уже в новый домен
        resp = jsonify(ok=True, relogin=True, notes=notes)
        resp.delete_cookie('adt', path='/')
        return resp
    resp = login_response(u, lg, pwd, True)
    resp.set_data(json.dumps({'ok': True, 'relogin': False, 'notes': notes}, ensure_ascii=False))
    return resp


@app.post('/api/setup/reset')
def setup_reset():
    """Сбросить привязку к домену: все выходят, при следующем входе — мастер."""
    if not CONFIGURED:
        return jsonify(ok=True)
    bad = setup_guard()
    if bad:
        return bad
    s = get_session()
    old = LDAP_DOMAIN
    save_config({'reset': True, 'org': ORG_NAME})
    load_config()
    audit('Сброс привязки к домену ' + old, s.get('user') if s else None, request.remote_addr)
    with LOCK:
        SESS.clear()
    resp = jsonify(ok=True)
    resp.delete_cookie('adt', path='/')
    return resp


def read_config_file():
    try:
        with open(CONFIG_FILE, encoding='utf-8') as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


@api('/api/settings/org', post=True)
def settings_org():
    """Название организации в заголовке: ADTool-<название>."""
    if not g.s.get('da'):
        raise ValueError('Менять название может только администратор домена')
    org = re.sub(r'\s+', ' ', str(body().get('org') or '')).strip()
    if len(org) > 40 or re.search(r'[<>"\\/]', org):
        raise ValueError('Название: до 40 символов, без < > " / \\')
    data = read_config_file()
    data['org'] = org
    save_config(data)
    load_config()
    audit('Название организации: ' + (org or '(пусто)'), g.s['user'], request.remote_addr)
    return {'ok': True, 'title': TITLE, 'org': ORG_NAME}


@app.post('/api/logout')
def logout():
    drop_session()
    resp = jsonify(ok=True)
    resp.delete_cookie('adt', path='/')
    return resp


@app.get('/api/info')
def info():
    return jsonify(title=TITLE, domain=LDAP_DOMAIN, configured=CONFIGURED)


@app.get('/api/me')
def me():
    if not CONFIGURED:
        return jsonify(error='Домен не настроен', setup=True), 503
    s = get_session()
    if not s:
        return jsonify(error='Требуется вход'), 401
    return jsonify(user=s['user'], name=s['name'], csrf=s['csrf'], domain=LDAP_DOMAIN, ssl=USE_SSL, title=TITLE, da=bool(s.get('da')),
                   fired_ou=ou_short(FIRED_OU), disabled_ou=ou_short(DISABLED_OU),
                   extra_cols=[lab for _, lab in EXTRA_ATTRS])


# ------------------------------------------------------------ поиск по полям

# атрибут AD → как подписать в колонке «Найдено в»
LABELS = {
    'sAMAccountName': 'логин', 'cn': 'имя', 'displayName': 'ФИО', 'givenName': 'имя', 'sn': 'фамилия',
    'mail': 'почта', 'userPrincipalName': 'UPN', 'proxyAddresses': 'адрес почты',
    'telephoneNumber': 'телефон', 'mobile': 'мобильный', 'ipPhone': 'IP-телефон', 'homePhone': 'дом. телефон',
    'otherTelephone': 'доп. телефон', 'otherMobile': 'доп. мобильный', 'otherIpPhone': 'доп. IP-телефон',
    'pager': 'пейджер', 'facsimileTelephoneNumber': 'факс',
    'description': 'описание', 'department': 'отдел', 'title': 'должность', 'company': 'компания',
    'physicalDeliveryOfficeName': 'офис', 'employeeID': 'табельный №', 'employeeNumber': 'номер сотрудника',
    'streetAddress': 'адрес', 'l': 'город', 'info': 'заметки', 'dNSHostName': 'DNS-имя',
    'operatingSystem': 'ОС', 'operatingSystemVersion': 'версия ОС', 'location': 'расположение',
}
PHONES = ['telephoneNumber', 'mobile', 'ipPhone', 'homePhone', 'otherTelephone', 'otherMobile',
          'otherIpPhone', 'pager', 'facsimileTelephoneNumber']
USER_SEARCH = ['sAMAccountName', 'cn', 'displayName', 'givenName', 'sn', 'mail', 'userPrincipalName',
               'proxyAddresses', 'description', 'department', 'title', 'company', 'physicalDeliveryOfficeName',
               'employeeID', 'employeeNumber', 'streetAddress', 'l', 'info'] + [a for a, _ in EXTRA_ATTRS] + PHONES
LABELS.update({a: lab.lower() for a, lab in EXTRA_ATTRS})
COMP_SEARCH = ['cn', 'dNSHostName', 'description', 'operatingSystem', 'operatingSystemVersion', 'location']
GROUP_SEARCH = ['cn', 'sAMAccountName', 'description', 'mail', 'info']


def phone_digits(q):
    """Цифры запроса, если запрос похож на телефон (только цифры и + - ( ) пробелы точки)."""
    d = re.sub(r'\D', '', q)
    return d if len(d) >= 3 and not re.sub(r'[\d\s+\-().]', '', q) else ''


def any_filter(q, attrs, phones=()):
    """(|(attr=*q*)...) + для телефонов: цифры с любыми разделителями между ними."""
    e = esc(q)
    parts = [f'({a}=*{e}*)' for a in attrs]
    d = phone_digits(q)
    if d:
        pat = '*' + '*'.join(d) + '*'
        parts += [f'({a}={pat})' for a in phones]
    return '(|' + ''.join(parts) + ')'


def matched_in(a, q, attrs, phones=()):
    ql, d = q.lower(), phone_digits(q)
    found = []
    for attr in attrs:
        for v in a.m(attr):
            if ql in v.lower() or (d and attr in phones and d in re.sub(r'\D', '', v)):
                lab = LABELS.get(attr, attr)
                if lab not in found:
                    found.append(lab)
                break
    return ', '.join(found)


def with_match(row, after, text):
    """Вставить колонку «Найдено в» после колонки after."""
    out = {}
    for k, v in row.items():
        out[k] = v
        if k == after:
            out['Найдено в'] = text
    return out


# ------------------------------------------------------------ пользователи

USER_LIST = ['sAMAccountName', 'cn', 'displayName', 'userAccountControl',
             'msDS-User-Account-Control-Computed', 'lastLogonTimestamp',
             'msDS-UserPasswordExpiryTimeComputed', 'department', 'title', 'mail',
             'userPrincipalName', 'description', 'telephoneNumber', 'mobile', 'manager',
             'whenCreated', 'pwdLastSet', 'accountExpires', 'company', 'physicalDeliveryOfficeName',
             'employeeID', 'ipPhone', 'altRecipient', 'objectSid'] + [a for a, _ in EXTRA_ATTRS]
USER_DETAIL = USER_LIST + ['badPwdCount', 'badPasswordTime', 'memberOf', 'deliverAndRedirect']


def tmp_rights(a, deleg):
    """Временные вещи: пересылка почты и доступ к чужим ящикам — для подсветки в списке."""
    out = []
    if a.s('altRecipient'):
        out.append('пересылка → ' + cn_of(a.s('altRecipient')))
    boxes = (deleg or {}).get(sid_str(a.b('objectSid')), [])
    if boxes:
        out.append('доступ к ящикам: ' + ', '.join(b['name'] for b in boxes))
    return '; '.join(out)


def user_row(a, deleg=None):
    st, cls = status(a)
    tmp = tmp_rights(a, deleg)
    return {'_dn': a.dn, '_cls': cls, '_tmp': bool(tmp), 'Логин': a.s('sAMAccountName'),
            'ФИО': a.s('displayName') or a.s('cn'), 'Статус': st,
            'Последний вход': fmt(a.ft('lastLogonTimestamp')), 'Пароль истекает': pwd_exp(a),
            'Отдел': a.s('department'), 'Должность': a.s('title'), 'Почта': a.s('mail'),
            'Пересылка / доступ': tmp,
            **{lab: a.s(attr) for attr, lab in EXTRA_ATTRS},
            # ниже — скрытые по умолчанию, включаются кнопкой «Колонки»
            'Телефон': a.s('telephoneNumber'), 'Мобильный': a.s('mobile'), 'IP-телефон': a.s('ipPhone'),
            'Описание': a.s('description'),
            'Компания': a.s('company'), 'Офис': a.s('physicalDeliveryOfficeName'),
            'Табельный №': a.s('employeeID'), 'UPN': a.s('userPrincipalName'),
            'Руководитель': cn_of(a.s('manager')), 'Создана': fmt(a.gt('whenCreated')),
            'Пароль сменён': 'требуется смена' if a.s('pwdLastSet') == '0' else fmt(a.ft('pwdLastSet')),
            'Учётка истекает': fmt(a.ft('accountExpires')) or 'никогда', 'Путь': ou_path(a.dn)}


# ------------------------------------------- избранное и история поиска

PREFS_DIR = os.path.join(DATA_DIR, 'prefs')
os.makedirs(PREFS_DIR, exist_ok=True)
HISTORY_MAX = 30
SCOPES = ('users', 'computers', 'groups')


def _prefs_path(user):
    return os.path.join(PREFS_DIR, re.sub(r'[^\w.-]', '_', user.lower()) + '.json')


def load_prefs(user):
    try:
        with open(_prefs_path(user), encoding='utf-8') as f:
            p = json.load(f)
    except (OSError, ValueError):
        p = {}
    for sc in SCOPES:
        p.setdefault(sc, {}).setdefault('fav', [])
        p[sc].setdefault('history', [])
    return p


def save_prefs(user, p):
    tmp = _prefs_path(user) + '.tmp'
    with open(tmp, 'w', encoding='utf-8') as f:
        json.dump(p, f, ensure_ascii=False, indent=1)
    os.replace(tmp, _prefs_path(user))


def add_history(scope, q):
    q = q.strip()
    if not q or q == '*':
        return
    with LOCK:
        p = load_prefs(g.s['user'])
        h = [x for x in p[scope]['history'] if x.lower() != q.lower()]
        p[scope]['history'] = ([q] + h)[:HISTORY_MAX]
        save_prefs(g.s['user'], p)


@api('/api/prefs')
def prefs_get():
    with LOCK:
        return load_prefs(g.s['user'])


@api('/api/prefs/fav', post=True)
def prefs_fav():
    b = body()
    scope, action, q = b.get('scope'), b.get('action'), (b.get('q') or '').strip()
    if scope not in SCOPES or not q:
        raise ValueError('Неверные параметры')
    with LOCK:
        p = load_prefs(g.s['user'])
        fav = [x for x in p[scope]['fav'] if x['q'].lower() != q.lower()]
        if action == 'add':
            fav.append({'q': q, 'name': (b.get('name') or q).strip()[:80]})
        p[scope]['fav'] = fav
        save_prefs(g.s['user'], p)
        return p


@api('/api/prefs/history', post=True)
def prefs_history():
    b = body()
    scope = b.get('scope')
    if scope not in SCOPES:
        raise ValueError('Неверные параметры')
    with LOCK:
        p = load_prefs(g.s['user'])
        if b.get('q'):
            p[scope]['history'] = [x for x in p[scope]['history'] if x.lower() != b['q'].lower()]
        else:
            p[scope]['history'] = []
        save_prefs(g.s['user'], p)
        return p


@api('/api/principals')
def principals():
    """Живой поиск кандидатов в группу: пользователи, компьютеры, группы."""
    q = arg('q')
    if len(q) < 2:
        return {'rows': []}
    only_users = request.args.get('types') == 'user'
    out = []
    for a in search(g.conn, f'(&{F_USER}{any_filter(q, USER_SEARCH, PHONES)})',
                    list(dict.fromkeys(USER_LIST + USER_SEARCH)), limit=40):
        st, cls = status(a)
        out.append({'_dn': a.dn, '_cls': cls, 'Имя': a.s('displayName') or a.s('cn'), 'Логин': a.s('sAMAccountName'),
                    'Тип': 'пользователь', 'Статус': st,
                    'Инфо': ' · '.join(x for x in (a.s('department'), a.s('title')) if x) or a.s('mail')})
    if only_users:
        return {'rows': out}
    for a in search(g.conn, f'(&{F_COMP}{any_filter(q, COMP_SEARCH)})', COMP_LIST, limit=20):
        off = a.i('userAccountControl') & UAC_DISABLED
        out.append({'_dn': a.dn, '_cls': 'dis' if off else '', 'Имя': a.s('cn'), 'Логин': a.s('cn') + '$',
                    'Тип': 'компьютер', 'Статус': 'отключён' if off else 'активен',
                    'Инфо': a.s('description') or a.s('operatingSystem')})
    for a in search(g.conn, f'(&(objectClass=group){any_filter(q, GROUP_SEARCH)})',
                    ['cn', 'sAMAccountName', 'description', 'groupType'], limit=20):
        scope, kind = group_kind(a.i('groupType'))
        out.append({'_dn': a.dn, '_cls': '', 'Имя': a.s('cn'), 'Логин': a.s('sAMAccountName'), 'Тип': 'группа',
                    'Статус': '', 'Инфо': a.s('description') or f'{scope}, {kind}'})
    return {'rows': out}


@api('/api/users')
def users():
    q = request.args.get('q', '').strip()
    base = F_USER + (F_ENABLED if request.args.get('active') == '1' else '')
    if q in ('', '*'):
        deleg = delegations_safe(g.conn)
        rows = [user_row(a, deleg) for a in search(g.conn, f'(&{base})', USER_LIST, limit=5000)]
    else:
        attrs = list(dict.fromkeys(USER_LIST + USER_SEARCH))
        deleg = delegations_safe(g.conn)
        rows = [with_match(user_row(a, deleg), 'ФИО', matched_in(a, q, USER_SEARCH, PHONES))
                for a in search(g.conn, f'(&{base}{any_filter(q, USER_SEARCH, PHONES)})', attrs, limit=2000)]
        if phone_digits(q):  # шаблон *1*2*3* шире нужного — оставляем, где цифры идут подряд
            rows = [r for r in rows if r['Найдено в']]
    add_history('users', q)
    hidden = 0
    if request.args.get('people') == '1':
        skip = non_person_dns(g.conn)
        before = len(rows)
        rows = [r for r in rows if r['_dn'].lower() not in skip]
        hidden = before - len(rows)
    locked = sum(1 for r in rows if r.get('_cls') == 'lock')
    return {'rows': sorted(rows, key=lambda r: (r.get('_cls') != 'lock', r['ФИО'].lower())), 'hidden': hidden, 'locked': locked}


@api('/api/user')
def user():
    a = read(g.conn, arg('dn'), USER_DETAIL)
    st, _ = status(a)
    pls = a.s('pwdLastSet')
    acc = a.i('accountExpires')
    fields = [
        ('Логин', a.s('sAMAccountName')), ('UPN', a.s('userPrincipalName')), ('Статус', st),
        *[(lab, a.s(attr)) for attr, lab in EXTRA_ATTRS],
        ('Описание', a.s('description')), ('Должность', a.s('title')), ('Отдел', a.s('department')),
        ('Компания', a.s('company')), ('Офис', a.s('physicalDeliveryOfficeName')),
        ('Почта', a.s('mail')),
        *([('Пересылка почты', fwd_text(a))] if a.s('altRecipient') else []),
        *([('Доступ к ящикам', boxes_text(delegations_safe(g.conn).get(sid_str(a.b('objectSid')), [])))]
          if delegations_safe(g.conn).get(sid_str(a.b('objectSid'))) else []),
        ('Телефон', a.s('telephoneNumber')), ('Мобильный', a.s('mobile')),
        ('IP-телефон', a.s('ipPhone')),
        ('Руководитель', cn_of(a.s('manager'))), ('Создана', fmt(a.gt('whenCreated'))),
        ('Последний вход (±14 дн.)', fmt(a.ft('lastLogonTimestamp'))),
        ('Пароль сменён', 'требуется смена' if pls == '0' else fmt(a.ft('pwdLastSet'))),
        ('Пароль истекает', pwd_exp(a)),
        ('Учётка истекает', fmt(from_ft(acc)) if from_ft(acc) else 'никогда'),
        ('Неверных паролей (этот DC)', a.s('badPwdCount')),
        ('Последний неверный пароль', fmt(a.ft('badPasswordTime'))),
        ('Путь', ou_path(a.dn)),
    ]
    groups = sorted(({'name': cn_of(x), 'dn': x} for x in a.m('memberOf')), key=lambda x: x['name'].lower())
    return {'dn': a.dn, 'sam': a.s('sAMAccountName'), 'name': a.s('displayName') or a.s('cn'),
            'enabled': not a.i('userAccountControl') & UAC_DISABLED, 'locked': st == 'ЗАБЛОКИРОВАНА',
            'fields': fields, 'groups': groups, 'fired': is_fired(','.join(split_dn(a.dn)[1:])),
            'parked': parked_kind(','.join(split_dn(a.dn)[1:]))}


NAME_ATTRS = ['sn', 'givenName', 'middleName', 'displayName', 'cn', 'sAMAccountName', 'userPrincipalName',
              'mail', 'mailNickname', 'proxyAddresses']
RE_SAM = re.compile(r'^[A-Za-z0-9._-]{1,20}$')


@api('/api/user/names')
def user_names():
    """Текущие ФИО и логин — для окна «Изменить ФИО»."""
    a = read(g.conn, arg('dn'), NAME_ATTRS + [x for x, _ in EXTRA_ATTRS])
    return {'sn': a.s('sn'), 'givenName': a.s('givenName'), 'middleName': a.s('middleName'),
            'displayName': a.s('displayName'), 'cn': a.s('cn'), 'sam': a.s('sAMAccountName'),
            'upn': a.s('userPrincipalName'), 'mail': a.s('mail'), 'mailbox': bool(a.m('proxyAddresses')),
            'extra': [{'attr': x, 'label': lab, 'value': a.s(x)} for x, lab in EXTRA_ATTRS]}


@api('/api/user/rename', post=True)
def user_rename():
    """Сменить фамилию/имя: sn, givenName, middleName, displayName, свои атрибуты, имя объекта (CN), по желанию логин."""
    dn, b = need('dn'), body()
    a = read(g.conn, dn, NAME_ATTRS + [x for x, _ in EXTRA_ATTRS])
    clean = lambda v: re.sub(r'\s+', ' ', str(v or '')).strip()
    changes, done = {}, []

    def put(attr, val, label):
        val = clean(val)
        if val != a.s(attr):
            changes[attr] = [(MODIFY_REPLACE, [val] if val else [])]
            done.append(f'{label}: «{a.s(attr)}» → «{val}»')

    put('sn', b.get('sn'), 'Фамилия')
    put('givenName', b.get('givenName'), 'Имя')
    put('middleName', b.get('middleName'), 'Отчество')
    disp = clean(b.get('displayName'))
    if not disp:
        raise ValueError('Отображаемое имя не может быть пустым')
    put('displayName', disp, 'Отображаемое имя')
    allowed = {x for x, _ in EXTRA_ATTRS}
    for attr, val in (b.get('extra') or {}).items():
        if attr in allowed:
            put(attr, val, dict(EXTRA_ATTRS)[attr])

    sam = clean(b.get('sam'))
    if sam and sam != a.s('sAMAccountName'):
        if not RE_SAM.match(sam):
            raise ValueError('Логин: латиница, цифры, точка, дефис, _; до 20 символов')
        g.conn.search(BASE_DN, f'(sAMAccountName={esc(sam)})', attributes=['cn'])
        if any(e.get('type') == 'searchResEntry' for e in g.conn.response):
            raise ValueError(f'Логин {sam} уже занят')
        changes['sAMAccountName'] = [(MODIFY_REPLACE, [sam])]
        done.append(f'Логин: {a.s("sAMAccountName")} → {sam}')
        upn = a.s('userPrincipalName')
        if upn and '@' in upn:
            new_upn = sam + '@' + upn.split('@', 1)[1]
            changes['userPrincipalName'] = [(MODIFY_REPLACE, [new_upn])]
            done.append(f'UPN: {upn} → {new_upn}')
        # почта от логина: новый адрес — основной, старый остаётся дополнительным, чтобы письма доходили
        proxies = a.m('proxyAddresses')
        if b.get('mail') and proxies:
            prim = next((x for x in proxies if x.startswith('SMTP:')), '')
            old_mail = prim[5:] or a.s('mail')
            if '@' not in old_mail:
                raise ValueError('Не найден текущий почтовый адрес')
            new_mail = sam + '@' + old_mail.split('@', 1)[1]
            new_list = [('smtp:' + x[5:]) if x.startswith('SMTP:') else x
                        for x in proxies if x.lower() != 'smtp:' + new_mail.lower()]
            new_list.append('SMTP:' + new_mail)
            changes['proxyAddresses'] = [(MODIFY_REPLACE, new_list)]
            changes['mail'] = [(MODIFY_REPLACE, [new_mail])]
            if a.s('mailNickname'):
                changes['mailNickname'] = [(MODIFY_REPLACE, [sam])]
            done.append(f'Почта: {old_mail} → {new_mail} (старый адрес оставлен дополнительным)')

    if changes:
        g.conn.modify(dn, changes)
    new_dn = dn
    if b.get('rename_cn', True) and disp != a.s('cn'):
        rdn = 'CN=' + escape_rdn(disp)
        g.conn.modify_dn(dn, rdn)
        new_dn = rdn + ',' + ','.join(split_dn(dn)[1:])
        done.append(f'Имя объекта: «{a.s("cn")}» → «{disp}»')
    if not done:
        raise ValueError('Ничего не изменилось')
    audit(f'Изменение ФИО: {a.s("sAMAccountName")} — ' + '; '.join(done))
    return {'ok': True, 'dn': new_dn, 'done': done}


def fwd_text(a):
    t = a.s('altRecipient')
    return (cn_of(t) + (' (копия остаётся в ящике)' if a.s('deliverAndRedirect').upper() == 'TRUE'
                        else ' (в ящик не попадает)')) if t else ''


@api('/api/user/forward')
def user_forward_get():
    """Пересылка почты (Exchange: altRecipient + deliverAndRedirect)."""
    a = read(g.conn, arg('dn'), ['mail', 'proxyAddresses', 'altRecipient', 'deliverAndRedirect'])
    t = a.s('altRecipient')
    target = None
    if t:
        try:
            ta = read(g.conn, t, ['displayName', 'cn', 'mail'])
            target = {'dn': t, 'name': ta.s('displayName') or ta.s('cn'), 'mail': ta.s('mail')}
        except ValueError:
            target = {'dn': t, 'name': cn_of(t) + ' (объект удалён)', 'mail': ''}
    return {'mailbox': bool(a.m('proxyAddresses')), 'mail': a.s('mail'), 'target': target,
            'keep': a.s('deliverAndRedirect').upper() == 'TRUE'}


@api('/api/user/forward', post=True)
def user_forward_set():
    dn, b = need('dn'), body()
    a = read(g.conn, dn, ['sAMAccountName', 'proxyAddresses'])
    if not a.m('proxyAddresses'):
        raise ValueError('У пользователя нет почтового ящика')
    target = (b.get('target') or '').strip()
    if not target:
        g.conn.modify(dn, {'altRecipient': [(MODIFY_REPLACE, [])], 'deliverAndRedirect': [(MODIFY_REPLACE, [])]})
        audit(f'Пересылка почты выключена: {a.s("sAMAccountName")}')
        return {'ok': True}
    if target.lower() == dn.lower():
        raise ValueError('Нельзя пересылать самому себе')
    ta = read(g.conn, target, ['displayName', 'cn', 'mail', 'proxyAddresses'])
    if not (ta.s('mail') or ta.m('proxyAddresses')):
        raise ValueError(f'У {ta.s("displayName") or ta.s("cn")} нет почты — пересылать некуда')
    keep = bool(b.get('keep', True))
    g.conn.modify(dn, {'altRecipient': [(MODIFY_REPLACE, [target])],
                       'deliverAndRedirect': [(MODIFY_REPLACE, ['TRUE' if keep else 'FALSE'])]})
    audit(f'Пересылка почты: {a.s("sAMAccountName")} → {ta.s("mail") or cn_of(target)}'
          f' (копия в ящике: {"да" if keep else "нет"})')
    return {'ok': True}


@api('/api/user/unlock', post=True)
def user_unlock():
    dn = need('dn')
    replace(g.conn, dn, 'lockoutTime', 0)
    audit(f'Разблокировка: {cn_of(dn)}')
    return {'ok': True}


@api('/api/user/reset', post=True)
def user_reset():
    dn, pwd = need('dn'), need('password')
    if not USE_SSL:
        raise ValueError('Сброс пароля работает только по LDAPS (LDAP_USE_SSL=true)')
    g.conn.extend.microsoft.modify_password(dn, pwd)
    note = ''
    if body().get('must_change'):
        replace(g.conn, dn, 'pwdLastSet', 0)
    if body().get('unlock'):
        replace(g.conn, dn, 'lockoutTime', 0)
    audit(f'Сброс пароля: {cn_of(dn)} (смена при входе: {"да" if body().get("must_change") else "нет"})')
    return {'ok': True, 'note': note}


@api('/api/user/toggle', post=True)
def user_toggle():
    return toggle_account(need('dn'))


def toggle_account(dn):
    uac = read(g.conn, dn, ['userAccountControl']).i('userAccountControl')
    new = uac ^ UAC_DISABLED
    replace(g.conn, dn, 'userAccountControl', new)
    enabled = not new & UAC_DISABLED
    audit(f'{"Включена" if enabled else "Отключена"}: {cn_of(dn)}')
    return {'ok': True, 'enabled': enabled}


# куда «парковать» учётки: kind → (настройка, переменная .env, слово для отметок)
PARK = {'fire': ('FIRED_OU', 'Уволен', 'Увольнение'), 'disable': ('DISABLED_OU', 'Отключен', 'Отключение')}


def ou_short(v):
    return rdn_val(split_dn(v)[0]) if v.upper().startswith('OU=') else v


def park_ou_value(kind):
    return FIRED_OU if kind == 'fire' else DISABLED_OU


def ou_dn_by(conn, value, envname):
    if value.upper().startswith('OU='):
        return value
    res = search(conn, f'(&(objectClass=organizationalUnit)(ou={esc(value)}))', ['ou'], limit=2)
    if not res:
        raise ValueError(f'OU «{value}» не найдена. Создайте её или укажите полный DN в {envname} (.env)')
    if len(res) > 1:
        raise ValueError(f'OU «{value}» найдено несколько. Укажите полный DN в {envname} (.env)')
    return res[0].dn


def park_ou_dn(conn, kind):
    return ou_dn_by(conn, park_ou_value(kind), PARK[kind][0])


FIRE_MARK = '[ADTool] Уволен'
MARK_RE = re.compile(r'^\[ADTool\] (Уволен|Отключен)')


def make_fire_note(date, admin, ou, groups, word='Уволен'):
    lines = [f'[ADTool] {word} {date} ({admin})', f'OU: {ou}']
    if groups:
        lines.append('Группы: ' + '; '.join(groups))
    return '\r\n'.join(lines)


def parse_fire_note(info):
    """Из «Заметок» достать OU и группы, записанные при увольнении."""
    ou, groups, inside = '', [], False
    for ln in info.replace('\r', '').split('\n'):
        if MARK_RE.match(ln):
            inside = True
            continue
        if inside and ln.startswith('OU: '):
            ou = ln[4:].strip()
        elif inside and ln.startswith('Группы: '):
            groups = [x.strip() for x in ln[8:].split(';') if x.strip()]
        elif inside:
            break
    return ou, groups


def strip_fire_note(info):
    out, skip = [], False
    for ln in info.replace('\r', '').split('\n'):
        if MARK_RE.match(ln):
            skip = True
            continue
        if skip and (ln.startswith('OU: ') or ln.startswith('Группы: ')):
            continue
        skip = False
        out.append(ln)
    return '\r\n'.join(out).strip()


def ou_full_path(dn):
    parts = [p for p in split_dn(dn) if not p.upper().startswith('DC=')]
    return '/'.join(rdn_val(p) for p in reversed(parts))


def in_ou(parent, value):
    if value.upper().startswith('OU='):
        return parent.lower() == value.lower()
    first = split_dn(parent)[0] if parent else ''
    return first.upper().startswith('OU=') and rdn_val(first).lower() == value.lower()


def parked_kind(parent):
    """'fire' / 'disable' / '' — лежит ли учётка в «Уволенные» или «Отключенные»."""
    if in_ou(parent, FIRED_OU):
        return 'fire'
    if in_ou(parent, DISABLED_OU):
        return 'disable'
    return ''


def is_fired(parent):
    return bool(parked_kind(parent))


@api('/api/ous')
def ous():
    rows = [{'dn': a.dn, 'path': ou_full_path(a.dn)}
            for a in search(g.conn, '(objectClass=organizationalUnit)', ['ou'])]
    for cn in ('Users', 'Computers'):
        rows += [{'dn': a.dn, 'path': ou_full_path(a.dn) + ' (контейнер)'}
                 for a in search(g.conn, f'(&(objectClass=container)(cn={cn}))', ['cn'], limit=1)
                 if ','.join(split_dn(a.dn)[1:]).lower() == BASE_DN.lower()]
    return {'rows': sorted(rows, key=lambda r: r['path'].lower())}


@api('/api/user/restoreinfo')
def user_restoreinfo():
    a = read(g.conn, arg('dn'), ['info'])
    ou, groups = parse_fire_note(a.s('info'))
    return {'ou': ou, 'groups': groups}


@api('/api/user/restore', post=True)
def user_restore():
    """Восстановить уволенного: включить, вернуть группы, убрать отметки, перенести в OU."""
    dn, target, b = need('dn'), need('ou'), body()
    a = read(g.conn, dn, ['userAccountControl', 'description', 'info', 'sAMAccountName'])
    sam = a.s('sAMAccountName')
    done, errors = [], []

    def step(title, fn):
        try:
            fn()
            done.append(title)
        except (LDAPException, ValueError) as e:
            errors.append(f'{title}: {ldap_err(e)}')

    if b.get('enable', True):
        step('учётка включена', lambda: replace(g.conn, dn, 'userAccountControl', a.i('userAccountControl') & ~UAC_DISABLED))
    added = 0
    for name in b.get('groups') or []:
        try:
            gdn = group_dn(g.conn, name)
            g.conn.modify(gdn, {'member': [(MODIFY_ADD, [dn])]})
            added += 1
        except (LDAPException, ValueError) as e:
            errors.append(f'группа {name}: {ldap_err(e)}')
    if added:
        done.append(f'возвращён в группы: {added}')
    if b.get('unhide'):
        step('снова виден в адресной книге', lambda: g.conn.modify(dn, {'msExchHideFromAddressLists': [(MODIFY_REPLACE, [])]}))
    desc = re.sub(r'^(Уволен|Отключен) \d{2}\.\d{2}\.\d{4}( \| )?', '', a.s('description'))
    if desc != a.s('description'):
        step('отметка убрана из описания',
             lambda: g.conn.modify(dn, {'description': [(MODIFY_REPLACE, [desc] if desc else [])]}))
    info = strip_fire_note(a.s('info'))
    if any(MARK_RE.match(x) for x in a.s('info').replace('\r', '').split('\n')):
        step('служебная запись убрана из заметок',
             lambda: g.conn.modify(dn, {'info': [(MODIFY_REPLACE, [info] if info else [])]}))

    new_dn = dn
    if ','.join(split_dn(dn)[1:]).lower() != target.lower():
        try:
            rdn = split_dn(dn)[0]
            g.conn.modify_dn(dn, rdn, new_superior=target)
            new_dn = f'{rdn},{target}'
            done.append(f'перемещён в {ou_full_path(target)}')
        except LDAPException as e:
            errors.append(f'перемещение: {ldap_err(e)}')

    audit(f'Восстановление {sam}: ' + '; '.join(done) + (' | ошибки: ' + '; '.join(errors) if errors else ''))
    return {'dn': new_dn, 'done': done, 'errors': errors}


def fire_one(dn, b, target=None, kind='fire'):
    """Уволить / отключить: отключить + (опции) + переместить в OU «Уволенные» или «Отключенные»."""
    kind = kind if kind in PARK else 'fire'
    word, verb = PARK[kind][1], PARK[kind][2]
    target = target or park_ou_dn(g.conn, kind)
    a = read(g.conn, dn, ['userAccountControl', 'memberOf', 'description', 'info', 'sAMAccountName'])
    sam, today = a.s('sAMAccountName'), datetime.now().strftime('%d.%m.%Y')
    done, errors = [], []

    def step(title, fn):
        try:
            fn()
            done.append(title)
        except (LDAPException, ValueError) as e:
            errors.append(f'{title}: {ldap_err(e)}')

    # 1. отключить (всегда)
    replace(g.conn, dn, 'userAccountControl', a.i('userAccountControl') | UAC_DISABLED)
    done.append('учётка отключена')

    # 2. из групп
    removed = []
    if b.get('remove_groups') and a.m('memberOf'):
        for gdn in a.m('memberOf'):
            try:
                g.conn.modify(gdn, {'member': [(MODIFY_DELETE, [dn])]})
                removed.append(cn_of(gdn))
            except LDAPException as e:
                errors.append(f'группа {cn_of(gdn)}: {ldap_err(e)}')
        if removed:
            done.append(f'убран из групп: {len(removed)}')

    # запись в «Заметки» (info): откуда перенесли и какие группы сняли — для «Восстановить»
    parent0 = ','.join(split_dn(dn)[1:])
    note = make_fire_note(today, g.s['user'], parent0, removed, word)
    old = strip_fire_note(a.s('info'))
    step('в заметки записано, откуда перенесён', lambda: replace(g.conn, dn, 'info', ((note + '\r\n' + old) if old else note)[:1024]))

    # 3. случайный пароль
    if b.get('reset_password'):
        if not USE_SSL:
            errors.append('пароль: нужен LDAPS')
        else:
            step('пароль сменён на случайный',
                 lambda: g.conn.extend.microsoft.modify_password(dn, secrets.token_urlsafe(24) + 'aA1!'))

    # 4. скрыть из адресной книги Exchange
    if b.get('hide_gal'):
        step('скрыт из адресной книги', lambda: replace(g.conn, dn, 'msExchHideFromAddressLists', 'TRUE'))

    # 5. отметка в описании
    if b.get('mark_description'):
        desc = re.sub(r'^(Уволен|Отключен) \d{2}\.\d{2}\.\d{4}( \| )?', '', a.s('description'))
        desc = f'{word} {today}' + (f' | {desc}' if desc else '')
        step('отметка в описании', lambda: replace(g.conn, dn, 'description', desc[:1024]))

    # 6. переместить (последним — меняется DN)
    new_dn = dn
    parent = ','.join(split_dn(dn)[1:])
    if parent.lower() == target.lower():
        done.append(f'уже в папке «{ou_short(park_ou_value(kind))}»')
    else:
        try:
            rdn = split_dn(dn)[0]
            g.conn.modify_dn(dn, rdn, new_superior=target)
            new_dn = f'{rdn},{target}'
            done.append(f'перемещён в {ou_path(new_dn) or target}')
        except LDAPException as e:
            errors.append(f'перемещение: {ldap_err(e)}')

    audit(f'{verb} {sam}: ' + '; '.join(done) + (' | ошибки: ' + '; '.join(errors) if errors else ''))
    return {'dn': new_dn, 'done': done, 'errors': errors}


@api('/api/user/fire', post=True)
def user_fire():
    return fire_one(need('dn'), body(), kind=body().get('kind', 'fire'))


# ------------------------------------------------------ групповые действия

BULK_MAX = 500


def bulk_dns():
    dns = [d for d in (body().get('dns') or []) if isinstance(d, str) and d]
    if not dns:
        raise ValueError('Ничего не выбрано')
    if len(dns) > BULK_MAX:
        raise ValueError(f'Слишком много объектов за раз (максимум {BULK_MAX})')
    return dns


@api('/api/bulk/memberof', post=True)
def bulk_memberof():
    """В каких группах состоят выбранные (сколько из них в каждой)."""
    dns = bulk_dns()
    cnt, names = {}, {}
    for dn in dns:
        for gdn in read(g.conn, dn, ['memberOf']).m('memberOf'):
            k = gdn.lower()
            cnt[k] = cnt.get(k, 0) + 1
            names[k] = gdn
    groups = [{'dn': names[k], 'name': cn_of(names[k]), 'count': c} for k, c in cnt.items()]
    return {'groups': sorted(groups, key=lambda x: x['name'].lower()), 'total': len(dns)}


@api('/api/bulk/groups', post=True)
def bulk_groups():
    """Добавить выбранных в группы и/или убрать из групп."""
    dns, b = bulk_dns(), body()
    add, remove = b.get('add') or [], b.get('remove') or []
    ok, skipped, errors = 0, 0, []
    for gdn in add:
        for dn in dns:
            try:
                g.conn.modify(gdn, {'member': [(MODIFY_ADD, [dn])]})
                ok += 1
            except LDAPOperationResult as e:
                if e.description == 'entryAlreadyExists':
                    skipped += 1
                else:
                    errors.append(f'+ {cn_of(dn)} → {cn_of(gdn)}: {ldap_err(e)}')
            except LDAPException as e:
                errors.append(f'+ {cn_of(dn)} → {cn_of(gdn)}: {ldap_err(e)}')
    for gdn in remove:
        for dn in dns:
            try:
                g.conn.modify(gdn, {'member': [(MODIFY_DELETE, [dn])]})
                ok += 1
            except LDAPOperationResult as e:
                if e.description in ('unwillingToPerform', 'noSuchAttribute'):
                    skipped += 1  # не состоял
                else:
                    errors.append(f'− {cn_of(dn)} из {cn_of(gdn)}: {ldap_err(e)}')
            except LDAPException as e:
                errors.append(f'− {cn_of(dn)} из {cn_of(gdn)}: {ldap_err(e)}')
    parts = []
    if add:
        parts.append('в группы ' + ', '.join(cn_of(x) for x in add))
    if remove:
        parts.append('из групп ' + ', '.join(cn_of(x) for x in remove))
    audit(f'Групповое изменение групп ({len(dns)} объектов) ' + '; '.join(parts) + f': ок {ok}, пропущено {skipped}, ошибок {len(errors)}')
    return {'ok': ok, 'skipped': skipped, 'errors': errors}


@api('/api/bulk/movegroup', post=True)
def bulk_movegroup():
    """Перенести из группы src в группы to: сначала добавить, из src убрать только если все добавления прошли."""
    dns, b = bulk_dns(), body()
    src, to = need('src'), [x for x in (b.get('to') or []) if x and x.lower() != b.get('src', '').lower()]
    if not to:
        raise ValueError('Не выбрана группа назначения')
    moved, kept, errors = 0, 0, []
    for dn in dns:
        ok = True
        for gdn in to:
            try:
                g.conn.modify(gdn, {'member': [(MODIFY_ADD, [dn])]})
            except LDAPOperationResult as e:
                if e.description != 'entryAlreadyExists':
                    ok = False
                    errors.append(f'{cn_of(dn)} → {cn_of(gdn)}: {ldap_err(e)}')
            except LDAPException as e:
                ok = False
                errors.append(f'{cn_of(dn)} → {cn_of(gdn)}: {ldap_err(e)}')
        if not ok:
            kept += 1
            errors.append(f'{cn_of(dn)}: оставлен в «{cn_of(src)}», т.к. добавить не удалось')
            continue
        try:
            g.conn.modify(src, {'member': [(MODIFY_DELETE, [dn])]})
            moved += 1
        except LDAPException as e:
            errors.append(f'{cn_of(dn)}: добавлен, но не убран из «{cn_of(src)}»: {ldap_err(e)}')
    audit(f'Перенос из «{cn_of(src)}» в ' + ', '.join(f'«{cn_of(x)}»' for x in to) +
          f': перенесено {moved} из {len(dns)}: ' + ', '.join(cn_of(d) for d in dns[:50]))
    return {'ok': moved, 'skipped': kept, 'errors': errors}


@api('/api/bulk/enable', post=True)
def bulk_enable():
    dns, on = bulk_dns(), bool(body().get('enable'))
    ok, errors = 0, []
    for dn in dns:
        try:
            uac = read(g.conn, dn, ['userAccountControl']).i('userAccountControl')
            replace(g.conn, dn, 'userAccountControl', (uac & ~UAC_DISABLED) if on else (uac | UAC_DISABLED))
            ok += 1
        except (LDAPException, ValueError) as e:
            errors.append(f'{cn_of(dn)}: {ldap_err(e)}')
    audit(f'Групповое {"включение" if on else "отключение"}: {ok} из {len(dns)}: ' + ', '.join(cn_of(d) for d in dns[:50]))
    return {'ok': ok, 'skipped': 0, 'errors': errors}


@api('/api/bulk/unlock', post=True)
def bulk_unlock():
    dns = bulk_dns()
    ok, errors = 0, []
    for dn in dns:
        try:
            replace(g.conn, dn, 'lockoutTime', 0)
            ok += 1
        except LDAPException as e:
            errors.append(f'{cn_of(dn)}: {ldap_err(e)}')
    audit(f'Групповая разблокировка: {ok} из {len(dns)}: ' + ', '.join(cn_of(d) for d in dns[:50]))
    return {'ok': ok, 'skipped': 0, 'errors': errors}


@api('/api/bulk/move', post=True)
def bulk_move():
    """Переместить выбранные объекты в OU. Возвращает новые DN."""
    dns, target = bulk_dns(), need('ou')
    ok, skipped, errors, moved = 0, 0, [], {}
    for dn in dns:
        rdn = split_dn(dn)[0]
        if ','.join(split_dn(dn)[1:]).lower() == target.lower():
            skipped += 1
            continue
        try:
            g.conn.modify_dn(dn, rdn, new_superior=target)
            moved[dn] = f'{rdn},{target}'
            ok += 1
        except LDAPException as e:
            errors.append(f'{cn_of(dn)}: {ldap_err(e)}')
    audit(f'Перемещение в {ou_full_path(target)}: {ok} из {len(dns)}: ' + ', '.join(cn_of(d) for d in dns[:50]))
    return {'ok': ok, 'skipped': skipped, 'errors': errors, 'moved': moved}


@api('/api/bulk/fire', post=True)
def bulk_fire():
    dns, b = bulk_dns(), body()
    kind = b.get('kind', 'fire')
    target = park_ou_dn(g.conn, kind)
    ok, errors = 0, []
    for dn in dns:
        try:
            r = fire_one(dn, b, target, kind)
            ok += 1
            errors += [f'{cn_of(dn)}: {x}' for x in r['errors']]
        except (LDAPException, ValueError) as e:
            errors.append(f'{cn_of(dn)}: {ldap_err(e)}')
    return {'ok': ok, 'skipped': 0, 'errors': errors}


@api('/api/user/expire', post=True)
def user_expire():
    dn, d = need('dn'), (body().get('date') or '').strip()
    if d:
        dt = (datetime.strptime(d, '%Y-%m-%d') + timedelta(days=1)).astimezone()
        val, txt = to_ft(dt), f'до {d} включительно'
    else:
        val, txt = 0, 'бессрочно'
    replace(g.conn, dn, 'accountExpires', val)
    audit(f'Срок действия {cn_of(dn)}: {txt}')
    return {'ok': True}


def pdc_name(conn):
    owner = read(conn, BASE_DN, ['fSMORoleOwner']).s('fSMORoleOwner')
    parts = split_dn(owner)
    return rdn_val(parts[1]) if len(parts) > 1 else ''


@api('/api/user/lockinfo')
def user_lockinfo():
    dn = arg('dn')
    dcs = search(g.conn, f'(&{F_COMP}(userAccountControl:1.2.840.113556.1.4.803:=8192))', ['dNSHostName', 'cn'])
    login, pwd = g.s['login'], g.s['pwd']

    def probe(dc):
        host = dc.s('dNSHostName') or dc.s('cn')
        try:
            c = ldap_connect(login, pwd, host)
            try:
                a = read(c, dn, ['badPwdCount', 'badPasswordTime', 'lockoutTime', 'lastLogon',
                                 'msDS-User-Account-Control-Computed'])
            finally:
                c.unbind()
            locked = a.i('msDS-User-Account-Control-Computed') & UF_LOCKOUT
            return {'_cls': 'lock' if locked else '', 'DC': dc.s('cn'),
                    'Статус': 'ЗАБЛОКИРОВАН' if locked else 'ок',
                    'Неверных паролей': a.i('badPwdCount'),
                    'Последний неверный': fmt(a.ft('badPasswordTime')),
                    'Заблокирован с': fmt(a.ft('lockoutTime')),
                    'Последний вход на этом DC': fmt(a.ft('lastLogon'))}
        except Exception as e:
            return {'_cls': 'dis', 'DC': dc.s('cn'), 'Статус': f'ошибка: {ldap_err(e)}'}

    with ThreadPoolExecutor(8) as ex:
        rows = list(ex.map(probe, dcs))
    try:
        pdc = pdc_name(g.conn)
    except Exception:
        pdc = 'PDC-эмулятор'
    return {'rows': sorted(rows, key=lambda r: r['DC']),
            'note': f'Источник блокировки — событие 4740 в журнале Security на {pdc} (поле «Имя вызывающего компьютера»).'}


@api('/api/user/addgroups', post=True)
def user_addgroups():
    dn, groups = need('dn'), need('groups')
    added, errors = [], []
    for gdn in groups:
        try:
            g.conn.modify(gdn, {'member': [(MODIFY_ADD, [dn])]})
            added.append(cn_of(gdn))
            audit(f'Добавлен {cn_of(dn)} в группу {cn_of(gdn)}')
        except LDAPException as e:
            errors.append(f'{cn_of(gdn)}: {ldap_err(e)}')
    return {'added': added, 'errors': errors}


@api('/api/user/groupdiff')
def user_groupdiff():
    """Сравнение групп: что есть у образца и нет у цели, и наоборот."""
    dn, src = arg('dn'), arg('src')
    if dn.lower() == src.lower():
        raise ValueError('Образец и получатель — один и тот же пользователь')
    t = read(g.conn, dn, ['memberOf', 'displayName', 'cn'])
    s = read(g.conn, src, ['memberOf', 'displayName', 'cn'])
    tg = {x.lower(): x for x in t.m('memberOf')}
    sg = {x.lower(): x for x in s.m('memberOf')}
    item = lambda d: {'name': cn_of(d), 'dn': d}
    srt = lambda lst: sorted(lst, key=lambda x: x['name'].lower())
    return {'source': s.s('displayName') or s.s('cn'), 'target': t.s('displayName') or t.s('cn'),
            'add': srt(item(v) for k, v in sg.items() if k not in tg),
            'extra': srt(item(v) for k, v in tg.items() if k not in sg),
            'same': sum(1 for k in sg if k in tg)}


@api('/api/user/applygroups', post=True)
def user_applygroups():
    dn = need('dn')
    b = body()
    src = cn_of(b.get('src') or '')
    added, removed, errors = [], [], []
    for gdn in b.get('add') or []:
        try:
            g.conn.modify(gdn, {'member': [(MODIFY_ADD, [dn])]})
            added.append(cn_of(gdn))
        except LDAPException as e:
            errors.append(f'+ {cn_of(gdn)}: {ldap_err(e)}')
    for gdn in b.get('remove') or []:
        try:
            g.conn.modify(gdn, {'member': [(MODIFY_DELETE, [dn])]})
            removed.append(cn_of(gdn))
        except LDAPException as e:
            errors.append(f'− {cn_of(gdn)}: {ldap_err(e)}')
    if added or removed:
        audit(f'Группы как у {src} → {cn_of(dn)}: +[{", ".join(added)}] −[{", ".join(removed)}]')
    return {'added': added, 'removed': removed, 'errors': errors}


# ----------------------------------------------------------------- группы


@api('/api/groups')
def groups():
    q = request.args.get('q', '').strip()
    all_ = q in ('', '*')
    add_history('groups', q)
    flt = '(objectClass=group)' if all_ else f'(&(objectClass=group){any_filter(q, GROUP_SEARCH)})'
    rows = []
    for a in search(g.conn, flt, ['cn', 'sAMAccountName', 'groupType', 'description', 'member',
                                   'mail', 'whenCreated', 'managedBy', 'info'], limit=5000):
        scope, kind = group_kind(a.i('groupType'))
        row = {'_dn': a.dn, 'Имя': a.s('cn'), 'Логин': a.s('sAMAccountName'), 'Область': scope,
               'Тип': kind, 'Участников': '1500+' if a.has_range('member') else len(a.m('member')),
               'Описание': a.s('description'), 'Путь': ou_path(a.dn), 'Почта': a.s('mail'),
               'Ответственный': cn_of(a.s('managedBy')), 'Создана': fmt(a.gt('whenCreated'))}
        rows.append(row if all_ else with_match(row, 'Имя', matched_in(a, q, GROUP_SEARCH)))
    return {'rows': sorted(rows, key=lambda r: r['Имя'].lower())}


def member_row(a):
    t = obj_type(a)
    st, cls = status(a) if t in ('пользователь', 'компьютер') else ('', '')
    return {'_dn': a.dn, '_cls': cls, 'Имя': a.s('displayName') or a.s('cn'),
            'Логин': a.s('sAMAccountName'), 'Тип': t, 'Статус': st}


MEMBER_ATTRS = ['cn', 'displayName', 'sAMAccountName', 'objectClass', 'userAccountControl',
                'msDS-User-Account-Control-Computed']


@api('/api/group/members')
def group_members():
    dn = esc(arg('dn'))
    flt = f'(memberOf:{CHAIN}:={dn})' if request.args.get('recursive') == '1' else f'(memberOf={dn})'
    rows = [member_row(a) for a in search(g.conn, flt, MEMBER_ATTRS)]
    return {'rows': sorted(rows, key=lambda r: (r['Тип'], r['Имя'].lower()))}


@api('/api/group/addnames', post=True)
def group_addnames():
    gdn = need('group')
    names = [n for n in re.split(r'[,;\s]+', need('names')) if n]
    added, errors = [], []
    for n in names:
        try:
            mdn = resolve(g.conn, n)
            g.conn.modify(gdn, {'member': [(MODIFY_ADD, [mdn])]})
            added.append(cn_of(mdn))
            audit(f'Добавлен {cn_of(mdn)} в группу {cn_of(gdn)}')
        except (LDAPException, ValueError) as e:
            errors.append(f'{n}: {ldap_err(e)}')
    return {'added': added, 'errors': errors}


@api('/api/group/remove', post=True)
def group_remove():
    gdn, mdn = need('group'), need('member')
    g.conn.modify(gdn, {'member': [(MODIFY_DELETE, [mdn])]})
    audit(f'Удалён {cn_of(mdn)} из группы {cn_of(gdn)}')
    return {'ok': True}


# ------------------------------------------------------------- компьютеры

COMP_LIST = ['cn', 'dNSHostName', 'operatingSystem', 'operatingSystemVersion', 'lastLogonTimestamp',
             'userAccountControl', 'description', 'whenCreated', 'pwdLastSet', 'location', 'managedBy']


def comp_row(a):
    off = a.i('userAccountControl') & UAC_DISABLED
    return {'_dn': a.dn, '_cls': 'dis' if off else '', 'Имя': a.s('cn'),
            'Статус': 'отключён' if off else 'активен', 'ОС': a.s('operatingSystem'),
            'Версия': a.s('operatingSystemVersion'), 'Последний вход': fmt(a.ft('lastLogonTimestamp')),
            'Описание': a.s('description'), 'Путь': ou_path(a.dn),
            'DNS': a.s('dNSHostName'), 'Расположение': a.s('location'),
            'Ответственный': cn_of(a.s('managedBy')), 'Создан': fmt(a.gt('whenCreated')),
            'Пароль машины сменён': fmt(a.ft('pwdLastSet'))}


@api('/api/computers')
def computers():
    q = request.args.get('q', '').strip()
    if q in ('', '*'):
        rows = [comp_row(a) for a in search(g.conn, f'(&{F_COMP})', COMP_LIST, limit=5000)]
    else:
        attrs = list(dict.fromkeys(COMP_LIST + COMP_SEARCH))
        rows = [with_match(comp_row(a), 'Имя', matched_in(a, q, COMP_SEARCH))
                for a in search(g.conn, f'(&{F_COMP}{any_filter(q, COMP_SEARCH)})', attrs, limit=2000)]
    add_history('computers', q)
    return {'rows': sorted(rows, key=lambda r: r['Имя'].lower())}


@api('/api/computer')
def computer():
    a = read(g.conn, arg('dn'), COMP_LIST + ['memberOf'])
    r = comp_row(a)
    fields = [('Имя', r['Имя']), ('DNS', a.s('dNSHostName')), ('Статус', r['Статус']), ('ОС', r['ОС']),
              ('Версия', r['Версия']), ('Описание', r['Описание']), ('Расположение', a.s('location')),
              ('Ответственный', cn_of(a.s('managedBy'))), ('Создан', fmt(a.gt('whenCreated'))),
              ('Последний вход (±14 дн.)', r['Последний вход']),
              ('Пароль машины сменён', fmt(a.ft('pwdLastSet'))), ('Путь', r['Путь'])]
    fields.insert(2, ('IP (DNS)', ', '.join(resolve_ip(a.s('dNSHostName') or r['Имя'])) or 'не найден в DNS'))
    groups = sorted(({'name': cn_of(x), 'dn': x} for x in a.m('memberOf')), key=lambda x: x['name'].lower())
    return {'dn': a.dn, 'name': r['Имя'], 'dns': a.s('dNSHostName') or r['Имя'],
            'enabled': r['Статус'] == 'активен', 'fields': fields, 'groups': groups}


# ---------------------------------------------- живой опрос ПК (WMI / SMB)

LIVE_POOL = ThreadPoolExecutor(8)
LIVE_TIMEOUT = 25


def resolve_ip(host):
    try:
        return sorted({x[4][0] for x in socket.getaddrinfo(host, None, socket.AF_INET)})
    except OSError:
        return []


def port_open(host, port, timeout=2):
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def ntlm_creds():
    lg = g.s['login']
    if '\\' in lg:
        dom, user = lg.split('\\', 1)
    elif '@' in lg:
        user, dom = lg.split('@', 1)
    else:
        user, dom = lg, LDAP_DOMAIN
    return user, g.s['pwd'], dom


def wmi_query(host, user, pwd, dom, queries):
    """WMI через DCOM (порт 135 + динамические RPC-порты). Возвращает список результатов по запросам."""
    from impacket.dcerpc.v5.dcom import wmi
    from impacket.dcerpc.v5.dcomrt import DCOMConnection
    from impacket.dcerpc.v5.dtypes import NULL
    dcom = DCOMConnection(host, username=user, password=pwd, domain=dom, oxidResolver=True)
    try:
        login = wmi.IWbemLevel1Login(dcom.CoCreateInstanceEx(wmi.CLSID_WbemLevel1Login, wmi.IID_IWbemLevel1Login))
        svc = login.NTLMLogin('//./root/cimv2', NULL, NULL)
        login.RemRelease()
        out = []
        for q in queries:
            rows, it = [], svc.ExecQuery(q)
            while True:
                try:
                    obj = it.Next(0xffffffff, 1)[0]
                except Exception as e:
                    if 'S_FALSE' in str(e):
                        break
                    raise
                rows.append({k: v['value'] for k, v in obj.getProperties().items()})
            it.RemRelease()
            out.append(rows)
        svc.RemRelease()
        return out
    finally:
        dcom.disconnect()


def wkst_users(host, user, pwd, dom):
    """Кто залогинен (консоль + RDP) через SMB 445, служба wkssvc. Нужны права админа на ПК."""
    from impacket.dcerpc.v5 import transport, wkst
    t = transport.DCERPCTransportFactory(f'ncacn_np:{host}[\\pipe\\wkssvc]')
    t.set_credentials(user, pwd, dom, '', '')
    try:
        t.set_connect_timeout(5)
    except AttributeError:
        pass
    dce = t.get_dce_rpc()
    dce.connect()
    try:
        dce.bind(wkst.MSRPC_UUID_WKST)
        resp = wkst.hNetrWkstaUserEnum(dce, 1)
        res = []
        for u in resp['UserInfo']['WkstaUserInfo']['Level1']['Buffer']:
            name = str(u['wkui1_username']).rstrip('\x00')
            dname = str(u['wkui1_logon_domain']).rstrip('\x00')
            full = dname + '\\' + name
            if name and not name.endswith('$') and full not in res:
                res.append(full)
        return res
    finally:
        dce.disconnect()


def arp_mac(ip):
    """MAC из ARP-таблицы сервера (только для ПК в той же подсети; нужен network_mode: host)."""
    try:
        subprocess.run(['ping', '-c', '1', '-W', '1', ip], capture_output=True, timeout=3)
        with open('/proc/net/arp', encoding='ascii') as f:
            next(f)
            for line in f:
                p = line.split()
                if len(p) >= 4 and p[0] == ip and p[2] != '0x0' and p[3] != '00:00:00:00:00:00':
                    return p[3].upper()
    except (OSError, subprocess.SubprocessError, StopIteration):
        pass
    return ''


def live_err(e):
    t = str(e)
    if 'ACCESS_DENIED' in t.upper() or 'access_denied' in t:
        return 'нет прав администратора на этом ПК'
    if 'LOGON_FAILURE' in t.upper():
        return 'ПК не принял учётку'
    if isinstance(e, (FutTimeout, socket.timeout, TimeoutError)) or 'timed out' in t:
        return 'не ответил вовремя (фаервол на ПК?)'
    return t[:200]


def wmi_time(v):
    try:
        return datetime.strptime(str(v)[:14], '%Y%m%d%H%M%S').strftime('%Y-%m-%d %H:%M')
    except ValueError:
        return ''


@api('/api/computer/live')
def computer_live():
    a = read(g.conn, arg('dn'), ['dNSHostName', 'cn'])
    host = a.s('dNSHostName') or a.s('cn')
    res = {'host': host, 'ip': resolve_ip(host), 'console': '', 'sessions': [], 'adapters': [],
           'model': '', 'boot': '', 'arp': '', 'errors': []}
    if not res['ip']:
        res['errors'].append('DNS: имя не найдено — ПК выключен давно или не регистрируется в DNS')
        return res
    user, pwd, dom = ntlm_creds()
    jobs = {}
    if port_open(host, 445):
        jobs['smb'] = LIVE_POOL.submit(wkst_users, host, user, pwd, dom)
    else:
        res['errors'].append('SMB 445 не отвечает — список сеансов недоступен (ПК выключен или фаервол)')
    if port_open(host, 135):
        jobs['wmi'] = LIVE_POOL.submit(wmi_query, host, user, pwd, dom, [
            'SELECT UserName, Manufacturer, Model FROM Win32_ComputerSystem',
            'SELECT Description, MACAddress, IPAddress FROM Win32_NetworkAdapterConfiguration WHERE IPEnabled = TRUE',
            'SELECT LastBootUpTime FROM Win32_OperatingSystem'])
    else:
        res['errors'].append('RPC 135 не отвечает — MAC и адаптеры недоступны (ПК выключен или фаервол)')
    deadline = time.time() + LIVE_TIMEOUT
    if 'smb' in jobs:
        try:
            res['sessions'] = jobs['smb'].result(timeout=max(1, deadline - time.time()))
        except Exception as e:
            res['errors'].append(f'Сеансы (SMB): {live_err(e)}')
    if 'wmi' in jobs:
        try:
            cs, nics, os_ = jobs['wmi'].result(timeout=max(1, deadline - time.time()))
            if cs:
                res['console'] = cs[0].get('UserName') or ''
                res['model'] = ' '.join(x for x in (cs[0].get('Manufacturer'), cs[0].get('Model')) if x)
            if os_:
                res['boot'] = wmi_time(os_[0].get('LastBootUpTime'))
            for n in nics:
                ips = n.get('IPAddress') or []
                if isinstance(ips, str):
                    ips = [ips]
                res['adapters'].append({'Адаптер': n.get('Description') or '', 'MAC': n.get('MACAddress') or '',
                                        'IP': ', '.join(i for i in ips if ':' not in i)})
        except Exception as e:
            res['errors'].append(f'WMI: {live_err(e)}')
    if not any(x['MAC'] for x in res['adapters']):
        res['arp'] = arp_mac(res['ip'][0])
    return res


@api('/api/computer/toggle', post=True)
def computer_toggle():
    return toggle_account(need('dn'))


@api('/api/computer/laps')
def computer_laps():
    dn = arg('dn')
    a = read(g.conn, dn, ['ms-Mcs-AdmPwd', 'ms-Mcs-AdmPwdExpirationTime', 'msLAPS-Password',
                          'msLAPS-PasswordExpirationTime', 'msLAPS-EncryptedPassword'])
    audit(f'Просмотр LAPS: {cn_of(dn)}')
    if a.s('msLAPS-Password'):
        try:
            j = json.loads(a.s('msLAPS-Password'))
            return {'source': 'Windows LAPS', 'account': j.get('n', ''), 'password': j.get('p', ''),
                    'expires': fmt(a.ft('msLAPS-PasswordExpirationTime'))}
        except ValueError:
            pass
    if a.s('ms-Mcs-AdmPwd'):
        return {'source': 'Legacy LAPS', 'account': 'локальный администратор', 'password': a.s('ms-Mcs-AdmPwd'),
                'expires': fmt(a.ft('ms-Mcs-AdmPwdExpirationTime'))}
    if a.r.get('mslaps-encryptedpassword'):
        raise ValueError('Пароль зашифрован (Windows LAPS encryption) — смотрите через Get-LapsADPassword или ADUC')
    raise ValueError('Пароль LAPS не найден или нет прав на чтение')


@api('/api/computer/ping')
def computer_ping():
    host = arg('host')
    if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9.\-]{0,252}', host):
        raise ValueError('Недопустимое имя')
    try:
        p = subprocess.run(['ping', '-c', '3', '-W', '1', host], capture_output=True, text=True, timeout=10)
        out = (p.stdout + p.stderr).strip()
    except subprocess.TimeoutExpired:
        return {'ok': False, 'output': 'Таймаут'}
    return {'ok': p.returncode == 0, 'output': out}


# ----------------------------------------------------------------- отчёты


def rep_locked(c, days):
    rows = []
    for a in search(c, f'(&{F_USER}(lockoutTime>=1))', USER_LIST + ['lockoutTime', 'badPasswordTime']):
        if a.i('msDS-User-Account-Control-Computed') & UF_LOCKOUT:
            rows.append({'_dn': a.dn, '_cls': 'lock', 'Логин': a.s('sAMAccountName'),
                         'ФИО': a.s('displayName') or a.s('cn'), 'Отдел': a.s('department'),
                         'Заблокирован с': fmt(a.ft('lockoutTime')),
                         'Последний неверный': fmt(a.ft('badPasswordTime'))})
    return rows


def rep_active_users(c, days):
    """Все включённые учётки пользователей (в т.ч. заблокированные паролем)."""
    rows = [user_row(a) for a in search(c, f'(&{F_USER}{F_ENABLED})', USER_LIST)]
    return sorted(rows, key=lambda r: r['ФИО'].lower())


def rep_disabled_users(c, days):
    return [{'_dn': a.dn, '_cls': 'dis', 'Логин': a.s('sAMAccountName'), 'ФИО': a.s('displayName') or a.s('cn'),
             'Последний вход': fmt(a.ft('lastLogonTimestamp')), 'Изменена': fmt(a.gt('whenChanged')),
             'Путь': ou_path(a.dn)}
            for a in search(c, f'(&{F_USER}{F_DISABLED})', USER_LIST + ['whenChanged'])]


def _inactive(c, base_filter, days):
    ts = now_ft(-days)
    return search(c, f'(&{base_filter}{F_ENABLED}(|(lastLogonTimestamp<={ts})(!(lastLogonTimestamp=*))))',
                  list(dict.fromkeys(USER_LIST + COMP_LIST)))


def rep_inactive_users(c, days):
    return [{'_dn': a.dn, 'Логин': a.s('sAMAccountName'), 'ФИО': a.s('displayName') or a.s('cn'),
             'Последний вход': fmt(a.ft('lastLogonTimestamp')) or 'никогда', 'Создана': fmt(a.gt('whenCreated')),
             'Отдел': a.s('department'), 'Путь': ou_path(a.dn)} for a in _inactive(c, F_USER, days)]


def rep_inactive_computers(c, days):
    return [{'_dn': a.dn, 'Имя': a.s('cn'), 'ОС': a.s('operatingSystem'),
             'Последний вход': fmt(a.ft('lastLogonTimestamp')) or 'никогда', 'Создан': fmt(a.gt('whenCreated')),
             'Описание': a.s('description'), 'Путь': ou_path(a.dn)} for a in _inactive(c, F_COMP, days)]


def rep_pwd_expiring(c, days):
    now, lim = now_ft(), now_ft(days)
    rows = []
    for a in search(c, f'(&{F_USER}{F_ENABLED}(!(userAccountControl:1.2.840.113556.1.4.803:=65536)))',
                    USER_LIST):
        v = a.i('msDS-UserPasswordExpiryTimeComputed')
        if 0 < v < NEVER and v <= lim:
            rows.append({'_dn': a.dn, '_cls': 'lock' if v < now else '', 'Логин': a.s('sAMAccountName'),
                         'ФИО': a.s('displayName') or a.s('cn'), 'Истекает': fmt(from_ft(v)),
                         'Осталось дней': (v - now) // 864_000_000_000, 'Почта': a.s('mail'),
                         'Отдел': a.s('department')})
    return sorted(rows, key=lambda r: r['Истекает'])


def rep_pwd_never(c, days):
    return [{'_dn': a.dn, 'Логин': a.s('sAMAccountName'), 'ФИО': a.s('displayName') or a.s('cn'),
             'Пароль сменён': fmt(a.ft('pwdLastSet')), 'Последний вход': fmt(a.ft('lastLogonTimestamp')),
             'Описание': a.s('description'), 'Путь': ou_path(a.dn)}
            for a in search(c, f'(&{F_USER}{F_ENABLED}(userAccountControl:1.2.840.113556.1.4.803:=65536))',
                            USER_LIST + ['pwdLastSet', 'description'])]


def rep_pwd_old(c, days):
    return [{'_dn': a.dn, 'Логин': a.s('sAMAccountName'), 'ФИО': a.s('displayName') or a.s('cn'),
             'Пароль сменён': fmt(a.ft('pwdLastSet')), 'Пароль истекает': pwd_exp(a),
             'Последний вход': fmt(a.ft('lastLogonTimestamp')), 'Путь': ou_path(a.dn)}
            for a in search(c, f'(&{F_USER}{F_ENABLED}(pwdLastSet>=1)(pwdLastSet<={now_ft(-days)}))',
                            USER_LIST + ['pwdLastSet'])]


def rep_expired_accounts(c, days):
    now = now_ft()
    rows = []
    for a in search(c, f'(&{F_USER}(accountExpires>=1)(accountExpires<={now_ft(days)}))',
                    USER_LIST + ['accountExpires']):
        v = a.i('accountExpires')
        rows.append({'_dn': a.dn, '_cls': 'dis' if v < now else '', 'Логин': a.s('sAMAccountName'),
                     'ФИО': a.s('displayName') or a.s('cn'), 'Истекает': fmt(from_ft(v)),
                     'Состояние': 'истекла' if v < now else 'истекает', 'Статус': status(a)[0]})
    return sorted(rows, key=lambda r: r['Истекает'])


def rep_privileged(c, days):
    dsid = sid_str(read(c, BASE_DN, ['objectSid']).b('objectSid'))
    sids = [f'{dsid}-512', f'{dsid}-519', f'{dsid}-518', f'{dsid}-520',
            'S-1-5-32-544', 'S-1-5-32-548', 'S-1-5-32-549', 'S-1-5-32-551', 'S-1-5-32-550']
    rows = []
    for sid in sids:
        grp = search(c, f'(&(objectClass=group)(objectSid={sid}))', ['cn'], limit=1)
        if not grp:
            continue
        for a in search(c, f'(&(memberOf:{CHAIN}:={esc(grp[0].dn)})(objectClass=user))',
                        MEMBER_ATTRS + ['lastLogonTimestamp', 'pwdLastSet']):
            st, cls = status(a)
            rows.append({'_dn': a.dn, '_cls': cls, 'Группа': grp[0].s('cn'), 'Имя': a.s('displayName') or a.s('cn'),
                         'Логин': a.s('sAMAccountName'), 'Тип': obj_type(a), 'Статус': st,
                         'Последний вход': fmt(a.ft('lastLogonTimestamp')), 'Пароль сменён': fmt(a.ft('pwdLastSet'))})
    return rows


def rep_empty_groups(c, days):
    rows = []
    for a in search(c, '(&(objectClass=group)(!(member=*))(!(isCriticalSystemObject=TRUE)))',
                    ['cn', 'groupType', 'description', 'whenCreated']):
        scope, kind = group_kind(a.i('groupType'))
        rows.append({'_dn': a.dn, 'Имя': a.s('cn'), 'Область': scope, 'Тип': kind,
                     'Описание': a.s('description'), 'Создана': fmt(a.gt('whenCreated')), 'Путь': ou_path(a.dn)})
    return sorted(rows, key=lambda r: r['Имя'].lower())


def rep_os_summary(c, days):
    cnt = {}
    for a in search(c, f'(&{F_COMP}{F_ENABLED})', ['operatingSystem']):
        k = a.s('operatingSystem') or '(не указана)'
        cnt[k] = cnt.get(k, 0) + 1
    return [{'ОС': k, 'Количество': v} for k, v in sorted(cnt.items(), key=lambda x: -x[1])]


REPL_ERRORS = {
    0: 'ок', 5: 'отказано в доступе', 58: 'сервер не может выполнить операцию', 1256: 'удалённая система недоступна',
    1722: 'RPC-сервер недоступен', 1753: 'нет точек подключения RPC (порты/фаервол)', 1908: 'не найден контроллер домена',
    8453: 'нет прав на репликацию', 8456: 'источник отклоняет репликацию', 8457: 'приёмник отклоняет репликацию',
    8524: 'ошибка DNS (не найден партнёр)', 8545: 'объект перемещён в другой домен',
    8606: 'недостаточно атрибутов (lingering objects?)', 8614: 'превышено время жизни tombstone',
    -2146893022: 'ошибка Kerberos (SPN/время)', 1396: 'ошибка входа: имя цели неверно (Kerberos)',
    1311: 'нет серверов входа', 1818: 'вызов RPC отменён (таймаут)',
}


def xml_val(x, tag):
    m = re.search(f'<{tag}>(.*?)</{tag}>', x, re.S)
    return m.group(1).strip() if m else ''


def xml_time(v):
    try:
        dt = datetime.strptime(v, '%Y-%m-%dT%H:%M:%SZ').replace(tzinfo=timezone.utc)
        return None if dt.year < 1700 else dt.astimezone()
    except ValueError:
        return None


def nc_short(nc):
    n = nc.lower()
    if n == BASE_DN.lower():
        return 'Домен'
    for key, name in (('cn=configuration', 'Configuration'), ('cn=schema', 'Schema'),
                      ('dc=domaindnszones', 'DomainDnsZones'), ('dc=forestdnszones', 'ForestDnsZones')):
        if n.startswith(key):
            return name
    return nc


def list_dcs(conn):
    return search(conn, f'(&{F_COMP}(userAccountControl:1.2.840.113556.1.4.803:=8192))', ['dNSHostName', 'cn'])


def rep_replication(c, days):
    login, pwd = g.s['login'], g.s['pwd']
    now = datetime.now().astimezone()

    def probe(dc):
        host, name = dc.s('dNSHostName') or dc.s('cn'), dc.s('cn')
        try:
            cc = ldap_connect(login, pwd, host)
            try:
                cc.search('', '(objectClass=*)', search_scope=BASE, attributes=['msDS-ReplAllInboundNeighbors'])
                vals = []
                for e in cc.response:
                    if e.get('type') == 'searchResEntry':
                        vals = Entry(e).m('msDS-ReplAllInboundNeighbors')
            finally:
                cc.unbind()
        except Exception as e:
            return [{'_cls': 'lock', 'DC': name, 'Партнёр': '', 'Раздел': '', 'Статус': f'нет связи: {ldap_err(e)}'}]
        if not vals:
            return [{'_cls': 'dis', 'DC': name, 'Партнёр': '', 'Раздел': '',
                     'Статус': 'нет данных (единственный DC или нет прав)'}]
        out = []
        for x in vals:
            src = split_dn(xml_val(x, 'pszSourceDsaDN'))
            partner = rdn_val(src[1]) if len(src) > 1 else '?'
            site = rdn_val(src[3]) if len(src) > 3 else ''
            if '\\0ADEL' in partner or 'DEL:' in partner:
                partner = 'удалённый DC'
            res = int(xml_val(x, 'dwLastSyncResult') or 0)
            fails = int(xml_val(x, 'cNumConsecutiveSyncFailures') or 0)
            ok_t, try_t = xml_time(xml_val(x, 'ftimeLastSyncSuccess')), xml_time(xml_val(x, 'ftimeLastSyncAttempt'))
            if res:
                st, cls = f'ошибка {res}: {REPL_ERRORS.get(res, "см. repadmin /showrepl")}', 'lock'
            elif ok_t and now - ok_t > timedelta(days=1):
                st, cls = 'давно не было успешной репликации', 'lock'
            else:
                st, cls = 'ок', ''
            ago = ''
            if ok_t:
                mins = int((now - ok_t).total_seconds() // 60)
                ago = f'{mins} мин' if mins < 120 else f'{mins // 60} ч' if mins < 2880 else f'{mins // 1440} дн'
            out.append({'_cls': cls, 'DC': name, 'Партнёр': partner, 'Сайт партнёра': site,
                        'Раздел': nc_short(xml_val(x, 'pszNamingContext')), 'Статус': st,
                        'Последний успех': fmt(ok_t), 'Назад': ago, 'Последняя попытка': fmt(try_t),
                        'Ошибок подряд': fails})
        return out

    with ThreadPoolExecutor(8) as ex:
        rows = [r for part in ex.map(probe, list_dcs(c)) for r in part]
    return sorted(rows, key=lambda r: (r['_cls'] != 'lock', r['DC'], r['Раздел'], r['Партнёр']))


def run_remote(host, user, pwd, dom, command, wait=90, files=None, tag='run'):
    """Выполнить команду на Windows-хосте через WMI (Win32_Process.Create).
    files — {имя: байты}: заранее кладутся в Windows\\Temp по SMB (ADMIN$).
    Вывод команды пишется в файл и забирается по SMB."""
    from impacket.dcerpc.v5.dcom import wmi
    from impacket.dcerpc.v5.dcomrt import DCOMConnection
    from impacket.dcerpc.v5.dtypes import NULL
    from impacket.smbconnection import SMBConnection
    fname = f'adtool_{tag}_{secrets.token_hex(4)}.txt'
    path = f'C:\\Windows\\Temp\\{fname}'
    smb = SMBConnection(host, host, timeout=15)
    smb.login(user, pwd, dom)
    try:
        for name, data in (files or {}).items():
            smb.putFile('ADMIN$', f'Temp\\{name}', io.BytesIO(data).read)
        cmd = f'cmd.exe /Q /C "{command} > {path} 2>&1 & echo ADTOOL_DONE>> {path}"'
        dcom = DCOMConnection(host, username=user, password=pwd, domain=dom, oxidResolver=True)
        try:
            login = wmi.IWbemLevel1Login(dcom.CoCreateInstanceEx(wmi.CLSID_WbemLevel1Login, wmi.IID_IWbemLevel1Login))
            svc = login.NTLMLogin('//./root/cimv2', NULL, NULL)
            login.RemRelease()
            proc, _ = svc.GetObject('Win32_Process')
            proc.Create(cmd, 'C:\\', None)
            svc.RemRelease()
        finally:
            dcom.disconnect()
        out, deadline = b'', time.time() + wait
        while time.time() < deadline:
            time.sleep(3)
            buf = io.BytesIO()
            try:
                smb.getFile('ADMIN$', f'Temp\\{fname}', buf.write)
            except Exception:
                continue  # файла ещё нет или занят
            out = buf.getvalue()
            if b'ADTOOL_DONE' in out:
                break
        for name in [fname] + list(files or {}):
            try:
                smb.deleteFile('ADMIN$', f'Temp\\{name}')
            except Exception:
                pass
    finally:
        try:
            smb.logoff()
        except Exception:
            pass
    try:
        text = out.decode('utf-8')          # PowerShell с [Console]::OutputEncoding = UTF8
    except UnicodeDecodeError:
        text = out.decode('cp866', 'replace')  # консольные утилиты (repadmin) на русской Windows
    text = text.lstrip('\ufeff').replace('ADTOOL_DONE', '').strip()
    return text or f'нет вывода за {wait} с — команда ещё выполняется или не запустилась'


def run_repadmin(host, user, pwd, dom, args, wait=90):
    return run_remote(host, user, pwd, dom, f'repadmin {args}', wait, tag='sync')


@api('/api/replication/sync', post=True)
def replication_sync():
    """Принудительная репликация: repadmin /syncall /AdeP на каждом DC (все разделы, между сайтами, push)."""
    user, pwd, dom = ntlm_creds()
    dcs = [d.s('dNSHostName') or d.s('cn') for d in list_dcs(g.conn)]
    jobs = {h: LIVE_POOL.submit(run_repadmin, h, user, pwd, dom, '/syncall /AdeP') for h in dcs}
    res, deadline = [], time.time() + 110
    for h, f in jobs.items():
        try:
            res.append({'dc': h, 'ok': True, 'output': f.result(timeout=max(1, deadline - time.time()))})
        except Exception as e:
            res.append({'dc': h, 'ok': False, 'output': live_err(e)})
    audit('Принудительная репликация: ' + ', '.join(f"{r['dc']}={'ok' if r['ok'] else 'ошибка'}" for r in res))
    return {'results': res}


REPORTS = {k[4:]: v for k, v in globals().items() if k.startswith('rep_')}


# ------------------------------------------------------------- настройки

GPO_SCRIPT = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'tools', 'ADTool-Firewall-GPO.ps1')
GPO_PREFIX = 'ADTool - Firewall allow from '
RE_IP = re.compile(r'^\d{1,3}(\.\d{1,3}){3}$')


def pdc_host(conn):
    owner = read(conn, BASE_DN, ['fSMORoleOwner']).s('fSMORoleOwner')   # CN=NTDS Settings,CN=DC1,...
    server_dn = ','.join(split_dn(owner)[1:])
    return read(conn, server_dn, ['dNSHostName']).s('dNSHostName') or rdn_val(split_dn(owner)[1])


def ps_quote(v):
    return "'" + str(v).replace("'", "''") + "'"


@api('/api/ping')
def ping():
    """Проверка связи с доменом для лампочки в шапке."""
    return {'ok': True, 'dc': getattr(g.conn.server, 'host', '')}


@api('/api/settings/info')
def settings_info():
    try:
        pdc = pdc_host(g.conn)
    except Exception:
        pdc = ''
    return {'dc': getattr(g.conn.server, 'host', ''), 'items': [
        ['Источник настроек домена', CONFIG_SOURCE], ['Домен', LDAP_DOMAIN], ['Базовый DN', BASE_DN], ['Контроллеры', ', '.join(LDAP_SERVERS)],
        ['PDC-эмулятор', pdc], ['Подключение', f'{"LDAPS" if USE_SSL else "LDAP"}, порт {LDAP_PORT}'
                                + (', сертификат проверяется' if TLS_VERIFY else ', сертификат не проверяется')],
        ['Группа доступа', ALLOWED_GROUP or 'любой пользователь домена'], ['Сессия', f'{SESSION_TTL // 60} мин'],
        ['Адрес сайта', f'https://{request.host}'],
        ['OU «Уволить»', FIRED_OU], ['OU «Отключить»', DISABLED_OU],
        ['Свои атрибуты', ', '.join(f'{a} → {l}' for a, l in EXTRA_ATTRS) or '—'],
        ['«Только люди» требует', ', '.join(PEOPLE_REQUIRE) or '—'],
        ['Часовой пояс', env('TZ') or 'UTC'],
    ], 'public_host': env('PUBLIC_HOST') or request.host.split(':')[0], 'domain_dn': BASE_DN}


@api('/api/settings/gpo/status')
def settings_gpo_status():
    base = f'CN=Policies,CN=System,{BASE_DN}'
    gpos = search(g.conn, f'(&(objectClass=groupPolicyContainer)(displayName={esc(GPO_PREFIX)}*))',
                  ['displayName', 'cn', 'whenChanged', 'flags'], base=base)
    out = []
    for gp in gpos:
        guid = gp.s('cn')
        links = []
        for a in search(g.conn, f'(gPLink=*{esc(guid)}*)', ['gPLink']):
            for dn, opt in re.findall(r'\[LDAP://([^;\]]+);(\d+)\]', a.s('gPLink'), re.I):
                if guid.lower() in dn.lower():
                    links.append({'dn': a.dn, 'path': ou_full_path(a.dn) or LDAP_DOMAIN,
                                  'enabled': not int(opt) & 1})
        out.append({'name': gp.s('displayName'), 'guid': guid, 'changed': fmt(gp.gt('whenChanged')),
                    'ip': gp.s('displayName')[len(GPO_PREFIX):], 'disabled': gp.i('flags') & 2 == 2, 'links': links})
    return {'gpos': out}


@api('/api/settings/gpo/script')
def settings_gpo_script():
    with open(GPO_SCRIPT, encoding='utf-8-sig') as f:
        return {'text': f.read()}


@api('/api/settings/gpo/apply', post=True)
def settings_gpo_apply():
    """Запустить ADTool-Firewall-GPO.ps1 на PDC под учёткой вошедшего (WMI + SMB)."""
    b = body()
    ip = (b.get('ip') or '').strip()
    if not RE_IP.match(ip):
        raise ValueError('Укажите IP сервера ADTool (например 10.0.0.24)')
    targets = [t for t in (b.get('targets') or []) if isinstance(t, str) and t]
    pdc = pdc_host(g.conn)
    user, pwd, dom = ntlm_creds()
    tag = secrets.token_hex(4)
    main, wrap = f'adtool_gpo_{tag}.ps1', f'adtool_gpo_run_{tag}.ps1'
    with open(GPO_SCRIPT, 'rb') as f:
        main_bytes = f.read()
    args = [f'-SourceIP {ps_quote(ip)}', f'-Domain {ps_quote(LDAP_DOMAIN)}', f'-Server {ps_quote(pdc)}']
    if targets:
        args.append('-Target @(' + ','.join(ps_quote(t) for t in targets) + ')')
    if b.get('nolink'):
        args.append('-NoLink')
    wrapper = ("[Console]::OutputEncoding = [Text.Encoding]::UTF8\r\n"
               "$ErrorActionPreference = 'Stop'\r\n"
               f"try {{ & 'C:\\Windows\\Temp\\{main}' {' '.join(args)} }}\r\n"
               "catch { Write-Output ('ОШИБКА: ' + $_.Exception.Message) }\r\n")
    out = run_remote(pdc, user, pwd, dom,
                     f'powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File C:\\Windows\\Temp\\{wrap}',
                     wait=120, files={main: main_bytes, wrap: b'\xef\xbb\xbf' + wrapper.encode('utf-8')}, tag='gpo')
    ok = 'Готово.' in out and 'ОШИБКА' not in out
    audit(f'GPO брандмауэра ({ip}) на {pdc}: ' + ('успешно' if ok else 'ошибка') +
          (', OU: ' + '; '.join(ou_full_path(t) for t in targets) if targets else ', весь домен' if not b.get('nolink') else ', без привязки'))
    return {'ok': ok, 'output': out, 'pdc': pdc}


# ---------------------------------------------------------------- Exchange: доступ к ящику

SEND_AS = uuid.UUID('ab721a54-1e2f-11d0-9819-00aa0040529b').bytes_le
SKIP_SIDS = {'S-1-5-10', 'S-1-5-18', 'S-1-1-0', 'S-1-5-11'}  # SELF, SYSTEM, Everyone, Authenticated Users
EXCH = {'host': '', 'ts': 0}


def parse_dacl(sd):
    """Явные (не унаследованные) разрешающие ACE: [(sid, mask, object_type|None)]."""
    out = []
    if not sd or len(sd) < 20:
        return out
    off = struct.unpack_from('<I', sd, 16)[0]
    if not off or off + 8 > len(sd):
        return out
    cnt = struct.unpack_from('<H', sd, off + 4)[0]
    p = off + 8
    for _ in range(cnt):
        if p + 8 > len(sd):
            break
        typ, flags, size = struct.unpack_from('<BBH', sd, p)
        if size < 8:
            break
        if not flags & 0x10 and typ in (0, 5):  # не унаследован; ALLOWED / ALLOWED_OBJECT
            mask = struct.unpack_from('<I', sd, p + 4)[0]
            q, otype = p + 8, None
            if typ == 5:
                of = struct.unpack_from('<I', sd, q)[0]
                q += 4
                if of & 1:
                    otype, q = sd[q:q + 16], q + 16
                if of & 2:
                    q += 16
            out.append((sid_str(sd[q:p + size]), mask, otype))
        p += size
    return out


def exchange_host(conn):
    """Почтовый сервер Exchange: EXCHANGE_SERVER из .env или первый найденный в конфигурации AD."""
    if env('EXCHANGE_SERVER'):
        return env('EXCHANGE_SERVER')
    if EXCH['host'] and time.time() - EXCH['ts'] < 3600:
        return EXCH['host']
    cfg = read(conn, '', ['configurationNamingContext']).s('configurationNamingContext')
    hosts = []
    for e in search(conn, '(objectClass=msExchExchangeServer)', ['name', 'networkAddress', 'msExchCurrentServerRoles'],
                    base='CN=Microsoft Exchange,CN=Services,' + cfg):
        roles = e.i('msExchCurrentServerRoles')
        if roles and not roles & 2:  # нет роли Mailbox
            continue
        h = next((x.split(':', 1)[1] for x in e.m('networkAddress') if x.lower().startswith('ncacn_ip_tcp:')), '')
        if h:
            hosts.append(h)
    hosts.sort(key=str.lower)
    for h in hosts:
        if port_open(h, 445, 2):
            EXCH.update(host=h, ts=time.time())
            return h
    raise ValueError('Сервер Exchange не найден в AD или недоступен (можно задать EXCHANGE_SERVER в .env)')


def resolve_sids(conn, sids):
    names = {}
    sids = [x for x in sids if x]
    for i in range(0, len(sids), 50):
        flt = '(|' + ''.join(f'(objectSid={x})' for x in sids[i:i + 50]) + ')'
        for e in search(conn, flt, ['objectSid', 'displayName', 'cn', 'sAMAccountName', 'objectClass']):
            names[sid_str(e.b('objectSid'))] = {'dn': e.dn, 'name': e.s('displayName') or e.s('cn'),
                                                'sam': e.s('sAMAccountName'),
                                                'group': 'group' in [c.lower() for c in e.m('objectClass')]}
    return names


@api('/api/user/mbxperm')
def user_mbxperm():
    """Кто имеет полный доступ к ящику и право «Отправить как» (читается из AD)."""
    from ldap3.protocol.microsoft import security_descriptor_control
    dn = arg('dn')
    a = read(g.conn, dn, ['proxyAddresses', 'msExchMailboxSecurityDescriptor', 'objectSid'])
    if not a.m('proxyAddresses'):
        return {'mailbox': False, 'rows': []}
    self_sid = sid_str(a.b('objectSid'))
    full = {sid for sid, mask, _ in parse_dacl(a.b('msExchMailboxSecurityDescriptor')) if mask & 1}
    g.conn.search(dn, '(objectClass=*)', search_scope=BASE, attributes=['nTSecurityDescriptor'],
                  controls=security_descriptor_control(sdflags=0x04))
    sd = next((Entry(e).b('nTSecurityDescriptor') for e in g.conn.response if e.get('type') == 'searchResEntry'), b'')
    sendas = {sid for sid, mask, ot in parse_dacl(sd) if ot == SEND_AS and mask & 0x100}
    sids = (full | sendas) - SKIP_SIDS - {self_sid}
    names = resolve_sids(g.conn, sids)
    rows = [{'sid': x, 'dn': names.get(x, {}).get('dn', ''), 'name': names.get(x, {}).get('name', x),
             'sam': names.get(x, {}).get('sam', ''), 'group': names.get(x, {}).get('group', False),
             'full': x in full, 'sendas': x in sendas} for x in sids]
    rows.sort(key=lambda r: r['name'].lower())
    return {'mailbox': True, 'rows': rows}


DELEG = {'ts': 0, 'map': {}}


def delegations(conn):
    """Кэш на 5 минут: SID → [ящики, к которым у него полный доступ / «Отправить как»]."""
    if time.time() - DELEG['ts'] < 300:
        return DELEG['map']
    from ldap3.protocol.microsoft import security_descriptor_control
    m = {}
    for e in conn.extend.standard.paged_search(
            BASE_DN, '(&(objectClass=user)(msExchMailboxGuid=*))', search_scope=SUBTREE,
            attributes=['displayName', 'cn', 'sAMAccountName', 'mail', 'objectSid', 'userAccountControl',
                        'msExchMailboxSecurityDescriptor', 'nTSecurityDescriptor'],
            controls=security_descriptor_control(sdflags=0x04), paged_size=500, generator=True):
        if e.get('type') != 'searchResEntry':
            continue
        a = Entry(e)
        own = sid_str(a.b('objectSid'))
        full = {sid for sid, mask, _ in parse_dacl(a.b('msExchMailboxSecurityDescriptor')) if mask & 1}
        sendas = {sid for sid, mask, ot in parse_dacl(a.b('nTSecurityDescriptor')) if ot == SEND_AS and mask & 0x100}
        box = {'dn': a.dn, 'name': a.s('displayName') or a.s('cn'), 'sam': a.s('sAMAccountName'), 'mail': a.s('mail'),
               'off': bool(a.i('userAccountControl') & UAC_DISABLED)}
        for sid in (full | sendas) - SKIP_SIDS - {own}:
            m.setdefault(sid, []).append({**box, 'full': sid in full, 'sendas': sid in sendas})
    for v in m.values():
        v.sort(key=lambda b: b['name'].lower())
    DELEG.update(ts=time.time(), map=m)
    return m


def delegations_safe(conn):
    try:
        return delegations(conn)
    except LDAPException:
        return {}


def boxes_text(boxes):
    return ', '.join(b['name'] + (' (полный доступ + отправить как)' if b['full'] and b['sendas']
                                  else ' (отправить как)' if b['sendas'] else '') for b in boxes)


@api('/api/user/mbxaccess')
def user_mbxaccess():
    """К каким чужим ящикам у пользователя есть полный доступ и «Отправить как»."""
    DELEG['ts'] = 0  # окно доступа — всегда свежие данные
    me = sid_str(read(g.conn, arg('dn'), ['objectSid']).b('objectSid'))
    return {'rows': delegations(g.conn).get(me, [])}


@api('/api/user/mbxperm/set', post=True)
def user_mbxperm_set():
    """Выдать или забрать права через Exchange Management Shell на почтовом сервере."""
    b = body()
    dn, who = need('dn'), need('user')
    a = read(g.conn, dn, ['sAMAccountName', 'proxyAddresses'])
    if not a.m('proxyAddresses'):
        raise ValueError('У пользователя нет почтового ящика')
    t = read(g.conn, who, ['sAMAccountName', 'displayName', 'cn'])
    ops = []
    m, u = ps_quote(dn), ps_quote(who)
    if b.get('full') is True:
        ops.append(f"Add-MailboxPermission -Identity {m} -User {u} -AccessRights FullAccess -InheritanceType All "
                   f"-AutoMapping ${'true' if b.get('automap', True) else 'false'} | Out-Null")
    elif b.get('full') is False:
        ops.append(f"Remove-MailboxPermission -Identity {m} -User {u} -AccessRights FullAccess -InheritanceType All "
                   "-Confirm:$false -ErrorAction SilentlyContinue")
    if b.get('sendas') is True:
        ops.append(f"Add-ADPermission -Identity {m} -User {u} -ExtendedRights 'Send As' | Out-Null")
    elif b.get('sendas') is False:
        ops.append(f"Remove-ADPermission -Identity {m} -User {u} -ExtendedRights 'Send As' -Confirm:$false "
                   "-ErrorAction SilentlyContinue")
    if not ops:
        raise ValueError('Нечего менять')
    host = exchange_host(g.conn)
    user, pwd, dom = ntlm_creds()
    tag = secrets.token_hex(4)
    script = ("[Console]::OutputEncoding = [Text.Encoding]::UTF8\r\n$ErrorActionPreference = 'Stop'\r\ntry {\r\n"
              "  Add-PSSnapin Microsoft.Exchange.Management.PowerShell.SnapIn\r\n"
              "  Set-ADServerSettings -ViewEntireForest $true\r\n"
              + ''.join(f'  {x}\r\n' for x in ops) +
              "  Write-Output 'Готово.'\r\n} catch { Write-Output ('ОШИБКА: ' + $_.Exception.Message) }\r\n")
    name = f'adtool_mbx_{tag}.ps1'
    try:
        out = run_remote(host, user, pwd, dom,
                         f'powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File C:\\Windows\\Temp\\{name}',
                         wait=150, files={name: b'\xef\xbb\xbf' + script.encode('utf-8')}, tag='mbx')
    except Exception as e:  # SMB/WMI недоступны
        raise ValueError(f'Не удалось выполнить на {host}: {e}')
    ok = 'Готово.' in out and 'ОШИБКА' not in out
    DELEG['ts'] = 0
    what = []
    if b.get('full') is not None:
        what.append(('выдан' if b['full'] else 'снят') + ' полный доступ')
    if b.get('sendas') is not None:
        what.append(('выдано' if b['sendas'] else 'снято') + ' «Отправить как»')
    audit(f'Доступ к ящику {a.s("sAMAccountName")}: {t.s("sAMAccountName")} — {", ".join(what)} '
          f'(на {host}: {"успешно" if ok else "ошибка"})')
    if not ok:
        msg = next((x for x in out.splitlines() if 'ОШИБКА' in x), '') or out.strip()[-400:] or 'нет ответа от сервера'
        raise ValueError(f'{host}: {msg}')
    return {'ok': True, 'host': host}


@api('/api/settings/porttest')
def settings_porttest():
    host = arg('host')
    if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9.\-]{0,252}', host):
        raise ValueError('Недопустимое имя')
    if '.' not in host and not RE_IP.match(host):
        host = f'{host}.{LDAP_DOMAIN}'
    ips = resolve_ip(host)
    if not ips:
        return {'host': host, 'ip': '', 'checks': [['DNS', False, 'имя не найдено']]}
    try:
        p = subprocess.run(['ping', '-c', '2', '-W', '1', ips[0]], capture_output=True, timeout=6)
        ping_ok = p.returncode == 0
    except subprocess.SubprocessError:
        ping_ok = False
    checks = [['Ping', ping_ok, 'отвечает' if ping_ok else 'нет ответа']]
    for port, what in ((135, 'RPC / WMI — MAC, модель, запуск команд'), (445, 'SMB — кто в системе'), (3389, 'RDP')):
        ok = port_open(ips[0], port)
        checks.append([f'{port}', ok, what])
    return {'host': host, 'ip': ips[0], 'checks': checks}


# --- «только люди»: что считаем не-человеком
PEOPLE_REPORTS = {'active_users', 'disabled_users', 'inactive_users', 'pwd_expiring', 'pwd_never', 'pwd_old',
                  'expired_accounts', 'locked', 'privileged'}
RE_MAC = re.compile(r'^[0-9a-f]{12}$', re.I)
RE_SYSTEM = re.compile(r'^(healthmailbox|systemmailbox|sm_|federatedemail|migration\.|discoverysearchmailbox|'
                       r'msol_|aad_|krbtgt|guest|defaultaccount|wdagutilityaccount|iusr|iwam|'
                       r'svc[_.-]|srv[_.-]|service[_.-]|exchange_online|mailboxreplication)', re.I)
# msExchRecipientTypeDetails: общий ящик, переговорная, оборудование, arbitration, monitoring, system
NON_PERSON_MAILBOX = {4, 16, 32, 8388608, 549755813888, 8192, 16384}


def non_person_dns(conn):
    out = set()
    for a in search(conn, f'(&{F_USER})', ['sAMAccountName', 'cn', 'givenName', 'sn', 'isCriticalSystemObject',
                                          'msExchRecipientTypeDetails'] + PEOPLE_REQUIRE):
        sam, cn = a.s('sAMAccountName'), a.s('cn')
        if (RE_MAC.match(sam) or RE_SYSTEM.match(sam) or RE_SYSTEM.match(cn)
                or a.s('isCriticalSystemObject').upper() == 'TRUE'
                or a.i('msExchRecipientTypeDetails') in NON_PERSON_MAILBOX
                or (not a.s('givenName') and not a.s('sn'))
                or (PEOPLE_REQUIRE and not any(a.s(x) for x in PEOPLE_REQUIRE))
                or 'microsoft exchange system objects' in a.dn.lower()):
            out.add(a.dn.lower())
    return out


@api('/api/report/<name>')
def report(name):
    if name not in REPORTS:
        raise ValueError('Нет такого отчёта')
    days = max(1, min(int(request.args.get('days') or 90), 3650))
    rows = REPORTS[name](g.conn, days)
    hidden = 0
    if request.args.get('people') == '1' and name in PEOPLE_REPORTS:
        skip = non_person_dns(g.conn)
        before = len(rows)
        rows = [r for r in rows if r.get('_dn', '').lower() not in skip]
        hidden = before - len(rows)
    return {'rows': rows, 'hidden': hidden, 'people': name in PEOPLE_REPORTS}


@api('/api/log')
def log():
    if not os.path.exists(AUDIT_FILE):
        return {'rows': []}
    with open(AUDIT_FILE, encoding='utf-8') as f:
        lines = f.readlines()[-1000:]
    rows = []
    for ln in reversed(lines):
        p = ln.rstrip('\n').split('\t')
        if len(p) == 4:
            rows.append({'Время': p[0], 'Кто': p[1], 'IP': p[2], 'Действие': p[3]})
    return {'rows': rows}


if __name__ == '__main__':
    app.run(host='127.0.0.1', port=5000, debug=False)
