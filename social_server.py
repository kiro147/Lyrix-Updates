"""Development social service. Run behind HTTPS before public deployment."""
import os, time, secrets, re, hashlib, hmac
import psycopg
from psycopg.rows import dict_row
from flask import Flask, request, jsonify, abort
app=Flask(__name__)
app.config['MAX_CONTENT_LENGTH']=400000
SHARED=True
@app.get('/health')
def health():
 return jsonify(service='lyrix-social',shared=SHARED,version='9.30',profile_api=True,history_api=True,profile_route='/api/v930/profile',history_route='/api/v930/listening-history')
@app.after_request
def no_cache(response):
 response.headers['Cache-Control']='no-store'
 return response
from contextlib import contextmanager
DB=os.environ['DATABASE_URL']
class Row(dict):
 def __getitem__(self,key):
  return list(self.values())[key] if isinstance(key,int) else super().__getitem__(key)
def row_factory(cursor):
 make=dict_row(cursor)
 return lambda values:Row(make(values))
class Connection:
 def __init__(self,c):self.c=c
 def execute(self,sql,args=()):return self.c.execute(sql.replace('?', '%s'),args)
@contextmanager
def db():
 with psycopg.connect(DB,sslmode='require',connect_timeout=15,row_factory=row_factory,options='-c search_path=lyrix,public,extensions') as c:
  yield Connection(c)
with db() as c:
 c.execute('CREATE SCHEMA IF NOT EXISTS lyrix')
 c.execute('REVOKE ALL ON SCHEMA lyrix FROM PUBLIC')
 c.execute('CREATE EXTENSION IF NOT EXISTS citext WITH SCHEMA lyrix')
 c.execute("CREATE TABLE IF NOT EXISTS users(name CITEXT PRIMARY KEY, salt TEXT, password TEXT, token TEXT UNIQUE, seen DOUBLE PRECISION DEFAULT 0, song TEXT DEFAULT '', artist TEXT DEFAULT '', pos DOUBLE PRECISION DEFAULT 0, duration DOUBLE PRECISION DEFAULT 0, playing INTEGER DEFAULT 0)")
 c.execute("ALTER TABLE users ADD COLUMN IF NOT EXISTS source_app TEXT DEFAULT ''")
 c.execute('CREATE TABLE IF NOT EXISTS friends(a CITEXT,b CITEXT,accepted INTEGER DEFAULT 0,PRIMARY KEY(a,b))')
 c.execute('CREATE TABLE IF NOT EXISTS rooms(code TEXT PRIMARY KEY,host CITEXT,created DOUBLE PRECISION)')
 c.execute('CREATE TABLE IF NOT EXISTS members(code TEXT,name CITEXT,PRIMARY KEY(code,name))')
def digest(p,s): return hashlib.scrypt(p.encode(),salt=bytes.fromhex(s),n=16384,r=8,p=1).hex()
def me(c):
 header=request.headers.get('Authorization',''); token=header[7:] if header.startswith('Bearer ') else ''; u=c.execute('SELECT * FROM users WHERE token=?',(token,)).fetchone()
 if not token or not u: abort(401,description='Your Lyrix login has expired. Sign out and sign in again before linking Discord.')
 return u['name']
def public(u):
 online=time.time()-u['seen']<20
 return dict(name=u['name'],source_app=u['source_app'] if online and u['song'] else '',online=online,song=u['song'] if online else '',artist=u['artist'] if online else '',position=min(u['duration'] or 1e9,u['pos']+(time.time()-u['seen'] if online and u['playing'] else 0)),duration=u['duration'],playing=bool(u['playing']) and online,role=u['discord_role'],role_icon=u['discord_role_icon'],color=u['discord_color'] or '#ed4659',discord_username=u['discord_username'],discord_avatar=u['discord_avatar'],discord_display=u['discord_display'],custom_avatar=u['custom_avatar'],avatar_mode=u['avatar_mode'])
@app.errorhandler(400)
@app.errorhandler(401)
@app.errorhandler(403)
@app.errorhandler(404)
@app.errorhandler(409)
def error(e): return jsonify(error=e.description),e.code
import threading, collections
_login_lock=threading.Lock()
_login_attempts=collections.deque()
@app.post('/account')
def account():
 # Global bounded limit to protect the small single-process server from CPU exhaustion.
 with _login_lock:
  now=time.monotonic()
  while _login_attempts and now-_login_attempts[0]>60:_login_attempts.popleft()
  if len(_login_attempts)>=90:return jsonify(error='Too many login attempts. Try again shortly.'),429
  _login_attempts.append(now)
 d=request.get_json(); n=str(d.get('name','')); p=str(d.get('password',''))
 if not re.fullmatch('[A-Za-z0-9_]{3,24}',n) or not 8<=len(p)<=128: abort(400,description='Username: 3–24 letters, digits or underscores. Password: 8–128 characters.')
 with db() as c:
  u=c.execute('SELECT * FROM users WHERE name=?',(n,)).fetchone(); token=secrets.token_urlsafe(32)
  if d.get('register'):
   salt=secrets.token_hex(16)
   try: c.execute('INSERT INTO users(name,salt,password,token,seen) VALUES(?,?,?,?,?)',(n,salt,digest(p,salt),token,time.time()))
   except psycopg.IntegrityError: abort(409,description='Username already taken.')
  else:
   if not u or not hmac.compare_digest(u['password'],digest(p,u['salt'])): abort(401,description='Invalid login.')
   n=u['name']; c.execute("UPDATE users SET token=?,seen=?,song='',artist='',pos=0,duration=0,playing=0 WHERE name=?",(token,time.time(),n))
 return jsonify(name=n,token=token)
@app.post('/presence')
def presence():
 d=request.get_json()
 with db() as c:
  n=me(c); c.execute('UPDATE users SET seen=?,song=?,artist=?,pos=?,duration=?,playing=?,source_app=? WHERE name=?',(time.time(),str(d.get('song',''))[:300],str(d.get('artist',''))[:300],max(0,float(d.get('position',0))),max(0,float(d.get('duration',0))),int(bool(d.get('playing'))),str(d.get('source_app',''))[:40] if d.get('song') else '',n))
 return jsonify(ok=True)
@app.get('/search')
def search():
 with db() as c:
  n=me(c); q=request.args.get('q','')[:100].casefold()
  rows=c.execute('SELECT * FROM users ORDER BY seen DESC, name').fetchall()
  relationships={}
  for f in c.execute('SELECT * FROM friends WHERE a=? OR b=?',(n,n)):
   other=f['b'] if f['a'].casefold()==n.casefold() else f['a']
   relationships[other.casefold()]=(bool(f['accepted']),f['a'].casefold()!=n.casefold())
  result=[]
  for u in rows:
   item=public(u); relation=relationships.get(u['name'].casefold()); item.update(is_self=u['name'].casefold()==n.casefold(),is_friend=bool(relation and relation[0]),pending=bool(relation and not relation[0]),incoming=bool(relation and relation[1]))
   if not q or q in ' '.join(str(item.get(k) or '') for k in ('name','discord_username','discord_display','song','artist','role','source_app')).casefold():result.append(item)
  return jsonify(result)
@app.get('/friends')
def friends():
 with db() as c:
  n=me(c); rows=c.execute('SELECT u.*,f.accepted,f.a FROM friends f JOIN users u ON u.name=CASE WHEN f.a=? THEN f.b ELSE f.a END WHERE f.a=? OR f.b=?',(n,n,n)).fetchall(); return jsonify([dict(public(u),accepted=bool(u['accepted']),incoming=u['a']!=n) for u in rows])
@app.post('/friend')
def friend():
 d=request.get_json(); other=str(d.get('name',''))
 with db() as c:
  n=me(c); u=c.execute('SELECT name FROM users WHERE name=?',(other,)).fetchone()
  if not u or u['name']==n: abort(400,description='Invalid user.')
  other=u['name']; action=d.get('action','add')
  if action=='remove': c.execute('DELETE FROM friends WHERE (a=? AND b=?) OR (a=? AND b=?)',(n,other,other,n))
  elif action=='accept': c.execute('UPDATE friends SET accepted=1 WHERE a=? AND b=?',(other,n))
  elif not c.execute('SELECT 1 FROM friends WHERE (a=? AND b=?) OR (a=? AND b=?)',(n,other,other,n)).fetchone(): c.execute('INSERT INTO friends(a,b) VALUES(?,?)',(n,other))
 return jsonify(ok=True)
@app.post('/room')
def room():
 d=request.get_json()
 with db() as c:
  n=me(c); code=str(d.get('code','')); action=d.get('action')
  if action=='create':
   code=secrets.token_urlsafe(12); c.execute('INSERT INTO rooms VALUES(?,?,?)',(code,n,time.time()))
  if action=='leave':
   c.execute('DELETE FROM members WHERE code=? AND name=?',(code,n)); return jsonify(ok=True)
  if not c.execute('SELECT 1 FROM rooms WHERE code=?',(code,)).fetchone(): abort(404,description='Session not found.')
  c.execute('INSERT INTO members VALUES(?,?) ON CONFLICT DO NOTHING',(code,n))
 return jsonify(code=code)
@app.get('/room/<code>')
def room_state(code):
 with db() as c:
  n=me(c); r=c.execute('SELECT * FROM rooms WHERE code=?',(code,)).fetchone()
  if not r or not c.execute('SELECT 1 FROM members WHERE code=? AND name=?',(code,n)).fetchone(): abort(404)
  u=c.execute('SELECT * FROM users WHERE name=?',(r['host'],)).fetchone(); count=c.execute('SELECT count(*) FROM members m JOIN users u ON u.name=m.name WHERE m.code=? AND u.seen>?',(code,time.time()-20)).fetchone()[0]; return jsonify(dict(public(u),host=r['host'],listeners=count))
# Discord OAuth credentials remain on the server.
import urllib.request, urllib.parse, urllib.error, json
from flask import redirect
from pathlib import Path
config_path=Path(os.environ.get('LYRIX_DISCORD_CONFIG',str(Path.home()/'lyrix_discord.json')))
def discord_config():
 # Public native client uses PKCE; no distributed client secret or bot token.
 cfg={'client_id':'1575959237971022025','redirect_uri':os.environ.get('LYRIX_REDIRECT_URI','http://127.0.0.1:8767/discord/callback')}
 for key in ('guild_id','bot_token','client_secret','client_id'):
  if os.environ.get('DISCORD_'+key.upper()):cfg[key]=os.environ['DISCORD_'+key.upper()]
 if os.environ.get('RENDER_EXTERNAL_URL') and not os.environ.get('LYRIX_REDIRECT_URI'):cfg['redirect_uri']=os.environ['RENDER_EXTERNAL_URL'].rstrip('/')+'/discord/callback'
 return cfg
with db() as c:
 for col in ('discord_id','discord_username','discord_role','discord_color','discord_avatar','discord_display','custom_avatar','avatar_mode','discord_role_icon'):
  c.execute(f"ALTER TABLE users ADD COLUMN IF NOT EXISTS {col} TEXT DEFAULT ''")
 c.execute("CREATE UNIQUE INDEX IF NOT EXISTS discord_unique ON users(discord_id) WHERE discord_id != ''")
 c.execute('CREATE TABLE IF NOT EXISTS owner_identity(id INTEGER PRIMARY KEY CHECK(id=1), discord_id TEXT NOT NULL)')
 c.execute('CREATE TABLE IF NOT EXISTS discord_states(state TEXT PRIMARY KEY,name TEXT,expires DOUBLE PRECISION)')
def discord_request(path, auth=None, form=None):
 headers={'User-Agent':'Lyrix (https://github.com/kiro147/Lyrix-Updates, 9.11)'}
 if auth: headers['Authorization']=auth
 if form: headers['Content-Type']='application/x-www-form-urlencoded'
 req=urllib.request.Request('https://discord.com/api/v10'+path,data=urllib.parse.urlencode(form).encode() if form else None,headers=headers)
 with urllib.request.urlopen(req,timeout=12) as r: return json.load(r)
import base64
from html import escape
with db() as c:
 c.execute('CREATE TABLE IF NOT EXISTS oauth95(attempt TEXT PRIMARY KEY,name TEXT,session TEXT,verifier TEXT,expires DOUBLE PRECISION,status TEXT,message TEXT)')
def configured(cfg): return bool(cfg.get('client_id') and cfg.get('redirect_uri'))
def owner(u):
 expected=os.environ.get('LYRIX_OWNER_DISCORD_ID','')
 return bool(expected and u['name'].casefold()=='cold' and u['discord_id']==expected)
def pin_owner(c,name,user):
 pass # Owner identity is configured privately by the hosting administrator.
def avatar_url(user):
 uid=str(user['id']); avatar=user.get('avatar') or ''
 if re.fullmatch(r'(?:a_)?[a-fA-F0-9]{32}',avatar):return f'https://cdn.discordapp.com/avatars/{uid}/{avatar}.png?size=128'
 disc=str(user.get('discriminator','0')); idx=int(disc)%5 if disc.isdigit() and disc!='0' else (int(uid)>>22)%6
 return f'https://cdn.discordapp.com/embed/avatars/{idx}.png'
def profile(u):
 return dict(owner=owner(u),configured=True,linked=bool(u['discord_id']),discord_username=u['discord_username'],discord_avatar=u['discord_avatar'],discord_display=u['discord_display'],role=u['discord_role'],role_icon=u['discord_role_icon'],color=u['discord_color'],custom_avatar=u['custom_avatar'],avatar_mode=u['avatar_mode'])
def lookup_role(uid):
 cfg=discord_config();guild=str(cfg.get('guild_id',''));bot=str(cfg.get('bot_token','')).strip()
 if not re.fullmatch(r'[0-9]{17,25}',guild) or not bot: raise ValueError('Configure guild_id and bot_token on the social server first.')
 try: member=discord_request(f'/guilds/{guild}/members/{uid}','Bot '+bot)
 except urllib.error.HTTPError as e:
  if e.code==404:return '','',''
  raise
 roles=discord_request(f'/guilds/{guild}/roles','Bot '+bot)
 owned=sorted((r for r in roles if r['id'] in member['roles']),key=lambda r:(r['position'],-int(r['id'])),reverse=True)
 if not owned:return '','',''
 r=owned[0];color=next((x.get('colors',{}).get('primary_color',x.get('color',0)) for x in owned if x.get('colors',{}).get('primary_color',x.get('color',0))),0)
 return str(r['name']),f'#{color:06x}' if color else '#c3afb6',str(r.get('unicode_emoji') or '◆')
@app.post('/discord/roles/refresh')
def refresh_roles():
 with db() as c:
  n=me(c);u=c.execute('SELECT * FROM users WHERE name=?',(n,)).fetchone();uid=u['discord_id']
 if not uid:abort(400,description='Link Discord first.')
 try:role,color,icon=lookup_role(uid)
 except ValueError as e:abort(400,description=str(e))
 except urllib.error.HTTPError as e:abort(400,description=f'Discord bot role lookup failed (HTTP {e.code}). Check bot token and server membership.')
 except Exception:abort(400,description='Discord role lookup unavailable. Try again later.')
 with db() as c:
  c.execute('UPDATE users SET discord_role=?,discord_color=?,discord_role_icon=? WHERE name=? AND discord_id=?',(role,color,icon,n,uid))
  return jsonify(profile(c.execute('SELECT * FROM users WHERE name=?',(n,)).fetchone()))
@app.get('/discord/status')
def discord_status():
 with db() as c:
  n=me(c);return jsonify(profile(c.execute('SELECT * FROM users WHERE name=?',(n,)).fetchone()))
@app.post('/discord/start')
def discord_start():
 cfg=discord_config();state=secrets.token_urlsafe(32);verifier=secrets.token_urlsafe(48);challenge=base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip('=')
 with db() as c:
  n=me(c);session=request.headers.get('Authorization','').removeprefix('Bearer ');c.execute('DELETE FROM oauth95 WHERE expires<? OR name=?',(time.time(),n));c.execute('INSERT INTO oauth95 VALUES(?,?,?,?,?,?,?)',(state,n,session,verifier,time.time()+600,'pending',''))
 return jsonify(attempt=state,url='https://discord.com/oauth2/authorize?'+urllib.parse.urlencode(dict(client_id=cfg['client_id'],redirect_uri=cfg['redirect_uri'],response_type='code',scope='identify',state=state,code_challenge=challenge,code_challenge_method='S256',prompt='consent')))
@app.get('/discord/result')
def discord_result():
 with db() as c:
  n=me(c);r=c.execute('SELECT * FROM oauth95 WHERE attempt=? AND name=? AND session=?',(request.args.get('attempt',''),n,request.headers.get('Authorization','').removeprefix('Bearer '))).fetchone()
  if not r or r['expires']<time.time():return jsonify(status='error',message='Login expired or cancelled. Please retry.')
  if r['status']=='success':return jsonify(dict(profile(c.execute('SELECT * FROM users WHERE name=?',(n,)).fetchone()),status='success'))
  return jsonify(status=r['status'],message=r['message'])
@app.get('/discord/callback')
def discord_callback():
 cfg=discord_config();state=request.args.get('state','');code=request.args.get('code','')
 with db() as c:
  r=c.execute('SELECT * FROM oauth95 WHERE attempt=? AND expires>? AND status=? FOR UPDATE',(state,time.time(),'pending')).fetchone()
  if not r:return 'Invalid or expired login. Return to Lyrix and retry.',400
  c.execute("UPDATE oauth95 SET status='processing' WHERE attempt=?",(state,))
 def finish(status,message):
  with db() as c:c.execute('UPDATE oauth95 SET status=?,message=?,verifier=? WHERE attempt=?',(status,message,'',state))
  return '<html><body style="background:#150d11;color:white;font:20px system-ui;padding:40px"><h1>Lyrix</h1><p>'+escape(message)+'</p><p>You can close this window and return to Lyrix.</p></body></html>',200 if status=='success' else 400
 if not code:return finish('error','Discord authorisation was cancelled or denied.')
 try:
  form=dict(client_id=cfg['client_id'],grant_type='authorization_code',code=code,redirect_uri=cfg['redirect_uri'],code_verifier=r['verifier'])
  if cfg.get('client_secret'):form['client_secret']=cfg['client_secret']
  token=discord_request('/oauth2/token',form=form)['access_token']
  user=discord_request('/users/@me','Bearer '+token);uid=str(user['id']);avatar=user.get('avatar') or ''
  if not re.fullmatch(r'[0-9]{1,25}',uid):raise ValueError('Invalid Discord ID')
  picture=avatar_url(user)
  role,color,icon='','',''
  try: role,color,icon=lookup_role(uid)
  except Exception: pass
  with db() as c:
   active=c.execute("SELECT 1 FROM oauth95 WHERE attempt=? AND status='processing' FOR UPDATE",(state,)).fetchone()
   if not active:return 'Login cancelled.',400
   updated=c.execute("UPDATE users SET discord_id=?,discord_username=?,discord_display=?,discord_avatar=?,discord_role=?,discord_color=?,discord_role_icon=? WHERE name=? AND token=?",(uid,user['username'],user.get('global_name') or user['username'],picture,role,color,icon,r['name'],r['session']))
   if updated.rowcount!=1:raise ValueError('Lyrix account changed during login')
   pin_owner(c,r['name'],user)
   c.execute("UPDATE users SET avatar_mode='discord' WHERE name=? AND coalesce(avatar_mode,'')=''",(r['name'],))
 except psycopg.IntegrityError:return finish('error','This Discord account is already linked to a different Lyrix account.')
 except urllib.error.HTTPError as e:
  try:
   payload=json.loads(e.read(4096));reason=str(payload.get('error',''))[:80]
  except Exception:reason=''
  return finish('error',f'Discord rejected the request (HTTP {e.code}, {reason}). Enable Public Client in the Lyrix Discord application and register the shared server callback URL exactly. If already configured, retry.')
 except Exception:return finish('error','Could not retrieve Discord profile. Check internet connection and sign in again.')
 return finish('success','Discord linked successfully.')
@app.post('/discord/unlink')
def discord_unlink():
 with db() as c:
  n=me(c);c.execute("UPDATE users SET discord_id='',discord_username='',discord_role='',discord_color='',discord_role_icon='',discord_avatar='',discord_display='' WHERE name=?",(n,));c.execute('DELETE FROM discord_states WHERE name=?',(n,));c.execute('DELETE FROM oauth95 WHERE name=?',(n,))
 return jsonify(ok=True)
@app.post('/profile/avatar')
def change_avatar():
 d=request.get_json();mode=d.get('mode');raw=d.get('image','')
 if mode not in ('custom','discord'):abort(400,description='Invalid avatar mode.')
 if mode=='custom':
  try:
   import io
   from PIL import Image,ImageOps
   if len(raw)>350000:raise ValueError()
   im=Image.open(io.BytesIO(base64.b64decode(raw,validate=True)))
   if im.width*im.height>16000000:raise ValueError()
   im=ImageOps.fit(im.convert('RGB'),(128,128));buf=io.BytesIO();im.save(buf,format='PNG');raw=base64.b64encode(buf.getvalue()).decode()
  except Exception:abort(400,description='Invalid profile image.')
 with db() as c:
  n=me(c)
  if mode=='discord' and not c.execute('SELECT discord_id FROM users WHERE name=?',(n,)).fetchone()[0]:abort(400,description='Link Discord first.')
  c.execute('UPDATE users SET avatar_mode=?,custom_avatar=? WHERE name=?',(mode,raw if mode=='custom' else '',n));return jsonify(profile(c.execute('SELECT * FROM users WHERE name=?',(n,)).fetchone()))


@app.post('/admin/bot')
def configure_bot():
 if SHARED:abort(403,description='Configure bot credentials privately on the hosted server.')
 with db() as c:
  n=me(c);u=c.execute('SELECT * FROM users WHERE name=?',(n,)).fetchone()
 if not owner(u):abort(403,description='Bot Control is restricted to the verified owner.')
 if request.remote_addr not in ('127.0.0.1','::1'):abort(403,description='Configure on the social server computer.')
 d=request.get_json();g=str(d.get('guild_id','')).strip();t=str(d.get('bot_token','')).strip().removeprefix('Bot ').strip()
 if not re.fullmatch(r'[0-9]{17,25}',g) or not t:abort(400,description='Enter server ID and bot token.')
 try:
  bot=discord_request('/users/@me','Bot '+t);guild=discord_request('/guilds/'+g,'Bot '+t);roles=discord_request('/guilds/'+g+'/roles','Bot '+t)
  if not bot.get('bot'):raise ValueError()
  try:cfg=json.loads(config_path.read_text())
  except (OSError,ValueError):cfg={}
  cfg.update(guild_id=g,bot_token=t);tmp=config_path.with_name(config_path.name+'.'+secrets.token_hex(8)+'.tmp');tmp.write_text(json.dumps(cfg));os.replace(tmp,config_path)
 except Exception:abort(400,description='Could not verify bot credentials or save configuration.')
 return jsonify(message='Connected to '+str(guild.get('name','server'))+' — '+str(len(roles))+' roles found.')
def sync_linked():
 cfg=discord_config();bot=str(cfg.get('bot_token','')).strip()
 if not bot or not cfg.get('guild_id'):return
 with db() as c:users=c.execute("SELECT name,discord_id FROM users WHERE discord_id!=''").fetchall()
 for u in users:
  uid=u['discord_id']
  try:
   role,color,icon=lookup_role(uid)
   with db() as c:c.execute('UPDATE users SET discord_role=?,discord_color=?,discord_role_icon=? WHERE name=? AND discord_id=?',(role,color,icon,u['name'],uid))
   user=discord_request('/users/'+uid,'Bot '+bot)
   with db() as c:
    c.execute('UPDATE users SET discord_username=?,discord_display=?,discord_avatar=? WHERE name=? AND discord_id=?',(user['username'],user.get('global_name') or user['username'],avatar_url(user),u['name'],uid))
  except urllib.error.HTTPError as e:
   if e.code==429:break
  except Exception:pass
def sync_worker():
 while True:
  try:sync_linked()
  except Exception:pass
  time.sleep(30)

with db() as c:
 for table in ('users','friends','rooms','members','owner_identity','discord_states','oauth95'):
  c.execute(f'ALTER TABLE {table} ENABLE ROW LEVEL SECURITY')
  c.execute(f'REVOKE ALL ON TABLE {table} FROM PUBLIC, anon, authenticated')


# Each device publishes an independent snapshot only after explicit opt-in.
with db() as c:
 c.execute("CREATE TABLE IF NOT EXISTS listening_snapshots (name CITEXT REFERENCES users(name) ON DELETE CASCADE, device TEXT, history JSONB NOT NULL, seconds DOUBLE PRECISION NOT NULL, sessions INTEGER NOT NULL, PRIMARY KEY(name,device))")
 c.execute('ALTER TABLE listening_snapshots ENABLE ROW LEVEL SECURITY')
 c.execute('REVOKE ALL ON TABLE listening_snapshots FROM PUBLIC, anon, authenticated')

def clean_history(items):
 import math
 if not isinstance(items,list):return []
 out=[]
 for x in items[-5000:]:
  if not isinstance(x,dict):continue
  song=str(x.get('song',''))[:300];artist=str(x.get('artist',''))[:300]
  if not song or artist.strip().casefold() in ('dj x','spotify dj'):continue
  try:t=float(x.get('time',0))
  except (ValueError,TypeError):continue
  if not math.isfinite(t) or not 0<t<=time.time()+300:continue
  out.append(dict(song=song,artist=artist,time=t))
 return out

@app.post('/api/v930/listening-history')
@app.post('/listening-history')
def listening_history():
 from psycopg.types.json import Jsonb
 import math
 request.max_content_length=8000000
 d=request.get_json();
 if not isinstance(d,dict):abort(400,description='Invalid history payload.')
 device=str(d.get('device',''))
 if not re.fullmatch('[a-f0-9]{32}',device):abort(400,description='Invalid device identifier.')
 with db() as c:
  n=me(c)
  if d.get('share') is not True:
   c.execute('DELETE FROM listening_snapshots WHERE name=? AND device=?',(n,device));return jsonify(ok=True,version='9.30',history_shared=False)
  c.execute('SELECT name FROM users WHERE name=? FOR UPDATE',(n,))
  if not c.execute('SELECT 1 FROM listening_snapshots WHERE name=? AND device=?',(n,device)).fetchone() and c.execute('SELECT count(*) FROM listening_snapshots WHERE name=?',(n,)).fetchone()[0]>=8:abort(400,description='Listening history device limit reached.')
  h=clean_history(d.get('history'))
  try:seconds=float(d.get('seconds',0));sessions=int(d.get('sessions',0))
  except (ValueError,TypeError,OverflowError):abort(400,description='Invalid listening totals.')
  if not math.isfinite(seconds):abort(400,description='Invalid listening totals.')
  c.execute('INSERT INTO listening_snapshots(name,device,history,seconds,sessions) VALUES(?,?,?,?,?) ON CONFLICT(name,device) DO UPDATE SET history=EXCLUDED.history,seconds=EXCLUDED.seconds,sessions=EXCLUDED.sessions',(n,device,Jsonb(h),max(0,min(seconds,3155760000)),max(0,min(sessions,10000000))))
 return jsonify(ok=True,version='9.30',history_shared=True,stored_plays=len(h))

@app.get('/api/v930/profile')
@app.get('/profile')
def shared_profile():
 from collections import Counter
 with db() as c:
  viewer=me(c);u=c.execute('SELECT * FROM users WHERE name=?',(request.args.get('name','')[:24],)).fetchone()
  if not u:abort(404,description='Profile not found.')
  n=u['name'];rows=c.execute('SELECT history,seconds,sessions FROM listening_snapshots WHERE name=?',(n,)).fetchall()
  unique={ (x['song'],x['artist'],x['time']):x for r in rows for x in clean_history(r['history']) }
  h=sorted(unique.values(),key=lambda x:x['time']);counts=Counter((x['song'],x['artist']) for x in h)
  friends=c.execute('SELECT count(*) FROM friends WHERE accepted=1 AND (a=? OR b=?)',(n,n)).fetchone()[0]
  return jsonify(dict(public(u),profile_api='9.30',history_shared=bool(rows),songs_played=len(h),seconds=sum(r['seconds'] for r in rows),sessions=sum(r['sessions'] for r in rows),friends=friends,top=[dict(song=k[0],artist=k[1],plays=v) for k,v in counts.most_common(10)],recent=h[-10:][::-1]))

if __name__=='__main__':
 import threading
 threading.Thread(target=sync_worker,daemon=True).start()
 import logging
 # Avoid storing OAuth callback codes in request logs.
 logging.getLogger('werkzeug').setLevel(logging.ERROR)
 if os.name=='nt' and os.environ.get('LYRIX_PARENT_PID'):
  import ctypes,threading
  def watch():
   k=ctypes.windll.kernel32;k.OpenProcess.restype=ctypes.c_void_p;k.WaitForSingleObject.argtypes=[ctypes.c_void_p,ctypes.c_ulong];k.CloseHandle.argtypes=[ctypes.c_void_p]
   h=k.OpenProcess(0x100000,False,int(os.environ['LYRIX_PARENT_PID']))
   if not h:os._exit(0)
   k.WaitForSingleObject(h,0xffffffff);k.CloseHandle(h);os._exit(0)
  threading.Thread(target=watch,daemon=True).start()
 if SHARED:
  from waitress import serve
  serve(app,host='0.0.0.0',port=int(os.environ.get('PORT','10000')),threads=4)
 else:app.run(host='127.0.0.1',port=int(os.environ.get('LYRIX_PORT','8767')),use_reloader=False)


