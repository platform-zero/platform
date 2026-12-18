"""Render the reviewed Sidekiq Lua subset from in-memory OCI sources."""
import hashlib
import re

PART=re.compile(r'''<%=[ \t]*include_partial[ \t]+(['"])(shared/[a-z_]+\.lua)\1[ \t]*%>''')
LUA_NAME=re.compile(r'(?:shared/)?[a-z_]+\.lua')
def sha(value):return hashlib.sha256(value).hexdigest()

def rendered_lua_hashes(files):
 """Render already verified SUJ 8.1.0 source bytes, without any I/O."""
 scripts=sorted(name for name in files if not name.startswith('shared/'))
 if not (8<=len(scripts)<=32 and 4<=len(files)-len(scripts)<=24):
  raise ValueError('Incomplete SUJ Lua source closure')
 templates={}
 for name,value in files.items():
  if not LUA_NAME.fullmatch(name) or not 0<len(value)<=8192 or b'\x00' in value or b'\r' in value:
   raise ValueError('Unexpected SUJ Lua source file')
  text=value.decode('utf-8')
  if '<%' in PART.sub('',text) or any(line.startswith('%') for line in text.split('\n')):
   raise ValueError('Unreviewed dynamic ERB in pinned Lua')
  if any(match[2] not in files for match in PART.finditer(text)):
   raise ValueError('Lua template includes missing pinned file')
  templates[name]=text
 def render(name,seen):
  def include(match):
   relative=match[2]
   if relative in seen:return '' # Template memoizes partials per script, before recursion
   seen.add(relative)
   return render(relative,seen)
  return PART.sub(include,templates[name])
 rows={}
 for name in scripts:
  value=render(name,set()).encode('utf-8')
  rows[hashlib.sha1(value).hexdigest()]=sha(value)
 if len(rows)!=len(scripts):raise ValueError('Duplicate rendered SUJ SHA1')
 return rows
