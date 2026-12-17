"""Opt-in upload to an independently managed HTTPS repository import gateway."""
import os,re,pathlib,http.client,ssl,urllib.parse
def publish():
 u=urllib.parse.urlsplit(os.environ['IMPORT_GATEWAY'])
 token=os.environ['IMPORT_TOKEN']
 if u.scheme!='https' or not u.hostname or u.username or u.password or u.query or u.fragment or not token:raise ValueError('Missing secure import target')
 for path in sorted(pathlib.Path('dist-native').iterdir()):
  if path.name=='trust-tools' and path.is_dir() and not path.is_symlink():continue # Provision out of band only.
  if path.is_symlink() or not path.is_file() or not re.fullmatch(r'[A-Za-z0-9.-]+\.(?:deb|rpm|apk|asc|msi|yaml|packet.json|sha256|ps1)',path.name):raise ValueError('Unexpected artifact')
  conn=http.client.HTTPSConnection(u.hostname,u.port,context=ssl.create_default_context(),timeout=120)
  try:
   with path.open('rb') as f:conn.request('PUT',u.path.rstrip('/')+'/'+path.name,f,{'Authorization':'Bearer '+token,'Content-Length':str(path.stat().st_size),'If-None-Match':'*'})
   if conn.getresponse().status not in (200,201,204):raise RuntimeError('Gateway rejected artifact')
  finally:conn.close()
if __name__=='__main__':publish()
