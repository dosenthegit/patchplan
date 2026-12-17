import runpy,unittest,hashlib,json,base64
from pathlib import Path
mod=runpy.run_path(str(Path(__file__).resolve().parents[1]/'deployment/native/configure-guard-linux.py'))
policy=mod['local_policy'];verify=mod['verify_manifest']
class GuardPolicy(unittest.TestCase):
 def test_no_inventory_or_implicit_window(self):
  for profile in ('inventory','managed','restricted'):
   with self.assertRaises((ValueError,TypeError)):policy({'profile':profile},'pin',None,None)
 def test_repin_cannot_elevate(self):
  cfg=dict(profile='managed',allowPatch=True,allowPatchAll=False,allowReboot=False)
  old=policy(cfg,'old',100,200)
  updated=policy(dict(cfg,allowPatchAll=True,allowReboot=True),'new',0,1440,old=old)
  self.assertEqual(updated,dict(old,manifestSHA256='new'))
  with self.assertRaises(ValueError):policy(dict(cfg,allowPatch=False),'new',100,200,old=old)
 def test_restricted_requires_key(self):
  cfg=dict(profile='restricted',allowPatch=True)
  with self.assertRaises(ValueError):policy(cfg,'pin',0,1440)
  key=base64.b64encode(bytes(32)).decode()
  self.assertEqual(policy(cfg,'pin',0,1440,key)['approvalKey'],key)
 def test_exact_manifest_and_binary(self):
  raw=json.dumps(dict(schema='patchplan-release-v1',target='linux-amd64',version='3.0.0',files={'patchplan-agent-linux-amd64':'digest'})).encode()
  approval=dict(Version='3.0.0',ManifestSHA256=hashlib.sha256(raw).hexdigest())
  self.assertEqual(verify(raw,approval,'digest','amd64'),approval['ManifestSHA256'])
  for r,a,h,t in [(raw+b' ',approval,'digest','amd64'),(raw,approval,'changed','amd64'),(raw,approval,'digest','arm64')]:
   with self.assertRaises(ValueError):verify(r,a,h,t)
if __name__=='__main__':unittest.main()
