import runpy,unittest,subprocess
from pathlib import Path
from unittest.mock import patch,Mock
mod=runpy.run_path(str(Path(__file__).resolve().parents[1]/'deployment/native/patchplan-agent'))
native=mod['native']
source='https://pkg.example.org'
class Route(unittest.TestCase):
 def test_github_never_queries_repository(self):
  with patch.dict(native.__globals__,run=Mock(side_effect=AssertionError)):
   self.assertEqual(native(dict(route='github')),'github')
 def test_auto(self):
  for tool,rows in [('apt-get','patchplan-agent-release | 2.2.1 | '+source+' stable main'),('apk','patchplan-agent-release policy:\n  2.2.1-r0:\n    '+source),('dnf',source+'/Packages/p.rpm')]:
   for result,expected in [(rows,'repository'),('','github')]:
    cmd=Mock(side_effect=([''] if tool!='dnf' else [])+[result,''])
    with patch('shutil.which',lambda name:name==tool),patch.dict(native.__globals__,run=cmd):
     self.assertEqual(native(dict(route='auto')),expected)
     if result:self.assertEqual(cmd.call_args.args[-1],'patchplan-agent-release')
 def test_failure_is_not_absence(self):
  with patch('shutil.which',lambda name:True),patch.dict(native.__globals__,run=Mock(side_effect=subprocess.CalledProcessError(1,'refresh'))):
   self.assertRaises(subprocess.CalledProcessError,native,dict(route='auto'))
 def test_strict(self):
  cfg=dict(route='repository',url=source)
  for urls in [[],[source+'2'],[source,source+'2']]:self.assertRaises(SystemExit,mod['choose'],cfg,urls)
  self.assertEqual(mod['choose'](cfg,[source]),'repository')
 def test_input(self):
  for bad in ['http://example.org','https://pkg.example.org/?cmd=x','https://name@pkg.example.org','https://pkg.example.org/../']:
   self.assertRaises(SystemExit,mod['repository'],bad)
  for bad in ['a/b/c','https://github.com/x/y','a/..','../test','a/b?c']:self.assertRaises(SystemExit,mod['origin'],bad)
  for bad in ['1.2','-1.0.0','1.2.3/','01.1.1']:self.assertRaises(SystemExit,mod['version'],bad)
  self.assertLess(mod['version']('2.2.9'),mod['version']('2.2.10'))
if __name__=='__main__':unittest.main()
