import importlib.util,pathlib,unittest,re
spec=importlib.util.spec_from_file_location('nginx_security',pathlib.Path(__file__).with_name('harden-nginx-logging.py'))
module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
class Config(unittest.TestCase):
    def test_target_only(self):
        other='server {\n root /srv/other;\n access_log /var/log/nginx/other.log;\n}'
        target='server {\n root /opt/incudal/current/client/dist/user;\n location /api {\n access_log /var/log/nginx/access.log;\n error_log /var/log/nginx/error.log;\n proxy_pass http://127.0.0.1:3001;\n }\n}'
        result=module.harden(target+'\n'+other)
        self.assertIn(other,result);self.assertNotIn('nginx/access.log',result);self.assertNotIn('nginx/error.log',result)
        self.assertIn('proxy_pass http://127.0.0.1:3001;',result)
        self.assertEqual(module.harden(result),result)
    def test_split_frontends_and_idempotence(self):
        source=pathlib.Path(__file__).resolve().parents[1].joinpath('deploy/nginx-split-intranet.conf.example').read_text(encoding='utf-8')
        result=module.harden(source)
        self.assertEqual(module.harden(result),result)
        self.assertNotIn('$http_user_agent',result)
        self.assertEqual(result.count('location = /robots.txt'),2)
        self.assertEqual(result.count('add_header Content-Security-Policy'),2)
        self.assertEqual(result.count('proxy_pass http://10.0.0.12:3001'),4)
    def test_old_tls_and_api_routes_preserved(self):
        api='    location /api/ {\n        proxy_pass http://127.0.0.1:3001;\n        proxy_set_header Authorization $http_authorization;\n    }'
        ws='    location /api/ws/ {\n        proxy_pass http://127.0.0.1:3001;\n        proxy_set_header Upgrade $http_upgrade;\n    }'
        source='server {\n    root /opt/incudal/current/client/dist/admin;\n    listen 443 ssl;\n    ssl_certificate /fixture/cert.pem;\n'+api+'\n'+ws+'\n    location = /index.html { expires epoch; }\n    location / { try_files $uri $uri/ /index.html; }\n}'
        result=module.harden(source)
        self.assertIn(api,result);self.assertIn(ws,result)
        self.assertIn('ssl_certificate /fixture/cert.pem;',result)
        self.assertIn('listen 443 ssl;',result)
        self.assertNotIn('$http_user_agent',result)
        self.assertEqual(module.harden(result),result)
    def test_unknown_robots_keeps_original(self):
        source='server {\n root /opt/incudal/client/dist/user;\n location = /robots.txt { return 200 "User-agent: *\\nAllow: /"; }\n}'
        result=module.harden(source)
        self.assertIn('location = /robots.txt { return 200 "User-agent: *\\nAllow: /"; }',result)
        self.assertEqual(result.count('location = /robots.txt'),1)
        self.assertEqual(module.harden(result),result)
    def test_quoted_and_commented_braces(self):
        source='server {\n root /opt/incudal/releases/v19/client/dist/user;\n add_header X-Test "{unchanged}"; # }\n location / { try_files $uri /index.html; }\n}'
        result=module.harden(source)
        self.assertIn('add_header X-Test "{unchanged}";',result)
        self.assertEqual(module.harden(result),result)
    def test_no_browser_gate_in_generated_edge(self):
        source=pathlib.Path(__file__).resolve().parents[1].joinpath('scripts/install-panel.sh').read_text(encoding='utf-8')
        self.assertNotIn('if (\\$http_user_agent ~*',source)
        self.assertIn('location = /robots.txt',source)
if __name__=='__main__':unittest.main()
