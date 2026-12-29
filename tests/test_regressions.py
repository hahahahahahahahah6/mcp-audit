import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stdout, redirect_stderr
from unittest.mock import patch

from mcp_audit import __version__
from mcp_audit.cli import main
from mcp_audit.cve_db import version_matches_affected
from mcp_audit import scanners as sc


class RegressionTests(unittest.TestCase):
    def server(self, **entry):
        return sc._servers_from_entry('srv', entry)

    def test_wrappers_and_normal_commands(self):
        cases = [('/bin/bash', '-c'), ('bash', '-lc'), ('bash', '-cl'),
                 ('fish', '-c'), ('powershell', '-EncodedCommand'), ('pwsh', '-enc'),
                 ('pwsh', '-e'), ('python3', '-c'), ('node', '-e'),
                 ('node', '--eval'), ('perl', '-e'), ('ruby', '-e'), ('cmd', '/c')]
        for command, flag in cases:
            with self.subTest(command=command, flag=flag):
                self.assertEqual(len(sc.scan_dangerous_stdio([self.server(command=command, args=[flag, 'code'])])), 1)
        for command, args in [('python3', ['-m', 'pkg']), ('node', ['server.js']), ('npx', ['-y', 'pkg'])]:
            self.assertEqual(sc.scan_dangerous_stdio([self.server(command=command, args=args)]), [])

    def test_plaintext_and_redaction(self):
        for headers in ({}, {'Authorization': 'Bearer token'}):
            srv = self.server(url='http://user:s3cret@example.com/path', headers=headers)
            findings = sc.run_all_scans([srv])
            self.assertIn('PLAINTEXT-HTTP', [f.rule_id for f in findings])
            for finding in findings:
                self.assertNotIn('s3cret', finding.evidence)
                if finding.rule_id in ('UNAUTH-ENDPOINT', 'PLAINTEXT-HTTP'):
                    self.assertIn('example.com/path', finding.evidence)
        for url in ('http://localhost/path', 'http://127.0.0.2/path', 'http://[::1]/path', 'https://example.com'):
            self.assertEqual(sc.scan_plaintext_http([self.server(url=url)]), [])

    def test_bind_forms_and_environment(self):
        for args, expected in [(['--host=*'], ['--host=127.0.0.1']),
                               (['--host', '*'], ['--host', '127.0.0.1']),
                               (['--bind-address', '[::]'], ['--bind-address', '127.0.0.1']),
                               (['--listen', '0.0.0.0:8080'], ['--listen', '127.0.0.1:8080'])]:
            entry = {'command': 'node', 'args': args[:], 'env': {'MY_HOST': '*', 'OTHER': '0.0.0.0'}}
            self.assertTrue(sc.scan_bind_address([self.server(**entry)]))
            self.assertTrue(sc._apply_bind_fix(entry))
            self.assertEqual(entry['args'], expected)
            self.assertEqual(entry['env'], {'MY_HOST': '127.0.0.1', 'OTHER': '0.0.0.0'})
        self.assertFalse(sc.scan_bind_address([self.server(command='node', env={'OTHER': '0.0.0.0'})]))
        entry = {'url': 'http://*:8080/path'}
        self.assertTrue(sc.scan_bind_address([self.server(**entry)]))
        sc._apply_bind_fix(entry)
        self.assertEqual(entry['url'], 'http://127.0.0.1:8080/path')

    def test_package_versions(self):
        for command, args in [('npx', ['--package=@scope/pkg@1.2.3']), ('npx', ['-p', 'pkg@1.2.3']),
                              ('npx', ['pkg@v1.2.3']), ('pipx', ['run', 'pkg==1.2.3']), ('uvx', ['pkg==1.2.3'])]:
            srv = self.server(command=command, args=args)
            self.assertEqual(srv.version, '1.2.3')
            self.assertEqual(srv.package, '@scope/pkg' if '@scope' in str(args) else 'pkg')
        self.assertTrue(version_matches_affected('v0.14.1-beta', '<0.14.1'))
        self.assertFalse(version_matches_affected('0.14.1', '<0.14.1'))
        self.assertFalse(version_matches_affected('0.14.2-beta', '<0.14.1'))

    def test_bom_nested_fixes_and_unique_backups(self):
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, 'config.json')
            original = {'projects': {'/x': {'mcpServers': {'same': {'url': 'http://0.0.0.0:8080'}}},
                                     '/y': {'mcpServers': {'same': {'url': 'http://*:8080'}}}}}
            with open(path, 'w', encoding='utf-8-sig') as fh:
                json.dump(original, fh)
            servers, error = sc.load_config(path)
            self.assertFalse(error)
            findings = sc.run_all_scans(servers)
            missing_finding = sc.Finding('BIND-ADDR', '', 'high', 'missing', '', '')
            plan, missing = sc.plan_fixes(path, findings + [missing_finding, missing_finding])
            self.assertEqual(missing, ['missing'])
            self.assertEqual(len([x for x in plan if x['rule_id'] == 'BIND-ADDR']), 2)
            with patch.object(sc.time, 'strftime', return_value='same-second'):
                backup1, _ = sc.apply_fixes(path, findings)
                backup2, _ = sc.apply_fixes(path, findings)
            self.assertNotEqual(backup1, backup2)
            with open(backup1, encoding='utf-8-sig') as fh:
                self.assertEqual(json.load(fh), original)
            with open(path) as fh:
                fixed = json.load(fh)
            for project in fixed['projects'].values():
                self.assertIn('127.0.0.1', project['mcpServers']['same']['url'])

    def test_agent_guard_bom_invalid_and_backup(self):
        with tempfile.TemporaryDirectory() as directory:
            paths = [os.path.join(directory, str(i)) for i in range(3)]
            for path, value in zip(paths, [[], {'blocked_servers': 'bad'}, {'blocked_servers': []}]):
                with open(path, 'w', encoding='utf-8-sig') as fh:
                    json.dump(value, fh)
            finding = sc.Finding('x', '', 'critical', 'srv', '', '')
            with patch.object(sc, 'AGENT_GUARD_CONFIG_PATHS', paths):
                linked, _ = sc.agent_guard_link([finding])
            self.assertTrue(linked)
            with open(paths[2]) as fh:
                self.assertEqual(json.load(fh)['blocked_servers'], ['srv'])
            backups = [x for x in os.listdir(directory) if x.startswith('2.bak-')]
            with open(os.path.join(directory, backups[0]), encoding='utf-8-sig') as fh:
                self.assertEqual(json.load(fh), {'blocked_servers': []})

    def test_cli_timeout_empty_and_link(self):
        for value in ['0', '-1', 'nan', 'inf', '-inf']:
            with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as exc:
                main(['scan', '--timeout=' + value])
            self.assertEqual(exc.exception.code, 2)
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, 'config')
            with open(path, 'w') as fh:
                json.dump({}, fh)
            for fmt in ('text', 'json'):
                out = io.StringIO()
                with redirect_stdout(out):
                    rc = main(['scan', '--config', path, '--format', fmt, '--link-agent-guard'])
                self.assertEqual(rc, 2)
                self.assertIn('no MCP servers', out.getvalue())
                if fmt == 'json':
                    self.assertIn('message', json.loads(out.getvalue())['agent_guard'])

    def test_probe_user_agent(self):
        with patch('urllib.request.urlopen') as urlopen:
            urlopen.return_value.__enter__.return_value.status = 200
            sc._probe_endpoint('http://example.com')
            req = urlopen.call_args[0][0]
            self.assertEqual(req.get_header('User-agent'), 'mcp-audit/' + __version__)
