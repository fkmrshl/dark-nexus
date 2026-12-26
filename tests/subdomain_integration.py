#!/usr/bin/env python3
"""Exercise the real subdomain pipeline with link-time DNS/HTTP fixtures only."""
import csv
import fcntl
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time
import unittest

VERSION = re.search(r'^project\(\S+ VERSION ([0-9.]+)',
                    (Path(__file__).resolve().parent.parent / 'CMakeLists.txt').read_text(), re.M).group(1)


BINARY = str(Path(sys.argv.pop(1)).resolve())


class SubdomainPipelineTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix='dark-nexus-subdomain-')
        self.root = Path(self.temporary.name)
        self.environment = dict(os.environ, HOME=str(self.root), PATH=str(self.root),
                                NO_COLOR='1', TERM='dumb')
        for name in ('VT_API_KEY', 'ST_API_KEY', 'SHODAN_API_KEY', 'CENSYS_API_ID',
                     'CENSYS_API_SECRET'):
            self.environment.pop(name, None)

    def tearDown(self):
        self.temporary.cleanup()

    def run_fixture(self, scenario='success', words=('www', 'mail'), code=0, color=None):
        (self.root / 'wordlist.txt').write_text('\n'.join(words) + '\n')
        started = time.monotonic()
        arguments = [BINARY, scenario] + ([color] if color is not None else [])
        result = subprocess.run(arguments, cwd=self.root, env=self.environment,
                                stdin=subprocess.DEVNULL, capture_output=True,
                                text=True, timeout=12)
        self.assertEqual(result.returncode, code, (scenario, result.stdout[-5000:], result.stderr))
        self.last_stdout = result.stdout
        report = json.loads((self.root / 'fixture-report.json').read_text())
        self.assertEqual(report['fixture']['active_http'], 0)
        self.assertEqual(report['fixture']['http_after_cancel'], 0)
        return report, time.monotonic() - started

    def module_json(self):
        report = self.module_report()
        return report['subdomains'] + report['subdomain_candidates']

    def module_report(self):
        return json.loads((self.root / 'example.test_subdomains.json').read_text())

    def module_csv(self):
        with (self.root / 'example.test_subdomains.csv').open(newline='') as stream:
            return [json.loads(row['details']) for row in csv.DictReader(stream)
                    if row['record_type'] in ('subdomain', 'subdomain_candidate')]

    def module_csv_metadata(self):
        with (self.root / 'example.test_subdomains.csv').open(newline='') as stream:
            for row in csv.DictReader(stream):
                if row['record_type'] == 'metadata':
                    return json.loads(row['details'])
        raise AssertionError('metadata row missing from module CSV')

    def final_checkpoint(self):
        checkpoint = json.loads((self.root / 'example.test_subdomains_checkpoint.json').read_text())
        self.assertTrue(checkpoint['checkpoint']['final'])
        return checkpoint

    def test_dns_observations_are_exported_without_http(self):
        report, _ = self.run_fixture()
        self.assertEqual(report['status'], 'complete')
        self.assertEqual({row['sub'] for row in report['subdomains']}, {'www.example.test', 'mail.example.test'})
        self.assertEqual(report['fixture']['http_calls'], 0)
        stats = report['subdomain_dns']['wordlist']
        self.assertEqual(stats, {'source': 'file', 'path': 'wordlist.txt',
                                 'size_bytes': (self.root / 'wordlist.txt').stat().st_size,
                                 'lines_read': 2})
        self.assertEqual(self.final_checkpoint()['subdomain_dns']['wordlist'], stats)
        self.assertNotIn('\r', self.last_stdout)
        self.assertRegex(self.last_stdout, r'www\.example\.test[^\n]*Not checked')
        self.assertRegex(self.last_stdout, r'\[web outcomes\][^\n]*Not checked 2')
        self.assertEqual({row['sub'] for row in self.module_json()}, {'www.example.test', 'mail.example.test'})

    def test_second_scan_uses_default_pool_after_removing_custom_resolvers(self):
        report, _ = self.run_fixture('resolver-isolation', words=('www',))
        self.assertEqual(report['status'], 'complete')
        self.assertEqual([(row['sub'], row['ips']) for row in report['subdomains']],
                         [('www.example.test', ['192.0.2.21'])])
        self.assertFalse((self.root / 'resolvers.txt').exists())

    def test_automatic_exports_match_final_report_and_separate_candidates(self):
        for scenario, code in (('success', 0), ('mixed-failure', 1), ('dns-failure', 1), ('wildcard', 0), ('cancel', 130)):
            with self.subTest(scenario=scenario):
                report, _ = self.run_fixture(scenario, code=code)
                canonical = {key: value for key, value in report.items() if key != 'fixture'}
                automatic = self.module_report()
                self.assertEqual(automatic, canonical)
                self.assertEqual(automatic['schema_version'], '3.0')
                self.assertEqual(automatic['tool_version'], 'dark-nexus/' + VERSION)
                self.assertNotIn('results', automatic)
                expected_counts = {'resolved': len(report['subdomains']),
                                   'candidates': len(report['subdomain_candidates']),
                                   'total': len(report['subdomains']) + len(report['subdomain_candidates'])}
                self.assertEqual(automatic['subdomain_counts'], expected_counts)
                self.assertEqual(self.module_csv(), report['subdomains'] + report['subdomain_candidates'])
                checkpoint = json.loads((self.root / 'example.test_subdomains_checkpoint.json').read_text())
                self.assertTrue(checkpoint.pop('checkpoint')['final'])
                self.assertEqual(checkpoint, canonical)

    def test_wordlist_streaming_reaches_candidates_beyond_first_dns_batch(self):
        words = [f'unknown{index}' for index in range(10005)] + ['tailmarker']
        report, _ = self.run_fixture('streaming-tail', words=words)
        self.assertEqual([row['sub'] for row in report['subdomains']], ['tailmarker.example.test'])
        queried = self.non_probe_names(report)
        self.assertEqual(len(queried), len(words))
        self.assertEqual(queried[-1], 'tailmarker.example.test')

    def test_independent_feature_switches_control_actual_pipeline_work(self):
        cases = (
            ('feature-none', 0, 0, 0, 0),
            ('feature-http', 2, 0, 0, 0),
            ('feature-cname', 0, 2, 0, 0),
            ('feature-tech', 2, 0, 2, 0),
            ('feature-js', 2, 0, 0, 2),
            ('feature-hints', 2, 2, 0, 2),
        )
        for scenario, http, cname, tech, pages in cases:
            with self.subTest(scenario=scenario):
                report, _ = self.run_fixture(scenario)
                fixture = report['fixture']
                self.assertEqual(len(report['subdomains']), 2)
                self.assertEqual(fixture['http_calls'], http)
                self.assertEqual(fixture['cname_calls'], cname)
                self.assertEqual(fixture['tech_calls'], tech)
                self.assertEqual(fixture['page_calls'], pages)
                live_output = self.last_stdout.split('SUBDOMAIN', 1)[0]
                if scenario == 'feature-http':
                    self.assertEqual(fixture['head_calls'], 2)
                    self.assertEqual(fixture['get_calls'], 0)
                if scenario == 'feature-tech':
                    self.assertEqual(fixture['get_calls'], 2)
                    self.assertEqual(fixture['waf_calls'], 2)
                    for row in report['subdomains']:
                        self.assertEqual(row['waf'], 'fixture WAF')
                        self.assertEqual(row['waf_confidence'], 'medium')
                        live_line = next(line for line in live_output.splitlines() if row['sub'] in line)
                        self.assertIn('[WAF: fixture WAF (medium)]', live_line)
                else:
                    self.assertNotIn('[WAF:', live_output)

    def test_ipv6_only_names_survive_without_enrichment(self):
        report, _ = self.run_fixture('ipv6')
        self.assertEqual(len(report['subdomains']), 2)
        for row in report['subdomains']:
            self.assertEqual(row['ips'], [])
            self.assertEqual(row['ipv6'], ['2001:db8::20'])
            self.assertEqual(row['ipv4_status'], 'no_records')
            self.assertEqual(row['ipv6_status'], 'resolved')
            self.assertEqual(row['ipv4_error'], '')
            self.assertEqual(row['ipv6_error'], '')
        self.assertTrue(all(row['ipv6'] == ['2001:db8::20'] for row in self.module_json()))
        self.assertEqual(report['fixture']['http_calls'], 0)

    def test_console_accents_preserve_plain_output_and_machine_reports(self):
        for color in ('always', 'never', 'auto'):
            with self.subTest(color=color):
                report, _ = self.run_fixture('presentation', color=color)
                output = self.last_stdout
                for value in ('192.0.2.20', '192.0.2.21', '2001:db8::20', 'CNAME: edge.example.test'):
                    self.assertIn(value, output)
                if color == 'always':
                    self.assertIn('\x1b[32m192.0.2.20', output)
                    self.assertIn('\x1b[32mIPv6:  2001:db8::20', output)
                    self.assertIn('\x1b[32mCNAME: edge.example.test', output)
                else:
                    self.assertNotIn('\x1b', output)
                self.assertEqual(len(report['subdomains']), 2)
                self.assertTrue(all(row['cname'] == 'edge.example.test' for row in report['subdomains']))
                self.assertTrue(all(row['server'] == 'fixture' for row in report['subdomains']))
                self.assertTrue(all(row['stack'] == ['FixtureStack'] for row in report['subdomains']))
                for filename in ('fixture-report.json', 'example.test_subdomains.json',
                                 'example.test_subdomains.csv', 'example.test_subdomains_checkpoint.json'):
                    self.assertNotIn('\x1b', (self.root / filename).read_text())

    def test_deep_js_relative_script_reaches_dns_discovery_pipeline(self):
        report, _ = self.run_fixture('js-relative', words=('www',))
        self.assertEqual({row['sub'] for row in report['subdomains']},
                         {'www.example.test', 'discovered.api.example.test'})
        self.assertEqual(report['subdomain_candidates'], [])
        self.assertEqual(report['fixture']['http_calls'], 2)
        self.assertIn('discovered.api.example.test', report['fixture']['requested'])
        discovered = next(row for row in report['subdomains'] if row['sub'] == 'discovered.api.example.test')
        self.assertEqual(discovered['source'], 'js')
        self.assertEqual(discovered['discovery_sources'], ['js'])
        self.assertEqual(discovered['doh_fallback'], '')
        self.assertEqual(report['fixture']['page_calls'], 1, 'cached HTML should leave only one script fetch')
        self.assertIn('cached=1', self.last_stdout)

    def test_js_discovery_reuses_successful_http_scheme(self):
        report, _ = self.run_fixture('js-http', words=('www',))
        self.assertEqual({row['sub'] for row in report['subdomains']},
                         {'www.example.test', 'discovered.api.example.test'})
        self.assertEqual(report['fixture']['page_calls'], 1)
        self.assertEqual(report['subdomains'][1]['http_observations'][0]['requested_url'][:7], 'http://')

    def test_compact_console_keeps_additional_addresses_in_reports(self):
        report, _ = self.run_fixture('presentation-compact')
        self.assertIn('192.0.2.20 (+1)', self.last_stdout)
        self.assertNotIn('192.0.2.21', self.last_stdout)
        self.assertTrue(all(row['ips'] == ['192.0.2.20', '192.0.2.21'] for row in report['subdomains']))
        self.assertTrue(all(row['ips'] == ['192.0.2.20', '192.0.2.21'] for row in self.module_json()))

    def test_js_observation_adds_source_without_repeating_successful_dns(self):
        report, _ = self.run_fixture('js-overlap', words=('www',))
        observed = next(row for row in report['subdomains'] if row['sub'] == 'discovered.api.example.test')
        self.assertEqual(observed['discovery_sources'], ['js', 'passive'])
        self.assertEqual(observed['source'], 'both')
        self.assertEqual(observed['doh_fallback'], '')
        self.assertEqual(self.non_probe_names(report).count('discovered.api.example.test'), 1)

    def test_partial_http_keeps_status_and_diagnostics_in_every_report(self):
        for scenario in ('http-truncated', 'http-timeout', 'http-headers-incomplete'):
            with self.subTest(scenario=scenario):
                report, _ = self.run_fixture(scenario)
                self.assertEqual(report['status'], 'complete')
                rows = report['subdomains']
                self.assertEqual(len(rows), 2)
                for row in rows:
                    self.assertEqual(row['http_code'], '200')
                    self.assertEqual(row['title'], '')
                    expected_server = '' if scenario == 'http-headers-incomplete' else 'fixture'
                    self.assertEqual(row['server'], expected_server)
                    observation = row['http_observations'][0]
                    self.assertEqual(observation['http_code'], 200)
                    self.assertFalse(observation['body_complete'])
                    self.assertEqual(observation['timed_out'], scenario == 'http-timeout')
                    self.assertEqual(observation['truncated'], scenario != 'http-timeout')
                by_name = {row['sub']: row['http_observations'] for row in rows}
                for row in self.module_json():
                    self.assertEqual(row['http_observations'], by_name[row['sub']])
                checkpoint = json.loads((self.root / 'example.test_subdomains_checkpoint.json').read_text())
                for row in checkpoint['subdomains']:
                    self.assertEqual(row['http_observations'], by_name[row['sub']])
                for row in self.module_csv():
                    self.assertEqual(row['http_observations'], by_name[row['sub']])
                expected_note = {
                    'http-truncated': '[HTTPS body truncated at local limit]',
                    'http-timeout': '[HTTPS body timeout]',
                    'http-headers-incomplete': '[HTTPS headers truncated at local limit]',
                }[scenario]
                self.assertIn(expected_note, self.last_stdout)
                self.assertNotIn('[HTTP transfer incomplete]', self.last_stdout)

    def test_http_terminal_distinguishes_tls_cert_fallback_and_keeps_dns(self):
        report_fb, _ = self.run_fixture('http-tls-fallback-http200', words=('www',))
        self.assertEqual(report_fb['status'], 'complete')
        self.assertEqual(report_fb['subdomains'][0]['ips'], ['192.0.2.20'])
        self.assertEqual(report_fb['subdomains'][0]['http_code'], '200')
        live_fb, summary_fb = self.last_stdout.split('SUBDOMAIN', 1)
        expected_fb = 'HTTP 200'
        expected_fb_note = '[HTTPS TLS certificate verification failed -> HTTP 200]'
        self.assertIn(expected_fb, live_fb)
        self.assertIn(expected_fb_note, live_fb)
        self.assertIn(expected_fb, summary_fb)
        self.assertIn(expected_fb_note, summary_fb)
        self.assertIn('[DNS resolved]', live_fb)
        self.assertIn('[Web: 2xx response]', live_fb)
        self.assertRegex(summary_fb, r'\[web outcomes\][^\n]*2xx response 1')

        report_cert, _ = self.run_fixture('http-tls-cert-only', words=('www',))
        self.assertEqual(report_cert['status'], 'complete')
        self.assertEqual(report_cert['subdomains'][0]['ips'], ['192.0.2.20'])
        self.assertEqual(report_cert['subdomains'][0]['http_code'], '')
        live_cert, summary_cert = self.last_stdout.split('SUBDOMAIN', 1)
        expected_cert_note = '[HTTPS TLS certificate verification failed; HTTP Failed to connect: Connection refused]'
        self.assertIn(expected_cert_note, live_cert)
        self.assertIn(expected_cert_note, summary_cert)
        self.assertIn('[Web: No response]', live_cert)
        self.assertRegex(summary_cert, r'\[web outcomes\][^\n]*No response 1')

    def test_dns_retry_burst_suppresses_batch_spam_and_retains_transient_causes(self):
        words = [f'host{i}' for i in range(400)]
        report, _ = self.run_fixture('dns-retry-burst', words=words)
        self.assertEqual(report['status'], 'complete')
        stats = report['subdomain_dns']
        self.assertEqual(stats['incomplete_checks'], 0)
        self.assertEqual(stats['recovered_checks'], 400)
        self.assertEqual(stats['transient_failures']['timeout_queries'], 400)
        self.assertEqual(stats['transient_failures']['servfail_queries'], 400)
        self.assertNotIn('[dns retry ', self.last_stdout)
        self.assertLess(len(self.last_stdout.splitlines()), 60)
        self.assertIn('[dns query ops]', self.last_stdout)
        self.assertIn('timeouts=400 servfail=400', self.last_stdout)

    def test_complete_404_keeps_its_status_and_title(self):
        report, _ = self.run_fixture('http-404')
        live, summary = self.last_stdout.split('SUBDOMAIN', 1)
        self.assertIn('HTTPS 404  [Web: Error response]', live)
        self.assertRegex(summary, r'HTTPS 404\s+Error response')
        self.assertRegex(summary, r'\[web outcomes\][^\n]*Error response 2')
        for row in report['subdomains']:
            self.assertEqual(row['http_code'], '404')
            self.assertIn('café', row['title'])
            observation = row['http_observations'][0]
            self.assertTrue(observation['body_complete'])
            self.assertFalse(observation['success'])

    def test_partial_js_page_or_script_is_not_used_for_discovery(self):
        for scenario in ('js-partial-page', 'js-partial-script'):
            with self.subTest(scenario=scenario):
                report, _ = self.run_fixture(scenario, words=('www',))
                self.assertEqual({row['sub'] for row in report['subdomains']}, {'www.example.test'})
                self.assertNotIn('discovered.api.example.test', report['fixture']['requested'])
                pages = int(scenario == 'js-partial-page')
                self.assertIn(f'JS discovery download failures: pages={pages}, scripts={1 - pages}', report['warnings'])

    def test_js_reports_fetch_failures_and_a_script_omitted_by_the_per_page_limit(self):
        report, _ = self.run_fixture('js-download-summary', words=('www',))
        self.assertEqual(report['status'], 'complete')
        self.assertEqual([row['sub'] for row in report['subdomains']], ['www.example.test'])
        self.assertEqual(report['fixture']['page_calls'], 50)
        self.assertRegex(self.last_stdout, r'\[js\][^\n]*scripts=50/50[^\n]*'
                         r'page_downloads_ok=0 page_downloads_failed=0 '
                         r'script_downloads_ok=48 script_downloads_failed=2')
        for warning in ('JS discovery download failures: pages=0, scripts=2',
                        'JS discovery script limit reached; remaining scripts skipped'):
            self.assertEqual(report['warnings'].count(warning), 1)
            self.assertEqual(self.final_checkpoint()['warnings'].count(warning), 1)

    def test_dns_operational_failure_differs_from_negative_answer(self):
        negative, _ = self.run_fixture('nxdomain')
        self.assertEqual(negative['status'], 'complete')
        self.assertEqual(negative['errors'], [])
        self.assertEqual(negative['subdomains'], [])
        failed, _ = self.run_fixture('dns-failure', code=1)
        self.assertEqual(failed['status'], 'failed')
        self.assertEqual(failed['subdomains'], [])
        self.assertTrue(any('fixture resolver timeout' in error for error in failed['errors']))

    def test_one_family_failure_keeps_other_family_observations(self):
        report, _ = self.run_fixture('mixed-failure', code=1)
        self.assertEqual(report['status'], 'partial')
        self.assertEqual(len(report['subdomains']), 2)
        for row in report['subdomains']:
            self.assertEqual(row['ips'], ['192.0.2.20'])
            self.assertEqual(row['ipv4_status'], 'resolved')
            self.assertEqual(row['ipv4_error'], '')
            self.assertEqual(row['ipv6_status'], 'failed')
            self.assertEqual(row['ipv6_error'], 'fixture AAAA timeout')
        self.assertEqual(report['subdomain_dns']['ipv4_failed_checks'], 0)
        self.assertEqual(report['subdomain_dns']['ipv6_failed_checks'], 2)
        for exported in (self.module_report(), self.final_checkpoint(), self.module_csv_metadata()):
            self.assertEqual(exported['subdomain_dns'], report['subdomain_dns'])
        for row in self.module_csv():
            self.assertEqual(row['ipv4_status'], 'resolved')
            self.assertEqual(row['ipv6_status'], 'failed')
            self.assertEqual(row['ipv6_error'], 'fixture AAAA timeout')
        self.assertIn('IPv6 lookup failed: fixture AAAA timeout', self.last_stdout)
        self.assertIn('A_failed=0 AAAA_failed=2', self.last_stdout)
        self.assertTrue(report['errors'])

    def test_ipv4_failure_keeps_ipv6_with_separate_family_status(self):
        report, _ = self.run_fixture('mixed-failure-ipv4', code=1)
        self.assertEqual(report['status'], 'partial')
        self.assertEqual(len(report['subdomains']), 2)
        for row in report['subdomains']:
            self.assertEqual(row['ips'], [])
            self.assertEqual(row['ipv6'], ['2001:db8::20'])
            self.assertEqual(row['ipv4_status'], 'failed')
            self.assertEqual(row['ipv4_error'], 'fixture A timeout')
            self.assertEqual(row['ipv6_status'], 'resolved')
            self.assertEqual(row['ipv6_error'], '')
        self.assertEqual(report['subdomain_dns']['ipv4_failed_checks'], 2)
        self.assertEqual(report['subdomain_dns']['ipv6_failed_checks'], 0)
        self.assertIn('IPv4 lookup failed: fixture A timeout', self.last_stdout)
        self.assertIn('A_failed=2 AAAA_failed=0', self.last_stdout)
        self.assertTrue(report['errors'])

    def test_temporary_failures_recover_at_lower_concurrency(self):
        report, _ = self.run_fixture('dns-transient')
        self.assertEqual(report['status'], 'complete')
        self.assertEqual(report['errors'], [])
        self.assertEqual(len(report['subdomains']), 2)
        self.assertEqual(len(self.non_probe_names(report)), 4)
        initial, retry = report['fixture']['dns_concurrencies']
        self.assertEqual(initial, 128)
        self.assertLess(retry, initial)
        self.assertEqual(report['fixture']['dns_timeouts'], [500, 1000])
        self.assertIn('[dns recovered]', self.last_stdout)

    def test_retry_preserves_previously_successful_family(self):
        report, _ = self.run_fixture('dns-partial-transient')
        self.assertEqual(report['status'], 'complete')
        self.assertEqual(report['errors'], [])
        self.assertEqual(len(report['subdomains']), 2)
        self.assertEqual(report['subdomain_dns']['ipv4_failed_checks'], 0)
        self.assertEqual(report['subdomain_dns']['ipv6_failed_checks'], 0)
        for row in report['subdomains']:
            self.assertEqual(row['ips'], ['192.0.2.20'])
            self.assertEqual(row['ipv6'], ['2001:db8::20'])
            self.assertEqual(row['ipv4_status'], 'resolved')
            self.assertEqual(row['ipv6_status'], 'resolved')
            self.assertEqual(row['ipv4_error'], '')
            self.assertEqual(row['ipv6_error'], '')

    def test_retry_budget_and_disabling_retries_are_respected(self):
        for scenario, queries in (('dns-exhausted', 4), ('dns-no-retry', 2), ('dns-failure', 2), ('dns-permanent', 2)):
            with self.subTest(scenario=scenario):
                report, _ = self.run_fixture(scenario, code=1)
                self.assertEqual(report['status'], 'failed')
                self.assertEqual(len(self.non_probe_names(report)), queries)
                self.assertEqual(len(report['errors']), 1)

    def test_two_retries_can_recover_without_adding_an_extra_attempt(self):
        report, _ = self.run_fixture('dns-two-retries')
        self.assertEqual(report['status'], 'complete')
        self.assertEqual(report['errors'], [])
        self.assertEqual(len(self.non_probe_names(report)), 6)
        self.assertEqual(report['fixture']['dns_timeouts'], [500, 1000, 1500])

    def test_dns_progress_is_checkpointed_without_positive_discoveries(self):
        report, _ = self.run_fixture('checkpoint-progress', words=[f'host{i}' for i in range(1000)])
        self.assertEqual(report['status'], 'complete')
        self.assertEqual(report['subdomains'], [])
        self.assertTrue(report['fixture']['observed_running_empty_checkpoint'])
        self.assertGreater(report['fixture']['observed_checkpoint_checks'], 0)
        self.assertLess(report['fixture']['observed_checkpoint_checks'], 1000)
        self.assertEqual(report['subdomain_dns']['candidate_checks'], 1000)

    def test_sustained_dns_outage_stops_discovery_and_exports_reason(self):
        words = [f'host{index}' for index in range(10005)]
        report, _ = self.run_fixture('dns-exhausted', words=words, code=1)
        stats = report['subdomain_dns']
        self.assertTrue(stats['stopped_early'])
        self.assertIn('remaining candidates were not checked', stats['stop_reason'])
        self.assertEqual(report['status'], 'failed')
        self.assertLess(stats['candidate_checks'], len(words))
        self.assertEqual(stats['incomplete_checks'], stats['candidate_checks'])
        self.assertEqual(len(self.non_probe_names(report)), stats['candidate_checks'] * 2)
        self.assertEqual(len(report['errors']), 2)
        self.assertTrue(any(stats['stop_reason'] == error for error in report['errors']))
        self.assertEqual(self.module_report()['subdomain_dns'], stats)
        self.assertEqual(stats['unattempted_queries'], 0)

    def test_recovery_and_negative_replies_do_not_trigger_outage_stop(self):
        words = [f'host{index}' for index in range(10005)]
        report, _ = self.run_fixture('dns-outage-recovery', words=words, code=1)
        stats = report['subdomain_dns']
        self.assertFalse(stats['stopped_early'])
        self.assertEqual(stats['candidate_checks'], len(words))
        self.assertEqual(stats['incomplete_checks'], 640)
        self.assertIn('host10004.example.test', self.non_probe_names(report))
        self.assertEqual(stats['concurrency_final'], stats['concurrency_initial'])

    def test_local_queue_deadline_does_not_reduce_resolver_concurrency(self):
        report, _ = self.run_fixture('dns-queue-recovery')
        self.assertEqual(report['status'], 'complete')
        self.assertEqual(report['fixture']['dns_concurrencies'], [128, 128])
        stats = report['subdomain_dns']
        self.assertEqual(stats['temporary_failures'], 0)
        self.assertEqual(stats['deadline_queries'], 4)
        self.assertEqual(stats['unattempted_queries'], 4)
        self.assertEqual(stats['submitted_queries'], 4)
        self.assertEqual(stats['recovered_checks'], 2)
        self.assertEqual(stats['ipv4_failed_checks'], 0)
        self.assertEqual(stats['ipv6_failed_checks'], 0)
        for row in report['subdomains']:
            self.assertEqual(row['ipv4_status'], 'resolved')
            self.assertEqual(row['ipv6_status'], 'no_records')
            self.assertEqual(row['ipv4_error'], '')
            self.assertEqual(row['ipv6_error'], '')

    def test_repeated_hostname_keeps_addresses_observed_in_later_batches(self):
        report, _ = self.run_fixture('duplicate-family')
        rows = [row for row in report['subdomains'] if row['sub'] == 'www.example.test']
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]['ips'], ['192.0.2.20'])
        self.assertEqual(rows[0]['ipv6'], ['2001:db8::20'])
        module_rows = [row for row in self.module_json() if row['sub'] == 'www.example.test']
        self.assertEqual(module_rows[0]['ipv6'], ['2001:db8::20'])

    def test_doh_provider_names_describe_only_families_with_addresses(self):
        for scenario, expected in (('doh-provider-keep', 'cloudflare'),
                                   ('doh-provider-merge', 'cloudflare,google')):
            with self.subTest(scenario=scenario):
                report, _ = self.run_fixture(scenario, words=('mail',), code=1)
                self.assertEqual(report['status'], 'partial')
                self.assertTrue(report['errors'])
                row = next(row for row in self.module_json() if row['sub'] == 'www.example.test')
                self.assertEqual(row['doh_fallback'], expected)
                self.assertEqual(row['ips'], ['192.0.2.42'])
                self.assertEqual(row['ipv6'], ['2001:db8::42'] if scenario == 'doh-provider-merge' else [])
                self.assertEqual(row['ipv4_status'], 'resolved')
                self.assertEqual(row['ipv6_status'], 'resolved' if scenario == 'doh-provider-merge' else 'no_records')
                self.assertEqual(row['dns_status'], 'uncertain')
                self.assertFalse(row['wildcard_match'])
                self.assertEqual(self.candidate_names(report), {'www.example.test'})
                self.assertEqual({row['sub'] for row in report['subdomains']}, {'mail.example.test'})
                self.assertEqual(report['fixture']['http_calls'], 1)
                self.assertNotIn('www.example.test', report['fixture']['http_addresses'])
                self.assertTrue(any('DoH observations remain uncertain' in warning for warning in report['warnings']))

    def test_doh_partial_family_failure_reports_failed_family_separately(self):
        report, _ = self.run_fixture('doh-partial-failure', words=('mail',), code=1)
        self.assertEqual(report['status'], 'partial')
        row = next(row for row in self.module_json() if row['sub'] == 'www.example.test')
        self.assertEqual(row['dns_status'], 'uncertain')
        self.assertEqual(row['doh_fallback'], 'cloudflare')
        self.assertEqual(row['ips'], ['192.0.2.42'])
        self.assertEqual(row['ipv6'], [])
        self.assertEqual(row['ipv4_status'], 'resolved')
        self.assertEqual(row['ipv4_error'], '')
        self.assertEqual(row['ipv6_status'], 'failed')
        self.assertIn('fixture DoH AAAA unavailable', row['ipv6_error'])

    def test_native_recovery_promotes_doh_candidates_without_mixing_addresses(self):
        report, _ = self.run_fixture('doh-native-recovery', words=('www', 'second', 'kept'), code=1)
        self.assertEqual(report['status'], 'partial')  # Earlier native failures remain in run diagnostics.
        self.assertEqual({row['sub'] for row in report['subdomains']}, {'www.example.test', 'second.example.test'})
        self.assertEqual(self.candidate_names(report), {'kept.example.test'})
        self.assertEqual(report['subdomain_counts'], {'resolved': 2, 'candidates': 1, 'total': 3})
        self.assertEqual(report['fixture']['http_calls'], 2)
        for row in report['subdomains']:
            self.assertEqual(row['ips'], ['192.0.2.20'])
            self.assertEqual(row['doh_fallback'], '')
            self.assertEqual(row['ipv4_status'], 'resolved')
            self.assertEqual(row['ipv6_status'], 'no_records')
            self.assertEqual(row['ipv4_error'], '')
            self.assertEqual(row['ipv6_error'], '')
            self.assertEqual(set(row['discovery_sources']), {'passive', 'brute'})
            self.assertEqual(report['fixture']['http_addresses'][row['sub']], ['192.0.2.20'])
        self.assertEqual(report['subdomain_candidates'][0]['ips'], ['192.0.2.42'])

    def test_http_enrichment_receives_both_dns_families_and_exports_selected_peer(self):
        for scenario, expected in (('presentation', ['192.0.2.20', '192.0.2.21', '2001:db8::20']),
                                   ('http-ipv6', ['2001:db8::20'])):
            with self.subTest(scenario=scenario):
                report, _ = self.run_fixture(scenario, words=('www',))
                self.assertEqual(report['fixture']['http_addresses']['www.example.test'], expected)
                for rows in (report['subdomains'], self.module_json(), self.module_csv()):
                    observation = rows[0]['http_observations'][0]
                    self.assertTrue(observation['dns_pinned'])
                    self.assertEqual(observation['primary_ip'], expected[0])

    def test_cancellation_discards_queue_but_retains_discovered_dns(self):
        words = [f'host{index}' for index in range(2500)]
        report, elapsed = self.run_fixture('cancel', words=words, code=130)
        self.assertEqual(report['status'], 'cancelled')
        discovered = set(self.non_probe_names(report))
        self.assertGreater(len(discovered), 0)
        self.assertLess(len(discovered), len(words))
        self.assertEqual({row['sub'] for row in report['subdomains']}, discovered)
        self.assertGreater(report['fixture']['http_calls'], 0)
        self.assertLess(report['fixture']['http_calls'], 10)
        # Bound scan/worker shutdown; final report serialization is amplified by sanitizers.
        self.assertLess(report['duration_ms'], 4000)
        self.assertEqual(len(self.module_json()), len(discovered))
        checkpoint = json.loads((self.root / 'example.test_subdomains_checkpoint.json').read_text())
        self.assertEqual(checkpoint['subdomain_counts']['total'], len(discovered))

    def test_worker_exception_preserves_dns_instead_of_terminating(self):
        report, _ = self.run_fixture('worker-throw', code=1)
        self.assertEqual(report['status'], 'partial')
        self.assertEqual(len(report['subdomains']), 2)
        self.assertTrue(any('fixture HTTP worker failure' in error for error in report['errors']))
        self.assertEqual(len(self.module_json()), 2)

    def test_pipeline_exception_does_not_mark_scan_cancelled(self):
        report, _ = self.run_fixture('pipeline-throw', code=1)
        self.assertEqual(report['status'], 'failed')
        self.assertIn('fixture DNS pipeline failure', report['errors'])
        self.assertEqual(self.final_checkpoint()['status'], 'failed')

    def test_passive_candidates_are_normalized_and_scoped_before_dns(self):
        report, _ = self.run_fixture('passive-invalid')
        self.assertEqual({row['sub'] for row in report['subdomains']},
                         {'www.example.test', 'mail.example.test', 'valid.example.test'})
        observed = [name for name in report['fixture']['requested'] if not name.startswith('dnxwc-')]
        self.assertEqual(set(observed), {'www.example.test', 'mail.example.test', 'valid.example.test'})

    def test_invalid_explicit_wordlist_does_not_start_builtin_candidates(self):
        for words in ((), ('# comment', 'bad name', '+option', '*')):
            with self.subTest(words=words):
                report, _ = self.run_fixture('success', words=words, code=1)
                self.assertEqual(report['status'], 'failed')
                self.assertEqual(report['subdomains'], [])
                self.assertTrue(report['errors'])
                self.assertFalse(any(not name.startswith('dnxwc-') for name in report['fixture']['requested']))

    def candidate_names(self, report):
        return {row['sub'] for row in report['subdomain_candidates']}

    def non_probe_names(self, report):
        return [name for name in report['fixture']['requested'] if not name.startswith('dnxwc-')]

    def test_wildcard_scope_skips_generated_dns_and_retains_passive_evidence_separately(self):
        for scenario in ('wildcard', 'rotating-wildcard'):
            with self.subTest(scenario=scenario):
                report, _ = self.run_fixture(scenario)
                self.assertEqual(report['status'], 'complete')
                self.assertEqual(report['errors'], [])
                self.assertEqual(report['subdomains'], [])
                self.assertEqual(self.candidate_names(report), {'observed.example.test'})
                self.assertEqual(self.non_probe_names(report), ['observed.example.test'])
                self.assertEqual(report['fixture']['http_calls'], 0)
                self.assertEqual(report['subdomain_dns']['skipped_candidates'],
                                 {'wildcard': 2, 'probe_failure': 0, 'inconclusive': 0,
                                  'unprobeable': 0, 'scope_limit': 0})
                candidate = report['subdomain_candidates'][0]
                self.assertTrue(candidate['wildcard_match'])
                self.assertEqual(candidate['dns_status'], 'wildcard')
                self.assertEqual(candidate['ips'], ['192.0.2.20'])
                module = self.module_json()
                self.assertEqual(len(module), 1)
                self.assertEqual(module[0]['dns_status'], 'wildcard')
                self.assertTrue(any('wildcard' in warning.lower() for warning in report['warnings']))
                checkpoint = json.loads((self.root / 'example.test_subdomains_checkpoint.json').read_text())
                self.assertEqual(checkpoint['subdomain_counts'], {'resolved': 0, 'candidates': 1, 'total': 1})
                self.assertEqual(report['subdomain_coverage']['status'], 'complete')
                self.assertTrue(report['subdomain_coverage']['complete'])
                self.assertEqual(report['subdomain_coverage']['wildcard_filtered_candidates'], 2)
                self.assertEqual(checkpoint['subdomain_coverage'], report['subdomain_coverage'])
                self.assertEqual(self.module_csv_metadata()['subdomain_coverage'], report['subdomain_coverage'])
                self.assertIn('[dns coverage]', self.last_stdout)
                self.assertIn('[wildcard filtered]', self.last_stdout)
                csv_rows = self.module_csv()
                self.assertEqual(csv_rows[0]['dns_status'], 'wildcard')

    def test_child_wildcard_is_checked_even_when_root_probes_are_negative(self):
        report, _ = self.run_fixture('nested-wildcard', words=('www', 'host.api'))
        self.assertEqual({row['sub'] for row in report['subdomains']}, {'www.example.test'})
        self.assertEqual(self.candidate_names(report), {'observed.api.example.test'})
        self.assertNotIn('host.api.example.test', self.non_probe_names(report))
        self.assertTrue(any(name.startswith('dnxwc-') and name.endswith('.api.example.test')
                            for name in report['fixture']['requested']))
        self.assertEqual(report['fixture']['http_calls'], 1)

    def test_clear_child_scope_is_not_rejected_by_root_wildcard_or_shared_ip(self):
        report, _ = self.run_fixture('root-wildcard-child-clear', words=('www', 'host.api'))
        self.assertEqual({row['sub'] for row in report['subdomains']},
                         {'observed.api.example.test', 'host.api.example.test'})
        self.assertEqual(report['subdomain_candidates'], [])
        self.assertNotIn('www.example.test', self.non_probe_names(report))
        self.assertTrue(all(row['dns_status'] == 'resolved' and not row['wildcard_match']
                            for row in report['subdomains']))
        self.assertEqual(report['fixture']['http_calls'], 2)

    def test_wildcard_probe_failure_that_skips_candidates_is_partial(self):
        report, _ = self.run_fixture('probe-failure', words=('www', 'mail'), code=1)
        self.assertEqual(report['status'], 'partial')
        self.assertEqual(len(report['errors']), 1)
        self.assertIn('Wildcard DNS checks failed', report['errors'][0])
        stats = report['subdomain_dns']
        self.assertEqual(stats['candidate_checks'], 1)
        self.assertEqual(stats['incomplete_checks'], 0)
        self.assertEqual(stats['skipped_candidates'],
                         {'wildcard': 0, 'probe_failure': 2, 'inconclusive': 0,
                          'unprobeable': 0, 'scope_limit': 0})
        self.assertEqual(stats['wildcard_scopes']['total'], 1)
        self.assertEqual(stats['wildcard_scopes']['probe_failure'], 1)
        self.assertEqual(report['subdomains'], [])
        self.assertEqual(len(report['subdomain_candidates']), 1)
        self.assertEqual(report['subdomain_candidates'][0]['dns_status'], 'uncertain')
        module = self.module_report()
        checkpoint = self.final_checkpoint()
        csv_meta = self.module_csv_metadata()
        for exported in (module, checkpoint, csv_meta):
            self.assertEqual(exported['status'], 'partial')
            self.assertEqual(exported['subdomain_dns'], stats)
        self.assertRegex(self.last_stdout,
                         r'\[unchecked skipped\]\s+2 generated candidates in unverified scopes \(probe_failure=2')

    def test_wildcard_probe_failure_without_retained_observations_is_failed(self):
        report, _ = self.run_fixture('probe-failure-empty', words=('www', 'mail'), code=1)
        self.assertEqual(report['status'], 'failed')
        self.assertEqual(report['subdomains'], [])
        self.assertEqual(report['subdomain_candidates'], [])
        self.assertEqual(report['subdomain_dns']['skipped_candidates']['probe_failure'], 2)
        self.assertTrue(report['errors'])
        self.assertEqual(self.module_report()['status'], 'failed')
        self.assertEqual(self.final_checkpoint()['status'], 'failed')
        self.assertEqual(self.module_csv_metadata()['status'], 'failed')

    def test_cancellation_keeps_priority_after_wildcard_probe_failure(self):
        report, _ = self.run_fixture('probe-failure-cancel', words=('www', 'mail', 'late.clear'), code=130)
        self.assertEqual(report['status'], 'cancelled')
        self.assertEqual(report['subdomain_dns']['skipped_candidates']['probe_failure'], 2)
        self.assertEqual(self.module_report()['status'], 'cancelled')
        self.assertEqual(self.final_checkpoint()['status'], 'cancelled')
        self.assertEqual(self.module_csv_metadata()['status'], 'cancelled')

    def test_incomplete_wildcard_probes_never_become_a_clear_scope(self):
        cases = (
            ('probe-failure', 1, 'partial', 'probe_failure', 2),
            ('probe-missing', 1, 'partial', 'probe_failure', 2),
            ('probe-mixed', 0, 'complete', 'inconclusive', 2),
        )
        for scenario, code, status, reason, count in cases:
            with self.subTest(scenario=scenario):
                report, _ = self.run_fixture(scenario, code=code)
                self.assertEqual(report['status'], status)
                self.assertEqual(report['subdomains'], [])
                self.assertEqual(self.candidate_names(report), {'observed.example.test'})
                self.assertEqual(self.non_probe_names(report), ['observed.example.test'])
                row = report['subdomain_candidates'][0]
                self.assertEqual(row['dns_status'], 'uncertain')
                self.assertFalse(row['wildcard_match'])
                self.assertEqual(report['fixture']['http_calls'], 0)
                self.assertTrue(report['warnings'])
                self.assertEqual(report['subdomain_dns']['skipped_candidates'][reason], count)
                if code == 0:
                    self.assertEqual(report['errors'], [])
                else:
                    self.assertTrue(report['errors'])

    def test_temporary_wildcard_failures_recover_without_erasing_successful_families(self):
        for scenario in ('probe-transient', 'probe-partial-transient', 'probe-two-retries'):
            with self.subTest(scenario=scenario):
                report, _ = self.run_fixture(scenario)
                self.assertEqual(report['status'], 'complete')
                self.assertEqual(report['errors'], [])
                self.assertEqual({row['sub'] for row in report['subdomains']},
                                 {'www.example.test', 'mail.example.test', 'observed.example.test'})
                self.assertEqual(report['subdomain_candidates'], [])
                self.assertEqual(report['fixture']['probe_timeouts'],
                                 [500, 1000, 1500] if scenario == 'probe-two-retries' else [500, 1000])
                self.assertLess(report['fixture']['probe_concurrencies'][1], report['fixture']['probe_concurrencies'][0])
                self.assertIn('[wildcard retry]', self.last_stdout)
                self.assertIn('recovered_probes=', self.last_stdout)
                self.assertNotIn('[wildcard retry 1/', self.last_stdout)
                stats = report['subdomain_dns']
                self.assertGreater(stats['wildcard_retries']['recovered_probes'], 0)
                self.assertEqual(stats['skipped_candidates'],
                                 {'wildcard': 0, 'probe_failure': 0, 'inconclusive': 0,
                                  'unprobeable': 0, 'scope_limit': 0})
                self.assertEqual(stats['wildcard_scopes']['clear'], 1)
                self.assertEqual(stats['wildcard_scopes']['probe_failure'], 0)

    def test_wildcard_retry_budget_and_positive_evidence_remain_conservative(self):
        cases = (
            ('probe-no-retry', 1, 'uncertain', 1, 'partial', 'probe_failure', 2),
            ('probe-exhausted', 2, 'uncertain', 1, 'partial', 'probe_failure', 2),
            ('probe-partial-positive', 2, 'uncertain', 0, 'complete', 'inconclusive', 2),
            ('probe-retry-positive', 2, 'wildcard', 0, 'complete', 'wildcard', 2),
        )
        for scenario, attempts, status, code, run_status, skip_key, skip_count in cases:
            with self.subTest(scenario=scenario):
                report, _ = self.run_fixture(scenario, code=code)
                self.assertEqual(report['status'], run_status)
                self.assertEqual(report['subdomains'], [])
                self.assertEqual(self.candidate_names(report), {'observed.example.test'})
                self.assertEqual(report['subdomain_candidates'][0]['dns_status'], status)
                self.assertEqual(len(report['fixture']['probe_timeouts']), attempts)
                self.assertEqual(report['fixture']['http_calls'], 0)
                self.assertEqual(report['subdomain_dns']['skipped_candidates'][skip_key], skip_count)
                coverage_status = report['subdomain_coverage']['status']
                self.assertRegex(self.last_stdout, r'\[dns coverage\]\s+' + coverage_status + r'\s*\n')
                if scenario == 'probe-no-retry':
                    retry_stats = report['subdomain_dns']['wildcard_retries']
                    self.assertEqual(retry_stats['retry_probes'], 0)
                    self.assertEqual(retry_stats['deadline_queries'], 6)
                    self.assertEqual(retry_stats['timeout_queries'], 6)
                    self.assertIn('submitted_queries=0 submitted_queries/s=0.0', self.last_stdout)
                if code == 0:
                    self.assertEqual(report['errors'], [])
                else:
                    self.assertTrue(report['errors'])

    def test_wildcard_batch_deadline_accounts_for_queued_queries_and_remains_bounded(self):
        report, _ = self.run_fixture('probe-deadline', words=('www',))
        fixture = report['fixture']
        self.assertGreater(len(fixture['probe_deadlines']), 2)
        self.assertTrue(all(slots == 16 for slots in fixture['probe_concurrencies']))
        self.assertTrue(all(timeout == 5000 for timeout in fixture['probe_timeouts']))
        self.assertTrue(all(10000 <= deadline <= 30000 for deadline in fixture['probe_deadlines']))
        probes = {host for host in fixture['requested'] if host.startswith('dnxwc-')}
        self.assertEqual(len(probes), 6 + 63 * 3)
        self.assertTrue(report['subdomain_candidates'])  # Untested scopes exceed the independent 64-scope ceiling.

    def test_scope_probe_budget_keeps_unprobed_passive_names_uncertain(self):
        report, _ = self.run_fixture('scope-budget', words=('www',))
        probes = [name for name in report['fixture']['requested'] if name.startswith('dnxwc-')]
        parents = {name.split('.', 1)[1] for name in probes}
        self.assertLessEqual(len(parents), 64)
        self.assertLessEqual(len(probes), 6 + 63 * 3)
        candidates = report['subdomain_candidates']
        self.assertGreaterEqual(len(candidates), 37)
        self.assertTrue(all(row['dns_status'] == 'uncertain' for row in candidates))
        self.assertEqual(len(report['subdomains']) + len(candidates), 101)
        self.assertRegex(self.last_stdout,
                         r'\[unchecked skipped\]\s+\d+ generated candidates in unverified scopes')
        self.assertLessEqual(report['fixture']['http_calls'], 64)

    def test_scope_limit_skip_counters_and_complete_status(self):
        words = ['www'] + [f'host.scope{i}' for i in range(100)]
        report, _ = self.run_fixture('scope-budget', words=words, code=0)
        self.assertEqual(report['status'], 'complete')
        self.assertEqual(report['errors'], [])
        stats = report['subdomain_dns']
        self.assertEqual(stats['skipped_candidates']['scope_limit'], 37)
        self.assertEqual(stats['skipped_candidates']['probe_failure'], 0)
        self.assertEqual(stats['wildcard_scopes']['total'], 64)
        self.assertEqual(stats['wildcard_scopes']['limit'], 64)
        self.assertTrue(stats['wildcard_scopes']['limit_reached'])
        self.assertEqual(self.module_report()['subdomain_dns'], stats)
        self.assertEqual(self.final_checkpoint()['subdomain_dns'], stats)
        self.assertEqual(self.module_csv_metadata()['subdomain_dns'], stats)
        cov = report['subdomain_coverage']
        self.assertEqual(cov['status'], 'partial_unchecked_scopes')
        self.assertFalse(cov['complete'])
        self.assertEqual(cov['unchecked_candidates'], 37)
        self.assertEqual(cov['unchecked_reasons']['scope_limit'], 37)
        self.assertEqual(self.module_report()['subdomain_coverage'], cov)
        self.assertEqual(self.final_checkpoint()['subdomain_coverage'], cov)
        self.assertEqual(self.module_csv_metadata()['subdomain_coverage'], cov)
        self.assertIn('[dns coverage]', self.last_stdout)
        self.assertRegex(self.last_stdout, r'\[dns coverage\]\s+partial_unchecked_scopes')
        self.assertIn('[unchecked skipped] 37 generated candidates', self.last_stdout)
        self.assertIn('[dns checked]', self.last_stdout)
        self.assertIn('[dns incomplete]', self.last_stdout)
        self.assertIn('[unchecked skipped]', self.last_stdout)
        self.assertIn('[wildcard filtered]', self.last_stdout)

    def test_passive_names_are_resolved_before_explicit_wordlist(self):
        report, _ = self.run_fixture('passive-first')
        queried = self.non_probe_names(report)
        self.assertEqual(queried[0], 'observed.example.test')
        self.assertEqual(set(queried), {'observed.example.test', 'www.example.test', 'mail.example.test'})

    def test_passive_only_disables_explicit_wordlist_and_permutations(self):
        report, _ = self.run_fixture('passive-only')
        self.assertEqual(self.non_probe_names(report), ['observed.example.test'])
        self.assertEqual([row['sub'] for row in report['subdomains']], ['observed.example.test'])

    def test_permutation_queries_are_bounded_after_passive_results(self):
        report, _ = self.run_fixture('permutation-budget', words=('www',))
        queried = self.non_probe_names(report)
        self.assertEqual(set(queried[:100]), {f'seed{1000 + index}unit.example.test' for index in range(100)})
        self.assertLessEqual(len(queried), 100 + 1 + 5000)
        self.assertGreater(len(queried), 101)
        mutated_seeds = {f'seed{1000 + index}unit' for index in range(100)
                         if any(f'seed{1000 + index}unit' in name.split('.', 1)[0]
                                for name in queried[101:])}
        self.assertLessEqual(len(mutated_seeds), 64)
        generated = [row for row in report['subdomains'] if 'permutation' in row['discovery_sources']]
        self.assertTrue(generated)

    def test_unicode_and_csv_quotes_survive_module_exports(self):
        report, _ = self.run_fixture('unicode')
        expected = 'café Москва, "quoted"'
        self.assertTrue(all(row['title'] == expected for row in report['subdomains']))
        self.assertTrue(all(row['title'] == expected for row in self.module_json()))
        rows = self.module_csv()
        self.assertEqual(len(rows), 2)
        self.assertTrue(all(row['title'] == expected for row in rows))

    def test_predictable_tmp_symlinks_cannot_modify_their_targets(self):
        victim = self.root / 'keep.txt'
        victim.write_text('keep this content')
        for filename in ('example.test_subdomains.json', 'example.test_subdomains.csv',
                         'example.test_subdomains_checkpoint.json'):
            (self.root / (filename + '.tmp')).symlink_to(victim)
        report, _ = self.run_fixture()
        self.assertEqual(report['status'], 'complete')
        self.assertEqual(victim.read_text(), 'keep this content')
        self.assertEqual(len(self.module_json()), 2)
        self.assertFalse(list(self.root.glob('*.tmp.*')))

    def test_csv_export_failure_is_reflected_in_json_and_checkpoint(self):
        destination = self.root / 'example.test_subdomains.csv'
        destination.mkdir()
        report, _ = self.run_fixture(code=1)
        self.assertEqual(report['status'], 'partial')
        self.assertEqual(self.module_report()['errors'], report['errors'])
        checkpoint = json.loads((self.root / 'example.test_subdomains_checkpoint.json').read_text())
        self.assertEqual(checkpoint['status'], 'partial')
        self.assertEqual(checkpoint['errors'], report['errors'])
        self.assertTrue(destination.is_dir())

    def test_destination_symlink_is_replaced_without_truncating_its_target(self):
        victim = self.root / 'keep.txt'
        victim.write_text('old destination target')
        destination = self.root / 'example.test_subdomains.json'
        destination.symlink_to(victim)
        self.run_fixture()
        self.assertEqual(victim.read_text(), 'old destination target')
        self.assertFalse(destination.is_symlink())
        self.assertEqual(len(self.module_json()), 2)

    def test_final_export_failure_is_reported_and_dns_is_retained(self):
        destination = self.root / 'example.test_subdomains.json'
        destination.mkdir()
        (destination / 'previous').write_text('keep')
        report, _ = self.run_fixture(code=1)
        self.assertEqual(report['status'], 'partial')
        self.assertEqual(len(report['subdomains']), 2)
        self.assertTrue(report['errors'])
        self.assertEqual((destination / 'previous').read_text(), 'keep')
        self.assertFalse(list(self.root.glob('*.tmp.*')))

    def test_atomic_write_failure_preserves_existing_file_and_cleans_temporary(self):
        target = self.root / 'atomic.json'
        target.write_text('previous file')
        report, _ = self.run_fixture('atomic-failure')
        self.assertEqual(report['errors'], [])
        self.assertEqual(target.read_text(), 'previous file')
        self.assertFalse(list(self.root.glob('atomic.json.tmp.*')))

    def test_concurrent_atomic_writers_leave_one_complete_file(self):
        report, _ = self.run_fixture('atomic-concurrent')
        self.assertEqual(report['errors'], [])
        result = json.loads((self.root / 'atomic.json').read_text())
        self.assertIn(result['writer'], range(8))
        self.assertEqual(result['payload'], 'x' * 4096)
        self.assertFalse(list(self.root.glob('atomic.json.tmp.*')))

    def test_stale_checkpoint_is_replaced_at_scan_start(self):
        checkpoint_path = self.root / 'example.test_subdomains_checkpoint.json'
        checkpoint_path.write_text(json.dumps({
            'status': 'complete',
            'checkpoint': {'final': True},
            'subdomains': [{'sub': 'stale.example.test'}],
        }))
        (self.root / 'resolvers.txt').write_text('127.0.0.1\n')
        report, _ = self.run_fixture('checkpoint-stale', words=('www', 'mail'))
        self.assertEqual(report['status'], 'complete')
        self.assertTrue(report['fixture']['observed_stale_replaced'])
        checkpoint = self.final_checkpoint()
        self.assertEqual(checkpoint['status'], 'complete')
        self.assertNotIn('stale.example.test', json.dumps(checkpoint))

    def test_checkpoint_updates_on_skipped_candidates_without_candidate_checks(self):
        words = [f'skip{i}' for i in range(640)] + ['ok.clear']
        report, _ = self.run_fixture('checkpoint-skip-progress', words=words)
        self.assertEqual(report['status'], 'complete')
        self.assertEqual(report['fixture']['observed_skip_checkpoint_wildcard'], 640)
        self.assertEqual([row['sub'] for row in report['subdomains']], ['ok.clear.example.test'])
        checkpoint = self.final_checkpoint()
        checkpoint.pop('checkpoint')
        canonical = {key: value for key, value in report.items() if key != 'fixture'}
        self.assertEqual(checkpoint, canonical)

    def test_late_cancellation_during_cname_service_hints_stops_cleanly(self):
        report, _ = self.run_fixture('cancel-late-hints', words=('www', 'mail'), code=130)
        self.assertEqual(report['status'], 'cancelled')
        self.assertEqual(report['fixture']['takeover_http_calls'], 1)
        self.assertNotIn('CANCELLED; manual verification required', self.last_stdout)
        self.assertNotIn('[run status]', self.last_stdout)
        self.assertRegex(self.last_stdout, r'\[dns coverage\]\s+cancelled')
        expected = {'www.example.test', 'mail.example.test'}
        self.assertEqual({row['sub'] for row in report['subdomains']}, expected)
        self.assertEqual({row['sub'] for row in self.module_report()['subdomains']}, expected)
        checkpoint = self.final_checkpoint()
        self.assertEqual(checkpoint['status'], 'cancelled')
        self.assertEqual({row['sub'] for row in checkpoint['subdomains']}, expected)

    def test_late_cancellation_during_http_enrichment_skips_post_cancel_work(self):
        report, _ = self.run_fixture('cancel-late-enrich', words=('www', 'mail'), code=130)
        self.assertEqual(report['status'], 'cancelled')
        self.assertEqual(report['fixture']['tech_calls'], 0)
        self.assertEqual(report['fixture']['waf_calls'], 0)
        expected = {'www.example.test', 'mail.example.test'}
        self.assertEqual({row['sub'] for row in report['subdomains']}, expected)
        self.assertEqual({row['sub'] for row in self.module_report()['subdomains']}, expected)
        checkpoint = self.final_checkpoint()
        self.assertEqual(checkpoint['status'], 'cancelled')
        self.assertEqual({row['sub'] for row in checkpoint['subdomains']}, expected)

    def test_overlong_wordlist_line_is_skipped_without_blocking_valid_candidates(self):
        report, _ = self.run_fixture(words=('a' * (200 * 1024), 'www', 'mail'), code=0)
        self.assertEqual(report['status'], 'complete')
        self.assertEqual(report['errors'], [])
        self.assertEqual({row['sub'] for row in report['subdomains']},
                         {'www.example.test', 'mail.example.test'})
        self.assertTrue(any('exceeding 4096 bytes' in w for w in report['warnings']),
                        report['warnings'])

    def test_only_overlong_wordlist_line_fails_with_warning_and_error(self):
        report, _ = self.run_fixture(words=('a' * (200 * 1024),), code=1)
        self.assertEqual(report['status'], 'failed')
        self.assertEqual(report['subdomains'], [])
        self.assertTrue(any('exceeding 4096 bytes' in w for w in report['warnings']),
                        report['warnings'])
        self.assertTrue(any('no valid candidates' in e for e in report['errors']),
                        report['errors'])

    def test_direct_call_cannot_publish_after_lock_contention(self):
        files = [self.root / f'example.test_subdomains{suffix}'
                 for suffix in ('.json', '.csv', '_checkpoint.json')]
        for file in files:
            file.write_bytes(b'owner output')
        with (self.root / '.example.test_subdomains.lock').open('w') as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            report, _ = self.run_fixture('success', code=1)
            self.assertIn('already active', report['errors'][0])
            for file in files:
                self.assertEqual(file.read_bytes(), b'owner output')

    def test_direct_module_preserves_wordlist_aliasing_an_automatic_report(self):
        for suffix in ('.json', '.csv', '_checkpoint.json'):
            with self.subTest(suffix=suffix):
                destination = self.root / f'example.test_subdomains{suffix}'
                wordlist = self.root / 'wordlist.txt'
                wordlist.symlink_to(destination)
                try:
                    report, _ = self.run_fixture('wordlist-collision', words=('www',), code=1)
                    self.assertEqual(report['status'], 'failed')
                    self.assertIn('conflicts with input wordlist', report['errors'][0])
                    self.assertEqual(report['fixture']['requested'], [])
                    self.assertEqual(wordlist.read_bytes(), b'www\n')
                finally:
                    wordlist.unlink()
                    destination.unlink()

    def test_direct_module_preserves_resolvers_aliasing_automatic_reports(self):
        for resolver_name in ('resolvers.txt', 'resolvers_trusted.txt'):
            for suffix in ('.json', '.csv', '_checkpoint.json'):
                with self.subTest(resolver=resolver_name, suffix=suffix):
                    destination = self.root / f'example.test_subdomains{suffix}'
                    destination.write_bytes(b'127.0.0.1\n')
                    resolver = self.root / resolver_name
                    resolver.symlink_to(destination)
                    try:
                        report, _ = self.run_fixture('resolver-collision', words=('www',), code=1)
                        self.assertEqual(report['status'], 'failed')
                        self.assertEqual(len(report['errors']), 1)
                        self.assertIn('conflicts with input DNS resolver file', report['errors'][0])
                        self.assertEqual(report['fixture']['requested'], [])
                        self.assertEqual(destination.read_bytes(), b'127.0.0.1\n')
                        for other_suffix in ('.json', '.csv', '_checkpoint.json'):
                            if other_suffix != suffix:
                                self.assertFalse((self.root / f'example.test_subdomains{other_suffix}').exists())
                    finally:
                        resolver.unlink(missing_ok=True)
                        destination.unlink(missing_ok=True)

        dangling_dest = self.root / 'example.test_subdomains_checkpoint.json'
        dangling_resolver = self.root / 'resolvers.txt'
        dangling_resolver.symlink_to(dangling_dest)
        try:
            report, _ = self.run_fixture('resolver-collision', words=('www',), code=1)
            self.assertEqual(report['status'], 'failed')
            self.assertIn('conflicts with input DNS resolver file', report['errors'][0])
            self.assertEqual(report['fixture']['requested'], [])
            self.assertFalse(dangling_dest.exists())
            self.assertFalse((self.root / 'example.test_subdomains.json').exists())
            self.assertFalse((self.root / 'example.test_subdomains.csv').exists())
        finally:
            dangling_resolver.unlink(missing_ok=True)

    def test_empty_resolver_pool_stops_before_discovery(self):
        report, _ = self.run_fixture('empty-resolver-pool', code=1)
        self.assertEqual(report['status'], 'failed')
        self.assertEqual(report['errors'], [report['subdomain_dns']['stop_reason']])
        self.assertIn('No healthy DNS resolvers', report['errors'][0])
        self.assertTrue(report['subdomain_dns']['stopped_early'])
        self.assertEqual(report['subdomain_coverage']['status'], 'stopped_early')
        self.assertFalse(report['subdomain_coverage']['complete'])
        self.assertTrue(report['subdomain_coverage']['stopped_early'])
        self.assertEqual(report['fixture']['requested'], [])
        self.assertNotIn('[dns progress]', self.last_stdout)
        self.assertEqual(self.final_checkpoint()['status'], 'failed')

    def test_unhealthy_custom_resolvers_match_empty_pool_and_preserve_cancellation_priority(self):
        (self.root / 'resolvers.txt').write_text('127.0.0.1\n')
        try:
            custom_report, _ = self.run_fixture('unhealthy-custom-resolvers', code=1)
            self.assertEqual(custom_report['status'], 'failed')
            self.assertTrue(custom_report['subdomain_dns']['stopped_early'])
            self.assertIn('No healthy DNS resolvers available', custom_report['subdomain_dns']['stop_reason'])
            self.assertIn('resolvers.txt', custom_report['subdomain_dns']['stop_reason'])
            self.assertEqual(custom_report['errors'], [custom_report['subdomain_dns']['stop_reason']])
            self.assertEqual(custom_report['subdomain_coverage']['status'], 'stopped_early')
            self.assertFalse(custom_report['subdomain_coverage']['complete'])
            self.assertTrue(custom_report['subdomain_coverage']['stopped_early'])
            self.assertEqual(custom_report['fixture']['requested'], [])
            self.assertEqual(self.module_report()['subdomain_dns'], custom_report['subdomain_dns'])
            self.assertEqual(self.final_checkpoint()['subdomain_dns'], custom_report['subdomain_dns'])

            for cancel_scenario in ('cancel-custom-resolvers', 'cancel-resolver-health'):
                with self.subTest(scenario=cancel_scenario):
                    cancelled, _ = self.run_fixture(cancel_scenario, code=130)
                    self.assertEqual(cancelled['status'], 'cancelled')
                    self.assertEqual(cancelled['errors'], [])
                    self.assertFalse(cancelled['subdomain_dns']['stopped_early'])
                    self.assertEqual(cancelled['subdomain_dns']['stop_reason'], '')
                    self.assertEqual(cancelled['subdomain_coverage']['status'], 'cancelled')
                    self.assertFalse(cancelled['subdomain_coverage']['complete'])
                    self.assertFalse(cancelled['subdomain_coverage']['stopped_early'])
        finally:
            (self.root / 'resolvers.txt').unlink(missing_ok=True)

        cancelled_default, _ = self.run_fixture('cancel-empty-resolver-pool', code=130)
        self.assertEqual(cancelled_default['status'], 'cancelled')
        self.assertEqual(cancelled_default['errors'], [])
        self.assertFalse(cancelled_default['subdomain_dns']['stopped_early'])
        self.assertEqual(cancelled_default['subdomain_coverage']['status'], 'cancelled')

    def test_running_checkpoints_have_monotonic_positive_duration_in_direct_module_call(self):
        (self.root / 'resolvers.txt').write_text('127.0.0.1\n')
        try:
            report, _ = self.run_fixture('checkpoint-duration', words=('www',), code=0)
            durations = report['fixture']['observed_checkpoint_durations']
            self.assertGreaterEqual(len(durations), 3, durations)
            self.assertTrue(all(d >= 0 for d in durations), durations)
            self.assertEqual(durations, sorted(durations), durations)
            self.assertGreaterEqual(durations[-1], 15, durations)
            self.assertGreaterEqual(report['duration_ms'], durations[-1])
            self.assertEqual(self.module_report()['duration_ms'], report['duration_ms'])
            self.assertEqual(self.final_checkpoint()['duration_ms'], report['duration_ms'])
        finally:
            (self.root / 'resolvers.txt').unlink(missing_ok=True)

    def test_address_retention_limit_marks_report_partial(self):
        report, _ = self.run_fixture('address-retention-limit', words=('www',), code=1)
        self.assertEqual(report['status'], 'partial')
        self.assertEqual(len(report['subdomains'][0]['ips']), 16)
        self.assertEqual(report['subdomain_dns']['dropped_addresses'], 4)
        self.assertEqual(self.final_checkpoint()['subdomain_dns'], report['subdomain_dns'])

    def test_unattempted_aaaa_remains_unchecked_after_cancellation(self):
        report, _ = self.run_fixture('cancel-unattempted-aaaa', words=('www',), code=130)
        self.assertEqual(report['status'], 'cancelled')
        self.assertEqual(report['subdomains'][0]['ipv4_status'], 'resolved')
        self.assertEqual(report['subdomains'][0]['ipv6_status'], 'not_checked')
        self.assertEqual(report['subdomains'][0]['ipv6_error'], '')

    def test_cname_service_hints_accuracy(self):
        cases = (
            ('hints-404-plain', 'HTTP_404', 'GitHub Pages', 1),
            ('hints-200-fp', 'LIVE', 'GitHub Pages', 1),
            ('hints-404-fp', 'FINGERPRINT_MATCH', 'AWS S3 Website', 1),
            ('hints-dangling', 'DNS_NO_ADDRESS', 'GitHub Pages', 0),
            ('hints-target-partial', 'FINGERPRINT_MATCH', 'GitHub Pages', 1),
        )
        for scenario, expected_status, expected_service, expected_calls in cases:
            with self.subTest(scenario=scenario):
                report, _ = self.run_fixture(scenario, words=('www',), code=0)
                self.assertEqual(report['status'], 'complete')
                self.assertEqual(len(report['subdomains']), 1)
                row = report['subdomains'][0]
                self.assertFalse(row['takeover_possible'])
                self.assertEqual(row['cname_service'], expected_service)
                self.assertEqual(row['cname_service_status'], expected_status)
                self.assertEqual(report['fixture']['takeover_http_calls'], expected_calls)
                self.assertIn(expected_service, self.last_stdout)
                self.assertIn(expected_status, self.last_stdout)

    def test_direct_module_rejects_two_trailing_dots(self):
        report, _ = self.run_fixture('double-trailing-dot', words=('www',), code=1)
        self.assertEqual(report['status'], 'failed')
        self.assertEqual(report['errors'], ['invalid scan domain'])
        self.assertEqual(report['fixture']['requested'], [])
        self.assertFalse((self.root / 'example.test_subdomains_checkpoint.json').exists())

    def test_unified_deep_and_fast_defaults_with_trailing_dot_domain(self):
        deep_report, _ = self.run_fixture('deep-defaults-retry', words=('www',), code=0)
        self.assertEqual(deep_report['status'], 'complete')
        self.assertEqual(deep_report['target'], 'example.test')
        self.assertEqual(deep_report['subdomain_dns']['concurrency_initial'], 64)
        self.assertEqual(deep_report['fixture']['dns_concurrencies'][0], 64)
        self.assertEqual(deep_report['fixture']['dns_timeouts'], [1500, 3000, 4500])
        self.assertEqual(deep_report['fixture']['probe_timeouts'], [1500])
        self.assertEqual([row['sub'] for row in deep_report['subdomains']], ['www.example.test'])
        self.assertEqual(self.module_report()['target'], 'example.test')
        self.assertEqual(self.final_checkpoint()['target'], 'example.test')
        self.assertFalse(list(self.root.glob('*.test._subdomains*')))

        fast_report, _ = self.run_fixture('fast-defaults', words=('www',), code=0)
        self.assertEqual(fast_report['status'], 'complete')
        self.assertEqual(fast_report['target'], 'example.test')
        self.assertEqual(fast_report['subdomain_dns']['concurrency_initial'], 256)
        self.assertEqual(fast_report['fixture']['dns_concurrencies'], [256])
        self.assertEqual(fast_report['fixture']['dns_timeouts'], [500])
        self.assertEqual(fast_report['fixture']['probe_timeouts'], [500])

    def test_aimd_dns_concurrency_avoids_immediate_jump_on_queue_limit(self):
        words = [f'q{i}' for i in range(2500)]
        report, _ = self.run_fixture('dns-queue-oscillation', words=words, code=0)
        self.assertEqual(report['status'], 'complete')
        stats = report['subdomain_dns']
        self.assertEqual(stats['candidate_checks'], len(words))
        self.assertEqual(stats['incomplete_checks'], 0)
        self.assertLessEqual(stats['concurrency_min'], 32)
        concs = report['fixture']['dns_concurrencies']
        self.assertEqual(concs[0], 128)
        first_at_or_below_32 = next(i for i, value in enumerate(concs) if value <= 32)
        later = concs[first_at_or_below_32:]
        self.assertTrue(all(value <= 40 for value in later), concs)

    def test_http_warnings_are_aggregated_and_summary_statistics_are_clear(self):
        report_404, _ = self.run_fixture('http-404')
        self.assertEqual(report_404['warnings'], [])
        self.assertNotIn('[run status]', self.last_stdout)
        self.assertIn('[http transfers]  complete=2 truncated_headers=0 truncated_body=0 partial_transfer=0 no_response=0',
                      self.last_stdout)

        report_noresp, _ = self.run_fixture('http-tls-cert-only', words=[f'mail{i}' for i in range(70)])
        self.assertEqual(report_noresp['warnings'], [])
        self.assertNotIn('HTTP enrichment for', self.last_stdout)
        self.assertIn('[http transfers]  complete=0 truncated_headers=0 truncated_body=0 partial_transfer=0 no_response=70',
                      self.last_stdout)
        self.assertRegex(self.last_stdout, r'\[web outcomes\][^\n]*No response 70')

        report_hdr_trunc, _ = self.run_fixture('http-headers-incomplete')
        self.assertEqual(len(report_hdr_trunc['warnings']), 1, report_hdr_trunc['warnings'])
        self.assertIn('64 KiB header capture limit on 2 host(s)', report_hdr_trunc['warnings'][0])
        self.assertNotIn('50000-byte', report_hdr_trunc['warnings'][0])
        self.assertIn('[HTTPS headers truncated at local limit]', self.last_stdout)
        self.assertIn('[http transfers]  complete=0 truncated_headers=2 truncated_body=0 partial_transfer=0 no_response=0',
                      self.last_stdout)
        for row in report_hdr_trunc['subdomains']:
            self.assertEqual(row['http_code'], '200')

        report_trunc, _ = self.run_fixture('http-truncated')
        self.assertEqual(len(report_trunc['warnings']), 1)
        self.assertIn('50000-byte body capture limit on 2 host(s)', report_trunc['warnings'][0])
        self.assertNotIn('HTTP enrichment for', report_trunc['warnings'][0])
        self.assertIn('[http transfers]  complete=0 truncated_headers=0 truncated_body=2 partial_transfer=0 no_response=0',
                      self.last_stdout)
        for row in report_trunc['subdomains']:
            self.assertEqual(row['http_code'], '200')

        report_partial_to, _ = self.run_fixture('http-timeout')
        self.assertEqual(len(report_partial_to['warnings']), 1)
        self.assertIn('incomplete transfers after receiving an HTTP status on 2 host(s)', report_partial_to['warnings'][0])
        self.assertIn('[http transfers]  complete=0 truncated_headers=0 truncated_body=0 partial_transfer=2 no_response=0',
                      self.last_stdout)

        report_fallback, _ = self.run_fixture('http-tls-fallback-http200', words=('www',))
        self.assertEqual(report_fallback['warnings'], [])
        self.assertEqual(len(report_fallback['subdomains'][0]['http_observations']), 2)
        self.assertIn('[http transfers]  complete=1 truncated_headers=0 truncated_body=0 partial_transfer=0 no_response=0',
                      self.last_stdout)

        report_doh, _ = self.run_fixture('doh-provider-keep', words=('mail',), code=1)
        self.assertRegex(self.last_stdout, r'\[dns coverage\]\s+incomplete')
        self.assertIn('doh=1 wildcard=0 unverified_scope=0; saved in subdomain_candidates', self.last_stdout)
        self.assertIn('partial=0 no_address=1 A_failed=1 AAAA_failed=1', self.last_stdout)

        report_wc, _ = self.run_fixture('wildcard')
        self.assertIn('doh=0 wildcard=1 unverified_scope=0; saved in subdomain_candidates', self.last_stdout)

        report_pf, _ = self.run_fixture('probe-failure', words=('www', 'mail'), code=1)
        self.assertRegex(self.last_stdout, r'\[dns coverage\]\s+partial_unchecked_scopes')
        self.assertIn('doh=0 wildcard=0 unverified_scope=1; saved in subdomain_candidates', self.last_stdout)


if __name__ == '__main__':
    unittest.main()
