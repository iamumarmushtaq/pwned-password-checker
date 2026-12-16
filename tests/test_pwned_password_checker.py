import hashlib
import io
import json
import os
import tempfile
import unittest
import urllib.error
from contextlib import redirect_stderr, redirect_stdout

import pwned_password_checker as ppc

EX = os.path.join(os.path.dirname(__file__), "..", "examples")
PW = "hunter2-test"  # a test value, built into fake API responses below
H = hashlib.sha1(PW.encode()).hexdigest().upper()


class FakeResponse(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()


class FakeAPI:
    """Stands in for urllib.request.urlopen; no test touches the network."""

    def __init__(self, ranges=None, fail=None):
        self.ranges = ranges or {}
        self.fail = list(fail or [])
        self.calls = []

    def __call__(self, req, timeout=None):
        self.calls.append(req)
        if self.fail:
            raise self.fail.pop(0)
        prefix, _, query = req.full_url.rsplit("/", 1)[1].partition("?")
        rows = self.ranges.get(prefix, {})
        body = "".join(f"{s}:{c}\r\n" for s, c in rows.items())
        body += "0" * (27 if query == "mode=ntlm" else 35) + ":0\r\n"  # a padding row
        return FakeResponse(body.encode())


def api_with(*pairs):
    ranges = {}
    for pw, count in pairs:
        h = hashlib.sha1(pw.encode()).hexdigest().upper()
        ranges.setdefault(h[:5], {})[h[5:]] = count
    return FakeAPI(ranges)


def run(argv, stdin_text=None, prompt=None, opener=None):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = ppc.main(argv, stdin=io.StringIO(stdin_text or ""), prompt=prompt or (lambda _: ""), opener=opener,
                        sleep=lambda _s: None)
    return code, out.getvalue(), err.getvalue()


class HashingTests(unittest.TestCase):
    def test_sha1_matches_known_vector(self):
        self.assertEqual(ppc.sha1_hex("password"), "5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8")

    def test_mask_never_reveals_more_than_first_char(self):
        self.assertEqual(ppc.mask("password"), "p••••••• (8 chars)")
        self.assertEqual(ppc.mask("abc"), "••• (3 chars)")
        self.assertNotIn("assword", ppc.mask("password"))

    def test_parse_range_drops_padding_and_rejects_garbage(self):
        self.assertEqual(ppc.parse_range("A" * 35 + ":3\r\n" + "B" * 35 + ":0\n"), {"A" * 35: 3})
        with self.assertRaises(ppc.LookupFailed):
            ppc.parse_range("<html>error</html>")


class NtlmTests(unittest.TestCase):
    def test_md4_rfc1320_vectors_and_ntlm(self):
        self.assertEqual(ppc._md4(b"").hex(), "31d6cfe0d16ae931b73c59d7e0c089c0")
        self.assertEqual(ppc._md4(b"abc").hex(), "a448017aaf21d8525fc10ae87aa6729d")
        self.assertEqual(ppc._md4(b"1234567890" * 8).hex(), "e33b4ddc9c38f2199c3e7b164fcc0536")
        self.assertEqual(ppc.ntlm_hex("password"), "8846F7EAEE8FB117AD06BDD830B7586C")

    def test_ntlm_mode_uses_ntlm_range_api(self):
        nt = ppc.ntlm_hex(PW)
        api = FakeAPI({nt[:5]: {nt[5:]: 11}})
        code, out, _ = run(["--stdin", "--ntlm", "--json"], stdin_text=PW + "\n", opener=api)
        rep = json.loads(out)
        self.assertTrue(api.calls[0].full_url.endswith(f"/range/{nt[:5]}?mode=ntlm"))
        self.assertEqual((code, rep["hash"], rep["results"][0]["count"]), (1, "ntlm", 11))

    def test_pwdump_lines(self):
        nt = ppc.ntlm_hex(PW)
        with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False) as fh:
            fh.write(f"svc-backup:1105:aad3b435b51404eeaad3b435b51404ee:{nt.lower()}:::\n{nt}:plain-row\n")
        try:
            items = ppc._read_hash_file(fh.name, 32, "NTLM")
            self.assertEqual([v for _, v, _ in items], [nt, nt])
        finally:
            os.unlink(fh.name)


class StrengthTests(unittest.TestCase):
    def test_weak_patterns(self):
        self.assertIn("a very common password with small changes", ppc.strength_issues("P@ssw0rd!"))
        self.assertIn("season or month plus a year", ppc.strength_issues("Summer2024!"))
        self.assertTrue(any("keyboard" in i for i in ppc.strength_issues("myqwertyhouse")))
        self.assertIn("a character repeated 4+ times", ppc.strength_issues("aaaaBBBB1111!!"))
        self.assertEqual(ppc.strength_issues("violet-harbor-lantern-93"), [])

    def test_fail_weak_exit_code(self):
        api = api_with()
        code, out, _ = run(["--stdin", "--strength"], stdin_text="Winter2023\n", opener=api)
        self.assertEqual(code, 0)
        self.assertIn("weak: shorter than 12", out)
        self.assertEqual(run(["--stdin", "--fail-weak"], stdin_text="Winter2023\n", opener=api_with())[0], 1)


class OnlineTests(unittest.TestCase):
    def test_only_prefix_is_sent_with_padding_header(self):
        api = api_with((PW, 42))
        src = ppc.OnlineSource(api)
        rep = ppc.check([("prompt", PW, False)], src)
        self.assertEqual(rep["results"][0]["count"], 42)
        req = api.calls[0]
        self.assertTrue(req.full_url.endswith("/range/" + H[:5]))
        self.assertNotIn(H[5:], req.full_url)
        self.assertNotIn(PW, req.full_url)
        self.assertEqual(req.get_header("Add-padding"), "true")
        self.assertTrue(req.get_header("User-agent").startswith("pwned-password-checker/"))

    def test_no_padding_option(self):
        api = api_with()
        ppc.OnlineSource(api, padding=False).range("ABCDE")
        self.assertIsNone(api.calls[0].get_header("Add-padding"))

    def test_ranges_are_cached(self):
        api = api_with((PW, 1))
        src = ppc.OnlineSource(api)
        ppc.check([("a", PW, False), ("b", PW, False), ("c", PW + "x", False)], src)
        self.assertEqual(len(api.calls), 2 if H[:5] != ppc.sha1_hex(PW + "x")[:5] else 1)

    def test_retries_then_succeeds_on_429(self):
        err = urllib.error.HTTPError(ppc.API + "ABCDE", 429, "Too Many Requests", {"Retry-After": "2"}, None)
        api = api_with()
        api.fail = [err]
        slept = []
        ppc.OnlineSource(api, sleep=slept.append).range("ABCDE")
        self.assertEqual((len(api.calls), slept), (2, [2.0]))

    def test_network_failure_is_exit_2_without_leaking_password(self):
        api = FakeAPI(fail=[urllib.error.URLError("offline")] * 5)
        code, out, err = run(["--stdin"], stdin_text=PW + "\n",
                             opener=api)
        self.assertEqual(code, 2)
        self.assertIn("could not reach", err)
        self.assertNotIn(PW, out + err)

    def test_prefix_validation(self):
        with self.assertRaises(ValueError):
            ppc.OnlineSource(FakeAPI()).range("abc")


class InputTests(unittest.TestCase):
    def test_prompt_is_default_input(self):
        code, out, _ = run([], prompt=lambda _: PW, opener=api_with((PW, 7)))
        self.assertEqual(code, 1)
        self.assertIn("PWNED  seen 7 times", out)
        self.assertNotIn(PW, out)

    def test_empty_prompt_is_usage_error(self):
        self.assertEqual(run([], prompt=lambda _: "")[0], 2)

    def test_stdin_and_min_count(self):
        api = api_with((PW, 3), ("other-pass-1", 0))
        code, out, _ = run(["--stdin", "--min-count", "5", "--json"], stdin_text=f"{PW}\n\nother-pass-1\n", opener=api)
        rep = json.loads(out)
        self.assertEqual((code, rep["checked"], rep["pwned"]), (0, 2, 0))
        self.assertEqual(rep["results"][0]["count"], 3)
        self.assertEqual(rep["results"][1]["where"], "stdin line 3")
        self.assertNotIn(PW, out)
        self.assertNotIn(H, out)  # the full hash is as good as the password for lookups

    def test_sha1_file(self):
        with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False) as fh:
            fh.write(H.lower() + ":svc-account\n")
        try:
            code, out, _ = run(["--sha1-file", fh.name], opener=api_with((PW, 9)))
            self.assertEqual(code, 1)
            self.assertIn(f"sha1 {H[:5]}…", out)
            with open(fh.name, "w") as f2:
                f2.write("not-a-hash\n")
            self.assertEqual(run(["--sha1-file", fh.name])[0], 2)
        finally:
            os.unlink(fh.name)

    def test_input_sources_are_exclusive(self):
        with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            ppc.main(["--stdin", "--file", "x"])


class OfflineTests(unittest.TestCase):
    def test_range_folder(self):
        code, out, _ = run(["--file", os.path.join(EX, "team-passwords.txt"), "--offline",
                            os.path.join(EX, "offline-ranges"), "--json"])
        rep = json.loads(out)
        self.assertEqual((code, rep["checked"], rep["pwned"], rep["mode"]), (1, 5, 4, "offline"))
        self.assertFalse(rep["results"][-1]["pwned"])

    def test_sorted_file_binary_search_matches_folder(self):
        folder = ppc.OfflineSource(os.path.join(EX, "offline-ranges"))
        single = ppc.OfflineSource(os.path.join(EX, "offline-sorted.txt"))
        for name in os.listdir(os.path.join(EX, "offline-ranges")):
            prefix = name[:5]
            self.assertEqual(single.range(prefix), folder.range(prefix), prefix)
        self.assertEqual(single.range("00000"), {})
        self.assertEqual(single.range("FFFFF"), {})

    def test_binary_search_on_generated_file(self):
        import random
        rnd = random.Random(7)
        rows = sorted("".join(rnd.choice("0123456789ABCDEF") for _ in range(40)) for _ in range(3000))
        rows += [H]
        rows.sort()
        with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False, newline="") as fh:
            fh.write("".join(f"{r}:{i + 1}\r\n" for i, r in enumerate(rows)))
        try:
            src = ppc.OfflineSource(fh.name)
            expected = {r[5:]: i + 1 for i, r in enumerate(rows) if r.startswith(H[:5])}
            self.assertEqual(src.range(H[:5]), expected)
            first = rows[0]
            self.assertIn(first[5:], src.range(first[:5]))
            last = rows[-1]
            self.assertIn(last[5:], src.range(last[:5]))
        finally:
            os.unlink(fh.name)

    def test_missing_range_and_bad_offline_path(self):
        with tempfile.TemporaryDirectory() as d:
            code, _, err = run(["--stdin", "--offline", d], stdin_text="x-pass\n")
            self.assertEqual(code, 2)
            self.assertIn("missing", err)
        self.assertEqual(run(["--stdin", "--offline", "/no/such/path"], stdin_text="x\n")[0], 2)
        with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False) as fh:
            fh.write("hello world\n")
        try:
            self.assertEqual(run(["--stdin", "--offline", fh.name], stdin_text="x\n")[0], 2)
        finally:
            os.unlink(fh.name)


if __name__ == "__main__":
    unittest.main()
