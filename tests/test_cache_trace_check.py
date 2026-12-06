import contextlib
import io
import os
import unittest
from typing import Any, Dict, List, Optional

from cache_trace_check import cli
from cache_trace_check.checks import Analysis, analyze, findings
from cache_trace_check.model import InputError, Trace, load_file, load_trace

HERE = os.path.dirname(os.path.abspath(__file__))
SAMPLES = os.path.join(os.path.dirname(HERE), "samples")
NO_STORE = "no-store"


def make(headers: List[List[str]], hop: Optional[Dict[str, Any]] = None, policy: Optional[Dict[str, Any]] = None,
         date: int = 990, status: int = 200) -> Trace:
    base_policy: Dict[str, Any] = {"initial_age": "conservative", "duplicate_directive": "first",
                                   "window_boundary": "exclusive", "smaxage_vs_stale": "forbid",
                                   "heuristic_fraction": None}
    base_policy.update(policy or {})
    base_hop: Dict[str, Any] = {"name": "h", "shared": True, "target_list": [], "request": {"headers": []},
                                "request_time": 1000, "response_time": 1002, "age_header_in": 30,
                                "events": [{"now": 1100, "error": None, "stated": None}]}
    base_hop.update(hop or {})
    return load_trace({"policy": base_policy, "response": {"status": status, "headers": headers, "date": date},
                       "hops": [base_hop]})


def one(trace: Trace, now: int = 1100, error: Optional[int] = None) -> Analysis:
    hop = trace.hops[0]
    hop.events[0].now = now
    hop.events[0].error = error
    return analyze(trace, hop, hop.events[0])


def messages(trace: Trace) -> List[str]:
    return [f.severity + " " + f.check + " " + f.message for f in findings(trace)]


def run_cli(args: List[str]) -> List[Any]:
    out = io.StringIO()
    err = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = cli.main(args)
    return [code, out.getvalue(), err.getvalue()]


class CacheTraceCheckTests(unittest.TestCase):
    def test_cloudflare_four_header_example(self) -> None:
        headers = [["Cache-Control", "max-age=14400, s-maxage=84000"],
                   ["Cloudflare-CDN-Cache-Control", "max-age=24400"],
                   ["CDN-Cache-Control", "max-age=18000"]]
        cases = [(["Cloudflare-CDN-Cache-Control", "CDN-Cache-Control"], True, 24400, "Cloudflare-CDN-Cache-Control"),
                 (["CDN-Cache-Control"], True, 18000, "CDN-Cache-Control"),
                 ([], True, 84000, "Cache-Control"),
                 ([], False, 14400, "Cache-Control")]
        for target, shared, lifetime, field in cases:
            a = one(make(headers, {"target_list": target, "shared": shared}))
            self.assertEqual((a.lifetime, a.field), (lifetime, field))

    def test_invalid_targeted_field_falls_back(self) -> None:
        for bad in ("Max-Age=60", "max-age=", "max-age=60,", "(max-age=60)", ""):
            trace = make([["Cache-Control", "max-age=300"], ["CDN-Cache-Control", bad]], {"target_list": ["CDN-Cache-Control"]})
            a = one(trace)
            self.assertEqual((a.field, a.lifetime), ("Cache-Control", 300))
        trace = make([["Cache-Control", "max-age=300"], ["A", "max-age=1"], ["B", "max-age=7"]], {"target_list": ["a", "B"]})
        self.assertEqual(one(trace).field.lower(), "a")

    def test_decimal_max_age_warns(self) -> None:
        for bad in ("max-age=60.5", 'max-age="60"'):
            trace = make([["Cache-Control", "max-age=300"], ["CDN-Cache-Control", bad]], {"target_list": ["CDN-Cache-Control"]})
            a = one(trace)
            self.assertEqual((a.field, a.lifetime), ("CDN-Cache-Control", 0))
            self.assertTrue(any(m.startswith("warn freshness-lifetime max-age is invalid") for m in messages(trace)))

    def test_expires_zero_is_expired(self) -> None:
        for expires in ("0", "yesterday", "Sun, 06 Nov 1994 08:49:37 GMT"):
            a = one(make([["Expires", expires]], date=784111777 + 3600))
            self.assertEqual((a.lifetime, a.verdict), (0, "must_validate"))
        a = one(make([["Expires", "Sun, 06 Nov 1994 08:49:37 GMT"]], {"request_time": 784111777, "response_time": 784111777, "age_header_in": 0, "events": [{"now": 784111777, "error": None, "stated": None}]}, date=784111777 - 600), now=784111777)
        self.assertEqual(a.lifetime, 600)

    def test_max_age_beats_expires(self) -> None:
        headers = [["Cache-Control", "max-age=60"], ["Expires", "Sun, 06 Nov 1994 09:49:37 GMT"]]
        self.assertEqual(one(make(headers, date=784111777)).lifetime, 60)
        self.assertEqual(one(make(headers, {"shared": False}, date=784111777)).lifetime, 60)
        both = [["Cache-Control", "max-age=60, s-maxage=90"]]
        self.assertEqual(one(make(both)).lifetime, 90)
        self.assertEqual(one(make(both, {"shared": False})).lifetime, 60)

    def test_age_formula_trace(self) -> None:
        trace = make([["Cache-Control", "max-age=130"]])
        a = one(trace)
        self.assertEqual((a.initial_age, a.current_age, a.verdict), (32, 130, "must_validate"))
        self.assertEqual((a.shortcut_age_only, a.shortcut_apparent), (128, 110))
        trace.hops[0].events[0].stated = {"current_age": 128, "age_out": 110}
        got = messages(trace)
        self.assertIn("info current-age stated current_age 128 equals the Age-header-only shortcut", got)
        self.assertIn("info current-age stated age_out 110 equals the apparent-age-only shortcut", got)
        self.assertEqual(len([m for m in got if m.startswith("error current-age")]), 2)
        self.assertEqual(one(make([["Cache-Control", "max-age=131"]])).verdict, "fresh")

    def test_corrected_policy(self) -> None:
        headers = [["Cache-Control", "max-age=150"]]
        conservative = one(make(headers, date=900))
        corrected = one(make(headers, policy={"initial_age": "corrected"}, date=900))
        self.assertEqual((conservative.initial_age, conservative.current_age, conservative.verdict), (102, 200, "must_validate"))
        self.assertEqual((corrected.initial_age, corrected.current_age, corrected.verdict), (32, 130, "fresh"))

    def test_authorization_shared_needs_public_or_smaxage(self) -> None:
        auth = {"request": {"headers": [["authorization", "x"]]}}
        for value, stored in (("max-age=600", False), ("max-age=600, public", True), ("s-maxage=600", True),
                              ("max-age=600, must-revalidate", True), ("private, max-age=600", False),
                              ("max-age=600, public=foo", False), ('max-age=600, public="false"', False)):
            a = one(make([["Cache-Control", value]], auth))
            self.assertEqual((value, a.stored), (value, stored))
        for targeted, stored in (("max-age=600, public", True), ("max-age=600, public=?0", False),
                                 ('max-age=600, public="foo"', False)):
            a = one(make([["CDN-Cache-Control", targeted]], dict(auth, target_list=["CDN-Cache-Control"])))
            self.assertEqual((targeted, a.stored), (targeted, stored))
        a = one(make([["Cache-Control", "max-age=600"]], dict(auth, shared=False)))
        self.assertTrue(a.stored)
        a = one(make([["Cache-Control", NO_STORE]], dict(auth, shared=False)))
        self.assertEqual((a.stored, a.verdict), (False, "not_reusable"))
        a = one(make([["Cache-Control", 'private="set-cookie", max-age=600']]))
        self.assertEqual((a.stored, a.verdict), (True, "fresh"))

    def test_status_based_storage_eligibility(self) -> None:
        for shared in (True, False):
            trace = make([], {"shared": shared, "events": [{"now": 1100, "error": None, "stated": {"stored": False, "verdict": "not_reusable"}}]}, status=500)
            a = one(trace)
            self.assertEqual((a.stored, a.verdict), (False, "not_reusable"))
            self.assertEqual([m for m in messages(trace) if m.startswith("error ")], [])
        self.assertEqual(one(make([["Cache-Control", "max-age=600"]], status=500)).stored, True)
        self.assertEqual(one(make([["Cache-Control", "public"]], status=500)).stored, True)
        for bad_public in ("public=foo", 'public="false"'):
            bad = one(make([["Cache-Control", bad_public]], status=500))
            self.assertEqual((bad_public, bad.stored, bad.verdict), (bad_public, False, "not_reusable"))
        for targeted, stored in (("public", True), ("public=?0", False), ('public="foo"', False)):
            got = one(make([["CDN-Cache-Control", targeted]], {"target_list": ["CDN-Cache-Control"]}, status=500))
            self.assertEqual((targeted, got.stored), (targeted, stored))
        self.assertEqual(one(make([["Cache-Control", "s-maxage=600"]], {"shared": True}, status=500)).stored, True)
        self.assertEqual(one(make([["Cache-Control", "s-maxage=600"]], {"shared": False}, status=500)).stored, False)
        self.assertEqual(one(make([["Cache-Control", "private"]], {"shared": False}, status=500)).stored, True)
        self.assertEqual(one(make([["Cache-Control", 'private="set-cookie"']], {"shared": True}, status=500)).stored, False)
        self.assertEqual(one(make([["Expires", "Sun, 06 Nov 1994 08:49:37 GMT"]], status=500)).stored, True)
        overridden = make([["Expires", "Sun, 06 Nov 1994 08:49:37 GMT"], ["CDN-Cache-Control", "no-cache"]],
                          {"target_list": ["CDN-Cache-Control"]}, status=500)
        self.assertEqual((one(overridden).stored, one(overridden).verdict), (False, "not_reusable"))
        interim = one(make([["Cache-Control", "public, max-age=600"]], status=103))
        self.assertEqual((interim.stored, interim.verdict), (False, "not_reusable"))

    def test_vary_star_not_reusable(self) -> None:
        a = one(make([["Cache-Control", "max-age=600"], ["Vary", "Accept-Encoding, *"]]))
        self.assertEqual((a.stored, a.verdict), (True, "not_reusable"))
        a = one(make([["Cache-Control", "max-age=600"], ["Vary", "Accept-Encoding"]]))
        self.assertEqual(a.verdict, "fresh")
        a = one(make([["Cache-Control", "max-age=600, no-cache"]]))
        self.assertEqual(a.verdict, "must_validate")
        a = one(make([["Cache-Control", 'max-age=600, no-cache="set-cookie"']]))
        self.assertEqual(a.verdict, "fresh")

    def test_swr_and_sie_windows(self) -> None:
        headers = [["Cache-Control", "max-age=600, stale-while-revalidate=30, stale-if-error=1200"]]
        hop = {"age_header_in": 0, "request_time": 1000, "response_time": 1000}
        expect = [(599, None, "fresh"), (600, None, "stale_while_revalidate"), (629, None, "stale_while_revalidate"),
                  (630, None, "must_validate"), (1799, None, "must_validate"), (1800, None, "must_validate"),
                  (599, 502, "fresh"), (600, 502, "stale_if_error"), (629, 503, "stale_if_error"),
                  (630, 504, "stale_if_error"), (1799, 500, "stale_if_error"), (1800, 502, "must_validate"),
                  (1799, 404, "must_validate")]
        for current, error, verdict in expect:
            a = one(make(headers, hop, date=1000), now=1000 + current, error=error)
            self.assertEqual((current, error, a.current_age, a.verdict), (current, error, current, verdict))
        inclusive = make(headers, hop, {"window_boundary": "inclusive"}, date=1000)
        self.assertEqual(one(inclusive, now=1630).verdict, "stale_while_revalidate")
        self.assertEqual(one(inclusive, now=1631).verdict, "must_validate")
        self.assertEqual(one(inclusive, now=1800, error=502).verdict, "stale_if_error")

    def test_smaxage_forbids_stale_on_shared(self) -> None:
        headers = [["Cache-Control", "max-age=100, s-maxage=100, stale-while-revalidate=60"]]
        hop = {"age_header_in": 0, "request_time": 1000, "response_time": 1000}
        shared = make(headers, hop, date=1000)
        self.assertEqual(one(shared, now=1110).verdict, "must_validate")
        self.assertTrue(any(m.startswith("warn store-and-serve s-maxage and stale-while-revalidate") for m in messages(shared)))
        allowed = make(headers, hop, {"smaxage_vs_stale": "allow"}, date=1000)
        self.assertEqual(one(allowed, now=1110).verdict, "stale_while_revalidate")
        private = make(headers, dict(hop, shared=False), date=1000)
        self.assertEqual(one(private, now=1110).verdict, "stale_while_revalidate")
        for forbid in ("must-revalidate", "proxy-revalidate"):
            both = make([["Cache-Control", "max-age=100, stale-while-revalidate=60, " + forbid]], hop, date=1000)
            self.assertEqual(one(both, now=1110).verdict, "must_validate")

    def test_bad_policy_exit_2(self) -> None:
        for key, value in (("initial_age", "bogus"), ("window_boundary", 1), ("heuristic_fraction", "2")):
            with self.assertRaises(InputError):
                make([], policy={key: value})
        with self.assertRaises(InputError):
            make([], hop={"request_time": 1000.5})
        with self.assertRaises(InputError):
            load_file(os.path.join(SAMPLES, "bad_input.json"))
        code, out, err = run_cli([os.path.join(SAMPLES, "bad_input.json")])
        self.assertEqual((code, out), (2, ""))
        self.assertTrue(err.startswith("error: ") and err.endswith("policy.initial_age must be one of conservative, corrected" + chr(10)))

    def test_cli_clean_sample_exit_0(self) -> None:
        code, out, err = run_cli([os.path.join(SAMPLES, "clean_cloudflare.json"), os.path.join(SAMPLES, "clean_swr.json")])
        self.assertEqual((code, err), (0, ""))
        self.assertTrue(out.endswith("files: 2, errors: 0, warnings: 0" + chr(10)))

    def test_cli_bad_sample_exit_1(self) -> None:
        code, out, err = run_cli([os.path.join(SAMPLES, "bad_trace.json")])
        self.assertEqual((code, err), (1, ""))
        self.assertIn(" target-list error: ", out)
        self.assertIn(" current-age error: ", out)
        self.assertIn(" store-and-serve error: ", out)
        self.assertEqual(run_cli([])[0], 2)


if __name__ == "__main__":
    unittest.main()
