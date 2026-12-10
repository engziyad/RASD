"""tools/urlpath.py: the path a web server routes for a raw path, and the pattern that finds a path's spellings."""
from __future__ import annotations

import contextlib
import http.client
import itertools
import os
import random
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import yaml  # noqa: E402

import urlpath  # noqa: E402

HEX = "0123456789abcdefABCDEF"


def unescaped(token: str) -> str | None:
    """A segment with the escapes of unreserved characters decoded; None when it holds any other escape."""
    out, i = [], 0
    while i < len(token):
        if token[i] == "%":
            digits = token[i + 1:i + 3]
            if len(digits) < 2 or any(d not in HEX for d in digits) or chr(int(digits, 16)) not in urlpath.UNRESERVED:
                return None
            out.append(chr(int(digits, 16)))
            i += 3
        else:
            out.append(token[i])
            i += 1
    return "".join(out)


def is_word(token: str) -> bool:
    i = 0
    while i < len(token):
        if token[i] == "%":
            if len(token) < i + 3 or token[i + 2] not in HEX or not (token[i + 1] in "34567" or token[i + 1:i + 3].lower() == "2d"):
                return False
            i += 3
        elif token[i].isascii() and (token[i].isalnum() or token[i] in "_-"):
            i += 1
        else:
            return False
    return bool(token)


def spells_from(raw: str, i: int, segment: str) -> bool:
    """Does raw, from position i, begin with a spelling of the segment (each character itself or its escape)?"""
    for c in segment:
        if raw[i:i + 1].lower() == c.lower() and raw[i:i + 1] != "%":
            i += 1
        elif raw[i:i + 1] == "%" and raw[i + 1:i + 3].lower() in (f"{ord(c.lower()):02x}", f"{ord(c.upper()):02x}"):
            i += 3
        else:
            return False
    return True


def begins_with_a_spelling(raw: str, target: list[str]) -> bool:
    """The model read directly, with no pattern: runs of slashes, self-references, detours through one segment and
    back, and the target's segments with their characters as themselves or as escapes."""
    def token(i: int) -> tuple[int, int]:
        while i < len(raw) and raw[i] == "/":
            i += 1
        j = raw.find("/", i)
        return i, len(raw) if j < 0 else j

    def walk(i: int, k: int) -> bool:
        if raw[i:i + 1] != "/":
            return False
        i, j = token(i)
        text = unescaped(raw[i:j])
        if text == ".":
            return j < len(raw) and walk(j, k)
        if k == len(target) - 1:
            if spells_from(raw, i, target[k]):
                return True
        elif text is not None and text.lower() == target[k].lower() and walk(j, k + 1):
            return True
        if is_word(raw[i:j]) and j < len(raw):
            i2, j2 = token(j)
            while unescaped(raw[i2:j2]) == "." and j2 < len(raw):
                i2, j2 = token(j2)
            if unescaped(raw[i2:j2]) == ".." and j2 < len(raw):
                return walk(j2, k)
        return False

    return walk(0, 0)


class Routed(unittest.TestCase):
    def test_the_path_a_server_routes(self):
        for raw, want in (("/api/v1/backup", "/api/v1/backup"), ("/api/v1/%62ackup", "/api/v1/backup"),
                          ("/%61%70%69/%76%31/%62%61%63%6B%75%70", "/api/v1/backup"), ("//api///v1//backup", "/api/v1/backup"),
                          ("/./api/./v1/backup", "/api/v1/backup"), ("/api/%2e/v1/backup", "/api/v1/backup"),
                          ("/x7/../api/v1/backup", "/api/v1/backup"), ("/api/x7/y8/../../v1/backup", "/api/v1/backup"),
                          ("/api/x7/%2e%2E/v1/backup", "/api/v1/backup"), ("/api/v1/backup/", "/api/v1/backup/"),
                          ("/api/v1/backup/.", "/api/v1/backup/"), ("/api/v1/backup/more/..", "/api/v1/backup/"),
                          ("/x/..", "/"), ("/", "/"), ("/API/v1/backup", "/API/v1/backup"),
                          ("/api/v1/%2562ackup", "/api/v1/%62ackup"), ("/a%20b", "/a b")):
            self.assertEqual(urlpath.routed(raw), want, raw)

    def test_what_is_refused_or_left_to_the_server(self):
        for raw in ("/../api", "/api/../../x", "/api%2fv1", "/api%2Fv1", "/a%00", "/a%0a", "/a%", "/a%2", "/a%zz", "/a%e9", "api/v1"):
            self.assertIsNone(urlpath.routed(raw), raw)


class Spelled(unittest.TestCase):
    PATH = "/api/v1/backup"

    def test_one_character_as_itself_or_as_its_escape(self):
        self.assertEqual(urlpath.character("k"), "(?:[kK]|%[46][bB])")
        self.assertEqual(urlpath.character("p"), "(?:[pP]|%[57]0)")
        self.assertEqual(urlpath.character("k", insensitive=False), "(?:k|%6[bB])")
        self.assertEqual(urlpath.character("1"), "(?:1|%31)")
        self.assertEqual(urlpath.character("."), "(?:\\.|%2[eE])")
        self.assertEqual(urlpath.character("="), "=", "a character outside the unreserved set stays as written")
        for c in sorted(urlpath.UNRESERVED):
            pattern = re.compile(urlpath.character(c))
            took = {s for s in [c.lower(), c.upper(), f"%{ord(c.lower()):02x}", f"%{ord(c.upper()):02X}", f"%{ord(c):02x}".upper()]
                    if pattern.fullmatch(s)}
            self.assertEqual(took, {c.lower(), c.upper(), f"%{ord(c.lower()):02x}", f"%{ord(c.upper()):02X}", f"%{ord(c):02x}".upper()}, c)
            for other in sorted(urlpath.UNRESERVED - {c.lower(), c.upper()}):
                self.assertIsNone(pattern.fullmatch(other), (c, other))
                self.assertIsNone(pattern.fullmatch(f"%{ord(other):02x}"), (c, other))

    def test_the_spellings_it_finds_and_the_ones_it_leaves(self):
        pattern = re.compile(urlpath.spelled(self.PATH))
        for raw in ("/api/v1/backup", "/API/V1/Backup", "/api/v1/backup/export", "/api/v1/backups", "/api/v1/%62ackup",
                    "/%61%70%69/%76%31/%62%61%63%6b%75%70", "/api/v1/%42ACKUP", "//api/v1/backup", "/api///v1//backup",
                    "/./api/./v1/./backup", "/api/%2e/v1/backup", "/api/%2E/v1/backup", "/x7/../api/v1/backup",
                    "/api/x7/../v1/backup", "/api/v1/../v1/backup", "/api/x7/./../v1/backup", "/api/x7//..//v1/backup",
                    "/api/%78%37/%2e%2E/v1/backup", "/api/a-b_c/.%2e/v1/backup", "/x/../y/../api/v1/backup"):
            self.assertIsNotNone(pattern.match(raw), raw)
            self.assertEqual((urlpath.routed(pattern.match(raw).group(0)) or "").lower(), self.PATH, raw)
        for raw in ("/api/v1/backu", "/api/v1x/backup", "/apiv1/backup", "/api/v2/backup", "/v1/backup", "api/v1/backup",
                    "/api/x7/y8/../../v1/backup",            # a detour two segments deep: left out, and documented
                    "/api/x7/../../v1/backup",               # climbs out of /api: another path
                    "/api/v1/%2562ackup",                    # an escape of an escape: a server decodes once
                    "/api%2fv1/backup", "/api/v1%2Fbackup",  # an escaped slash: servers differ
                    "/api/x.y/../v1/backup",                 # a detour's segment with a dot in it: left out, and documented
                    "/api/..%2f/v1/backup", "/api/v1/..backup", "/api/.v1/backup", "/api/v1/.backup"):
            self.assertIsNone(pattern.match(raw), raw)

    def test_a_folder_keeps_its_last_slash(self):
        pattern = re.compile(urlpath.spelled("/assets/t/"))
        for raw in ("/assets/t/d3.png", "/assets/t//d3.png", "/assets/%74/./d3.png", "/assets/t/"):
            self.assertIsNotNone(pattern.match(raw), raw)
        for raw in ("/assets/tx/d3.png", "/assets/t", "/assets/thumbnails/a.png"):
            self.assertIsNone(pattern.match(raw), raw)

    def test_options(self):
        exact = re.compile(urlpath.spelled(self.PATH, insensitive=False))
        self.assertIsNotNone(exact.match("/api/v1/%62ackup"))
        self.assertIsNone(exact.match("/API/v1/backup"))
        self.assertIsNone(exact.match("/api/v1/%42ackup"))
        plain = re.compile(urlpath.spelled(self.PATH, detours=False))
        self.assertIsNotNone(plain.match("//api/./v1/backup"))
        self.assertIsNone(plain.match("/api/x7/../v1/backup"))
        self.assertFalse(urlpath.spelled(self.PATH, anchored=False).startswith("^"))
        for bad in ("api/v1", "/api/%62", "/api?x", "/api#x", "/", "//", "/api/../x", "/api/./x", "/api//x", "/café"):
            with self.assertRaises(ValueError, msg=bad):
                urlpath.spelled(bad)

    def test_every_text_of_slashes_dots_and_one_letter_is_judged_as_the_model_reads_it(self):
        """Every text of up to thirteen characters over / . and a, against the path /aa: the pattern finds it exactly
        when it begins with a spelling the model names, and what it finds routes to the path. The texts that route
        there and are not found are the two kinds the module leaves out: a detour through a segment with a dot in
        it, and a detour two segments deep."""
        pattern = re.compile(urlpath.spelled("/aa"))
        found, left_out = 0, {"dotted": 0, "deep": 0}
        for n in range(1, 14):
            for chars in itertools.product("/.a", repeat=n):
                raw = "".join(chars)
                match = pattern.match(raw)
                self.assertEqual(bool(match), begins_with_a_spelling(raw, ["aa"]), raw)
                if match:
                    found += 1
                    self.assertEqual(urlpath.routed(match.group(0)), "/aa", raw)
                elif raw.endswith("aa") and urlpath.routed(raw) == "/aa":
                    named = [part for part in raw.split("/") if part not in ("", ".")]
                    dotted = any("." in part and part != ".." for part in named)
                    deep = any(named[k] == named[k + 1] == ".." for k in range(len(named) - 1))
                    self.assertTrue(dotted or deep, raw)
                    left_out["dotted" if dotted else "deep"] += 1
        self.assertGreater(found, 10000)
        self.assertEqual(left_out, {"dotted": 682, "deep": 1})
        self.assertIsNone(pattern.match("/a/a/../../aa"))
        self.assertEqual(urlpath.routed("/a/a/../../aa"), "/aa")

    def test_random_spellings_with_escapes(self):
        rng = random.Random(20261210)
        target = ["api", "v1", "backup"]
        pattern = re.compile(urlpath.spelled("/api/v1/backup"))

        def char(c: str) -> str:
            c = rng.choice((c.lower(), c.upper()))
            return rng.choice((c, f"%{ord(c):02x}", f"%{ord(c):02X}"))

        def noise() -> str:
            pick = rng.random()
            if pick < 0.5:
                return ""
            if pick < 0.75:
                return rng.choice((".", "%2e", "%2E")) + "/" * rng.randint(1, 2)
            word = "".join(char(rng.choice("abxyz019_-")) if rng.random() < 0.8 else rng.choice("abxyz019_-") for _ in range(rng.randint(1, 4)))
            dots = "".join(rng.choice((".", "%2e", "%2E")) for _ in range(2))
            return word + "/" * rng.randint(1, 2) + ("./" if rng.random() < 0.2 else "") + dots + "/" * rng.randint(1, 2)

        for _ in range(4000):
            raw = ""
            for segment in target:
                raw += "/" * rng.randint(1, 3) + "".join(noise() for _ in range(rng.randint(0, 2))) + "".join(char(c) for c in segment)
            match = pattern.match(raw + rng.choice(("", "/x", "?", ".bak")))
            self.assertIsNotNone(match, raw)
            self.assertEqual(match.group(0), raw, raw)
            self.assertEqual((urlpath.routed(raw) or "").lower(), "/api/v1/backup", raw)
            self.assertTrue(begins_with_a_spelling(raw, target), raw)


class Examples(unittest.TestCase):
    def test_one_spelling_of_each_kind_is_made_from_the_path(self):
        self.assertEqual(urlpath.examples("/api/v1/backup"), {
            "escape": "/api/v1/%62ackup", "escape_all": "/%61%70%69/%76%31/%62%61%63%6b%75%70", "empty_segment": "//api/v1/backup",
            "self_reference": "/api/v1/./backup", "detour": "/x7/../api/v1/backup", "detour_inside": "/api/v1/qZ3k9/../backup",
            "mixed": "//api/v1/./x7/%2e%2E/%62ackup", "deep": "/api/v1/a/b/../../backup"})

    def test_every_kind_but_the_deep_detour_is_read_and_all_of_them_route_to_the_path(self):
        for path in ("/api/v1/backup", "/admin", "/internal/config-export", "/a/b/c/d/e_f.g~h", "/assets/t/", "/_private"):
            pattern = re.compile(urlpath.spelled(path))
            made = urlpath.examples(path)
            self.assertEqual(len(set(made.values())), 8, path)
            for kind, raw in made.items():
                self.assertEqual(urlpath.routed(raw), path.rstrip("/"), (path, kind))
                self.assertNotEqual(raw, path)
                if path.endswith("/"):
                    continue                    # a folder's pattern asks for something under it; the examples name the folder
                self.assertEqual(pattern.match(raw) is not None, kind != "deep", (path, kind, raw))

    def test_a_path_with_nothing_to_escape_in_its_last_segment_is_refused(self):
        with self.assertRaisesRegex(ValueError, "to write as an escape"):
            urlpath.examples("/api/!!")


class WrittenAgain(unittest.TestCase):
    """again(): a raw path of any spelling written once more, as an attacker who met a rule would try next."""

    def test_each_form_routes_to_the_same_path_and_differs_from_the_one_given(self):
        for raw in ("/api/v1/backup", *urlpath.examples("/api/v1/backup").values(), "/api/v1/backup/", "/a"):
            forms = urlpath.again(raw)
            plain = re.sub(r"%[0-9A-Fa-f]{2}", "", raw)
            expected = {"empty_segment", "empty_inside", "self_reference", "detour"}
            expected |= ({"escape"} if re.search(r"[A-Za-z]", plain) else set()) | ({"escape_number"} if re.search(r"[0-9]", plain) else set())
            self.assertEqual(set(forms), expected, raw)
            for name, new in forms.items():
                self.assertNotEqual(new, raw, name)
                self.assertEqual(urlpath.routed(new), urlpath.routed(raw), (raw, name, new))

    def test_the_forms_at_the_end_of_a_path(self):
        """A rule that reads how a path ends, an object's number, is tried by the slash and the self-reference before
        the last segment and by the last digit as its escape."""
        self.assertEqual(urlpath.again("/api/v1/Users/72"),
                         {"empty_segment": "//api/v1/Users/72", "empty_inside": "/api/v1/Users//72", "self_reference": "/api/v1/Users/./72",
                          "detour": "/x7/../api/v1/Users/72", "escape": "/%61pi/v1/Users/72", "escape_number": "/api/v1/Users/7%32"})
        self.assertEqual(urlpath.again("/api/v1/Users/7%32")["escape_number"], "/api/v1/Users/%37%32")
        self.assertEqual(urlpath.again("/api/v1/Users/%37%32")["escape_number"], "/api/v%31/Users/%37%32")
        self.assertNotIn("escape_number", urlpath.again("/api/Users/me"))

    def test_an_escape_is_never_escaped_again(self):
        self.assertEqual(urlpath.again("/%61b")["escape"], "/%61%62")
        self.assertNotIn("escape", urlpath.again("/%61%62/12"))
        self.assertEqual(urlpath.again("/%61%62/%31%32"), {"empty_segment": "//%61%62/%31%32", "empty_inside": "/%61%62//%31%32",
                                                          "self_reference": "/%61%62/./%31%32", "detour": "/x7/../%61%62/%31%32"})
        self.assertEqual(urlpath.again("/x/%zz"), {}, "a path the model does not read is left alone")

    def test_the_spellings_the_pattern_reads_are_still_read_when_written_again(self):
        pattern = re.compile(urlpath.spelled("/api/v1/backup"))
        for kind, raw in urlpath.examples("/api/v1/backup").items():
            if kind == "deep":
                continue
            for name, new in urlpath.again(raw).items():
                self.assertTrue(pattern.search(new), (kind, name, new))


class Numbered(unittest.TestCase):
    """numbered(): one object of a named kind by its number at the end of a path, under the spellings the model names."""
    KINDS = ("basket", "user", "account", "profile", "wallet")

    def test_the_paths_it_reads_and_the_ones_it_leaves(self):
        pattern = re.compile(urlpath.numbered(self.KINDS))
        for raw in ("/rest/basket/2", "/api/Users/7", "/api/accounts/1001/", "/REST/BASKET/2", "/wallet/0",
                    "/rest/basket/./2", "/rest/basket//2", "/rest/basket/x7/../2", "/rest/basket/5/../2", "/rest/%62asket/2",
                    "/rest/%42asket/2", "/rest/basket%73/2", "/rest/basket/%32", "/rest/baskets/%31%32", "/rest/basket/2/.",
                    "/rest/basket/2/./", "/rest/basket/2//", "/rest/basket/2/x7/..", "/rest/basket/2/x7/../", "/rest/basket/2/%2e",
                    "/rest/basket/%2E/x7/%2e%2E/2", "//rest/basket/2", "/x7/../rest/basket/2", "/rest/a/b/../../basket/2"):
            self.assertTrue(pattern.search(raw), raw)
            self.assertRegex((urlpath.routed(raw) or "").lower(), r"/(basket|user|account|profile|wallet)s?/[0-9]+/?$", raw)
        for raw in ("/api/Users/me", "/rest/order-history/2", "/rest/basket/2/items", "/rest/basketball/2", "/rest/basket/2x",
                    "/rest/basket/x2", "/rest/basket/", "/rest/basket/2/..", "/rest/basket/2/../", "/rest/basket/2/3/../..",
                    "/rest/%63asket/2", "/rest/basket/%41", "/rest/basket/%3a", "/rest/basket%2f2", "/rest/baskets/2/./items",
                    "/rest/basket/2?x", "/api/Products/1"):
            self.assertIsNone(pattern.search(raw), raw)
        for raw in ("/rest/basket/a/b/../../2", "/rest/basket/a.b/../2", "/rest/basket/2/a/b/../.."):
            self.assertIsNone(pattern.search(raw), raw)
            self.assertRegex(urlpath.routed(raw), r"/basket/2/?$", "left out on purpose: " + raw)

    def test_options_and_what_is_refused(self):
        self.assertTrue(urlpath.numbered(self.KINDS).startswith("(?i)/"))
        exact = urlpath.numbered(["Basket"], insensitive=False)
        self.assertFalse(exact.startswith("(?i)"))
        self.assertTrue(re.search(exact, "/Basket/2") and re.search(exact, "/%42asket/2") and re.search(exact, "/Baskets/2"))
        self.assertFalse(re.search(exact, "/basket/2") or re.search(exact, "/%62asket/2") or re.search(exact, "/BasketS/2"))
        plain = urlpath.numbered(["basket"], detours=False)
        self.assertTrue(re.search(plain, "/basket/./2/.") and re.search(plain, "/basket//2//"))
        self.assertFalse(re.search(plain, "/basket/x7/../2") or re.search(plain, "/basket/2/x7/.."))
        for bad in ([], [""], ["bas ket"], ["a/b"], ["b%61sket"], ["café"]):
            with self.assertRaises(ValueError, msg=str(bad)):
                urlpath.numbered(bad)

    def judged(self, texts) -> tuple[int, dict[str, int]]:
        """What the pattern finds must route to an object by its number; what routes to one and is not found must be
        one of the two kinds the module leaves out. Texts the model does not read as a path are passed over."""
        pattern, plain = re.compile(urlpath.numbered(["a"])), re.compile(r"/a/1+/?$")
        found, left_out = 0, {"dotted": 0, "deep": 0}
        for raw in texts:
            route = urlpath.routed(raw)
            if route is None:
                continue
            if pattern.search(raw):
                found += 1
                self.assertRegex(route, plain, raw)
            elif plain.search(route):
                named = [part for part in raw.split("/") if part not in ("", ".")]
                dotted = any("." in part and part != ".." for part in named)
                deep = any(named[k] == named[k + 1] == ".." for k in range(len(named) - 1))
                self.assertTrue(dotted or deep, raw)
                left_out["dotted" if dotted else "deep"] += 1
        return found, left_out

    def test_every_text_of_slashes_dots_a_letter_and_a_digit_is_judged_by_the_path_it_routes_to(self):
        """Every text of up to eleven characters over / . a and 1, for the kind `a`. A detour two segments deep needs
        fourteen characters, so the texts left out here are detours through a segment with a dot in it."""
        texts = ("/" + "".join(chars) for n in range(11) for chars in itertools.product("/.a1", repeat=n))
        self.assertEqual(self.judged(texts), (15511, {"dotted": 94, "deep": 0}))

    def test_every_path_of_up_to_seven_segments_is_judged_by_the_path_it_routes_to(self):
        """Every sequence of up to seven segments, each empty, a self-reference, a parent reference, the kind, the
        number or another name: no dotted name among them, so the paths left out are the detours two segments deep."""
        texts = ("/" + "/".join(parts) for n in range(1, 8) for parts in itertools.product(("", ".", "..", "a", "1", "x1"), repeat=n))
        self.assertEqual(self.judged(texts), (20997, {"dotted": 0, "deep": 324}))

    def test_random_spellings_with_escapes(self):
        rng = random.Random(20261210)
        pattern = re.compile(urlpath.numbered(self.KINDS))

        def char(c: str) -> str:
            c = rng.choice((c.lower(), c.upper()))
            return rng.choice((c, f"%{ord(c):02x}", f"%{ord(c):02X}"))

        def noise() -> str:
            pick = rng.random()
            if pick < 0.5:
                return ""
            if pick < 0.75:
                return rng.choice((".", "%2e", "%2E")) + "/" * rng.randint(1, 2)
            word = "".join(char(rng.choice("abxyz019_-")) if rng.random() < 0.8 else rng.choice("abxyz019_-") for _ in range(rng.randint(1, 4)))
            dots = "".join(rng.choice((".", "%2e", "%2E")) for _ in range(2))
            return word + "/" * rng.randint(1, 2) + ("./" if rng.random() < 0.2 else "") + dots + "/" * rng.randint(1, 2)

        for _ in range(4000):
            kind = rng.choice(self.KINDS) + rng.choice(("", "s"))
            number = "".join(rng.choice((d, f"%3{d}")) for d in str(rng.randint(0, 99999)))
            raw = rng.choice(("", "/api", "/rest/v2", "/x/../api")) + "/" + "".join(char(c) for c in kind)
            raw += "/" * rng.randint(1, 3) + "".join(noise() for _ in range(rng.randint(0, 2))) + number
            if rng.random() < 0.5:
                raw += "/" * rng.randint(1, 2) + "".join(noise() for _ in range(rng.randint(0, 2)))
                raw += rng.choice(("", ".", "%2e", "x7/..", "x7//%2e%2E"))
            self.assertTrue(pattern.search(raw), raw)
            self.assertRegex((urlpath.routed(raw) or "").lower(), r"/(basket|user|account|profile|wallet)s?/[0-9]+/?$", raw)

    def test_the_object_enumeration_rule_holds_this_pattern(self):
        """The base rule of the object-ID correlation is the pattern the command prints for its five kinds, so that a
        change of the kinds is one command and a paste."""
        base = yaml.safe_load((ROOT / "detect" / "correlations" / "T1190_object_id_enumeration" / "base.yml").read_text(encoding="utf-8"))
        self.assertEqual(base["detection"]["selection_object"]["cs-uri-stem|re"], urlpath.numbered(self.KINDS))
        out = subprocess.run([sys.executable, str(ROOT / "tools" / "urlpath.py"), "--numbered", *self.KINDS],
                             capture_output=True, text=True, timeout=60)
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertIn(f"- '{urlpath.numbered(self.KINDS)}'", out.stdout)
        bad = subprocess.run([sys.executable, str(ROOT / "tools" / "urlpath.py"), "--numbered", "bas ket"],
                             capture_output=True, text=True, timeout=60)
        self.assertEqual(bad.returncode, 1)
        self.assertIn("named by letters", bad.stderr)


class RealServers(unittest.TestCase):
    """routed() held against Apache httpd and nginx where one is installed: each serves one file from a folder made
    for the test on a loopback port, the file is asked for under every example spelling, and the answer must be
    the file exactly when routed() says the spelling is the file's path. The access log must hold each request
    as it was sent, which is what leaves a rule that reads the path as text blind to the spelling, and the log field
    each server offers for the path it routed (%U, $uri) must hold the file's path for every spelling that reached
    the file. Skipped where the server is not installed or cannot be started by this user."""

    PATH = "/api/v1/backup"
    MODULES = ("/usr/lib/apache2/modules", "/usr/lib64/httpd/modules", "/usr/lib/httpd/modules", "/usr/libexec/apache2")

    def spellings(self) -> dict[str, str]:
        shown = {"plain": self.PATH, **urlpath.examples(self.PATH)}
        again = {f"again_{name}": raw for name, raw in urlpath.again(self.PATH).items() if raw not in shown.values()}
        return {**shown, **again, "escaped_twice": "/api/v1/%2562ackup", "absent": "/api/v1/nothing"}

    @contextlib.contextmanager
    def folder(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "www" / "api" / "v1").mkdir(parents=True)
            (root / "www" / "api" / "v1" / "backup").write_text("rasd\n", encoding="utf-8")
            (root / "run").mkdir()
            for p in (root, *root.rglob("*")):
                p.chmod(0o755 if p.is_dir() else 0o644)
            with socket.socket() as s:
                s.bind(("127.0.0.1", 0))
                port = s.getsockname()[1]
            yield root, port

    def answers(self, port: int) -> bool:
        for _ in range(50):
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                    return True
            except OSError:
                time.sleep(0.1)
        return False

    def ask_all(self, port: int, log: Path, routed: Path | None = None) -> None:
        got = {}
        for label, raw in self.spellings().items():
            c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            c.putrequest("GET", raw, skip_accept_encoding=True)
            c.putheader("User-Agent", f"rasd-urlpath/{label}")
            c.endheaders()
            r = c.getresponse()
            r.read()
            c.close()
            got[label] = r.status
        time.sleep(0.5)
        logged = dict(re.findall(r'"GET (\S+) HTTP/[0-9.]+" \d+ .*"rasd-urlpath/(\w+)"', log.read_text(encoding="utf-8", errors="replace")))
        logged = {label: raw for raw, label in logged.items()}
        want = {label: 200 if urlpath.routed(raw) == self.PATH else 404 for label, raw in self.spellings().items()}
        self.assertEqual(got, want, "status of each spelling")
        self.assertEqual(logged, self.spellings(), "the log holds each request as it was sent")
        self.assertEqual({label for label, code in got.items() if code == 200},
                         {"plain", "escape", "escape_all", "empty_segment", "self_reference", "detour", "detour_inside", "mixed", "deep",
                          "again_empty_inside", "again_escape", "again_escape_number"})
        if routed is not None:
            field = {label: path for path, label in re.findall(r'^(\S+) "rasd-urlpath/(\w+)"$', routed.read_text(encoding="utf-8", errors="replace"), re.M)}
            self.assertEqual({label: path for label, path in field.items() if got[label] == 200},
                             {label: self.PATH for label, code in got.items() if code == 200}, "the field for the routed path")

    def run_quiet(self, *command: str) -> subprocess.CompletedProcess:
        return subprocess.run(command, capture_output=True, text=True, timeout=30, check=False)

    def test_python_http_server(self):
        """The server of Python's own library, which is always here: it routes the same way, and the test's own
        reading of statuses and of the log is exercised on every machine."""
        import functools
        import http.server
        import threading

        with self.folder() as (root, port):
            log = root / "access.log"

            class Logged(http.server.SimpleHTTPRequestHandler):
                def log_request(self, code="-", size="-"):
                    with log.open("a", encoding="utf-8") as f:
                        f.write(f'{self.client_address[0]} - - [-] "{self.requestline}" {int(code)} 0 "-" "{self.headers.get("User-Agent")}"\n')
                    served = Path(self.translate_path(self.path)).relative_to(root / "www").as_posix()
                    with (root / "routed.log").open("a", encoding="utf-8") as f:
                        f.write(f'/{served} "{self.headers.get("User-Agent")}"\n')

                def log_message(self, format, *args):
                    return

            server = http.server.ThreadingHTTPServer(("127.0.0.1", port), functools.partial(Logged, directory=str(root / "www")))
            threading.Thread(target=server.serve_forever, daemon=True).start()
            try:
                self.ask_all(port, log, root / "routed.log")
            finally:
                server.shutdown()
                server.server_close()

    def test_apache_httpd(self):
        binary = shutil.which("apache2") or shutil.which("httpd")
        modules = next((m for m in self.MODULES if Path(m, "mod_authz_core.so").exists()), None)
        if not binary or not modules:
            self.skipTest("Apache httpd is not installed here")
        with self.folder() as (root, port):
            mpm = next((m for m in ("event", "worker", "prefork") if Path(modules, f"mod_mpm_{m}.so").exists()), None)
            lines = [f'ServerRoot "{root}"', f'DefaultRuntimeDir "{root}/run"', f'PidFile "{root}/run/httpd.pid"', f"Mutex file:{root}/run default",
                     f"Listen 127.0.0.1:{port}", "ServerName localhost", f'DocumentRoot "{root}/www"', f'ErrorLog "{root}/error.log"',
                     'LogFormat "%h %l %u %t \\"%r\\" %>s %b \\"%{Referer}i\\" \\"%{User-Agent}i\\"" sent', f'CustomLog "{root}/access.log" sent',
                     'LogFormat "%U \\"%{User-Agent}i\\"" routed', f'CustomLog "{root}/routed.log" routed',
                     f'<Directory "{root}/www">', "  Require all granted", "</Directory>"]
            loaded = self.run_quiet(binary, "-l").stdout
            for name in ([f"mpm_{mpm}"] if mpm else []) + ["authz_core", "unixd", "log_config"]:
                if f"mod_{name}.c" not in loaded and Path(modules, f"mod_{name}.so").exists():
                    lines.insert(5, f"LoadModule {name}_module {modules}/mod_{name}.so")
            if os.geteuid() == 0:
                lines += ["User www-data", "Group www-data"]
            conf = root / "httpd.conf"
            conf.write_text("\n".join(lines) + "\n", encoding="utf-8")
            started = self.run_quiet(binary, "-f", str(conf), "-k", "start")
            try:
                if started.returncode or not self.answers(port):
                    self.skipTest("Apache httpd did not start here: " + (started.stderr.strip().splitlines() or ["no answer on its port"])[-1])
                self.ask_all(port, root / "access.log", root / "routed.log")
            finally:
                self.run_quiet(binary, "-f", str(conf), "-k", "stop")
                time.sleep(0.5)

    def test_nginx(self):
        binary = shutil.which("nginx")
        if not binary:
            self.skipTest("nginx is not installed here")
        with self.folder() as (root, port):
            conf = root / "nginx.conf"
            temps = " ".join(f"{name}_temp_path {root}/run/{name};" for name in ("client_body", "proxy", "fastcgi", "uwsgi", "scgi"))
            conf.write_text(f"pid {root}/run/nginx.pid;\nerror_log {root}/error.log;\nevents {{}}\nhttp {{\n  access_log {root}/access.log combined;\n"
                            f"  log_format routed '$uri \"$http_user_agent\"';\n  access_log {root}/routed.log routed;\n"
                            f"  {temps}\n  server {{ listen 127.0.0.1:{port}; root {root}/www; }}\n}}\n", encoding="utf-8")
            started = self.run_quiet(binary, "-c", str(conf), "-p", f"{root}/", "-e", f"{root}/error.log")
            if started.returncode and "invalid option" in started.stderr:
                started = self.run_quiet(binary, "-c", str(conf), "-p", f"{root}/")
            try:
                if started.returncode or not self.answers(port):
                    self.skipTest("nginx did not start here: " + (started.stderr.strip().splitlines() or ["no answer on its port"])[-1])
                self.ask_all(port, root / "access.log", root / "routed.log")
            finally:
                self.run_quiet(binary, "-c", str(conf), "-p", f"{root}/", "-s", "stop")
                time.sleep(0.5)


if __name__ == "__main__":
    unittest.main()
