"""The reading of PowerShell's -EncodedCommand: the transducer, the direct reading and Python's own decoding agree,
and the search patterns find a text exactly where its bytes are (python -m unittest)."""
import base64
import itertools
import random
import re
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import automata as fa  # noqa: E402
import certify  # noqa: E402
import encoded  # noqa: E402


def b64(text: str) -> str:
    return base64.b64encode(text.encode("utf-16-le")).decode()


def expected(text: str | bytes) -> str:
    """The view of a text, from the definition: low bytes, and a mark after a character above U+00FF."""
    raw = text if isinstance(text, bytes) else text.encode("utf-16-le")
    return "".join(chr(lo) if not hi else (chr(lo) if lo else encoded.PLACE) + encoded.WIDE for lo, hi in zip(raw[0::2], raw[1::2], strict=True))


class Decoding(unittest.TestCase):
    def test_python_decodes_the_same_text(self):
        rng = random.Random(3)
        t = encoded.transducer()
        for _ in range(3000):
            text = "".join(chr(rng.choice([rng.randrange(0x20, 0x7f), rng.randrange(1, 0x100), rng.randrange(1, 0xd800)]))
                           for _ in range(rng.randrange(12)))
            spaced = "".join(c + rng.choice(["", "", " ", "\t", "\r\n"]) for c in b64(text))
            self.assertEqual(encoded.view(spaced), expected(text), text)
            self.assertEqual(t.apply(spaced), expected(text), text)

    def test_the_transducer_is_the_direct_reading(self):
        t = encoded.transducer()
        for size in range(6):
            for chars in itertools.product("AQBgw=+ \x00.-\n", repeat=size):
                line = "".join(chars)
                self.assertEqual(t.apply(line), encoded.argv_view(line.split("\x00")), repr(line))

    def test_what_is_not_such_text_is_marked(self):
        whole = b64("exit 7 ")                                     # ends in one '='
        self.assertEqual(encoded.view(whole), "exit 7 ")
        self.assertEqual(encoded.view(whole[:-2] + "B="), "exit 7 ")           # the bits '=' discards may hold anything
        self.assertEqual(encoded.view(b64("exit 7  ")[:-3] + "P=="), "exit 7  ")
        self.assertEqual(encoded.view(b64("exit 7  ")[:-1] + " ="), "exit 7  ")  # white space between the two '='
        for bad in (whole[:-1], whole + "ZQB4", whole[:5] + "-" + whole[5:], whole[:5] + "\x0b" + whole[5:], "=", "ZQ=",
                    base64.b64encode("exit".encode("utf-16-le") + b"A").decode(), b64("a\x00b")):
            self.assertTrue(encoded.view(bad).endswith(encoded.JUNK), bad)
            self.assertIsNone(encoded.view(whole[:-1], last=True))
        self.assertEqual(encoded.argv_view(["-enc", b64("ab")]), encoded.JUNK + "\x00ab")
        self.assertIsNone(encoded.argv_view(["-enc", b64("ab")[:-1]]))

    def test_a_wider_character_never_reads_as_its_low_byte(self):
        text = "Clear-EventLoŧ"                               # U+0167: the low byte is that of g
        self.assertIsNone(re.fullmatch(encoded.DECODED + "Clear-EventLog" + encoded.DECODED, encoded.view(b64(text))))
        self.assertIsNotNone(re.fullmatch(encoded.DECODED + "Clear-EventLog" + encoded.DECODED, encoded.view(b64("Ω Clear-EventLog Ω"))))


class HostReading(unittest.TestCase):
    """raw() and text() read a value as the lab host took it (detect/evasion/programs.yml)."""

    def test_the_cases_the_lab_host_ran(self):
        plain, one, two = b64("exit 7"), b64("exit 7 "), b64("exit 7  ")
        self.assertEqual(encoded.text(plain), "exit 7")
        self.assertEqual(encoded.text(plain[:6] + " " + plain[6:]), "exit 7")
        self.assertEqual(encoded.text(plain[:6] + "\n" + plain[6:] + "\r"), "exit 7")
        self.assertEqual(encoded.text(one[:-2] + "B="), "exit 7 ")
        self.assertEqual(encoded.text(two[:-3] + "P=="), "exit 7  ")
        self.assertEqual(encoded.text(two[:-1] + " ="), "exit 7  ")
        self.assertEqual(encoded.text(two[:-4] + "ZAA=="), "exit 7  ")
        self.assertEqual(encoded.text(two[:-4] + "ZAP=="), "exit 7  ")
        self.assertEqual(encoded.raw("QUI=="), bytes([80]))
        self.assertEqual(encoded.text(base64.b64encode("exit 7 #".encode("utf-16-le") + b"A").decode()), "exit 7 #\ufffd")
        self.assertEqual(encoded.text(b64("exit 7 #\u03a9")), "exit 7 #\u03a9")
        for refused in (one[:-1], two[:-1], one + plain, plain[:6] + "\x0b" + plain[6:], plain[:6] + "\x0c" + plain[6:],
                        plain[:6] + "\xa0" + plain[6:], "ab-_", "=", "Q==="):
            self.assertIsNone(encoded.raw(refused), refused)

    def test_the_model_is_narrower_in_three_places_only(self):
        """What the host refuses never decodes whole in the model, and what it takes does, to the same text, unless
        the text ends on half a character, holds U+0000, or has its last byte written as three characters and ==."""
        rng = random.Random(4)
        pieces = list("AQBgwZ8/") + ["=", "=", " ", "\n", "AA", "QQB4", "AAAA"]
        seen = {"refused": 0, "whole": 0, "half": 0, "nul": 0, "three": 0}
        for _ in range(60000):
            value = "".join(rng.choice(pieces) for _ in range(rng.randrange(10)))
            model = encoded.view(value, last=True)
            whole = model is not None and encoded.JUNK not in model
            data = encoded.raw(value)
            if data is None:
                seen["refused"] += 1
                self.assertFalse(whole, value)
                continue
            body = "".join(c for c in value if c not in encoded.BLANK).rstrip("=")
            pads = len([c for c in value if c == "="])
            half = len(data) % 2 == 1
            nul = any(lo == 0 == hi for lo, hi in zip(data[0::2], data[1::2], strict=False))
            three = len(body) % 4 == 3 and pads == 2
            seen["half"] += half
            seen["nul"] += nul
            seen["three"] += three
            self.assertEqual(whole, not (half or nul or three), value)
            if whole:
                seen["whole"] += 1
                self.assertEqual(model, expected(data), value)
        self.assertTrue(all(n > 50 for n in seen.values()), seen)


class Search(unittest.TestCase):
    NAMES = ("Clear-EventLog", "Register-ScheduledTask", ".ClearLog(", "a")

    def test_found_in_every_letter_case_and_place(self):
        rng = random.Random(5)
        for _ in range(3000):
            name = rng.choice(self.NAMES)
            cased = "".join(rng.choice([c.lower(), c.upper()]) for c in name)
            around = ["".join(chr(rng.randrange(1, 0x3000)) for _ in range(rng.randrange(7))) for _ in range(2)]
            text = b64(around[0] + cased + around[1])
            broken = "".join(c + rng.choice(["", "", "", '"', " ", '""', "\t"]) for c in text)
            self.assertTrue(any(re.search(p, broken) for p in encoded.search(name)), (around, cased))
            self.assertTrue(any(re.search(p, text) for p in encoded.search(name, between="")), (around, cased))
            if len(name) > 5:
                self.assertEqual(any(re.search(p, text) for p in encoded.search(name, insensitive=False)), cased == name, cased)

    def test_a_changed_letter_is_not_found(self):
        rng = random.Random(6)
        for name in self.NAMES[:3]:
            patterns = encoded.search(name)
            for _ in range(500):
                k = rng.randrange(len(name))
                wrong = name[:k] + chr(ord(name[k]) ^ rng.choice([1, 2, 4, 8, 16, 64])) + name[k + 1:]
                if wrong.lower() != name.lower():
                    self.assertFalse(any(re.search(p, b64("ab"[:rng.randrange(3)] + wrong + " x")) for p in patterns), wrong)

    def test_the_patterns_leave_no_encoded_spelling(self):
        """Proven with the automata: every command line with an argument that decodes to text holding the name is
        found by one of the three patterns, whatever quotes and white space the line holds."""
        for name in ("Clear-EventLog", "a-b"):
            pattern = certify.expand(r"(?:{token}\x00)*{decoded}{i:" + name + r"}{decoded}(?:\x00{token})*", {}, "test")
            holds = certify.encoded_dfa(pattern)
            found = [fa.compile_regex(p, 0, True, False).dfa() for p in encoded.search(name)]
            ab = fa.joint([holds.alphabet] + [d.alphabet for d in found])
            self.assertIsNone(fa.solve([(holds.lift(ab), True)] + [(d.lift(ab), False) for d in found]))
            for skip in range(3):                                   # and each of the three is needed
                rest = [d for k, d in enumerate(found) if k != skip]
                self.assertIsNotNone(fa.solve([(holds.lift(ab), True)] + [(d.lift(ab), False) for d in rest]))

    def test_a_name_that_ends_the_text_is_found_through_three_characters_and_two_pads(self):
        """The .NET Framework reads a last group of three characters before == as one byte from the second and the
        third, so a name's last byte can stand after a character that means nothing."""
        for name in self.NAMES:
            for lead in range(3):
                text = " " * lead + name
                plain = b64(text)
                if not plain.endswith("=="):
                    continue
                for junk in "Z9+/a":
                    odd = plain[:-4] + junk + plain[-4:]
                    self.assertEqual(encoded.text(odd), text)
                    self.assertTrue(any(re.search(p, odd) for p in encoded.search(name)), odd)

    def test_refused_texts(self):
        for bad in ("", "cafł", "a\x00"):
            with self.assertRaises(ValueError):
                encoded.search(bad)


class EncodedPatterns(unittest.TestCase):
    """certify's `encoded:` key: the automaton and the direct reading decide the same command lines."""

    def test_the_automaton_reads_command_lines_like_the_direct_reading(self):
        rng = random.Random(8)
        payload = b64("ab")
        pattern = certify.expand(r"(?:{token}\x00)+{decoded}{i:ab}{decoded}(?:\x00{token})*", {}, "test")
        d = certify.encoded_dfa(pattern)
        spec = certify.FieldSpec("CommandLine", [], [], None, False, encoded=pattern)
        pieces = ["p", "-enc", payload, payload[:4], payload[4:], '"', " ", "\t", "=", "A", b64("xaB"), b64("b")]
        seen = 0
        for _ in range(6000):
            line = "".join(rng.choice(pieces) for _ in range(rng.randrange(8)))
            want = spec.holds(line)
            seen += want
            self.assertEqual(d.run(line), want, line)
        self.assertGreater(seen, 100)


if __name__ == "__main__":
    unittest.main()
