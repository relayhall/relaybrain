"""The parser and the chunker of the ingest pipeline (default store N5; design section 8.3).

Pure tests, no database. Every expectation is computed here from the bytes (an outside anchor: the slice of the original,
its sha256, the shape chunks.stage validates), and the chunker is run over generated documents as well as written ones.
scripts/ingest_mutation_proof.py removes each guard in turn and requires the named tests to go red.
"""
import hashlib
import random
import unittest
from pathlib import Path

from relaybrain.foundation import chunker, parser
from relaybrain.foundation.postgres import chunks as chunk_rows


def parsed(text, media_type="text/markdown"):
    return parser.parse(media_type, text.encode("utf-8"))


def invariants(test, p, out):
    """What chunks.stage requires and what an index needs, checked against the original bytes."""
    shaped = chunk_rows._shape([c.row() for c in out]) if out else []
    if out:
        chunk_rows._validate_offsets(shaped, len(p.data))       # ordinals 0.., ordered, no overlap, within the original
    previous = 0
    for position, c in enumerate(out):
        test.assertEqual(c.ordinal, position)
        test.assertGreaterEqual(c.start, previous)
        test.assertGreater(c.end, c.start)
        test.assertLessEqual(c.end - c.start, chunker.MAX)
        piece = p.data[c.start:c.end]
        test.assertEqual(piece.decode("utf-8"), c.text)
        test.assertEqual(hashlib.sha256(piece).hexdigest(), c.content_hash)
        test.assertTrue(piece.strip(), "a whitespace-only chunk")
        previous = c.end
    # every non-blank byte of the original is inside some chunk
    covered = bytearray(len(p.data))
    for c in out:
        covered[c.start:c.end] = b"\x01" * (c.end - c.start)
    for i, byte in enumerate(p.data):
        if not covered[i]:
            test.assertIn(byte, b" \t\r\n", "byte %d (%r) is in no chunk" % (i, bytes([byte])))


def generated(rnd):
    words = ["alpha", "beta", "gamma", "delta", "żółw", "naïve", "日本", "x" * 40]
    blocks = []
    for _ in range(rnd.randint(1, 40)):
        kind = rnd.random()
        if kind < 0.15:
            blocks.append("#" * rnd.randint(1, 6) + " " + " ".join(rnd.choice(words) for _ in range(rnd.randint(1, 4))))
        elif kind < 0.25:
            blocks.append("```\n" + "\n\n".join("code %d" % i for i in range(rnd.randint(1, 5))) + "\n```")
        elif kind < 0.3:
            blocks.append(rnd.choice(words) * rnd.randint(200, 900))          # one long run without a blank
        else:
            blocks.append(" ".join(rnd.choice(words) for _ in range(rnd.randint(1, 400))))
    sep = rnd.choice(["\n\n", "\n\n\n", "\n \n", "\r\n\r\n"])
    return sep.join(blocks)


class Parser(unittest.TestCase):
    def test_text_is_the_original_decoding(self):
        p = parser.parse("text/markdown; charset=utf-8", "żółw\n".encode("utf-8"))
        self.assertEqual((p.media_type, p.text, p.data, p.spec), ("text/markdown", "żółw\n", "żółw\n".encode(), "relaybrain-text/1"))
        self.assertEqual(parser.parse("TEXT/PLAIN", b"x").media_type, "text/plain")

    def test_refusals_name_their_predicate(self):
        cases = {
            "media_type": [("application/pdf", b"x"), ("text/html", b"x"), ("text/plain; charset=latin-1", b"x"), (None, b"x"),
                           ("text/plain; foo=bar", b"x")],
            "payload": [("text/plain", "str is not bytes")],
            "size": [("text/plain", b"a" * (parser.MAX_BYTES + 1))],
            "encoding": [("text/plain", b"\xff\xfe"), ("text/plain", "ż".encode()[:1])],
            "nul": [("text/plain", b"a\x00b")],
        }
        for reason, inputs in cases.items():
            for media_type, data in inputs:
                with self.subTest(reason=reason, media_type=media_type), self.assertRaises(parser.ParseRefused) as caught:
                    parser.parse(media_type, data)
                self.assertEqual(caught.exception.reason, reason)

    def test_the_cap_is_the_head_cap(self):
        self.assertEqual(parser.MAX_BYTES, 16777216)
        self.assertEqual(len(parser.parse("text/plain", b"a" * parser.MAX_BYTES).data), parser.MAX_BYTES)


class Chunker(unittest.TestCase):
    def test_generated_documents_keep_every_invariant_and_are_deterministic(self):
        for seed in range(150):
            rnd = random.Random(seed)
            p = parsed(generated(rnd))
            out = chunker.chunk(p)
            with self.subTest(seed=seed):
                invariants(self, p, out)
                self.assertEqual(chunker.chunk(parser.parse(p.media_type, p.data)), out)

    def test_paragraphs_pack_up_to_the_target_and_split_above(self):
        para = "word " * 50                                         # 250 bytes
        p = parsed("\n\n".join([para.strip()] * 12))
        out = chunker.chunk(p)
        invariants(self, p, out)
        self.assertGreater(len(out), 1)
        for c in out:
            self.assertLessEqual(c.end - c.start, chunker.TARGET)

    def test_a_heading_starts_a_chunk_and_names_its_context(self):
        p = parsed("# A\n\nsame paragraph\n\n# B\n\nsame paragraph\n")
        out = chunker.chunk(p)
        invariants(self, p, out)
        self.assertEqual([c.text for c in out], ["# A\n\nsame paragraph", "# B\n\nsame paragraph"])
        self.assertNotEqual(out[0].context_hash, out[1].context_hash)
        self.assertEqual(out[0].context_hash, chunker.context_hash(parser.PARSER_SPEC, ("A",)))
        self.assertEqual(out[1].context_hash, chunker.context_hash(parser.PARSER_SPEC, ("B",)))

    def test_the_context_binds_both_specs_and_the_heading_path(self):
        base = chunker.context_hash("relaybrain-text/1", ("A", "B"))
        self.assertNotEqual(base, chunker.context_hash("relaybrain-text/2", ("A", "B")))
        self.assertNotEqual(base, chunker.context_hash("relaybrain-text/1", ("A",)))
        self.assertNotEqual(base, chunker.context_hash("relaybrain-text/1", ("AB",)))
        want = hashlib.sha256(b"relaybrain/chunk-context/1\x00relaybrain-text/1\x00relaybrain-chunker/1\x00A\x00B").hexdigest()
        self.assertEqual(base, want)

    def test_nested_headings_build_a_path(self):
        p = parsed("# A\n\n## B\n\ntext under b\n\n## C\n\ntext under c\n\n# D\n\ntext under d\n")
        out = chunker.chunk(p)
        self.assertEqual([c.context_hash for c in out],
                         [chunker.context_hash(parser.PARSER_SPEC, path) for path in (("A",), ("A", "B"), ("A", "C"), ("D",))])

    def test_a_blank_line_inside_a_fence_does_not_split(self):
        p = parsed("```\nline one\n\nline two\n```\n\nafter\n")
        out = chunker.chunk(p)
        self.assertIn("line one\n\nline two", out[0].text)
        # inside a fence a '#' line is code, not a heading: it neither starts a chunk nor names a context
        p = parsed("```\n# a comment in code\n```\n")
        self.assertEqual([(c.text, c.context_hash) for c in chunker.chunk(p)],
                         [("```\n# a comment in code\n```", chunker.context_hash(parser.PARSER_SPEC, ()))])

    def test_an_oversize_block_splits_at_a_line_a_blank_or_a_character_boundary(self):
        for text in ("a" + "ż" * 5000, "ż" * 5000, "word " * 2000, "\n".join(["line"] * 900)):
            p = parsed(text)
            out = chunker.chunk(p)
            with self.subTest(text=text[:8]):
                invariants(self, p, out)
                self.assertGreater(len(out), 1)

    def test_empty_and_blank_documents_have_no_chunk(self):
        for text in ("", "\n\n", "   \n\t\n", "\x0b\x0c\n\n\x0c"):
            self.assertEqual(chunker.chunk(parsed(text)), ())

    def test_the_rows_are_what_chunks_stage_takes(self):
        out = chunker.chunk(parsed("# T\n\nbody\n"))
        self.assertEqual(set(out[0].row()), set(chunk_rows.CHUNK_FIELDS))
        self.assertEqual(out[0].row()["offsets"], {"start": out[0].start, "end": out[0].end})

    def test_only_a_parsed_text_is_chunked(self):
        with self.assertRaises(ValueError):
            chunker.chunk("plain string")


class ScrubScan(unittest.TestCase):
    """The CAS scrub's listing (no database): a file that vanishes between the listing and its stat is skipped, never
    an error that ends the worker's cycle (E558 review 2, (c))."""

    def test_a_file_that_vanishes_before_its_stat_is_skipped(self):
        import tempfile
        from unittest import mock
        from relaybrain.foundation import blobstore
        with tempfile.TemporaryDirectory() as root:
            writer = blobstore.CasWriter(root)
            present = Path(root) / ("a" * 64)
            present.write_bytes(b"x")

            class Gone:
                name, path = "b" * 64, str(Path(root) / ("b" * 64))

                def is_symlink(self):
                    return False

                def is_file(self, follow_symlinks=True):
                    return True

                def stat(self, follow_symlinks=True):
                    raise FileNotFoundError(self.path)
            real = blobstore._scandir
            with mock.patch.object(blobstore, "_scandir", lambda path: list(real(path)) + [Gone()]):
                candidates, temporary = writer.scan(min_age=0)
        self.assertEqual((candidates, temporary), (["a" * 64], 0))


if __name__ == "__main__":
    unittest.main()
